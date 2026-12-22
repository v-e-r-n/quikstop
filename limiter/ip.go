package limiter

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// defaultTrustedProxies matches private and loopback networks (Rails ActionDispatch::RemoteIp pattern).
var defaultTrustedProxies = parseTrustedProxies([]string{
	"127.0.0.0/8",
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"::1/128",
	"fc00::/7",
})

// GetClientIP extracts the client IP address using the default trusted proxy set
// (private and loopback networks). If r.RemoteAddr is not a trusted proxy, all
// forwarding headers are ignored and r.RemoteAddr is returned directly.
func GetClientIP(r *http.Request) string {
	return extractClientIP(r, defaultTrustedProxies, nil)
}

func extractClientIP(r *http.Request, trusted []netip.Prefix, headers []string) string {
	peerAddr, ok := parseAddr(r.RemoteAddr)
	if !ok {
		if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
			return host
		}
		return r.RemoteAddr
	}

	// Only trust forwarding headers when the immediate TCP peer is a trusted proxy.
	if !isTrustedProxy(peerAddr, trusted) {
		return peerAddr.String()
	}

	// 1. Check explicitly opted-in IP headers (e.g. WithHeader("CF-Connecting-IP")),
	// inspecting only the rightmost proxy-appended value and stopping if it is unparseable
	// so we never fall through left into a client-spoofed header value.
	for _, h := range headers {
		vals := r.Header.Values(h)
		if len(vals) == 0 {
			continue
		}
		last := strings.TrimSpace(vals[len(vals)-1])
		if last == "" {
			continue
		}
		parts := strings.Split(last, ",")
		rightmost := strings.TrimSpace(parts[len(parts)-1])
		if addr, ok := parseAddr(rightmost); ok {
			return addr.String()
		}
		// Rightmost value was present but invalid; do not trust earlier values or fall through to XFF.
		return peerAddr.String()
	}

	// 2. Walk X-Forwarded-For right-to-left across all header lines, stripping
	// trusted proxy hops and stopping at the first untrusted IP or unparseable token.
	if xffHeaders := r.Header.Values("X-Forwarded-For"); len(xffHeaders) > 0 {
		var rightmostTrusted string
		for h := len(xffHeaders) - 1; h >= 0; h-- {
			parts := strings.Split(xffHeaders[h], ",")
			for i := len(parts) - 1; i >= 0; i-- {
				token := strings.TrimSpace(parts[i])
				if token == "" {
					continue
				}
				addr, ok := parseAddr(token)
				if !ok {
					// Stop walking left on non-IP tokens (e.g. "unknown") so we never
					// fall through into client-spoofed entries further left.
					if rightmostTrusted != "" {
						return rightmostTrusted
					}
					return peerAddr.String()
				}
				if !isTrustedProxy(addr, trusted) {
					return addr.String()
				}
				if rightmostTrusted == "" {
					rightmostTrusted = addr.String()
				}
			}
		}
		if rightmostTrusted != "" {
			return rightmostTrusted
		}
	}

	return peerAddr.String()
}

func parseAddr(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, false
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func parseTrustedProxies(cidrs []string) []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, len(cidrs))
	for _, raw := range cidrs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			// Reject wildcard prefixes (0.0.0.0/0, ::/0) that would trust the entire internet.
			if p.Bits() == 0 {
				continue
			}
			prefixes = append(prefixes, p)
			continue
		}
		if addr, err := netip.ParseAddr(s); err == nil {
			addr = addr.Unmap()
			prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return prefixes
}

func isTrustedProxy(addr netip.Addr, trusted []netip.Prefix) bool {
	for _, p := range trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

const maxTrustedProxyListBytes = 1 << 20 // 1 MiB

// ErrInsecureProxyListURL is returned when a trusted proxy list URL does not use HTTPS
// (including across HTTP redirects).
var ErrInsecureProxyListURL = errors.New("limiter: trusted proxy list URL must use https")

var trustedProxyHTTPClient = &http.Client{
	Timeout: 10 * time.Second,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("limiter: too many redirects while fetching trusted proxy list")
		}
		if !strings.EqualFold(req.URL.Scheme, "https") {
			return ErrInsecureProxyListURL
		}
		return nil
	},
}

// FetchTrustedProxies retrieves a newline-delimited list of CIDRs or IP addresses from
// an HTTPS URL using the provided context. Blank lines and '#' comments are ignored.
// Callers needing strict startup error handling should call FetchTrustedProxies and pass
// the returned CIDRs to WithTrustedProxies.
func FetchTrustedProxies(ctx context.Context, rawURL string) ([]string, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("limiter: invalid trusted proxy list URL: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, ErrInsecureProxyListURL
	}
	if ctx == nil {
		ctx = context.Background()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}

	resp, err := trustedProxyHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxTrustedProxyListBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxTrustedProxyListBytes {
		return nil, errors.New("limiter: trusted proxy list exceeds maximum allowed size")
	}

	var lines []string
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lines = append(lines, line)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(parseTrustedProxies(lines)) == 0 {
		return nil, errors.New("limiter: trusted proxy list contained no valid non-wildcard CIDRs")
	}
	return lines, nil
}

func fetchTrustedProxies(ctx context.Context, rawURL string) ([]netip.Prefix, error) {
	lines, err := FetchTrustedProxies(ctx, rawURL)
	if err != nil {
		return nil, err
	}
	return parseTrustedProxies(lines), nil
}
