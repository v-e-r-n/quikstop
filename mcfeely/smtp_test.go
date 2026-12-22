package mcfeely

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

func TestSmtpMcFeely_RejectsHeaderInjection(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name    string
		from    string
		to      string
		subject string
	}{
		{name: "crlf in to", from: "no-reply@vern.ai", to: "a@b.com\r\nBcc: evil@attacker.com", subject: "Hi"},
		{name: "lf in to", from: "no-reply@vern.ai", to: "a@b.com\nBcc: evil@attacker.com", subject: "Hi"},
		{name: "crlf in subject", from: "no-reply@vern.ai", to: "a@b.com", subject: "Hello\r\nBcc: evil@attacker.com"},
		{name: "cr in from", from: "no-reply@vern.ai\rX-Evil: 1", to: "a@b.com", subject: "Hi"},
		{name: "nul in subject", from: "no-reply@vern.ai", to: "a@b.com", subject: "Hi\x00there"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := NewSmtpMcFeely("127.0.0.1", "1", "user", "pass", tc.from)
			err := client.Send(ctx, tc.to, tc.subject, "body")
			if !errors.Is(err, ErrInvalidHeaderValue) {
				t.Fatalf("expected ErrInvalidHeaderValue, got %v", err)
			}
		})
	}
}

func TestSmtpMcFeely_RespectsContextTimeout(t *testing.T) {
	// Start a TCP listener that accepts connections and never sends an SMTP banner.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err == nil {
			defer conn.Close()
			time.Sleep(2 * time.Second)
		}
	}()

	host, port, _ := net.SplitHostPort(ln.Addr().String())
	client := NewSmtpMcFeely(host, port, "", "", "no-reply@vern.ai")

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	start := time.Now()
	err = client.Send(ctx, "user@example.com", "Test", "Body")
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("expected timeout error from stalled SMTP server, got nil")
	}
	if elapsed > 1*time.Second {
		t.Fatalf("expected Send to abort promptly on context timeout, took %v", elapsed)
	}
}

func TestSmtpMcFeely_RejectsEnvelopeInjection(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name string
		from string
		to   string
	}{
		{name: "smtp param injection in to", from: "no-reply@vern.ai", to: "victim@example.com> NOTIFY=SUCCESS"},
		{name: "multiple recipients in to", from: "no-reply@vern.ai", to: "a@example.com, b@example.com"},
		{name: "empty to", from: "no-reply@vern.ai", to: "   "},
		{name: "malformed to", from: "no-reply@vern.ai", to: "not-an-email"},
		{name: "smtp param injection in from", from: "no-reply@vern.ai> BODY=8BITMIME", to: "a@example.com"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := NewSmtpMcFeely("127.0.0.1", "1", "user", "pass", tc.from)
			err := client.Send(ctx, tc.to, "Subject", "Body")
			if !errors.Is(err, ErrInvalidAddress) {
				t.Fatalf("expected ErrInvalidAddress, got %v", err)
			}
		})
	}
}

// startMockPlainSMTP starts a minimal plaintext SMTP server (no STARTTLS) that records the DATA payload.
func startMockPlainSMTP(t *testing.T) (addr string, captured chan string, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	captured = make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		_, _ = conn.Write([]byte("220 mock.smtp ESMTP\r\n"))
		inData := false
		var dataBuf strings.Builder
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if inData {
				if line == ".\r\n" {
					inData = false
					captured <- dataBuf.String()
					_, _ = conn.Write([]byte("250 OK\r\n"))
					continue
				}
				dataBuf.WriteString(line)
				continue
			}
			upper := strings.ToUpper(strings.TrimSpace(line))
			switch {
			case strings.HasPrefix(upper, "EHLO"):
				_, _ = conn.Write([]byte("250-mock.smtp\r\n250 SIZE 10240000\r\n"))
			case strings.HasPrefix(upper, "MAIL FROM:"), strings.HasPrefix(upper, "RCPT TO:"):
				_, _ = conn.Write([]byte("250 OK\r\n"))
			case upper == "DATA":
				inData = true
				_, _ = conn.Write([]byte("354 Start mail input\r\n"))
			case upper == "QUIT":
				_, _ = conn.Write([]byte("221 Bye\r\n"))
				return
			default:
				_, _ = conn.Write([]byte("250 OK\r\n"))
			}
		}
	}()
	return ln.Addr().String(), captured, func() { _ = ln.Close() }
}

func TestSendMailContext_RequiresTLSOnNonLoopbackEvenUnauthenticated(t *testing.T) {
	addr, _, closeFn := startMockPlainSMTP(t)
	defer closeFn()

	// Pass a non-loopback logical host with auth == nil against a server that does not advertise STARTTLS.
	err := sendMailContext(
		context.Background(),
		addr,
		"smtp.external.example",
		"587",
		nil,
		"no-reply@vern.ai",
		[]string{"user@example.com"},
		[]byte("To: user@example.com\r\nFrom: no-reply@vern.ai\r\nSubject: Hi\r\n\r\nHello\r\n"),
	)
	if !errors.Is(err, ErrTLSRequired) {
		t.Fatalf("expected ErrTLSRequired for unauthenticated non-loopback relay without STARTTLS, got %v", err)
	}
}

func TestSmtpMcFeely_NormalizesBodyCRLF(t *testing.T) {
	addr, captured, closeFn := startMockPlainSMTP(t)
	defer closeFn()

	host, port, _ := net.SplitHostPort(addr)
	client := NewSmtpMcFeely(host, port, "", "", "Vern <no-reply@vern.ai>")
	if err := client.Send(context.Background(), "user@example.com", "Test", "line1\nline2\rline3\r\nline4"); err != nil {
		t.Fatalf("Send failed on loopback mock SMTP: %v", err)
	}

	got := <-captured
	wantTail := "line1\r\nline2\r\nline3\r\nline4\r\n"
	if !strings.HasSuffix(got, wantTail) {
		t.Fatalf("expected normalized CRLF body ending with %q, got %q", wantTail, got)
	}
	// Ensure zero bare LF or bare CR exist anywhere in the wire payload.
	stripped := strings.ReplaceAll(got, "\r\n", "")
	if strings.ContainsAny(stripped, "\r\n") {
		t.Fatalf("found bare CR or LF in wire payload: %q", got)
	}
}

func TestSmtpMcFeely_RejectsMissingAuthWhenCredentialsConfigured(t *testing.T) {
	addr, _, closeFn := startMockPlainSMTP(t)
	defer closeFn()

	host, port, _ := net.SplitHostPort(addr)
	client := NewSmtpMcFeely(host, port, "smtp-user", "smtp-pass", "no-reply@vern.ai")
	err := client.Send(context.Background(), "user@example.com", "Test", "Body")
	if !errors.Is(err, ErrAuthUnsupported) {
		t.Fatalf("expected ErrAuthUnsupported when credentials are set and server omits AUTH, got %v", err)
	}
}
