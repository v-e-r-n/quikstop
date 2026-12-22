package mcfeely

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
	"time"

	"github.com/v-e-r-n/quikstop/core"
)

const defaultSMTPTimeout = 15 * time.Second

// ErrInvalidHeaderValue is returned when an email header field contains CR, LF, or NUL bytes.
var ErrInvalidHeaderValue = errors.New("mcfeely: email header contains invalid control characters")

// ErrInvalidAddress is returned when a sender or recipient address fails RFC 5322 validation
// or contains unsafe SMTP envelope characters.
var ErrInvalidAddress = errors.New("mcfeely: invalid email address")

// ErrTLSRequired is returned when a non-loopback SMTP server does not support TLS/STARTTLS.
var ErrTLSRequired = errors.New("mcfeely: SMTP server does not support STARTTLS")

// ErrAuthUnsupported is returned when SMTP credentials are configured but the server does not advertise AUTH.
var ErrAuthUnsupported = errors.New("mcfeely: SMTP server does not advertise AUTH")

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func hasHeaderInjection(val string) bool {
	return strings.ContainsAny(val, "\r\n\x00")
}

// parseEnvelopeAddress validates an RFC 5322 email address and returns the bare
// local@domain address safe for SMTP MAIL FROM / RCPT TO commands.
func parseEnvelopeAddress(raw string) (*mail.Address, error) {
	if hasHeaderInjection(raw) {
		return nil, ErrInvalidHeaderValue
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, ErrInvalidAddress
	}
	addr, err := mail.ParseAddress(trimmed)
	if err != nil {
		return nil, ErrInvalidAddress
	}
	if addr.Address == "" || strings.ContainsAny(addr.Address, "\r\n\x00<> \t") {
		return nil, ErrInvalidAddress
	}
	return addr, nil
}

// normalizeCRLF converts bare LF and CR line endings to RFC 5321 CRLF.
func normalizeCRLF(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.ReplaceAll(s, "\n", "\r\n")
}

type SmtpMcFeely struct {
	host     string
	port     string
	username string
	password string
	from     string
}

func NewSmtpMcFeely(host, port, username, password, from string) *SmtpMcFeely {
	return &SmtpMcFeely{
		host:     host,
		port:     port,
		username: username,
		password: password,
		from:     from,
	}
}

func (s *SmtpMcFeely) Send(ctx context.Context, to, subject, body string) error {
	if hasHeaderInjection(to) || hasHeaderInjection(s.from) || hasHeaderInjection(subject) {
		return ErrInvalidHeaderValue
	}
	fromAddr, err := parseEnvelopeAddress(s.from)
	if err != nil {
		return err
	}
	toAddr, err := parseEnvelopeAddress(to)
	if err != nil {
		return err
	}

	core.Logger().Info("Sending SMTP email",
		"component", "mcfeely",
		"to", toAddr.Address,
		"from", fromAddr.Address,
		"host", s.host,
		"port", s.port,
		"subject", subject,
	)

	var auth smtp.Auth
	if s.username != "" || s.password != "" {
		auth = smtp.PlainAuth("", s.username, s.password, s.host)
	}
	msg := []byte("To: " + toAddr.String() + "\r\n" +
		"From: " + fromAddr.String() + "\r\n" +
		"Subject: " + subject + "\r\n" +
		"\r\n" +
		normalizeCRLF(body) + "\r\n")

	addr := net.JoinHostPort(s.host, s.port)
	if err := sendMailContext(ctx, addr, s.host, s.port, auth, fromAddr.Address, []string{toAddr.Address}, msg); err != nil {
		core.Logger().Error("SMTP delivery failed",
			"component", "mcfeely",
			"to", to,
			"host", s.host,
			"port", s.port,
			"error", err,
		)
		return err
	}

	core.Logger().Info("SMTP email delivered successfully",
		"component", "mcfeely",
		"to", to,
		"host", s.host,
	)
	return nil
}

func sendMailContext(ctx context.Context, addr, host, port string, auth smtp.Auth, from string, to []string, msg []byte) error {
	if ctx == nil {
		ctx = context.Background()
	}
	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		deadline = time.Now().Add(defaultSMTPTimeout)
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}

	dialer := &net.Dialer{Timeout: defaultSMTPTimeout}
	tlsCfg := &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
	}

	var conn net.Conn
	var err error
	implicitTLS := port == "465"
	if implicitTLS {
		tlsDialer := &tls.Dialer{
			NetDialer: dialer,
			Config:    tlsCfg,
		}
		conn, err = tlsDialer.DialContext(ctx, "tcp", addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return err
	}
	defer conn.Close()

	_ = conn.SetDeadline(deadline)
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancel()

	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer c.Close()

	tlsActive := implicitTLS
	if !implicitTLS {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(tlsCfg); err != nil {
				return err
			}
			tlsActive = true
		}
	}
	if !tlsActive && !isLoopbackHost(host) {
		return ErrTLSRequired
	}
	if auth != nil {
		ok, _ := c.Extension("AUTH")
		if !ok {
			return ErrAuthUnsupported
		}
		if err := c.Auth(auth); err != nil {
			return err
		}
	}
	if err := c.Mail(from); err != nil {
		return err
	}
	for _, rcpt := range to {
		if err := c.Rcpt(rcpt); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		_ = w.Close()
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	// Message has already been accepted by the SMTP server; ignore transient QUIT errors
	// so callers (e.g. OTP delivery) do not roll back an already-delivered email.
	_ = c.Quit()
	return nil
}
