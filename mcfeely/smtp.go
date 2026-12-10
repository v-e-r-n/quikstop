package mcfeely

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/smtp"
	"strings"
	"time"

	"github.com/v-e-r-n/quikstop/core"
)

const defaultSMTPTimeout = 15 * time.Second

// ErrInvalidHeaderValue is returned when an email header field contains CR, LF, or NUL bytes.
var ErrInvalidHeaderValue = errors.New("mcfeely: email header contains invalid control characters")

// ErrTLSRequired is returned when SMTP authentication is requested against a non-loopback
// server that does not advertise STARTTLS.
var ErrTLSRequired = errors.New("mcfeely: SMTP server does not support STARTTLS")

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

	core.Logger().Info("Sending SMTP email",
		"component", "mcfeely",
		"to", to,
		"from", s.from,
		"host", s.host,
		"port", s.port,
		"subject", subject,
	)

	var auth smtp.Auth
	if s.username != "" || s.password != "" {
		auth = smtp.PlainAuth("", s.username, s.password, s.host)
	}
	msg := []byte("To: " + to + "\r\n" +
		"From: " + s.from + "\r\n" +
		"Subject: " + subject + "\r\n" +
		"\r\n" +
		body + "\r\n")

	addr := net.JoinHostPort(s.host, s.port)
	if err := sendMailContext(ctx, addr, s.host, s.port, auth, s.from, []string{to}, msg); err != nil {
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
	if auth != nil {
		if !tlsActive && !isLoopbackHost(host) {
			return ErrTLSRequired
		}
		if ok, _ := c.Extension("AUTH"); ok {
			if err := c.Auth(auth); err != nil {
				return err
			}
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
	return c.Quit()
}
