package mcfeely

import (
	"context"
	"errors"
	"net"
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
