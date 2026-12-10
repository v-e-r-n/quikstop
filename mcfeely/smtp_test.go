package mcfeely

import (
	"context"
	"errors"
	"testing"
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
