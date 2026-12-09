package mcfeely

import (
	"context"
	"net/smtp"

	"github.com/v-e-r-n/quikstop/core"
)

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
	core.Logger().Info("Sending SMTP email",
		"component", "mcfeely",
		"to", to,
		"from", s.from,
		"host", s.host,
		"port", s.port,
		"subject", subject,
	)

	auth := smtp.PlainAuth("", s.username, s.password, s.host)
	msg := []byte("To: " + to + "\r\n" +
		"From: " + s.from + "\r\n" +
		"Subject: " + subject + "\r\n" +
		"\r\n" +
		body + "\r\n")

	addr := s.host + ":" + s.port
	if err := smtp.SendMail(addr, auth, s.from, []string{to}, msg); err != nil {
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
