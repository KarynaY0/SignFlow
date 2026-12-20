// Package email sends transactional mail behind a small interface: a console
// sender for zero-config development and a Resend sender for production. It is
// the same seam as storage.Store: dev impl, prod impl, handlers don't care.
package email

import (
	"context"
	"log/slog"
	"strings"
)

// Message is one outgoing email. Text is also what the console sender prints.
type Message struct {
	To, Subject, HTML, Text string
}

// Sender delivers a Message. Implementations MUST be safe for concurrent use.
type Sender interface {
	Send(ctx context.Context, msg Message) error
}

// New picks the implementation. Anything other than "resend" (including the
// empty string) yields the console sender, so dev needs no API keys.
func New(kind, apiKey, from string, log *slog.Logger) Sender {
	if strings.EqualFold(kind, "resend") {
		log.Info("email: using Resend sender", "from", from)
		return NewResendSender(apiKey, from)
	}
	log.Info("email: using console sender (links print to stdout, no email is sent)")
	return NewConsoleSender(nil)
}
