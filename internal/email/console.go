package email

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
)

// ConsoleSender prints emails to stdout. It is the dev default.
//
// It deliberately writes with fmt.Fprintf and NOT slog: slog escapes newlines
// to a literal "\n", which mangles multi-line emails and makes links unreadable.
type ConsoleSender struct {
	mu sync.Mutex // concurrent sends must not interleave their boxes
	w  io.Writer
}

// NewConsoleSender writes to w; nil means os.Stdout.
func NewConsoleSender(w io.Writer) *ConsoleSender {
	if w == nil {
		w = os.Stdout
	}
	return &ConsoleSender{w: w}
}

func (c *ConsoleSender) Send(_ context.Context, msg Message) error {
	const rule = "──────────────────────────────────────────────"

	var b strings.Builder
	fmt.Fprintf(&b, "┌%s\n", rule)
	fmt.Fprintf(&b, "│ 📧  DEV EMAIL (not actually sent)\n")
	fmt.Fprintf(&b, "│ To:      %s\n", msg.To)
	fmt.Fprintf(&b, "│ Subject: %s\n", msg.Subject)
	fmt.Fprintf(&b, "├%s\n", rule)
	for _, line := range strings.Split(strings.TrimRight(msg.Text, "\n"), "\n") {
		fmt.Fprintf(&b, "│ %s\n", line)
	}
	fmt.Fprintf(&b, "└%s\n", rule)

	c.mu.Lock()
	defer c.mu.Unlock()
	_, err := io.WriteString(c.w, b.String())
	return err
}
