package email

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
)

func TestConsoleSenderPrintsRealNewlines(t *testing.T) {
	var buf bytes.Buffer
	c := NewConsoleSender(&buf)
	err := c.Send(context.Background(), Message{To: "you@example.com", Subject: "Hi", Text: "line one\nline two\n"})
	if err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Contains(out, `\n`) || strings.Count(out, "\n") < 7 {
		t.Fatalf("expected real line breaks:\n%s", out)
	}
	for _, want := range []string{"To:      you@example.com", "Subject: Hi", "│ line one", "│ line two"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestConsoleSenderConcurrentBoxesDoNotInterleave(t *testing.T) {
	var buf bytes.Buffer
	c := NewConsoleSender(&buf)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = c.Send(context.Background(), Message{To: "a@b.co", Subject: "s", Text: "x\ny"})
		}()
	}
	wg.Wait()
	// every box must be contiguous: ┌ ... └ with no nested ┌
	depth := 0
	for _, line := range strings.Split(buf.String(), "\n") {
		switch {
		case strings.HasPrefix(line, "┌"):
			depth++
		case strings.HasPrefix(line, "└"):
			depth--
		}
		if depth < 0 || depth > 1 {
			t.Fatal("interleaved output")
		}
	}
}

func TestNewPicksSender(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if _, ok := New("", "", "", log).(*ConsoleSender); !ok {
		t.Error("empty kind must give console sender")
	}
	if _, ok := New("RESEND", "k", "from@x.co", log).(*ResendSender); !ok {
		t.Error("resend (case-insensitive) must give Resend sender")
	}
}
