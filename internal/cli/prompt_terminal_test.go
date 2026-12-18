package cli

import (
	"bufio"
	"io"
	"os"
	"strings"
	"testing"
)

func TestPromptOnTerminalClearsSpinnerAndReadsLine(t *testing.T) {
	app := newSlashTestApp(t)
	app.reader = bufio.NewReader(strings.NewReader("y\n"))

	oldStderr := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	line, err := app.promptOnTerminal("Approve plan?", "Proceed? [y/N] ", true)
	_ = w.Close()
	os.Stderr = oldStderr
	if err != nil {
		t.Fatalf("promptOnTerminal: %v", err)
	}
	captured, _ := io.ReadAll(r)
	_ = r.Close()
	if strings.TrimSpace(line) != "y" {
		t.Fatalf("prompt line = %q, want y", line)
	}
	out := string(captured)
	for _, want := range []string{"\r\x1b[2K", "Approve plan?", "Proceed? [y/N] "} {
		if !strings.Contains(out, want) {
			t.Fatalf("prompt output missing %q: %q", want, out)
		}
	}
	if spinnerIsSuspended() {
		t.Fatal("spinner remained suspended after prompt")
	}
}
