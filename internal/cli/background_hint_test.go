package cli

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func renderBusyEditorForHintTest(t *testing.T, backgroundable bool, width int) (string, *lineEditor) {
	t.Helper()
	var buf bytes.Buffer
	ed := &lineEditor{
		app:            &App{},
		out:            &buf,
		prompt:         "› ",
		width:          width,
		height:         30,
		color:          false,
		busy:           true,
		busyFrame:      0,
		busyStart:      time.Now().Add(-400 * time.Millisecond),
		busyStatus:     "Running Bash…",
		busyDetail:     "sleep 30",
		backgroundable: backgroundable,
	}
	ed.render()
	return buf.String(), ed
}

func TestBusyBannerShowsContextualCtrlBHintOnlyWhenBackgroundable(t *testing.T) {
	out, ed := renderBusyEditorForHintTest(t, true, 90)
	if !strings.Contains(out, "↳ Ctrl+B to run in background · Esc to interrupt") {
		t.Fatalf("backgroundable busy render missing contextual Ctrl+B hint:\n%q", out)
	}
	if !strings.Contains(out, "Ctrl+B background") || !strings.Contains(out, "Esc interrupt") {
		t.Fatalf("backgroundable busy footer missing shortcuts:\n%q", out)
	}
	// One extra header line (running banner + hint line) before the prompt.
	if ed.drawnCursorRow != 2 {
		t.Fatalf("drawnCursorRow with hint = %d, want 2 (banner + hint lines)", ed.drawnCursorRow)
	}

	plain, plainEd := renderBusyEditorForHintTest(t, false, 90)
	if strings.Contains(plain, "Ctrl+B") {
		t.Fatalf("non-backgroundable busy render advertised Ctrl+B:\n%q", plain)
	}
	if !strings.Contains(plain, "Esc interrupt") {
		t.Fatalf("non-backgroundable busy render lost Esc interrupt:\n%q", plain)
	}
	if plainEd.drawnCursorRow != 1 {
		t.Fatalf("drawnCursorRow without hint = %d, want 1 (banner only)", plainEd.drawnCursorRow)
	}
}

func TestBusyHintSurvivesNarrowWidth(t *testing.T) {
	out, _ := renderBusyEditorForHintTest(t, true, 34)
	// The hint is prioritized over the command detail so Ctrl+B remains legible.
	if !strings.Contains(out, "Ctrl+B") {
		t.Fatalf("narrow backgroundable render lost Ctrl+B hint:\n%q", out)
	}
}
