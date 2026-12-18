package cli

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestMarkdownStreamIncrementalLinesAndLivePreview(t *testing.T) {
	var out bytes.Buffer
	u := &ui{out: &out, color: true}
	ms := newMarkdownStream(u)

	// Feed partial token deltas before '\n' -> live preview updates immediately,
	// committed scrollback stays empty until the line finishes.
	ms.Feed("## Ver")
	ms.Feed("ified Find")
	if got := ms.TakeCommitted(); got != "" {
		t.Fatalf("unexpected early commit: %q", got)
	}
	if preview := ms.PendingPreview(60); !strings.Contains(preview, "▎") || !strings.Contains(preview, "Verified Find") {
		t.Fatalf("PendingPreview = %q", preview)
	}

	// Completing the line commits the rich H2 heading into scrollback.
	ms.Feed("ing\n- [CRITICAL] **BOLA** on `https://acme.test/api`\n")
	committed := ms.TakeCommitted()
	if !strings.Contains(committed, "▎") || !strings.Contains(committed, "Verified Finding") || !strings.Contains(committed, "[CRITICAL]") {
		t.Fatalf("committed rich markdown = %q", committed)
	}
	if preview := ms.PendingPreview(60); preview != "" {
		t.Fatalf("expected empty pending preview after newline, got %q", preview)
	}

	// Feed a fenced code block + trailing line without final '\n', then Flush().
	ms.Feed("```bash\ncurl -i https://acme.test/api\n```\nDone.")
	rest := ms.TakeCommitted() + ms.Flush()
	if !strings.Contains(rest, "╭─ ") || !strings.Contains(rest, "╰─") || !strings.Contains(rest, "Done.") {
		t.Fatalf("flushed stream output = %q", rest)
	}
}

func TestLineEditorBusyBannerAndLiveStreamCursorCleanRedraw(t *testing.T) {
	app := newSlashTestApp(t)
	var buf bytes.Buffer
	ed := &lineEditor{
		app:            app,
		out:            &buf,
		prompt:         "────\r\n❯ ",
		width:          80,
		height:         24,
		color:          true,
		busy:           true,
		busyFrame:      2,
		busyStart:      time.Now().Add(-1500 * time.Millisecond),
		busyStatus:     "Thinking (128 chars)",
		busyDetail:     "checking JWT alg header and tenant scope",
		liveStreamLine: "  Analyzing endpoint ",
	}
	ed.render()
	first := buf.String()
	if !strings.Contains(first, "Thinking (128 chars)") || !strings.Contains(first, "Analyzing endpoint ") || !strings.Contains(first, "▍") {
		t.Fatalf("busy render missing live stream or banner: %q", first)
	}
	// Redrawing with busy=false must move up across both transient header lines + prompt line (drawnCursorRow == 3).
	if ed.drawnCursorRow != 3 {
		t.Fatalf("drawnCursorRow = %d, want 3", ed.drawnCursorRow)
	}
	buf.Reset()
	ed.busy = false
	ed.liveStreamLine = ""
	ed.render()
	second := buf.String()
	if !strings.HasPrefix(second, "\x1b[3A\r\x1b[J") {
		t.Fatalf("transition out of busy did not clear transient rows cleanly: %q", second[:min(len(second), 32)])
	}
}
