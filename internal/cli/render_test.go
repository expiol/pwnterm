package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestColorEnabledPolicy(t *testing.T) {
	t.Setenv("PWNTERM_COLOR", "")
	t.Setenv("NO_COLOR", "")
	t.Setenv("PWNTERM_PLAIN", "")
	t.Setenv("TERM", "xterm-256color")
	if !colorEnabled(nil) {
		// nil file is not a TTY, so auto mode must be false.
	} else {
		t.Fatal("nil file should not be treated as a TTY")
	}
	t.Setenv("PWNTERM_COLOR", "always")
	if !colorEnabled(nil) {
		t.Fatal("PWNTERM_COLOR=always should force color")
	}
	t.Setenv("PWNTERM_COLOR", "never")
	if colorEnabled(nil) {
		t.Fatal("PWNTERM_COLOR=never should disable color")
	}
	t.Setenv("PWNTERM_COLOR", "")
	t.Setenv("NO_COLOR", "1")
	if colorEnabled(nil) {
		t.Fatal("NO_COLOR should disable color")
	}
}

func TestToolCardRenderingAndInputSummary(t *testing.T) {
	if got := summarizeToolInput(`{"command":"curl -s https://example.com"}`); got != "curl -s https://example.com" {
		t.Fatalf("summarizeToolInput = %q", got)
	}
	if got := summarizeToolInput(`{"names":["nuclei","httpx"]}`); got != "nuclei,httpx" {
		t.Fatalf("summarizeToolInput names = %q", got)
	}
	var buf bytes.Buffer
	u := &ui{out: &buf, err: &buf, color: true}
	u.toolCard(map[string]any{
		"tool_name":   "Bash",
		"tool_input":  `{"command":"curl -s https://example.com"}`,
		"content":     "HTTP/1.1 200 OK\nsecond line\nthird line\nfourth line",
		"duration_ms": int64(1234),
		"is_error":    false,
	}, false)
	out := buf.String()
	for _, want := range []string{ansiGreen, "Bash(curl -s https://example.com)", "1234ms", "⎿", "HTTP/1.1 200 OK", "+1 lines"} {
		if !strings.Contains(out, want) {
			t.Fatalf("tool card missing %q in:\n%s", want, out)
		}
	}
	if !strings.Contains(out, ansiGray) {
		t.Fatal("tool card did not apply gray output styling")
	}

	buf.Reset()
	u.toolCard(map[string]any{
		"tool_name":  "Read",
		"tool_input": `{"file_path":"/tmp/a"}`,
		"content":    "missing file",
		"is_error":   true,
	}, false)
	if !strings.Contains(buf.String(), ansiRed) || !strings.Contains(buf.String(), "failed") {
		t.Fatalf("error tool card not styled red: %s", buf.String())
	}
}

func TestAssistantMarkdownStylingOnlyWhenColor(t *testing.T) {
	text := "# Title\n\n## Section\n\n| Role | Status |\n| --- | --- |\n| alice | 200 |\n\n```bash\necho hi\n```\n- [HIGH] item at https://acme.example/api"
	var plain bytes.Buffer
	u := &ui{out: &plain, err: &plain, color: false}
	u.assistant(text)
	if strings.Contains(plain.String(), "\x1b[") {
		t.Fatalf("plain assistant output contains ANSI: %q", plain.String())
	}
	if !strings.Contains(plain.String(), text) {
		t.Fatalf("plain assistant output altered text: %q", plain.String())
	}

	var colored bytes.Buffer
	u = &ui{out: &colored, err: &colored, color: true}
	u.assistant(text)
	out := colored.String()
	for _, want := range []string{
		ansiCyan, "▌", "Title", "▎", "Section",
		"┌", "│", "alice", "200",
		"╭─ ", "bash", "echo hi",
		"\x1b]8;;https://acme.example/api\x1b\\",
		"[HIGH]",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("colored rich markdown output missing %q:\n%s", want, out)
		}
	}
}

func TestPromptAndSystemEventRendering(t *testing.T) {
	var buf bytes.Buffer
	u := &ui{out: &buf, err: &buf, color: true}
	got := u.prompt("task:tsk_1", "deepseek-flash", "relaxed")
	if !strings.Contains(got, "›") || !strings.Contains(got, "deepseek-flash") || !strings.Contains(got, "relaxed") {
		t.Fatalf("colored prompt = %q", got)
	}
	plain := (&ui{out: &buf, err: &buf, color: false}).prompt("task:tsk_1", "deepseek-flash", "relaxed")
	if plain != "[task:tsk_1|deepseek-flash|relaxed] > " {
		t.Fatalf("plain prompt = %q", plain)
	}

	buf.Reset()
	u.systemEvent(map[string]string{"subtype": "model_fallback", "from_profile": "primary", "to_profile": "backup", "from_model": "gpt", "to_model": "deepseek"}, true)
	if !strings.Contains(buf.String(), "Fallback") || !strings.Contains(buf.String(), "backup") {
		t.Fatalf("fallback event not rendered: %s", buf.String())
	}
	buf.Reset()
	u.systemEvent(map[string]string{"subtype": "auto_retry_start", "attempt": "1", "max_attempts": "3", "delay_ms": "2000", "error_message": "overloaded"}, true)
	if !strings.Contains(buf.String(), "Retry") || !strings.Contains(buf.String(), "1/3") {
		t.Fatalf("retry event not rendered: %s", buf.String())
	}
}

func TestAssistantDiffFenceHighlighting(t *testing.T) {
	text := "```diff\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-old\n+new\n context\n```"
	var buf bytes.Buffer
	u := &ui{out: &buf, err: &buf, color: true}
	u.assistant(text)
	out := buf.String()
	for _, want := range []string{ansiGreen + "+new", ansiRed + "-old", ansiMagenta + "@@", ansiGray + "+++ b/x", ansiCyan + " context"} {
		if !strings.Contains(out, want) {
			t.Fatalf("diff highlight missing %q in:\n%q", want, out)
		}
	}
}

func TestMarkdownTableFitsMaxWidth(t *testing.T) {
	rows := []string{
		"| Endpoint | Role | Tenant | Status | Notes |",
		"| --- | --- | --- | --- | --- |",
		"| `GET /api/v1/tenants/1/keys` | `guest_t2` | tenant 2 | **200** | **cross-tenant read** — `owner=acme-prod-root`, 2 prod keys leaked |",
		"| `GET /api/v1/tenants/1/keys` | `unauth` | — | 401 | `missing bearer token` (control) |",
	}
	var buf bytes.Buffer
	u := &ui{out: &buf, err: &buf, color: true}
	u.renderMarkdownTable(rows, 80)
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if w := displayWidth(stripANSI(line)); w > 80 {
			t.Fatalf("table line width %d > 80: %q", w, stripANSI(line))
		}
	}
}
