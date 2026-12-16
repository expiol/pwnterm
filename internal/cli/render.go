package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ansi styles. Output is plain text unless color is enabled (TTY or explicit
// AUTOPENTEST_COLOR=always), so pipes, CI logs and --json remain untouched.
const (
	ansiReset   = "\x1b[0m"
	ansiBold    = "\x1b[1m"
	ansiDim     = "\x1b[2m"
	ansiRed     = "\x1b[31m"
	ansiGreen   = "\x1b[32m"
	ansiYellow  = "\x1b[33m"
	ansiBlue    = "\x1b[34m"
	ansiMagenta = "\x1b[35m"
	ansiCyan    = "\x1b[36m"
	ansiGray    = "\x1b[90m"
)

// ui renders terminal output in a Codex/Claude-CLI-inspired style: compact
// banner, colored prompt, markdown-aware assistant text, tool cards and
// retry/fallback notices. Non-interactive JSON mode keeps stdout machine-clean.
type ui struct {
	out         io.Writer
	err         io.Writer
	color       bool
	interactive bool
	verbose     bool
}

func (a *App) newUI(interactive bool) *ui {
	return &ui{
		out:         os.Stdout,
		err:         os.Stderr,
		color:       colorEnabled(os.Stdout),
		interactive: interactive,
		verbose:     a != nil && a.config != nil && a.config.Verbose,
	}
}

// colorEnabled resolves color policy: AUTOPENTEST_COLOR=always|never|auto,
// NO_COLOR / AUTOPENTEST_PLAIN, TERM=dumb, then TTY detection.
func colorEnabled(f *os.File) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("AUTOPENTEST_COLOR"))) {
	case "always", "1", "true", "on", "force":
		return true
	case "never", "0", "false", "off", "none":
		return false
	}
	if strings.TrimSpace(os.Getenv("NO_COLOR")) != "" || strings.TrimSpace(os.Getenv("AUTOPENTEST_PLAIN")) != "" {
		return false
	}
	term := strings.ToLower(strings.TrimSpace(os.Getenv("TERM")))
	if term == "" || term == "dumb" {
		return false
	}
	if f == nil {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

func (u *ui) style(code, text string) string {
	if !u.color || code == "" || text == "" {
		return text
	}
	return code + text + ansiReset
}

func (u *ui) bold(text string) string    { return u.style(ansiBold, text) }
func (u *ui) dim(text string) string     { return u.style(ansiDim, text) }
func (u *ui) cyan(text string) string    { return u.style(ansiCyan, text) }
func (u *ui) green(text string) string   { return u.style(ansiGreen, text) }
func (u *ui) yellow(text string) string  { return u.style(ansiYellow, text) }
func (u *ui) red(text string) string     { return u.style(ansiRed, text) }
func (u *ui) magenta(text string) string { return u.style(ansiMagenta, text) }
func (u *ui) gray(text string) string    { return u.style(ansiGray, text) }

func termWidth() int {
	if raw := strings.TrimSpace(os.Getenv("COLUMNS")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 40 {
			if n > 120 {
				return 120
			}
			return n
		}
	}
	return 100
}

func truncateRunes(text string, max int) string {
	if max <= 0 || utf8.RuneCountInString(text) <= max {
		return text
	}
	runes := []rune(text)
	if max <= 1 {
		return string(runes[:max])
	}
	return string(runes[:max-1]) + "…"
}

func oneLine(text string) string {
	text = strings.ReplaceAll(text, "\r\n", " ")
	text = strings.ReplaceAll(text, "\n", " ")
	text = strings.ReplaceAll(text, "\t", " ")
	return strings.Join(strings.Fields(text), " ")
}

// banner prints a compact Claude/Codex-style session header.
func (u *ui) banner(app *App) {
	profile, model, endpoint, style := app.activeDisplay()
	width := termWidth()
	line := strings.Repeat("─", width-16)
	if !u.color {
		line = "-"
	}
	fmt.Fprintf(u.out, "\n%s %s\n", u.bold("AutoPentest Go"), u.gray("v"+app.version))
	fmt.Fprintf(u.out, "%s\n", u.gray("─ "+line+" ─"))
	profileLabel := profile
	if strings.TrimSpace(profileLabel) == "" {
		profileLabel = "no profile"
	}
	fmt.Fprintf(u.out, "  %s %s · %s\n", u.gray("provider"), u.bold(app.effective.Provider), profileLabel)
	fmt.Fprintf(u.out, "  %s %s\n", u.gray("model   "), u.cyan(model))
	fmt.Fprintf(u.out, "  %s %s\n", u.gray("endpoint"), truncateRunes(endpoint, width-12))
	fmt.Fprintf(u.out, "  %s %s · workflow %s\n", u.gray("prompt  "), u.magenta(string(style)), app.settings.Workflow)
	if app.settings != nil && len(app.settings.Profiles) == 0 && strings.TrimSpace(app.effective.APIKey) == "" {
		fmt.Fprintf(u.out, "  %s %s\n", u.gray("setup   "), u.yellow("not configured — type /provider to pick a provider and model"))
	}
	if app.effective.Retry.Disabled || app.effective.Retry.MaxRetries <= 0 {
		fmt.Fprintf(u.out, "  %s %s\n", u.gray("retry   "), u.yellow("disabled"))
	} else {
		fmt.Fprintf(u.out, "  %s %s attempts · %dms base · %dms cap · provider %d\n", u.gray("retry   "), u.bold(fmt.Sprintf("%d", app.effective.Retry.MaxRetries)), app.effective.Retry.BaseDelayMs, app.effective.Retry.MaxAgentDelayMs, app.effective.Retry.ProviderMaxRetries)
	}
	if app.task != nil {
		fmt.Fprintf(u.out, "  %s %s — %s\n", u.gray("task    "), u.bold(app.task.ID), app.task.Name)
		if len(app.task.Scope) > 0 {
			fmt.Fprintf(u.out, "  %s %s\n", u.gray("scope   "), truncateRunes(strings.Join(app.task.Scope, ", "), width-12))
		}
	} else {
		fmt.Fprintf(u.out, "  %s %s\n", u.gray("task    "), u.dim("none (use /task use <id> or --task <id>)"))
	}
	builtinCount := 0
	if app.toolRegistry != nil {
		builtinCount = len(app.toolRegistry.List())
	}
	adapterSummary := "none (use /tools list or ask the agent)"
	if installed := app.installedTools(); len(installed) > 0 {
		adapterSummary = strings.Join(installed, ", ")
	}
	fmt.Fprintf(u.out, "  %s %d built-in (%s) · adapters: %s\n", u.gray("tools   "), builtinCount, u.gray("autopentest tools builtin"), adapterSummary)
	fmt.Fprintf(u.out, "%s %s\n\n", u.gray("─ "+line+" ─"), u.dim("Type /help for commands · /exit to quit"))
}

// prompt returns the interactive input prompt.
func (u *ui) prompt(label, model, style string) string {
	if u.color {
		return fmt.Sprintf("%s %s %s\n%s ",
			u.gray("["+label+"]"), u.bold(model), u.dim("· "+style),
			u.bold(u.cyan("›")))
	}
	return fmt.Sprintf("[%s|%s|%s] > ", label, model, style)
}

// assistant prints assistant text, styling markdown headings/code fences when
// color is enabled while preserving the original characters.
func (u *ui) assistant(text string) {
	if strings.TrimSpace(text) == "" {
		return
	}
	fmt.Fprintln(u.out)
	if !u.color {
		fmt.Fprintln(u.out, text)
		return
	}
	lines := strings.Split(text, "\n")
	inFence := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			inFence = !inFence
			fmt.Fprintln(u.out, u.gray(line))
			continue
		}
		if inFence {
			fmt.Fprintln(u.out, u.cyan(line))
			continue
		}
		switch {
		case strings.HasPrefix(trimmed, "#"):
			fmt.Fprintln(u.out, u.bold(u.cyan(line)))
		case strings.HasPrefix(trimmed, "- "), strings.HasPrefix(trimmed, "* "),
			strings.HasPrefix(trimmed, "• "), strings.HasPrefix(trimmed, "1. "):
			fmt.Fprintln(u.out, line)
		default:
			fmt.Fprintln(u.out, line)
		}
	}
}

func summarizeToolInput(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return truncateRunes(oneLine(raw), 100)
	}
	keys := []string{"command", "url", "file_path", "path", "pattern", "skill_name", "description", "name", "query", "task_id", "finding_id", "summary", "goal", "title"}
	for _, key := range keys {
		if value, ok := payload[key]; ok && value != nil {
			text := fmt.Sprint(value)
			if list, ok := value.([]any); ok {
				parts := make([]string, 0, len(list))
				for _, item := range list {
					parts = append(parts, fmt.Sprint(item))
				}
				text = strings.Join(parts, ",")
			}
			if strings.TrimSpace(text) != "" {
				return truncateRunes(oneLine(text), 110)
			}
		}
	}
	if names, ok := payload["names"].([]any); ok && len(names) > 0 {
		parts := make([]string, 0, len(names))
		for _, item := range names {
			parts = append(parts, fmt.Sprint(item))
		}
		return truncateRunes(oneLine(strings.Join(parts, ",")), 110)
	}
	compact, err := json.Marshal(payload)
	if err != nil {
		return truncateRunes(oneLine(raw), 100)
	}
	return truncateRunes(oneLine(string(compact)), 100)
}

// toolCard renders a tool result in the Claude/Codex style:
//
//	⏺ Bash(curl -s http://target)  1.2s
//	  ⎿  HTTP/1.1 200 OK
func (u *ui) toolCard(data map[string]any, forceDetail bool) {
	u.toolCardTo(u.out, data, forceDetail)
}

func (u *ui) toolCardTo(out io.Writer, data map[string]any, forceDetail bool) {
	name, _ := data["tool_name"].(string)
	if name == "" {
		name = "tool"
	}
	input, _ := data["tool_input"].(string)
	content, _ := data["content"].(string)
	content = strings.TrimSpace(strings.ReplaceAll(content, "\r\n", "\n"))
	isError, _ := data["is_error"].(bool)
	durationMs := 0
	switch v := data["duration_ms"].(type) {
	case float64:
		durationMs = int(v)
	case int:
		durationMs = v
	case int64:
		durationMs = int(v)
	}
	summary := summarizeToolInput(input)
	title := name
	if summary != "" {
		title += "(" + summary + ")"
	}
	icon := "⏺"
	suffix := ""
	if isError {
		icon = "✗"
		suffix = " · failed"
	}
	if durationMs > 0 {
		suffix += fmt.Sprintf(" · %dms", durationMs)
	}
	header := icon + " " + title
	if u.color {
		if isError {
			header = u.red(icon+" ") + u.bold(title) + u.red(suffix)
		} else {
			header = u.green(icon+" ") + u.bold(title) + u.gray(suffix)
		}
	} else {
		header += suffix
	}
	fmt.Fprintln(out, header)
	if content == "" {
		return
	}
	lines := strings.Split(content, "\n")
	maxLines := 3
	maxChars := 240
	if forceDetail || u.verbose {
		maxLines = 12
		maxChars = 1200
	}
	if len(lines) > maxLines {
		lines = lines[:maxLines]
	}
	preview := strings.Join(lines, "\n")
	if utf8.RuneCountInString(preview) > maxChars {
		preview = truncateRunes(preview, maxChars)
	}
	for i, line := range strings.Split(preview, "\n") {
		prefix := "  ⎿  "
		if i > 0 {
			prefix = "     "
		}
		if u.color {
			prefix = u.gray("  ⎿  ")
			if i > 0 {
				prefix = "     "
			}
			line = u.gray(line)
		}
		fmt.Fprintln(out, prefix+line)
	}
	if len(strings.Split(content, "\n")) > maxLines {
		fmt.Fprintln(out, u.gray(fmt.Sprintf("     … +%d lines", len(strings.Split(content, "\n"))-maxLines)))
	}
}

// systemEvent renders retry/fallback/compaction/error system events.
func (u *ui) systemEvent(data map[string]string, interactive bool) {
	switch data["subtype"] {
	case "error":
		msg := data["error"]
		if msg == "" {
			msg = "unknown error"
		}
		fmt.Fprintf(u.err, "\n%s %s\n", u.red(u.bold("✗ Error:")), msg)
	case "auto_retry_start":
		fmt.Fprintf(u.err, "%s attempt %s/%s in %sms: %s\n",
			u.yellow("↻ Retry"), data["attempt"], data["max_attempts"], data["delay_ms"], truncateRunes(oneLine(data["error_message"]), 140))
	case "auto_retry_end":
		if data["success"] == "true" {
			fmt.Fprintf(u.err, "%s recovered after %s attempt(s)\n", u.green("✓ Retry"), data["attempt"])
		} else {
			fmt.Fprintf(u.err, "%s retries exhausted (%s attempts)%s\n", u.red("✗ Retry"), data["attempt"], failureSuffix(data["final_error"]))
		}
	case "model_fallback":
		fmt.Fprintf(u.err, "%s %s (%s) → %s (%s)\n", u.magenta("⇄ Fallback"), data["from_profile"], data["from_model"], data["to_profile"], data["to_model"])
	case "compacted":
		fmt.Fprintf(u.err, "%s context compacted: %s → %s chars\n", u.gray("◆ Context"), data["before_chars"], data["after_chars"])
	case "stop_blocked":
		fmt.Fprintf(u.err, "%s %s\n", u.gray("↻ Goal"), data["reason"])
	case "interrupted":
		fmt.Fprintf(u.err, "\n%s\n", u.yellow("■ Interrupted"))
	default:
		if u.verbose {
			fmt.Fprintf(u.err, "%s %s\n", u.gray("[system]"), data["subtype"])
		}
	}
}

func failureSuffix(errText string) string {
	if strings.TrimSpace(errText) == "" {
		return ""
	}
	return ": " + truncateRunes(oneLine(errText), 160)
}

func (u *ui) compactTurnFooter(turns int, durationMs int64, cost float64, inTokens, outTokens int) {
	text := fmt.Sprintf("%d turns · %.2fs · $%.4f · %d in / %d out", turns, float64(durationMs)/1000, cost, inTokens, outTokens)
	fmt.Fprintf(u.out, "\n%s %s\n", u.gray("─"), u.gray(text))
}

func (u *ui) errorText(text string) {
	fmt.Fprintf(u.err, "\n%s %s\n", u.red(u.bold("✗ Error:")), text)
}
