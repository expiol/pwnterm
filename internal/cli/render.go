package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/term"
)

// ansi styles. Output is plain text unless color is enabled (TTY or explicit
// PWNTERM_COLOR=always), so pipes, CI logs and --json remain untouched.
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

// colorEnabled resolves color policy: PWNTERM_COLOR=always|never|auto,
// NO_COLOR / PWNTERM_PLAIN, TERM=dumb, then TTY detection.
func colorEnabled(f *os.File) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("PWNTERM_COLOR"))) {
	case "always", "1", "true", "on", "force":
		return true
	case "never", "0", "false", "off", "none":
		return false
	}
	if strings.TrimSpace(os.Getenv("NO_COLOR")) != "" || strings.TrimSpace(os.Getenv("PWNTERM_PLAIN")) != "" {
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
	width := 0
	if info, err := os.Stdout.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 {
		if w, _, err := term.GetSize(int(os.Stdout.Fd())); err == nil && w > 0 {
			width = w
		}
	}
	if width <= 0 {
		if raw := strings.TrimSpace(os.Getenv("COLUMNS")); raw != "" {
			if n, err := strconv.Atoi(raw); err == nil {
				width = n
			}
		}
	}
	if width <= 0 {
		width = 80
	}
	if width > 100 {
		width = 100
	}
	if width < 34 {
		width = 34
	}
	return width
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

// banner prints a compact boxed session header that fits the terminal width.
func (u *ui) banner(app *App) {
	profile, model, endpoint, style := app.activeDisplay()
	width := termWidth()
	inner := width - 4
	title := "PwnTerm v" + app.version
	if utf8.RuneCountInString(title) > width-5 {
		title = truncateRunes(title, width-5)
	}
	fill := width - 5 - utf8.RuneCountInString(title)
	if fill < 0 {
		fill = 0
	}
	fmt.Fprintln(u.out)
	fmt.Fprintf(u.out, "%s%s %s\n",
		u.gray("╭─ "),
		u.bold(title),
		u.gray(strings.Repeat("─", fill)+"╮"),
	)
	row := func(label, value, colorCode string) {
		label = padRight(label, 9)
		limit := inner - utf8.RuneCountInString(label)
		if limit < 4 {
			limit = 4
		}
		value = truncateRunes(oneLine(value), limit)
		pad := inner - utf8.RuneCountInString(label) - utf8.RuneCountInString(value)
		if pad < 0 {
			pad = 0
		}
		fmt.Fprintf(u.out, "%s %s%s%s %s\n",
			u.gray("│"),
			u.gray(label),
			u.style(colorCode, value),
			strings.Repeat(" ", pad),
			u.gray("│"),
		)
	}
	profileLabel := profile
	if strings.TrimSpace(profileLabel) == "" {
		profileLabel = "no profile"
	}
	if app.NeedsSetup() {
		row("model", "not connected — select a model or run /model", ansiYellow)
		row("workflow", app.settings.Workflow, "")
	} else {
		row("model", strings.TrimSpace(model+" · "+string(style)+" · workflow "+app.settings.Workflow), ansiCyan)
		providerLabel := app.activeProviderID()
		if strings.TrimSpace(providerLabel) == "" {
			providerLabel = app.effective.Provider
		}
		if providerLabel != "" && app.effective.Provider != "" && providerLabel != app.effective.Provider {
			providerLabel += " (" + app.effective.Provider + ")"
		}
		row("provider", providerLabel+" · "+profileLabel, ansiBold)
		row("endpoint", endpoint, "")
	}
	if app.task != nil {
		taskText := app.task.ID + " — " + app.task.Name
		if len(app.task.Scope) > 0 {
			taskText += " · scope " + strings.Join(app.task.Scope, ", ")
		}
		row("task", taskText, "")
	} else {
		row("scope", "auto — just describe your target & exclusions in chat", "")
	}
	if app.egressGateway != nil {
		up := app.egressGateway.UpstreamStatus()
		if up.Locked {
			row("proxy", "LOCKED ("+up.URL+" — "+up.LockReason+")", ansiRed)
		} else if up.Enabled {
			llmTag := "tools only"
			if up.IncludeLLM {
				llmTag = "tools + model API"
			}
			row("proxy", fmt.Sprintf("pinned -> %s (%s, fail-closed)", up.URL, llmTag), ansiGreen)
		}
	}
	retryText := "disabled"
	if !app.effective.Retry.Disabled && app.effective.Retry.MaxRetries > 0 {
		retryText = fmt.Sprintf("%d× %s→%s (provider %d)",
			app.effective.Retry.MaxRetries,
			shortDurationMs(app.effective.Retry.BaseDelayMs),
			shortDurationMs(app.effective.Retry.MaxAgentDelayMs),
			app.effective.Retry.ProviderMaxRetries)
	}
	totalCount := 0
	activeCount := 0
	if app.toolRegistry != nil {
		totalCount = len(app.toolRegistry.List())
		activeCount = len(app.visibleSessionTools())
	}
	adapters := "none"
	if installed := app.installedTools(); len(installed) > 0 {
		adapters = strings.Join(installed, ", ")
	}
	row("runtime", fmt.Sprintf("retry %s · %d/%d tools · adapters %s", retryText, activeCount, totalCount, adapters), "")
	if app.queryEngine != nil {
		status := app.queryEngine.ContextStatus()
		row("context", fmt.Sprintf("%d / %d chars (%d%%) · %d messages", status.Chars, status.BudgetChars, status.Percent, status.Messages), "")
	}
	if app.NeedsSetup() {
		row("setup", "not configured — use /model to connect DeepSeek, Claude, GPT, Ollama...", ansiYellow)
	}
	fmt.Fprintf(u.out, "%s\n", u.gray("╰"+strings.Repeat("─", width-2)+"╯"))
	hint := truncateRunes("Type / for commands · /model to switch model · /board for situation · /exit to quit", width-2)
	if app.NeedsSetup() {
		hint = truncateRunes("Type /model to connect a model · / for commands · /help for help · /exit to quit", width-2)
	}
	fmt.Fprintf(u.out, "  %s\n\n", u.gray(hint))
}

func shortDurationMs(ms int) string {
	if ms <= 0 {
		return "0s"
	}
	if ms%1000 == 0 {
		return fmt.Sprintf("%ds", ms/1000)
	}
	return fmt.Sprintf("%dms", ms)
}

// padRight pads a plain text label to a fixed rune width.
func padRight(text string, width int) string {
	n := utf8.RuneCountInString(text)
	if n >= width {
		return text
	}
	return text + strings.Repeat(" ", width-n)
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

// assistant prints assistant text, rendering rich structured Markdown (headings,
// bordered code blocks, diff highlighting, tables, badges & OSC 8 hyperlinks)
// when color is enabled while keeping plain-text output verbatim when color is off.
func (u *ui) assistant(text string) {
	if strings.TrimSpace(text) == "" {
		return
	}
	fmt.Fprintln(u.out)
	if !u.color {
		fmt.Fprintln(u.out, text)
		return
	}
	u.renderRichMarkdown(text)
}

// colorDiffLine applies minimal diff coloring while preserving every original
// character: additions green, deletions red, hunk headers magenta, metadata gray.
func colorDiffLine(u *ui, line string) string {
	if !u.color || line == "" {
		return line
	}
	body := strings.TrimLeft(line, " \t")
	switch {
	case strings.HasPrefix(body, "+++"), strings.HasPrefix(body, "---"),
		strings.HasPrefix(body, "diff "), strings.HasPrefix(body, "index "):
		return u.gray(line)
	case strings.HasPrefix(body, "@@"):
		return u.magenta(line)
	case strings.HasPrefix(body, "+"):
		return u.green(line)
	case strings.HasPrefix(body, "-"):
		return u.red(line)
	default:
		return u.cyan(line)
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
	if incRaw, hasInc := payload["include_scope"]; hasInc || payload["exclude_scope"] != nil {
		var parts []string
		if list, ok := incRaw.([]any); ok && len(list) > 0 {
			inc := make([]string, 0, len(list))
			for _, it := range list {
				inc = append(inc, fmt.Sprint(it))
			}
			parts = append(parts, "scope: "+strings.Join(inc, ", "))
		}
		if excList, ok := payload["exclude_scope"].([]any); ok && len(excList) > 0 {
			exc := make([]string, 0, len(excList))
			for _, it := range excList {
				s := strings.TrimSpace(fmt.Sprint(it))
				if s != "" && !strings.HasPrefix(s, "!") {
					s = "!" + s
				}
				exc = append(exc, s)
			}
			parts = append(parts, "exclude: "+strings.Join(exc, ", "))
		}
		if len(parts) > 0 {
			return truncateRunes(oneLine(strings.Join(parts, " · ")), 110)
		}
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
	case "output_token_recovery":
		fmt.Fprintf(u.err, "%s output truncated, continuing (%s/%s)\n", u.gray("↻ Continue"), data["attempt"], data["max"])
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
