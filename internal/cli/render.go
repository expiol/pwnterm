package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/term"

	"github.com/expiol/pwnterm/internal/contextbudget"
	providerpkg "github.com/expiol/pwnterm/internal/provider"
	"github.com/expiol/pwnterm/internal/query"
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
	// showUpdateHint enables the single inline update row in the session
	// banner. It is set only for interactive terminal sessions, never for print
	// mode, JSON, pipes or subcommands.
	showUpdateHint bool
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

// toolSurfaceCounts returns resident/active tool counts plus the total built-in
// surface; used by the compact banner and /status.
func (a *App) toolSurfaceCounts() (active, total int) {
	if a == nil || a.toolRegistry == nil {
		return 0, 0
	}
	return len(a.visibleSessionTools()), len(a.toolRegistry.List())
}

// banner prints a compact boxed session header that fits the terminal width.
// Low-signal details (retry policy, resident tool counts, empty adapters, the
// full endpoint list) stay in /status and /doctor; the banner keeps the model,
// context meter, scope/task and only non-default warning/security flags.
func (u *ui) banner(app *App) {
	u.bannerWithDelay(app, nil)
}

// bannerAnimated plays a short TTY-only wordmark reveal before the banner.
// Pipes, --json, NO_COLOR, TERM=dumb and PWNTERM_NO_ANIMATION=1 skip it.
func (u *ui) bannerAnimated(app *App) {
	if startupAnimationEnabled() {
		playStartupAnimation(u.out, app.version, termWidth(), u.color, time.Sleep)
		u.bannerWithDelay(app, func() { time.Sleep(14 * time.Millisecond) })
		return
	}
	u.banner(app)
}

func startupAnimationEnabled() bool {
	if v := strings.TrimSpace(os.Getenv("PWNTERM_NO_ANIMATION")); v != "" && !strings.EqualFold(v, "0") && !strings.EqualFold(v, "false") {
		return false
	}
	if !colorEnabled(os.Stdout) {
		return false
	}
	termEnv := strings.ToLower(strings.TrimSpace(os.Getenv("TERM")))
	if termEnv == "" || termEnv == "dumb" {
		return false
	}
	info, err := os.Stdout.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

var startupGradient = []string{
	"\x1b[38;5;51m", "\x1b[38;5;45m", "\x1b[38;5;39m", "\x1b[38;5;63m",
	"\x1b[38;5;99m", "\x1b[38;5;135m", "\x1b[38;5;171m",
}

// playStartupAnimation reveals the PWNTERM wordmark over ~230ms. It is only
// called on a colour TTY; sleep is injectable for tests.
func playStartupAnimation(w io.Writer, version string, width int, color bool, sleep func(time.Duration)) {
	if w == nil || !color || width < 34 {
		return
	}
	word := "PWNTERM"
	versionText := ""
	if v := strings.TrimSpace(version); v != "" {
		versionText = "  v" + v
	}
	frame := func(reveal int, diamond string) string {
		var b strings.Builder
		b.WriteString("\r\x1b[2K")
		diamondColor := ansiGray
		if reveal > 0 {
			diamondColor = ansiCyan + ansiBold
		}
		b.WriteString(diamondColor + diamond + ansiReset + " ")
		for i, ch := range word {
			if i < reveal {
				colorCode := startupGradient[i%len(startupGradient)]
				b.WriteString(colorCode + ansiBold + string(ch) + ansiReset)
			} else {
				b.WriteString(ansiGray + string(ch) + ansiReset)
			}
		}
		if versionText != "" {
			b.WriteString(ansiGray + versionText + ansiReset)
		}
		return b.String()
	}
	steps := []struct {
		reveal  int
		diamond string
	}{{0, "◇"}, {3, "◆"}, {len(word), "◆"}}
	for i, step := range steps {
		fmt.Fprint(w, frame(step.reveal, step.diamond))
		if i < len(steps)-1 {
			sleep(70 * time.Millisecond)
		}
	}
	sleep(90 * time.Millisecond)
	fmt.Fprint(w, "\r\x1b[2K")
}

func sameEndpoint(a, b string) bool {
	a = strings.TrimRight(strings.ToLower(strings.TrimSpace(a)), "/")
	b = strings.TrimRight(strings.ToLower(strings.TrimSpace(b)), "/")
	return a != "" && a == b
}

func (u *ui) bannerWithDelay(app *App, rowDelay func()) {
	_, model, endpoint, style := app.activeDisplay()
	width := termWidth()
	inner := width - 4
	version := strings.TrimSpace(app.version)
	titlePlain := "◆ PwnTerm"
	if version != "" {
		titlePlain += " v" + version
	}
	truncatedTitle := false
	if utf8.RuneCountInString(titlePlain) > width-5 {
		titlePlain = truncateRunes(titlePlain, width-5)
		truncatedTitle = true
	}
	fill := width - 5 - utf8.RuneCountInString(titlePlain)
	if fill < 0 {
		fill = 0
	}
	emit := func(line string) {
		fmt.Fprintln(u.out, line)
		if rowDelay != nil {
			rowDelay()
		}
	}
	titleStyled := ""
	if truncatedTitle {
		titleStyled = u.bold(u.cyan(titlePlain))
	} else {
		titleStyled = u.magenta("◆ ") + u.bold(u.cyan("PwnTerm"))
		if version != "" {
			titleStyled += u.dim(" v" + version)
		}
	}
	emit(u.gray("╭─ ") + titleStyled + u.gray(" "+strings.Repeat("─", fill)+"╮"))

	row := func(label, plain, styled string) {
		label = padRight(label, 9)
		// "engagement" is longer than the compact label column; keep a
		// separating space so the value never runs into the label.
		if utf8.RuneCountInString(label) > 9 {
			label += " "
		}
		limit := inner - utf8.RuneCountInString(label)
		if limit < 4 {
			limit = 4
		}
		if utf8.RuneCountInString(plain) > limit {
			plain = truncateRunes(plain, limit)
			styled = u.cyan(plain)
		}
		pad := inner - utf8.RuneCountInString(label) - utf8.RuneCountInString(plain)
		if pad < 0 {
			pad = 0
		}
		emit(u.gray("│") + " " + u.gray(label) + styled + strings.Repeat(" ", pad) + " " + u.gray("│"))
	}

	needsSetup := app.NeedsSetup()
	if needsSetup {
		row("model", "not connected — select a model or run /model", u.yellow("not connected — select a model or run /model"))
	} else {
		modelName := strings.TrimSpace(model)
		if modelName == "" {
			modelName = "unset"
		}
		providerLabel := strings.TrimSpace(app.activeProviderID())
		if providerLabel == "" {
			providerLabel = strings.TrimSpace(app.effective.Provider)
		}
		parts := []string{modelName}
		if providerLabel != "" {
			parts = append(parts, providerLabel)
		}
		parts = append(parts, string(style))
		workflow := strings.TrimSpace(app.settings.Workflow)
		if workflow != "" {
			parts = append(parts, workflow)
		}
		plain := strings.Join(parts, " · ")
		styled := u.bold(u.cyan(modelName))
		if providerLabel != "" {
			styled += u.gray(" · ") + providerLabel
		}
		styled += u.gray(" · ") + u.style(ansiGreen, string(style))
		if workflow != "" {
			styled += u.gray(" · ") + u.style(ansiMagenta, workflow)
		}
		row("model", plain, styled)
	}

	if app.queryEngine != nil {
		status := app.queryEngine.ContextStatus()
		tokens := contextbudget.FormatTokens(status.Tokens)
		window := contextbudget.FormatTokens(status.WindowTokens)
		percent := status.Percent
		if percent < 0 {
			percent = 0
		}
		barWidth := 8
		filled := percent * barWidth / 100
		if percent > 0 && filled == 0 {
			filled = 1
		}
		if filled > barWidth {
			filled = barWidth
		}
		bar := strings.Repeat("▰", filled) + strings.Repeat("▱", barWidth-filled)
		plain := fmt.Sprintf("%s / %s tokens (%d%%)  %s", tokens, window, percent, bar)
		barColor := ansiGreen
		if percent >= 85 {
			barColor = ansiRed
		} else if percent >= 60 {
			barColor = ansiYellow
		}
		styled := u.cyan(tokens) + u.gray(" / ") + window + u.gray(" tokens ") +
			u.style(barColor, fmt.Sprintf("(%d%%)", percent)) + "  " + u.style(barColor, bar)
		row("context", plain, styled)
	}

	// Codex-style update nudge: one subtle row computed from the local cache
	// only, so the banner never blocks on a network check.
	if u.showUpdateHint {
		if hint, ok := app.startupUpdateHint(); ok {
			tone := ansiGreen
			if hint.Tone == "yellow" {
				tone = ansiYellow
			}
			row("update", hint.Plain, u.style(tone, hint.Plain))
		}
	}

	if app.task != nil {
		taskLabel := strings.TrimSpace(app.task.IssueKey)
		if taskLabel == "" {
			taskLabel = app.task.ID
		}
		taskPlain := taskLabel + " · " + app.task.Name
		taskStyled := u.bold(taskLabel) + u.gray(" · ") + app.task.Name
		if len(app.task.Scope) > 0 {
			scope := strings.Join(app.task.Scope, ", ")
			taskPlain += " · scope " + scope
			taskStyled += u.gray(" · scope ") + scope
		}
		row("engagement", taskPlain, taskStyled)
	} else {
		row("engagement", "unscoped, no RoE", u.gray("unscoped, no RoE"))
	}
	if sessionLine := app.bannerSessionLine(); sessionLine != "" {
		row("session", sessionLine, u.cyan(sessionLine))
	}
	if runID := strings.TrimSpace(app.currentRunID()); runID != "" {
		row("run", runID, u.gray(runID))
	} else {
		row("run", "none", u.gray("none"))
	}

	if !needsSetup && endpoint != "" {
		defaultURL := ""
		if spec, ok := providerpkg.Lookup(app.activeProviderID()); ok {
			defaultURL = spec.BaseURL
		}
		if defaultURL == "" || !sameEndpoint(endpoint, defaultURL) {
			row("endpoint", endpoint, u.dim(endpoint))
		}
	}

	if app.egressGateway != nil {
		up := app.egressGateway.UpstreamStatus()
		if up.Locked {
			plain := "LOCKED (" + up.URL + " — " + up.LockReason + ")"
			row("proxy", plain, u.red(plain))
		} else if up.Enabled {
			llmTag := "tools only"
			if up.IncludeLLM {
				llmTag = "tools + model API"
			}
			plain := fmt.Sprintf("pinned → %s (fail-closed, %s)", up.URL, llmTag)
			row("proxy", plain, u.green(plain))
		}
	}

	if installed := app.installedTools(); len(installed) > 0 {
		names := strings.Join(installed, ", ")
		row("adapters", names, names)
	}

	if needsSetup {
		row("setup", "not configured — use /model to connect DeepSeek, Claude, GPT, Ollama...", u.yellow("not configured — use /model to connect DeepSeek, Claude, GPT, Ollama..."))
	}
	emit(u.gray("╰" + strings.Repeat("─", width-2) + "╯"))
	hint := "/ commands · /help · /exit"
	if needsSetup {
		hint = "/model to connect · /help · /exit"
	}
	fmt.Fprintf(u.out, "  %s\n\n", u.gray(truncateRunes(hint, width-2)))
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
			return truncateRunes(oneLine(strings.Join(parts, " · ")), 68)
		}
	}
	if role, ok := payload["role_name"].(string); ok && strings.TrimSpace(role) != "" {
		kind, _ := payload["kind"].(string)
		if strings.TrimSpace(kind) != "" {
			return truncateRunes(oneLine("role: "+strings.TrimSpace(role)+" · "+strings.TrimSpace(kind)), 80)
		}
		return truncateRunes(oneLine("role: "+strings.TrimSpace(role)), 80)
	}
	if inp, ok := payload["input"].(string); ok && strings.TrimSpace(inp) != "" {
		sid, _ := payload["session_id"].(string)
		cmdText := strings.TrimSpace(inp)
		if strings.TrimSpace(sid) != "" {
			return truncateRunes(oneLine(strings.TrimSpace(sid)+" · "+cmdText), 84)
		}
		return truncateRunes(oneLine(cmdText), 84)
	}
	if stmt, ok := payload["statement"].(string); ok && strings.TrimSpace(stmt) != "" {
		prefix, _ := payload["status"].(string)
		if strings.TrimSpace(prefix) == "" {
			prefix, _ = payload["action"].(string)
		}
		if strings.TrimSpace(prefix) != "" {
			return truncateRunes(oneLine(strings.TrimSpace(prefix)+": "+strings.TrimSpace(stmt)), 84)
		}
		return truncateRunes(oneLine(stmt), 84)
	}
	if bindAddr, ok := payload["bind_addr"].(string); ok && strings.TrimSpace(bindAddr) != "" {
		if port, hasPort := payload["port"]; hasPort && port != nil {
			return truncateRunes(oneLine(fmt.Sprintf("%s:%v", strings.TrimSpace(bindAddr), port)), 80)
		}
		return truncateRunes(oneLine(bindAddr), 80)
	}
	if srcID, ok := payload["src_id"].(string); ok && strings.TrimSpace(srcID) != "" {
		rel, _ := payload["rel"].(string)
		dstID, _ := payload["dst_id"].(string)
		return truncateRunes(oneLine(fmt.Sprintf("%s -[%s]-> %s", srcID, rel, dstID)), 84)
	}
	keys := []string{"command", "url", "file_path", "path", "pattern", "skill_name", "description", "title", "name", "query", "text", "conclusion", "hypothesis", "rationale", "format", "session_id", "listener_id", "task_id", "finding_id", "summary", "goal"}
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
				return truncateRunes(oneLine(text), 68)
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
//	● Bash(curl -s http://target)  1.2s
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
	icon := "●"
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
	lineCap := maxInt(56, termWidth()-14)
	for i, line := range strings.Split(preview, "\n") {
		if !forceDetail && !u.verbose && utf8.RuneCountInString(line) > lineCap {
			line = truncateRunes(line, lineCap)
		}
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
		fmt.Fprintf(u.err, "%s context compacted: %s → %s tokens (%s)\n", u.gray("◆ Context"), data["before_tokens"], data["after_tokens"], data["reason"])
	case "output_token_recovery":
		fmt.Fprintf(u.err, "%s output truncated, continuing (%s/%s)\n", u.gray("↻ Continue"), data["attempt"], data["max"])
	case "stop_blocked":
		fmt.Fprintf(u.err, "%s %s\n", u.gray("↻ Goal"), data["reason"])
	case "usage":
		// Live token/cache metrics are consumed by the TUI footer; cooked and
		// print renderers do not print a separate event line for them.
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

func (u *ui) compactTurnFooter(turns int, durationMs int64, costUSD, costCNY float64, costCurrency string, usage query.Usage) {
	parts := []string{fmt.Sprintf("%d turns", turns), fmt.Sprintf("%.2fs", float64(durationMs)/1000)}
	if metrics := usageMetricsPlain(usage); metrics != "" {
		parts = append(parts, metrics)
	}
	switch costCurrency {
	case "CNY":
		if costCNY > 0 {
			parts = append(parts, fmt.Sprintf("¥%.4f", costCNY))
		}
	case "MIXED":
		if costCNY > 0 {
			parts = append(parts, fmt.Sprintf("¥%.4f", costCNY))
		}
		if costUSD > 0 {
			parts = append(parts, fmt.Sprintf("$%.4f", costUSD))
		}
	default:
		if costUSD > 0 {
			parts = append(parts, fmt.Sprintf("$%.4f", costUSD))
		}
	}
	text := strings.Join(parts, " · ")
	fmt.Fprintf(u.out, "\n%s %s\n", u.gray("─"), u.gray(text))
}

func (u *ui) errorText(text string) {
	fmt.Fprintf(u.err, "\n%s %s\n", u.red(u.bold("✗ Error:")), text)
}
