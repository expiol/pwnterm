package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"autopentest-go/internal/platform"
	"autopentest-go/internal/prompt"
	providerpkg "autopentest-go/internal/provider"
	"autopentest-go/internal/settings"
	"autopentest-go/internal/state"
)

// handleSlash processes a REPL slash command. It returns textual output,
// whether the input was handled, and whether the REPL should exit.
func (a *App) handleSlash(line string) (string, bool, bool) {
	fields := splitQuoted(strings.TrimPrefix(strings.TrimSpace(line), "/"))
	if len(fields) == 0 {
		return "", true, false
	}
	cmd := strings.ToLower(fields[0])
	args := fields[1:]

	// Workflow prefixes may carry a prompt after them: /attack scan example.com.
	// /report is reserved for the report command; use /mode report to switch.
	if cmd != "report" {
		if mode, ok := prompt.WorkflowModes[cmd]; ok {
			return a.setWorkflow(mode.Name, strings.Join(args, " ")), true, false
		}
	}

	switch cmd {
	case "help", "?", "h":
		return a.helpText(), true, false
	case "exit", "quit", "q":
		return "Bye.", true, true
	case "clear", "cls":
		fmt.Print("\033[H\033[2J")
		return "", true, false
	case "status":
		return a.statusText(), true, false
	case "model":
		if len(args) == 0 {
			return fmt.Sprintf("model: %s\nUse /model <model-id> to switch and persist.", a.effective.Model), true, false
		}
		return a.switchModel(strings.Join(args, " ")), true, false
	case "profile":
		return a.profileCommand(args), true, false
	case "prompt":
		return a.promptCommand(args), true, false
	case "mode":
		if len(args) == 0 {
			return fmt.Sprintf("workflow: %s (available: attack, recon, audit, analysis, report)", a.settings.Workflow), true, false
		}
		return a.setWorkflow(args[0], ""), true, false
	case "permissions", "permission":
		return a.permissionCommand(args), true, false
	case "tools", "tool", "catalog":
		return a.toolsCommand(args), true, false
	case "task", "tasks":
		return a.taskCommand(args), true, false
	case "finding", "findings":
		return a.findingCommand(args), true, false
	case "report":
		return a.reportCommand(args), true, false
	case "goal":
		return a.goalCommand(strings.Join(args, " ")), true, false
	case "stats":
		return a.statsText(), true, false
	case "compact":
		if a.queryEngine == nil {
			return "context unavailable", true, false
		}
		stats := a.queryEngine.CompactNow()
		if !stats.Compacted {
			return fmt.Sprintf("nothing to compact (%d messages, %d chars)", stats.BeforeMessages, stats.BeforeChars), true, false
		}
		return fmt.Sprintf("context compacted: %d → %d messages, %d → %d chars (removed %d)",
			stats.BeforeMessages, stats.AfterMessages, stats.BeforeChars, stats.AfterChars, stats.RemovedMessages), true, false
	case "context":
		if a.queryEngine == nil {
			return "context unavailable", true, false
		}
		if len(args) >= 2 && args[0] == "set" {
			n, err := strconv.Atoi(args[1])
			if err != nil || n < 2000 {
				return "usage: /context set <chars> (minimum 2000)", true, false
			}
			a.settings.ContextChars = n
			if err := settings.Save(a.settings); err != nil {
				return err.Error(), true, false
			}
			a.config.ContextChars = n
			if err := a.reloadRuntime(); err != nil {
				return err.Error(), true, false
			}
			if err := a.rebuildEngine(); err != nil {
				return err.Error(), true, false
			}
			return fmt.Sprintf("context budget set to %d chars", n), true, false
		}
		status := a.queryEngine.ContextStatus()
		text := fmt.Sprintf("context: %d chars / %d budget (%d%%), %d messages, compactions=%d",
			status.Chars, status.BudgetChars, status.Percent, status.Messages, status.Compactions)
		if status.LastCompaction.Compacted {
			text += fmt.Sprintf("\nlast compaction: %d → %d messages, %d → %d chars",
				status.LastCompaction.BeforeMessages, status.LastCompaction.AfterMessages,
				status.LastCompaction.BeforeChars, status.LastCompaction.AfterChars)
		}
		return text, true, false
	case "doctor":
		var b strings.Builder
		for _, d := range a.Doctor() {
			fmt.Fprintf(&b, "[%s] %s: %s\n", d.Level, d.Name, d.Detail)
		}
		return strings.TrimRight(b.String(), "\n"), true, false
	default:
		return "", false, false
	}
}

func (a *App) helpText() string {
	return `Slash commands:
  /help                         show this help
  /status                       active model, prompt style, task and adapters
  /exit                         quit
  /clear                        clear screen
  /model [name]                 show or switch model (persisted to active profile)
  /profile [name|delete <name>] list or switch provider profiles
  /prompt [auto|aggressive|relaxed|guarded]  show or switch the prompt template
  /mode <attack|recon|audit|analysis|report>   switch workflow posture
  /attack|/recon|/audit|/analysis|/report [prompt]  workflow prefix shortcut
  /permissions <default|acceptEdits|bypassPermissions|plan>
  /tools list [category] | search <q> | show <name> | install <name>... [--run] | uninstall <name>
  /task list | show <id> | use <id> | create <goal> [scope=a,b]
  /finding list [task_id]
  /report [markdown|html]       generate a report for the bound task
  /goal <text> | status | clear run the goal stop-guard loop
  /stats                        workspace counters
  /context [set <chars>]        show or set context budget, usage and compaction state
  /compact                      compact earlier context into a summary now
  /doctor                       environment diagnostics

Tips:
  Ask the agent: "which tools should I install for an external web assessment?" —
  it can search the embedded catalog and install adapter packs after confirmation.`
}

func (a *App) statusText() string {
	profile := a.effective.ProfileName
	providerName := a.effective.Provider
	model := a.effective.Model
	endpoint := a.effective.BaseURL
	style := a.style
	styleWhy := a.styleWhy
	if a.queryEngine != nil {
		if target, ok := a.queryEngine.ActiveTargetInfo(); ok {
			profile = target.ProfileName
			providerName = target.Provider
			model = target.Model
			endpoint = target.BaseURL
			style = prompt.Style(target.PromptStyle)
			styleWhy = "active target (fallback) " + target.ProfileName
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "version: %s\nprofile: %s\nprovider: %s\nmodel: %s\nendpoint: %s\n",
		a.version, profile, providerName, model, endpoint)
	fmt.Fprintf(&b, "category: %s\nprompt: %s (%s)\nworkflow: %s\n", providerpkg.Classify(a.effective.ProviderID, endpoint, model), style, styleWhy, a.settings.Workflow)
	if a.effective.Retry.Disabled || a.effective.Retry.MaxRetries <= 0 {
		b.WriteString("retry: disabled\n")
	} else {
		fmt.Fprintf(&b, "retry: max=%d base=%dms max_delay=%dms provider_retries=%d\n",
			a.effective.Retry.MaxRetries, a.effective.Retry.BaseDelayMs, a.effective.Retry.MaxAgentDelayMs, a.effective.Retry.ProviderMaxRetries)
	}
	if len(a.effective.Fallbacks) > 0 {
		fmt.Fprintf(&b, "fallbacks: %s\n", strings.Join(a.effective.Fallbacks, ", "))
	}
	if a.queryEngine != nil {
		status := a.queryEngine.ContextStatus()
		fmt.Fprintf(&b, "context: %d/%d chars (%d%%) · %d messages · compactions=%d\n",
			status.Chars, status.BudgetChars, status.Percent, status.Messages, status.Compactions)
	}
	if a.task != nil {
		fmt.Fprintf(&b, "task: %s — %s\nscope: %s\n", a.task.ID, a.task.Name, strings.Join(a.task.Scope, ", "))
	} else {
		b.WriteString("task: none\n")
	}
	if installed := a.installedTools(); len(installed) > 0 {
		fmt.Fprintf(&b, "adapters: %s\n", strings.Join(installed, ", "))
	} else {
		b.WriteString("adapters: none\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

func (a *App) switchModel(model string) string {
	model = strings.TrimSpace(model)
	if model == "" {
		return "model is required"
	}
	name := a.settings.ActiveProfile
	if name == "" {
		name = "default"
		p := settings.Profile{
			Provider:    a.effective.Provider,
			BaseURL:     a.effective.BaseURL,
			APIKey:      a.effective.APIKey,
			Model:       model,
			PromptStyle: a.effective.PromptStyle,
		}
		_ = a.settings.SetProfile(name, p, true)
	} else {
		p := a.settings.Profiles[name]
		p.Model = model
		_ = a.settings.SetProfile(name, p, true)
	}
	if err := settings.Save(a.settings); err != nil {
		return "save failed: " + err.Error()
	}
	a.config.Profile = a.settings.ActiveProfile
	a.config.Model = ""
	a.config.Provider = ""
	a.config.BaseURL = ""
	a.config.APIKey = ""
	if err := a.reloadRuntime(); err != nil {
		return "reload failed: " + err.Error()
	}
	if err := a.rebuildEngine(); err != nil {
		return "rebuild failed: " + err.Error()
	}
	return fmt.Sprintf("model set to %s (style now %s: %s)", a.effective.Model, a.style, a.styleWhy)
}

func (a *App) profileCommand(args []string) string {
	if len(args) == 0 {
		var b strings.Builder
		if len(a.settings.Profiles) == 0 {
			return "No profiles configured. Use `autopentest config set --profile <name> --provider ... --model ... --api-key ...`."
		}
		names := a.settings.ProfileNames()
		for _, name := range names {
			p := a.settings.Profiles[name]
			mark := ""
			if name == a.settings.ActiveProfile {
				mark = " (active)"
			}
			fmt.Fprintf(&b, "- %s%s: %s / %s @ %s\n", name, mark, p.Provider, p.Model, p.BaseURL)
		}
		return strings.TrimRight(b.String(), "\n")
	}
	if args[0] == "delete" && len(args) > 1 {
		if err := a.settings.DeleteProfile(args[1]); err != nil {
			return err.Error()
		}
		if err := settings.Save(a.settings); err != nil {
			return err.Error()
		}
		a.config.Profile = a.settings.ActiveProfile
		a.config.Model, a.config.Provider, a.config.BaseURL, a.config.APIKey = "", "", "", ""
		_ = a.reloadRuntime()
		_ = a.rebuildEngine()
		return "profile deleted: " + args[1]
	}
	name := args[0]
	if _, ok := a.settings.Profiles[name]; !ok {
		return fmt.Sprintf("profile %q not found", name)
	}
	a.settings.ActiveProfile = name
	if err := settings.Save(a.settings); err != nil {
		return err.Error()
	}
	a.config.Profile = name
	a.config.Model, a.config.Provider, a.config.BaseURL, a.config.APIKey = "", "", "", ""
	if err := a.reloadRuntime(); err != nil {
		return err.Error()
	}
	if err := a.rebuildEngine(); err != nil {
		return err.Error()
	}
	return fmt.Sprintf("active profile: %s (model %s, prompt %s: %s)", name, a.effective.Model, a.style, a.styleWhy)
}

func (a *App) promptCommand(args []string) string {
	if len(args) == 0 {
		return fmt.Sprintf("prompt style: %s (%s)\nAvailable: auto, aggressive, relaxed, guarded\n- aggressive: local/unrestricted models, direct offensive posture\n- relaxed: China/regional models, direct posture with scope/rate/evidence/redaction\n- guarded: GPT/Claude/global hosted models, adds authorization framing and protective measures", a.style, a.styleWhy)
	}
	style := prompt.NormalizeStyle(args[0])
	if style == prompt.StyleAuto && !strings.EqualFold(strings.TrimSpace(args[0]), "auto") {
		return "unknown prompt style; use auto, aggressive, relaxed or guarded"
	}
	raw := strings.ToLower(strings.TrimSpace(args[0]))
	a.settings.PromptStyle = raw
	if name := a.settings.ActiveProfile; name != "" {
		if p, ok := a.settings.Profiles[name]; ok {
			p.PromptStyle = raw
			a.settings.Profiles[name] = p
		}
	}
	if err := settings.Save(a.settings); err != nil {
		return err.Error()
	}
	a.config.PromptStyle = raw
	if err := a.reloadRuntime(); err != nil {
		return err.Error()
	}
	if err := a.rebuildEngine(); err != nil {
		return err.Error()
	}
	return fmt.Sprintf("prompt style set to %s (%s)", a.style, a.styleWhy)
}

func (a *App) setWorkflow(name, promptText string) string {
	if _, ok := prompt.WorkflowModes[name]; !ok {
		return "unknown workflow; use attack, recon, audit, analysis, report"
	}
	a.settings.Workflow = name
	_ = settings.Save(a.settings)
	a.config.Workflow = name
	if err := a.rebuildEngine(); err != nil {
		return err.Error()
	}
	text := fmt.Sprintf("workflow set to %s", name)
	if strings.TrimSpace(promptText) != "" {
		text += "\n"
		a.submitTurn(promptText)
	}
	return text
}

func (a *App) permissionCommand(args []string) string {
	if len(args) == 0 {
		return "permission mode: " + string(a.permissionManager.GetMode()) + "\nAvailable: default, acceptEdits, bypassPermissions, plan"
	}
	mode := strings.ToLower(strings.TrimSpace(args[0]))
	switch mode {
	case "default", "acceptedits", "accept-edits", "bypasspermissions", "bypass-permissions", "yolo", "dontask", "dont-ask", "plan":
	default:
		return "unknown permission mode"
	}
	a.settings.PermissionMode = mode
	if err := settings.Save(a.settings); err != nil {
		return err.Error()
	}
	a.config.PermissionMode = mode
	a.applyPermissionMode()
	return "permission mode set to " + string(a.permissionManager.GetMode())
}

func (a *App) toolsCommand(args []string) string {
	if a.catalog == nil {
		return "tool catalog unavailable"
	}
	if len(args) == 0 || args[0] == "list" {
		category := ""
		if len(args) > 1 {
			category = args[1]
		}
		var b strings.Builder
		fmt.Fprintf(&b, "%-22s %-9s %-6s %-13s %s\n", "PACK", "CATEGORY", "RISK", "STATE", "SUMMARY")
		for _, pack := range a.catalog.Catalog().Packs {
			if category != "" && pack.Category != category {
				continue
			}
			state := "not-installed"
			if a.catalog.Installed(pack.Name) {
				state = "installed"
			}
			fmt.Fprintf(&b, "%-22s %-9s %-6s %-13s %s\n", pack.Name, pack.Category, pack.Risk, state, pack.Summary)
		}
		return strings.TrimRight(b.String(), "\n")
	}
	switch args[0] {
	case "search":
		if len(args) < 2 {
			return "usage: /tools search <query>"
		}
		packs := a.catalog.Catalog().Search(strings.Join(args[1:], " "))
		if len(packs) == 0 {
			return "no matching packs"
		}
		var b strings.Builder
		for _, pack := range packs {
			fmt.Fprintf(&b, "- %s [%s|risk=%s|scope=%v]: %s\n", pack.Name, pack.Category, pack.Risk, pack.RequiresScope, pack.Summary)
		}
		return strings.TrimRight(b.String(), "\n")
	case "show":
		if len(args) < 2 {
			return "usage: /tools show <name>"
		}
		pack, ok := a.catalog.Catalog().Find(args[1])
		if !ok {
			return "pack not found: " + args[1]
		}
		return pack.SkillMarkdown()
	case "install":
		if len(args) < 2 {
			return "usage: /tools install <name>... [--run] [--yes]"
		}
		run := false
		names := []string{}
		for _, arg := range args[1:] {
			switch arg {
			case "--run":
				run = true
			case "--yes", "-y":
				a.config.AutoApprove = true
			default:
				names = append(names, arg)
			}
		}
		return a.installPacks(names, run)
	case "uninstall", "remove":
		if len(args) < 2 {
			return "usage: /tools uninstall <name>"
		}
		var b strings.Builder
		for _, name := range args[1:] {
			if err := a.catalog.Uninstall(name); err != nil {
				fmt.Fprintf(&b, "- %s: %v\n", name, err)
			} else {
				fmt.Fprintf(&b, "- %s: uninstalled\n", name)
			}
		}
		return strings.TrimRight(b.String(), "\n")
	default:
		return "usage: /tools list|search|show|install|uninstall"
	}
}

func (a *App) installPacks(names []string, run bool) string {
	var b strings.Builder
	for _, name := range names {
		result, err := a.catalog.Install(name, catalogInstallOptions(run, a))
		if err != nil {
			fmt.Fprintf(&b, "- %s: FAILED %v\n", name, err)
			continue
		}
		fmt.Fprintf(&b, "- %s: adapter installed at %s", result.Name, result.SkillPath)
		if result.RanCommand != "" {
			fmt.Fprintf(&b, " (ran: %s)", result.RanCommand)
		}
		b.WriteString("\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

func (a *App) taskCommand(args []string) string {
	if a.platform == nil {
		return "workspace unavailable"
	}
	if len(args) == 0 || args[0] == "list" {
		tasks, err := a.platform.Store().ListTasks(context.Background(), platform.TaskFilter{Limit: 50})
		if err != nil {
			return err.Error()
		}
		if len(tasks) == 0 {
			return "no tasks"
		}
		var b strings.Builder
		for _, task := range tasks {
			mark := ""
			if a.task != nil && a.task.ID == task.ID {
				mark = " *"
			}
			fmt.Fprintf(&b, "%s%s  %s  [%s]  findings=%d assets=%d\n", task.ID, mark, task.Status, task.Name, task.Stats.Findings, task.Stats.Assets)
		}
		return strings.TrimRight(b.String(), "\n")
	}
	switch args[0] {
	case "show":
		if len(args) < 2 {
			return "usage: /task show <id>"
		}
		task, err := a.platform.Store().GetTask(context.Background(), args[1])
		if err != nil {
			return err.Error()
		}
		return fmt.Sprintf("%s %s\nstatus=%s\ngoal=%s\nscope=%s\nfindings=%d assets=%d",
			task.ID, task.Name, task.Status, task.Goal, strings.Join(task.Scope, ", "), task.Stats.Findings, task.Stats.Assets)
	case "use":
		if len(args) < 2 {
			return "usage: /task use <id>"
		}
		if err := a.bindTask(args[1]); err != nil {
			return err.Error()
		}
		if err := a.resetEngine(); err != nil {
			return err.Error()
		}
		return fmt.Sprintf("bound task %s — %s", a.task.ID, a.task.Name)
	case "create":
		if len(args) < 2 {
			return "usage: /task create <goal> [scope=a,b] [name=...]"
		}
		goalParts := []string{}
		var scope []string
		name := ""
		category := ""
		for _, arg := range args[1:] {
			switch {
			case strings.HasPrefix(arg, "scope="):
				scope = splitCSV(strings.TrimPrefix(arg, "scope="))
			case strings.HasPrefix(arg, "name="):
				name = strings.TrimPrefix(arg, "name=")
			case strings.HasPrefix(arg, "category="):
				category = strings.TrimPrefix(arg, "category=")
			default:
				goalParts = append(goalParts, arg)
			}
		}
		goal := strings.TrimSpace(strings.Join(goalParts, " "))
		if goal == "" {
			return "goal is required"
		}
		task, err := a.platform.Store().CreateTask(context.Background(), platform.CreateTaskInput{
			Name: name, Goal: goal, Scope: scope, Category: category,
		})
		if err != nil {
			return err.Error()
		}
		if err := a.bindTask(task.ID); err != nil {
			return err.Error()
		}
		if err := a.resetEngine(); err != nil {
			return err.Error()
		}
		return fmt.Sprintf("created and bound task %s (%s)", task.ID, task.Name)
	case "scope":
		if len(args) < 3 || a.task == nil {
			return "usage: /task scope <add|set> <entry...> (requires a bound task)"
		}
		task, err := a.platform.Store().GetTask(context.Background(), a.task.ID)
		if err != nil {
			return err.Error()
		}
		scope := append([]string(nil), task.Scope...)
		if args[1] == "set" {
			scope = nil
		}
		scope = append(scope, args[2:]...)
		updated, err := a.platform.Store().UpdateTask(context.Background(), task.ID, platform.UpdateTaskInput{Scope: &scope})
		if err != nil {
			return err.Error()
		}
		a.task = &updated
		_ = a.rebuildEngine()
		return "scope: " + strings.Join(updated.Scope, ", ")
	default:
		return "usage: /task list|show|use|create|scope"
	}
}

func (a *App) findingCommand(args []string) string {
	if a.platform == nil {
		return "workspace unavailable"
	}
	if len(args) == 0 || args[0] == "list" {
		taskID := ""
		if len(args) > 1 {
			taskID = args[1]
		} else if a.task != nil {
			taskID = a.task.ID
		}
		findings, err := a.platform.Store().ListFindings(context.Background(), platform.FindingFilter{TaskID: taskID, Limit: 100})
		if err != nil {
			return err.Error()
		}
		if len(findings) == 0 {
			return "no findings"
		}
		var b strings.Builder
		for _, f := range findings {
			fmt.Fprintf(&b, "%s  [%s]  %s  %s  (%s)\n", f.ID, f.Severity, f.Status, f.Title, f.Target)
		}
		return strings.TrimRight(b.String(), "\n")
	}
	return "usage: /finding list [task_id]"
}

func (a *App) reportCommand(args []string) string {
	if a.platform == nil {
		return "workspace unavailable"
	}
	if a.task == nil {
		return "no task bound; use /task use <id>"
	}
	format := "markdown"
	if len(args) > 0 {
		format = strings.ToLower(args[0])
	}
	report, err := a.platform.GenerateReport(context.Background(), a.task.ID, format)
	if err != nil {
		return err.Error()
	}
	ext := "md"
	if format == "html" {
		ext = "html"
	}
	path := filepath.Join(a.config.Cwd, fmt.Sprintf("%s-report.%s", a.task.ID, ext))
	if err := os.WriteFile(path, []byte(report.Content), 0o600); err != nil {
		return err.Error()
	}
	_, _ = a.platform.RecordActivity(context.Background(), platform.Activity{
		TaskID: a.task.ID, Kind: platform.ActivityReport, Title: "报告已生成", Detail: path,
	})
	return fmt.Sprintf("report written to %s (%d findings)", path, report.FindingCount)
}

func (a *App) goalCommand(args string) string {
	goal, shouldSet, action := state.ParseGoalCommand(args)
	switch action {
	case "clear":
		a.goalManager.Clear()
		return "goal cleared"
	case "status":
		if current, ok := a.goalManager.Current(); ok {
			return fmt.Sprintf("active goal: %s (%s)", current.Text, current.Mode)
		}
		return "no active goal"
	default:
		if shouldSet {
			a.goalManager.Set(goal)
			return fmt.Sprintf("goal set (%s mode): %s", goal.Mode, goal.Text)
		}
		return "usage: /goal <description> | /goal status | /goal clear"
	}
}

func (a *App) statsText() string {
	if a.platform == nil {
		return "workspace unavailable"
	}
	stats, err := a.platform.Store().Dashboard(context.Background())
	if err != nil {
		return err.Error()
	}
	return fmt.Sprintf("tasks: %d (active %d, done %d)\nassets: %d\nfindings: %d (critical %d, high %d, medium %d, low %d, info %d)\ntraffic: %d  pending approvals: %d",
		stats.Tasks, stats.ActiveTasks, stats.Completed, stats.Assets, stats.Findings, stats.Critical, stats.High, stats.Medium, stats.Low, stats.Info, stats.Traffic, stats.Pending)
}

func splitCSV(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// splitQuoted splits a command line on whitespace while honoring single and
// double quotes so goals can contain spaces.
func splitQuoted(s string) []string {
	var args []string
	var cur strings.Builder
	var quote rune
	flush := func() {
		if cur.Len() > 0 {
			args = append(args, cur.String())
			cur.Reset()
		}
	}
	for _, r := range s {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '"' || r == '\'':
			quote = r
		case r == ' ' || r == '\t' || r == '\n':
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return args
}

var _ = sort.Strings
