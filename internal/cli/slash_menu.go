package cli

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/expiol/pwnterm/internal/platform"
	providerpkg "github.com/expiol/pwnterm/internal/provider"
)

// slashMenuItem is one entry in the interactive slash palette.
type slashMenuItem struct {
	Value  string // filtering value (command name or argument)
	Label  string // display label
	Detail string // short description
	Insert string // full line inserted on Tab / accepted on Enter
	Submit bool   // Enter executes immediately instead of continuing editing
}

type slashCommandDef struct {
	Name    string
	Summary string
	// HasArgs marks commands that open a dedicated argument picker when
	// selected from the top-level palette.
	HasArgs bool
	// Hidden keeps an advanced command available by typing it while removing it
	// from the everyday palette. Advanced posture/proxy/context settings are
	// normally configured by the agent from natural language.
	Hidden bool
}

var slashCommandDefs = []slashCommandDef{
	{Name: "model", Summary: "connect or switch model, provider, API key & custom gateways", HasArgs: true},
	{Name: "remote", Summary: "open local dashboard or mobile TLS 1.3 QR pairing", HasArgs: true},
	{Name: "board", Summary: "show live attack-graph situation board and egress stats"},
	{Name: "permissions", Summary: "switch tool approval mode", HasArgs: true},
	{Name: "task", Summary: "view or switch saved engagement tasks (auto-created via chat)", HasArgs: true},
	{Name: "engagement", Summary: "switch engagements (alias of /task)", HasArgs: true, Hidden: true},
	{Name: "sessions", Summary: "list saved sessions and pick one to open", HasArgs: true},
	{Name: "session", Summary: "open, create, rename or fork the durable chat session", HasArgs: true},
	{Name: "new", Summary: "start a new session (use /new --fork to branch the current chat)"},
	{Name: "finding", Summary: "list or inspect findings"},
	{Name: "tools", Summary: "browse or install embedded red-team tool adapters", HasArgs: true},
	{Name: "report", Summary: "export markdown or html report (or ask in chat)", HasArgs: true},
	{Name: "copy", Summary: "copy the latest code block or URL"},
	{Name: "open", Summary: "open a recent URL or report in browser (Ctrl+O)", HasArgs: true},
	{Name: "jobs", Summary: "list background commands/agents; output/kill by id (Ctrl+B backgrounds)"},
	{Name: "compact", Summary: "compact earlier context into a summary now"},
	{Name: "status", Summary: "show model, scope, tools, context and cache usage"},
	{Name: "roe", Summary: "inspect active Rules of Engagement, history, explain, or kill-switch", HasArgs: true},
	{Name: "resume", Summary: "recover and continue an interrupted run", HasArgs: true},
	{Name: "clear", Summary: "clear the screen"},
	{Name: "help", Summary: "show quick guide and shortcuts"},
	{Name: "exit", Summary: "quit"},
	// Advanced settings remain typeable but are configured by the agent from
	// natural language; keep them out of the everyday palette.
	{Name: "prompt", Summary: "switch prompt template: auto, aggressive, relaxed, guarded", HasArgs: true, Hidden: true},
	{Name: "mode", Summary: "switch workflow mode: attack, recon, audit, analysis, report", HasArgs: true, Hidden: true},
	{Name: "proxy", Summary: "hard-pin outbound SOCKS5/HTTP proxy with fail-closed kill-switch", HasArgs: true, Hidden: true},
	{Name: "goal", Summary: "manage the keyword/evaluator goal stop hook", HasArgs: true, Hidden: true},
	{Name: "plugin", Summary: "operator-only plugin UX: catalog/add/setup/secret/use/inspect/doctor, install/verify/enable/task/render", HasArgs: true},
	{Name: "context", Summary: "show token/cache budget or set window (e.g. /context set 300k)", Hidden: true},
	{Name: "runs", Summary: "list durable 2.0 runs and recovery status", Hidden: true},
	{Name: "why", Summary: "inspect policy, taint, RoE and refusal audit trail", Hidden: true},
	{Name: "timeline", Summary: "show chronological task activity, criteria gate and detections", Hidden: true},
	{Name: "cleanup", Summary: "show target cleanup manifest items", Hidden: true},
	{Name: "stats", Summary: "show session statistics", Hidden: true},
	{Name: "doctor", Summary: "environment diagnostics"},
	{Name: "update", Summary: "check for and install the latest PwnTerm release"},
}

// slashMenu returns context-aware palette entries for the current input line.
func (a *App) slashMenu(line string) []slashMenuItem {
	if !strings.HasPrefix(line, "/") {
		return nil
	}
	raw := strings.TrimPrefix(line, "/")
	if raw == "" {
		return slashTopItems("")
	}
	if !strings.ContainsAny(raw, " \t") {
		return slashTopItems(strings.ToLower(raw))
	}
	parts := strings.SplitN(raw, " ", 2)
	cmd := strings.ToLower(parts[0])
	rest := strings.TrimSpace(parts[1])
	if (cmd == "task" || cmd == "tasks" || cmd == "engagement" || cmd == "engagements") && strings.Contains(raw, " ") && rest != "" {
		fields := strings.Fields(rest)
		if len(fields) == 1 && strings.HasSuffix(raw, " ") {
			return a.taskArgItems(strings.ToLower(fields[0]), "")
		}
		if len(fields) == 2 {
			return a.taskArgItems(strings.ToLower(fields[0]), strings.ToLower(fields[1]))
		}
		return nil
	}
	if (cmd == "sessions" || cmd == "session") && strings.Contains(raw, " ") {
		fields := strings.Fields(rest)
		if cmd == "sessions" {
			return a.sessionsArgItems("")
		}
		if len(fields) == 0 {
			return a.sessionArgItems("")
		}
		if len(fields) == 1 {
			return a.sessionArgItems(strings.ToLower(fields[0]))
		}
		return nil
	}
	if strings.Contains(rest, " ") {
		return nil
	}
	return a.slashArgItems(cmd, strings.ToLower(rest))
}

// taskArgItems exposes existing engagement tasks for `/task use <id>` and
// `/task show <id>` so task selection works from the palette instead of
// requiring the operator to copy IDs from another command.
func (a *App) taskArgItems(action, prefix string) []slashMenuItem {
	if action != "use" && action != "show" {
		return nil
	}
	if a.platform == nil {
		return nil
	}
	tasks, err := a.platform.Store().ListTasks(context.Background(), platform.TaskFilter{Limit: 50})
	if err != nil {
		return nil
	}
	items := make([]slashMenuItem, 0, len(tasks))
	for _, task := range tasks {
		id := strings.ToLower(task.ID)
		name := strings.ToLower(task.Name)
		if prefix != "" && !strings.HasPrefix(id, prefix) && !strings.Contains(name, prefix) {
			continue
		}
		detail := fmt.Sprintf("%s · %s", task.Status, oneLine(task.Name))
		if len(task.Scope) > 0 {
			detail += " · scope " + strings.Join(task.Scope, ", ")
		}
		items = append(items, slashMenuItem{
			Value:  task.ID,
			Label:  task.ID,
			Detail: detail,
			Insert: "/task " + action + " " + task.ID,
			Submit: true,
		})
	}
	return items
}

// sessionsArgItems exposes durable conversations for `/sessions` and
// `/session open <id>` so selection works from the palette.
func (a *App) sessionsArgItems(prefix string) []slashMenuItem {
	if a.platform == nil || a.platform.Store() == nil {
		return nil
	}
	convs, err := a.listSessions(context.Background())
	if err != nil {
		return nil
	}
	items := make([]slashMenuItem, 0, len(convs))
	for _, conv := range convs {
		title := strings.TrimSpace(conv.Title)
		if title == "" {
			title = "(untitled)"
		}
		haystack := strings.ToLower(conv.ID + " " + title)
		if prefix != "" && !strings.HasPrefix(haystack, prefix) && !strings.Contains(haystack, prefix) {
			continue
		}
		detail := "session · task=" + emptyDash(conv.TaskID)
		if conv.ID == a.currentConversationID() {
			detail = "active · " + detail
		}
		items = append(items, slashMenuItem{
			Value:  conv.ID,
			Label:  title + " · " + conv.ID,
			Detail: detail,
			Insert: "/session open " + conv.ID,
			Submit: true,
		})
	}
	return items
}

func (a *App) sessionArgItems(action string) []slashMenuItem {
	switch action {
	case "":
		return []slashMenuItem{
			{Value: "open", Label: "open", Detail: "open an existing session", Insert: "/session open "},
			{Value: "new", Label: "new", Detail: "start a new session under the current engagement", Insert: "/session new "},
			{Value: "rename", Label: "rename", Detail: "rename the current session", Insert: "/session rename "},
			{Value: "fork", Label: "fork", Detail: "branch the current session into a new one", Insert: "/session fork "},
			{Value: "show", Label: "show", Detail: "show the current session", Insert: "/session show", Submit: true},
		}
	case "open":
		return a.sessionsArgItems("")
	}
	return nil
}

func slashTopItems(prefix string) []slashMenuItem {
	out := make([]slashMenuItem, 0, len(slashCommandDefs))
	for _, def := range slashCommandDefs {
		if def.Hidden {
			continue
		}
		if prefix != "" && !strings.HasPrefix(def.Name, prefix) {
			continue
		}
		insert := "/" + def.Name
		submit := !def.HasArgs
		if def.HasArgs {
			insert += " "
			// Picker commands submit the bare command so the TUI opens their
			// dedicated full-screen page; Tab still completes "/cmd " for args.
			if _, ok := pickableSlashCommand("/" + def.Name); ok {
				submit = true
			}
		}
		out = append(out, slashMenuItem{
			Value:  def.Name,
			Label:  "/" + def.Name,
			Detail: def.Summary,
			Insert: insert,
			Submit: submit,
		})
	}
	return out
}

func (a *App) slashArgItems(cmd, prefix string) []slashMenuItem {
	var items []slashMenuItem
	add := func(value, detail, insert string, submit bool) {
		if prefix != "" && !strings.HasPrefix(strings.ToLower(value), prefix) {
			return
		}
		items = append(items, slashMenuItem{Value: value, Label: value, Detail: detail, Insert: insert, Submit: submit})
	}
	switch cmd {
	case "plugin", "plugins":
		add("list", "installed plugins + authorization for the active task", "/plugin list", true)
		add("catalog", "bundled first-party plugins: requirements, state, add/setup commands", "/plugin catalog", true)
		add("add", "add a bundled first-party plugin: install + enable + allow the task", "/plugin add ", false)
		add("setup", "configure + install a real C2 adapter (c2-caldera / c2-sliver)", "/plugin setup ", false)
		add("secret", "operator plugin-env secret store: set/clear/list (values never shown)", "/plugin secret ", false)
		add("use", "verify + enable + allow the active task (installed id or bundle)", "/plugin use ", false)
		add("inspect", "concise summary: permissions/tools/signature/task auth", "/plugin inspect ", false)
		add("doctor", "diagnose why a plugin is not usable + exact next command", "/plugin doctor ", false)
		add("show", "full manifest/lock/verification detail (id)", "/plugin show ", false)
		add("verify", "verify a plugin package/archive", "/plugin verify ", false)
		add("install", "install a signed plugin package or .pwnterm-plugin bundle", "/plugin install ", false)
		add("enable", "enable an installed plugin", "/plugin enable ", false)
		add("disable", "disable an installed plugin", "/plugin disable ", false)
		add("remove", "remove an installed plugin", "/plugin remove ", false)
		add("task", "grant/revoke a plugin for the bound task", "/plugin task ", false)
		add("render", "render an authorized plugin report", "/plugin render ", false)
		add("help", "show the plugin quickstart and command guide", "/plugin help", true)
	case "provider", "providers":
		for _, spec := range providerpkg.All() {
			add(spec.ID, fmt.Sprintf("%s · %s · default %s", spec.Category, spec.Name, spec.DefaultModel), "/provider "+spec.ID, true)
		}
		add("custom", "custom OpenAI/Anthropic-compatible endpoint", "/provider custom", true)
	case "model":
		seen := map[string]bool{}
		addModelOpt := func(val, detail string) {
			if seen[strings.ToLower(val)] {
				return
			}
			if prefix != "" && !strings.HasPrefix(strings.ToLower(val), prefix) && !strings.Contains(strings.ToLower(val), prefix) {
				return
			}
			seen[strings.ToLower(val)] = true
			items = append(items, slashMenuItem{Value: val, Label: val, Detail: detail, Insert: "/model " + val, Submit: true})
		}
		if !a.NeedsSetup() {
			models := a.modelChoices()
			spec, ok := providerpkg.Lookup(a.activeProviderID())
			baseDetail := "current provider"
			if ok {
				baseDetail = spec.ID + " · " + string(spec.Category)
			}
			for _, model := range models {
				detail := baseDetail
				if strings.EqualFold(model, a.effective.Model) {
					detail = "✓ active · " + detail
				}
				addModelOpt(model, detail)
			}
		}
		for _, spec := range orderedCatalogProviders() {
			_, ready := a.providerCredentialStatus(spec.ID)
			keyBadge := "setup key"
			if spec.KeyOptional {
				keyBadge = "no key needed"
			} else if ready {
				keyBadge = "key ready"
			}
			for _, m := range spec.Models {
				val := spec.ID + "/" + m
				addModelOpt(val, fmt.Sprintf("%s · %s · %s", spec.Name, spec.Category, keyBadge))
			}
		}
		addModelOpt("custom", "connect custom OpenAI/Anthropic-compatible endpoint")
	case "prompt":
		add("auto", "auto-select by provider category", "/prompt auto", true)
		add("aggressive", "local / unrestricted models: direct offensive posture", "/prompt aggressive", true)
		add("relaxed", "China/regional models: direct posture with light guardrails", "/prompt relaxed", true)
		add("guarded", "GPT/Claude/global hosted models: authorization + protective measures", "/prompt guarded", true)
	case "permissions", "permission":
		add("default", "prompt for risky tools (recommended)", "/permissions default", true)
		add("acceptEdits", "auto-accept file edits", "/permissions acceptEdits", true)
		add("bypassPermissions", "auto-approve tool execution", "/permissions bypassPermissions", true)
		add("plan", "read-only planning mode", "/permissions plan", true)
	case "mode":
		add("attack", "full offensive workflow", "/mode attack", true)
		add("recon", "reconnaissance-first posture", "/mode recon", true)
		add("audit", "configuration / compliance review posture", "/mode audit", true)
		add("analysis", "evidence analysis and correlation posture", "/mode analysis", true)
		add("report", "report-writing posture", "/mode report", true)
	case "profile":
		names := a.settings.ProfileNames()
		sort.Strings(names)
		for _, name := range names {
			p := a.settings.Profiles[name]
			detail := fmt.Sprintf("%s / %s @ %s", p.ProviderID, p.Model, p.BaseURL)
			if name == a.settings.ActiveProfile {
				detail = "active · " + detail
			}
			add(name, detail, "/profile "+name, true)
		}
	case "task", "tasks", "engagement", "engagements":
		add("list", "list engagement tasks", "/task list", true)
		add("show", "show one task and its scope", "/task show ", false)
		add("use", "bind an existing task to this session", "/task use ", false)
		add("create", "create and bind a new task", "/task create ", false)
		add("scope", "add or set authorized scope entries", "/task scope ", false)
	case "sessions":
		return a.sessionsArgItems(prefix)
	case "session":
		return a.sessionArgItems(prefix)
	case "tools", "tool", "catalog":
		add("list", "list adapter packs", "/tools list", true)
		add("search", "search adapter packs", "/tools search ", false)
		add("show", "show adapter instructions", "/tools show ", false)
		add("install", "install adapter SKILL.md (optionally --run)", "/tools install ", false)
		add("uninstall", "remove an installed adapter", "/tools uninstall ", false)
	case "finding", "findings":
		add("list", "list findings for the bound task", "/finding list", true)
	case "report":
		add("markdown", "write a Markdown report", "/report markdown", true)
		add("html", "write an HTML report", "/report html", true)
		add("zip", "write a ZIP evidence bundle with traffic + SHA-256 manifest", "/report zip", true)
		add("executive", "write a concise management report (no raw request/response or secrets)", "/report markdown executive", true)
		add("technical", "write a detailed report with evidence, verification and coverage appendices", "/report markdown technical", true)
	case "roe":
		add("show", "show active Rules of Engagement and SHA-256 hash", "/roe show", true)
		add("history", "list immutable RoE version history", "/roe history", true)
		add("explain", "check why a target host/URL is allowed or blocked", "/roe explain ", false)
		add("stop", "engage emergency RoE kill-switch", "/roe stop", true)
		add("resume", "clear emergency RoE kill-switch", "/roe resume", true)
	case "resume":
		add("last", "resume the most recent durable run", "/resume last", true)
	case "goal":
		add("status", "show the active goal", "/goal status", true)
		add("clear", "clear the active goal", "/goal clear", true)
	case "proxy":
		add("status", "show outbound proxy & kill-switch status", "/proxy status", true)
		add("custom", "prompt for a custom SOCKS5 / HTTP proxy URL", "/proxy custom", true)
		add("reconnect", "re-probe pinned proxy and unlock kill-switch", "/proxy reconnect", true)
		add("llm", "toggle routing Model API (LLM) through pinned proxy", "/proxy llm toggle", true)
		add("save", "save current session proxy to ~/.pwnterm/config.json", "/proxy save", true)
		add("clear", "disable proxy pinning and unlock direct egress", "/proxy clear", true)
	case "remote", "web":
		add("local", "open local dashboard in browser (auto-login, 127.0.0.1)", "/remote local", true)
		add("qr", "enable encrypted mobile/remote access with QR code (TLS 1.3)", "/remote qr", true)
		add("open", "open running dashboard in browser", "/remote open", true)
		add("show-qr", "display mobile pairing QR code again", "/remote show-qr", true)
		add("copy", "copy pairing link to clipboard", "/remote copy", true)
		add("stop", "stop remote companion and close port", "/remote stop", true)
		add("status", "show remote companion status", "/remote status", true)
	case "open":
		for i, l := range a.recentLinksSnapshot() {
			add(l.URL, fmt.Sprintf("#%d %s", i+1, l.Label), "/open "+l.URL, true)
		}
	case "copy":
		add("code", "copy latest fenced code block / command", "/copy code", true)
		add("last", "copy latest full assistant reply", "/copy last", true)
		add("board", "copy Live Situation Board snapshot", "/copy board", true)
	case "context":
		add("set", "set context budget in characters", "/context set ", false)
	}
	return items
}

func (a *App) activeProviderID() string {
	id := a.effective.ProviderID
	if id == "" {
		id = providerpkg.InferID(id, a.effective.Provider, a.effective.BaseURL, a.effective.Model)
	}
	return id
}

func (a *App) modelChoices() []string {
	seen := map[string]bool{}
	out := []string{}
	add := func(model string) {
		model = strings.TrimSpace(model)
		if model == "" || seen[model] {
			return
		}
		seen[model] = true
		out = append(out, model)
	}
	if spec, ok := providerpkg.Lookup(a.activeProviderID()); ok {
		for _, model := range spec.Models {
			add(model)
		}
	}
	add(a.effective.Model)
	return out
}
