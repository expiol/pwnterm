package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/term"

	"github.com/expiol/pwnterm/internal/contextbudget"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/prompt"
	providerpkg "github.com/expiol/pwnterm/internal/provider"
	"github.com/expiol/pwnterm/internal/settings"
	"github.com/expiol/pwnterm/internal/state"
	"github.com/expiol/pwnterm/internal/types"
)

// handleSlash processes a REPL slash command. It returns textual output,
// whether the input was handled, and whether the REPL should exit.
func (a *App) handleSlash(line string) (string, bool, bool) {
	fields := splitQuoted(strings.TrimPrefix(strings.TrimSpace(line), "/"))
	if len(fields) == 0 {
		return a.helpText(), true, false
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
	case "model", "models":
		return a.modelCommand(args), true, false
	case "provider", "providers":
		return a.providerCommand(args), true, false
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
	case "plugin", "plugins":
		return a.pluginCommand(args), true, false
	case "task", "tasks", "engagement", "engagements":
		return a.taskCommand(args), true, false
	case "sessions":
		return a.sessionsCommand(args), true, false
	case "session":
		return a.sessionCommand(args), true, false
	case "new":
		if len(args) > 0 && strings.EqualFold(strings.TrimSpace(args[0]), "--fork") {
			return a.forkSessionCommand(args[1:]), true, false
		}
		return a.sessionCommand(append([]string{"new"}, args...)), true, false
	case "jobs", "bg":
		return a.jobsCommand(args), true, false
	case "finding", "findings":
		return a.findingCommand(args), true, false
	case "report":
		return a.reportCommand(args), true, false
	case "goal":
		return a.goalCommand(strings.Join(args, " ")), true, false
	case "stats":
		return a.statsText(), true, false
	case "update", "upgrade":
		return a.updateCommand(args), true, false
	case "board", "egress":
		return a.boardText(), true, false
	case "proxy":
		return a.proxyCommand(args), true, false
	case "targets":
		return a.targetsCommand(args), true, false
	case "target":
		return a.targetCommand(args), true, false
	case "remote", "web":
		return a.webCommand(args, os.Stdout), true, false
	case "open":
		return a.openCommand(args), true, false
	case "copy":
		return a.copyCommand(args, os.Stdout), true, false
	case "compact":
		if a.queryEngine == nil {
			return "context unavailable", true, false
		}
		stats := a.queryEngine.CompactNow()
		if !stats.Compacted {
			return fmt.Sprintf("nothing to compact (%d messages, %s tokens)", stats.BeforeMessages, contextbudget.FormatTokens(stats.BeforeTokens)), true, false
		}
		return fmt.Sprintf("context compacted: %d → %d messages, %s → %s tokens (removed %d)",
			stats.BeforeMessages, stats.AfterMessages, contextbudget.FormatTokens(stats.BeforeTokens), contextbudget.FormatTokens(stats.AfterTokens), stats.RemovedMessages), true, false
	case "context":
		if a.queryEngine == nil {
			return "context unavailable", true, false
		}
		if len(args) >= 1 {
			sub := strings.ToLower(strings.TrimSpace(args[0]))
			switch sub {
			case "set", "window", "auto":
				if sub == "auto" && len(args) < 2 {
					a.settings.ContextWindow = 0
					a.config.ContextWindow = 0
					if err := a.reloadAfterContextBudgetChange(); err != nil {
						return err.Error(), true, false
					}
					return fmt.Sprintf("context window reset to auto (%s tokens)", contextbudget.FormatTokens(a.effective.ContextWindow)), true, false
				}
				if len(args) < 2 {
					return "usage: /context set <tokens|auto> (e.g. 300k or 1m)", true, false
				}
				raw := strings.TrimSpace(args[1])
				if strings.EqualFold(raw, "auto") {
					a.settings.ContextWindow = 0
					a.config.ContextWindow = 0
					if err := a.reloadAfterContextBudgetChange(); err != nil {
						return err.Error(), true, false
					}
					return fmt.Sprintf("context window reset to auto (%s tokens)", contextbudget.FormatTokens(a.effective.ContextWindow)), true, false
				}
				n, err := contextbudget.ParseTokens(raw)
				if err != nil || n < contextbudget.MinWindowTokens {
					return fmt.Sprintf("usage: /context set <tokens|auto> (minimum %d; e.g. 300k or 1m)", contextbudget.MinWindowTokens), true, false
				}
				a.settings.ContextWindow = n
				a.config.ContextWindow = n
				if err := a.reloadAfterContextBudgetChange(); err != nil {
					return err.Error(), true, false
				}
				return fmt.Sprintf("context window set to %s tokens (auto-compact at %s, reserve %s)",
					contextbudget.FormatTokens(a.effective.ContextWindow), contextbudget.FormatTokens(a.effective.ContextWindow-a.effective.ContextReserveTokens), contextbudget.FormatTokens(a.effective.ContextReserveTokens)), true, false
			case "reserve", "keep", "keep-recent":
				if len(args) < 2 {
					return "usage: /context reserve <tokens|auto> or /context keep <tokens|auto>", true, false
				}
				raw := strings.TrimSpace(args[1])
				n := 0
				if !strings.EqualFold(raw, "auto") {
					parsed, err := contextbudget.ParseTokens(raw)
					if err != nil || parsed < 1 {
						return fmt.Sprintf("invalid token count %q", raw), true, false
					}
					n = parsed
				}
				if sub == "reserve" {
					a.settings.ContextReserveTokens = n
					a.config.ContextReserveTokens = n
					if err := a.reloadAfterContextBudgetChange(); err != nil {
						return err.Error(), true, false
					}
					return fmt.Sprintf("context reserve set to %s tokens (effective %s)", ifZeroAuto(n), contextbudget.FormatTokens(a.effective.ContextReserveTokens)), true, false
				}
				a.settings.KeepRecentTokens = n
				a.config.KeepRecentTokens = n
				if err := a.reloadAfterContextBudgetChange(); err != nil {
					return err.Error(), true, false
				}
				return fmt.Sprintf("keep-recent set to %s tokens (effective %s)", ifZeroAuto(n), contextbudget.FormatTokens(a.effective.KeepRecentTokens)), true, false
			default:
				if _, err := contextbudget.ParseTokens(sub); err == nil {
					// Convenience: /context 300k behaves like /context set 300k.
					raw := strings.TrimSpace(sub)
					n, err := contextbudget.ParseTokens(raw)
					if err != nil || n < contextbudget.MinWindowTokens {
						return "usage: /context set <tokens|auto>", true, false
					}
					a.settings.ContextWindow = n
					a.config.ContextWindow = n
					if err := a.reloadAfterContextBudgetChange(); err != nil {
						return err.Error(), true, false
					}
					return fmt.Sprintf("context window set to %s tokens", contextbudget.FormatTokens(a.effective.ContextWindow)), true, false
				}
				return "usage: /context [set <tokens|auto> | auto | reserve <tokens|auto> | keep <tokens|auto>]", true, false
			}
		}
		status := a.queryEngine.ContextStatus()
		return contextStatusDetail(status, a.queryEngine.UsageSnapshot()), true, false
	case "doctor":
		var b strings.Builder
		for _, d := range a.Doctor() {
			fmt.Fprintf(&b, "[%s] %s: %s\n", d.Level, d.Name, d.Detail)
		}
		return strings.TrimRight(b.String(), "\n"), true, false
	case "roe":
		return a.roeCommand(args), true, false
	case "runs":
		return a.runsCommand(args), true, false
	case "resume":
		return a.resumeSlashCommand(args), true, false
	case "why":
		return a.whyCommand(args), true, false
	case "timeline":
		return a.timelineCommand(args), true, false
	case "cleanup":
		return a.cleanupCommand(args), true, false
	default:
		return "", false, false
	}
}

func (a *App) helpText() string {
	return `Everyday use:
  Just describe your target, testing goal and off-limits paths in plain language
  (e.g. "对 api.acme.com 做越权测试，不要碰 /admin") — PwnTerm automatically binds
  the network-layer Egress Scope Proxy, tracks findings, and writes reports.
  Trackpad scrolling and terminal-native text selection work by default.
  Press Alt+M to toggle optional mouse drag-to-copy.
  Footer: ↑uncached-input ↓output · cache <hit-rate>% (cache read / total prompt).
  Keys: Esc interrupts a running turn/command · Ctrl+B moves the running Bash command or sub-agent to the background · Ctrl+O /open · Ctrl+Y /copy.
  Background: model-started work uses Bash/Agent run_in_background (returns a task ID; collect with TaskGet wait_ms); /jobs lists, outputs or kills; Ctrl+B backgrounds the foreground run.

Slash commands:
  /model       connect or switch model, provider, API key & custom gateways
  /permissions switch approval mode (default, acceptEdits, bypassPermissions, plan)
  /compact     compact conversation context into a summary (token budget)
  /sessions    list saved sessions; /sessions <index|id> opens one
  /session     open|new|rename|fork the durable chat session
  /new         start a new session (use /new --fork to branch the current chat)
  /engagement  switch between saved engagements (alias: /task)
  /finding     list or inspect findings
  /board       live attack-graph situation board and egress scope stats
  /report      export Markdown, HTML, or ZIP evidence bundle (zip/bundle); templates: standard, executive, technical
               e.g. /report markdown executive · /report html --template technical
  /copy        copy the latest code block or URL
  /open        open a recent URL or generated report in browser (Ctrl+O)
  /jobs        list background commands/agents; output <id> · kill <id> (Ctrl+B backgrounds)
  /tools       browse or install embedded red-team tool adapters
  /plugin      operator-only plugin registry: list/show/verify/install/enable/disable/remove/task allow|deny/render
  /targets     list target-approval gate hosts (pending/approved/denied) for the task
  /target      approve|deny a discovered target host (operator-only; never widens scope)
  /remote      optional browser dashboard or mobile TLS 1.3 QR pairing
  /status      active model, scope, tools, adapters, context and cache usage
  /update      check for and install the latest release (asks first; restart after updating)
  /doctor      environment diagnostics
  /roe         inspect active Rules of Engagement, history, explain <host>, or stop
  /resume      recover and continue an interrupted run (e.g. /resume last)
  /clear       clear screen
  /help        show this guide
  /exit        quit

Advanced settings (prompt/workflow/context/proxy/plugin/goal) are configured by
the agent from natural language; type the command directly if you need to override.`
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
		fmt.Fprintf(&b, "context: %s · compactions=%d\n", contextStatusCompact(status), status.Compactions)
		fmt.Fprintf(&b, "%s\n", usageDetailLine(a.queryEngine.UsageSnapshot()))
	}
	activeTools, totalTools := a.toolSurfaceCounts()
	if totalTools > 0 {
		fmt.Fprintf(&b, "tools: %d resident / %d available\n", activeTools, totalTools)
	}
	if a.task != nil {
		fmt.Fprintf(&b, "task: %s — %s\nscope: %s\n", a.task.ID, a.task.Name, strings.Join(a.task.Scope, ", "))
	} else {
		b.WriteString("task: none (unscoped, no RoE)\n")
	}
	if sessionID := a.currentConversationID(); sessionID != "" {
		title := strings.TrimSpace(a.activeConversationTitle())
		if title == "" {
			title = "(untitled)"
		}
		fmt.Fprintf(&b, "session: %s (%s)\n", title, sessionID)
	}
	if runID := a.currentRunID(); runID != "" {
		fmt.Fprintf(&b, "run: %s\n", runID)
	} else {
		b.WriteString("run: none\n")
	}
	if a.egressGateway != nil {
		up := a.egressGateway.UpstreamStatus()
		switch {
		case up.Locked:
			fmt.Fprintf(&b, "proxy: LOCKED (%s — %s)\n", up.URL, up.LockReason)
		case up.Enabled:
			fmt.Fprintf(&b, "proxy: pinned -> %s (include_llm=%v)\n", up.URL, up.IncludeLLM)
		default:
			b.WriteString("proxy: direct (none pinned)\n")
		}
	}
	if installed := a.installedTools(); len(installed) > 0 {
		fmt.Fprintf(&b, "adapters: %s\n", strings.Join(installed, ", "))
	} else {
		b.WriteString("adapters: none\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

func findCatalogProviderByModel(model string) (providerpkg.Spec, bool) {
	needle := strings.ToLower(strings.TrimSpace(model))
	if needle == "" {
		return providerpkg.Spec{}, false
	}
	for _, spec := range orderedCatalogProviders() {
		for _, m := range spec.Models {
			if strings.ToLower(m) == needle {
				return spec, true
			}
		}
	}
	return providerpkg.Spec{}, false
}

func (a *App) modelCommand(args []string) string {
	if len(args) == 0 {
		return a.modelListText()
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	switch sub {
	case "list", "providers", "catalog":
		return a.providerCatalogText()
	case "profiles":
		return a.profileCommand(nil)
	case "use":
		if len(args) > 1 {
			return a.profileCommand(args[1:])
		}
		return a.profileCommand(nil)
	case "delete":
		if len(args) > 1 {
			return a.profileCommand(args)
		}
		return "usage: /model delete <profile-name>"
	}

	hasFlags := false
	for _, arg := range args {
		if strings.HasPrefix(arg, "--") {
			hasFlags = true
			break
		}
	}
	if hasFlags {
		var forwarded []string
		hasModelFlag := false
		for i := 0; i < len(args); i++ {
			if args[i] == "--model" || strings.HasPrefix(args[i], "--model=") {
				hasModelFlag = true
			}
		}
		positionalHandled := false
		for i := 0; i < len(args); i++ {
			arg := args[i]
			if arg == "--provider" && i+1 < len(args) {
				forwarded = append([]string{args[i+1]}, forwarded...)
				i++
				positionalHandled = true
				continue
			}
			if strings.HasPrefix(arg, "--provider=") {
				forwarded = append([]string{strings.TrimPrefix(arg, "--provider=")}, forwarded...)
				positionalHandled = true
				continue
			}
			if !strings.HasPrefix(arg, "--") && !positionalHandled {
				positionalHandled = true
				if prov, mod, ok := strings.Cut(arg, "/"); ok && strings.TrimSpace(mod) != "" {
					if _, known := providerpkg.Lookup(prov); known || providerpkg.NormalizeID(prov) == "custom" {
						forwarded = append(forwarded, prov)
						if !hasModelFlag {
							forwarded = append(forwarded, "--model", mod)
						}
						continue
					}
				}
				if _, known := providerpkg.Lookup(arg); known || providerpkg.NormalizeID(arg) == "custom" {
					forwarded = append(forwarded, arg)
					continue
				}
				if owner, ok := findCatalogProviderByModel(arg); ok {
					forwarded = append(forwarded, owner.ID)
					if !hasModelFlag {
						forwarded = append(forwarded, "--model", arg)
					}
					continue
				}
				forwarded = append(forwarded, a.activeProviderID())
				if !hasModelFlag {
					forwarded = append(forwarded, "--model", arg)
				}
				continue
			}
			forwarded = append(forwarded, arg)
			if strings.HasPrefix(arg, "--") && !strings.Contains(arg, "=") && arg != "--yes" && arg != "--y" && i+1 < len(args) {
				forwarded = append(forwarded, args[i+1])
				i++
			}
		}
		return a.providerCommand(forwarded)
	}

	target := strings.TrimSpace(strings.Join(args, " "))
	// 1. If already configured and target is explicitly listed on the current
	// active provider (for example OpenRouter's "openai/gpt-4o-mini" or OpenAI's
	// "gpt-4o-mini"), keep the current provider/endpoint and switch model ID.
	if !a.NeedsSetup() {
		if activeSpec, ok := providerpkg.Lookup(a.activeProviderID()); ok {
			for _, m := range activeSpec.Models {
				if strings.EqualFold(m, target) {
					return a.switchModel(m)
				}
			}
		}
	}

	// 2. Cross-provider "<provider>/<model>" syntax.
	if prov, mod, hasSlash := strings.Cut(target, "/"); hasSlash && strings.TrimSpace(mod) != "" {
		if providerpkg.NormalizeID(prov) == "custom" {
			return a.providerCommand([]string{"custom", "--model", strings.TrimSpace(mod)})
		}
		if spec, ok := providerpkg.Lookup(prov); ok {
			mod = strings.TrimSpace(mod)
			if savedName, _ := a.providerCredentialStatus(spec.ID); savedName != "" {
				p := a.settings.Profiles[savedName]
				if strings.TrimSpace(p.APIKey) != "" || spec.KeyOptional {
					p.Model = mod
					_ = a.settings.SetProfile(savedName, p, true)
					if err := settings.Save(a.settings); err != nil {
						return "save failed: " + err.Error()
					}
					a.config.Profile = savedName
					a.config.Model, a.config.Provider, a.config.BaseURL, a.config.APIKey = "", "", "", ""
					if err := a.reloadRuntime(); err != nil {
						return "reload failed: " + err.Error()
					}
					if err := a.rebuildEngine(); err != nil {
						return "rebuild failed: " + err.Error()
					}
					return fmt.Sprintf("model set to %s (provider %s, style now %s: %s)", a.effective.Model, spec.ID, a.style, a.styleWhy)
				}
			}
			return a.providerCommand([]string{spec.ID, "--model", mod})
		}
	}

	// 3. Saved profile name shortcut (/model local).
	if a.settings != nil {
		if p, exists := a.settings.Profiles[target]; exists {
			pSpec, hasSpec := providerpkg.Lookup(p.ProviderID)
			if strings.TrimSpace(p.APIKey) != "" || (hasSpec && pSpec.KeyOptional) || strings.Contains(p.BaseURL, "127.0.0.1") || strings.Contains(p.BaseURL, "localhost") {
				return a.profileCommand([]string{target})
			}
		}
	}

	// 4. Bare provider ID (/model deepseek, /model ollama, /model custom).
	if providerpkg.NormalizeID(target) == "custom" {
		return a.providerCommand([]string{"custom"})
	}
	if spec, isProv := providerpkg.Lookup(target); isProv {
		if savedName, _ := a.providerCredentialStatus(spec.ID); savedName != "" {
			p := a.settings.Profiles[savedName]
			if strings.TrimSpace(p.APIKey) != "" || spec.KeyOptional {
				return a.profileCommand([]string{savedName})
			}
		}
		return a.providerCommand([]string{spec.ID})
	}

	// 5. On an unconfigured install, typing a known catalog model ID directly
	// (e.g. "/model deepseek-flash") routes straight into that provider's setup.
	if a.NeedsSetup() {
		if owner, ok := findCatalogProviderByModel(target); ok {
			return a.providerCommand([]string{owner.ID, "--model", target})
		}
	}

	return a.switchModel(target)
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
			ProviderID:  a.effective.ProviderID,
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
	ctxNotice := fmt.Sprintf(", context %s tokens [%s]", contextbudget.FormatTokens(a.effective.ContextWindow), a.effective.ContextWindowSource)
	if a.settings != nil && a.settings.ContextWindow > 0 {
		ctxNotice += " — manual override active; run /context auto to use model default"
	}
	return fmt.Sprintf("model set to %s (style now %s: %s%s)", a.effective.Model, a.style, a.styleWhy, ctxNotice)
}

func (a *App) profileCommand(args []string) string {
	if len(args) == 0 {
		var b strings.Builder
		if len(a.settings.Profiles) == 0 {
			return "No profiles configured. Type /provider to configure one (or rerun with --provider/--api-key flags)."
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

func (a *App) modelListText() string {
	var b strings.Builder
	if a.NeedsSetup() {
		b.WriteString("status: not configured yet\n")
	} else {
		fmt.Fprintf(&b, "model: %s\n", a.effective.Model)
		fmt.Fprintf(&b, "provider: %s · %s\n", a.activeProviderID(), providerpkg.Classify(a.activeProviderID(), a.effective.BaseURL, a.effective.Model))
		if choices := a.modelChoices(); len(choices) > 0 {
			fmt.Fprintf(&b, "available on %s: %s\n", a.activeProviderID(), strings.Join(choices, ", "))
		}
	}
	if a.settings != nil && len(a.settings.Profiles) > 0 {
		fmt.Fprintf(&b, "saved profiles: %s\n", strings.Join(a.settings.ProfileNames(), ", "))
	}
	b.WriteString("usage: /model <provider>/<model> | /model <provider> | /model <model-id> | /model list\n")
	b.WriteString("examples: /model deepseek/deepseek-flash · /model deepseek-v4-pro · /model ollama · /model custom")
	return b.String()
}

func (a *App) providerCatalogText() string {
	groups := []struct {
		cat   providerpkg.Category
		title string
	}{
		{providerpkg.CategoryLocal, "Local / self-hosted (aggressive prompt)"},
		{providerpkg.CategoryChina, "China / regional (relaxed prompt)"},
		{providerpkg.CategoryGlobal, "Global hosted (guarded prompt)"},
	}
	var b strings.Builder
	b.WriteString("Provider catalog (use /provider <id>, or type /provider in the TUI to open the provider setup page):\n")
	for _, g := range groups {
		fmt.Fprintf(&b, "%s\n", g.title)
		for _, spec := range providerpkg.ByCategory(g.cat) {
			env := ""
			if spec.KeyEnv != "" {
				env = " env=" + spec.KeyEnv
			}
			fmt.Fprintf(&b, "  %-10s %-22s %s%s\n", spec.ID, spec.Name, spec.Description, env)
		}
	}
	b.WriteString("  custom     Custom OpenAI/Anthropic-compatible endpoint\n")
	b.WriteString("Example: /provider deepseek")
	if spec, ok := providerpkg.Lookup("deepseek"); ok && spec.KeyEnv != "" {
		fmt.Fprintf(&b, "   (uses %s or prompts for API key)", spec.KeyEnv)
	}
	return b.String()
}

func (a *App) providerCommand(args []string) string {
	if len(args) == 0 || args[0] == "list" || args[0] == "providers" {
		return a.providerCatalogText()
	}
	if args[0] == "use" && len(args) > 1 {
		return a.profileCommand(args[1:])
	}
	var (
		rawID       string
		apiKey      string
		baseURL     string
		model       string
		profile     string
		promptStyle string
		fallbacks   string
		protocol    string
	)
	for rest := args; len(rest) > 0; {
		arg := rest[0]
		rest = rest[1:]
		if !strings.HasPrefix(arg, "--") {
			if rawID == "" {
				rawID = arg
				continue
			}
			return "unexpected argument: " + arg + "\nusage: /model <provider>[/<model>] [--api-key KEY] [--base-url URL] [--model ID] [--profile NAME] [--prompt-style auto|aggressive|relaxed|guarded] [--fallbacks a,b] [--protocol openai|anthropic]"
		}
		name := strings.TrimPrefix(arg, "--")
		value := ""
		hasValue := false
		if k, v, ok := strings.Cut(name, "="); ok {
			name, value, hasValue = k, v, true
		}
		if name == "yes" || name == "y" {
			continue
		}
		if !hasValue {
			if len(rest) == 0 {
				return "missing value for --" + name
			}
			value = rest[0]
			rest = rest[1:]
		}
		switch name {
		case "api-key", "key":
			apiKey = value
		case "base-url", "url":
			baseURL = value
		case "model":
			model = value
		case "profile", "name":
			profile = value
		case "prompt-style", "style":
			promptStyle = value
		case "fallbacks":
			fallbacks = value
		case "protocol":
			protocol = value
		default:
			return "unknown flag: --" + name
		}
	}
	if strings.TrimSpace(rawID) == "" {
		return a.providerCatalogText()
	}
	normalized := providerpkg.NormalizeID(rawID)
	custom := normalized == "custom"
	spec, ok := providerpkg.Lookup(rawID)
	if !ok && !custom {
		return fmt.Sprintf("unknown provider %q; type /provider to list supported providers", rawID)
	}
	if custom {
		spec = providerpkg.Spec{ID: "custom", Name: "Custom endpoint", APIProvider: "openai", KeyOptional: true}
		if strings.TrimSpace(baseURL) == "" && a.interactivePromptAvailable() {
			baseURL, _ = a.promptInput("Base URL (e.g. https://gateway.example.com/v1 or 127.0.0.1:8000): ")
		}
		if strings.TrimSpace(baseURL) == "" {
			return "base URL is required for custom gateway; use /model custom --base-url <url> --model <id>"
		}
		if protocol == "" {
			if strings.Contains(strings.ToLower(baseURL), "anthropic") {
				protocol = "anthropic"
			} else if a.interactivePromptAvailable() && strings.TrimSpace(model) == "" && strings.TrimSpace(apiKey) == "" {
				enteredProto, _ := a.promptInput("API protocol [openai/anthropic] (Enter for openai): ")
				enteredProto = strings.ToLower(strings.TrimSpace(enteredProto))
				if enteredProto == "" {
					protocol = "openai"
				} else {
					protocol = enteredProto
				}
			} else {
				protocol = "openai"
			}
		}
		spec.APIProvider = strings.ToLower(strings.TrimSpace(protocol))
		if spec.APIProvider != "openai" && spec.APIProvider != "anthropic" {
			return "protocol must be openai or anthropic (use --protocol openai|anthropic)"
		}
		baseURL = providerpkg.NormalizeCustomBaseURL(baseURL, spec.APIProvider)
		if strings.TrimSpace(apiKey) == "" && a.interactivePromptAvailable() && strings.TrimSpace(model) == "" {
			apiKey = a.promptSecret("API key (optional for local gateway, Enter to skip): ")
		}
		if strings.TrimSpace(model) == "" && a.interactivePromptAvailable() {
			var dialer providerpkg.DialContextFunc
			if a.egressGateway != nil {
				st := a.egressGateway.UpstreamStatus()
				if (st.Enabled || st.Locked) && st.IncludeLLM {
					dialer = a.egressGateway.DialUpstreamOnly
				}
			}
			discovered, derr := providerpkg.DiscoverRemoteModelsWithDialer(context.Background(), baseURL, apiKey, spec.APIProvider, dialer)
			if derr == nil && len(discovered) > 0 {
				if a.pickOptionHook != nil {
					if picked, ok := a.pickOptionHook(
						"Select Model from Custom Gateway",
						fmt.Sprintf("Discovered %d model(s) at %s", len(discovered), baseURL),
						discovered,
						true,
					); ok && strings.TrimSpace(picked) != "" {
						model = strings.TrimSpace(picked)
					}
				} else {
					preview := discovered
					if len(preview) > 8 {
						preview = preview[:8]
					}
					_, _ = fmt.Fprintf(os.Stdout, "Discovered models (%d): %s\n", len(discovered), strings.Join(preview, ", "))
					entered, _ := a.promptInput(fmt.Sprintf("Model id (Enter for %s): ", discovered[0]))
					if strings.TrimSpace(entered) == "" {
						model = discovered[0]
					} else {
						model = strings.TrimSpace(entered)
					}
				}
			}
			if strings.TrimSpace(model) == "" {
				model, _ = a.promptInput("Model id (e.g. deepseek-v3, qwen2.5-coder, claude-sonnet-4): ")
			}
		}
		if strings.TrimSpace(model) == "" {
			return "model is required for custom gateway; use /model custom --base-url <url> --model <id>"
		}
		if strings.TrimSpace(profile) == "" {
			suggested := providerpkg.SuggestCustomProfileName(baseURL, func(n string) bool {
				if a.settings == nil {
					return false
				}
				_, exists := a.settings.Profiles[n]
				return exists
			})
			if a.interactivePromptAvailable() {
				enteredName, _ := a.promptInput(fmt.Sprintf("Save gateway name (Enter for %s): ", suggested))
				if strings.TrimSpace(enteredName) != "" {
					profile = strings.TrimSpace(enteredName)
				} else {
					profile = suggested
				}
			} else {
				profile = suggested
			}
		}
	}
	baseURL = strings.TrimSpace(baseURL)
	model = strings.TrimSpace(model)
	apiKey = strings.TrimSpace(apiKey)
	if baseURL == "" {
		baseURL = spec.BaseURL
	}
	if model == "" {
		model = spec.DefaultModel
	}
	if model == "" {
		return "model is required; pass --model <id>"
	}
	if apiKey == "" && spec.KeyEnv != "" {
		if fromEnv := strings.TrimSpace(os.Getenv(spec.KeyEnv)); fromEnv != "" {
			apiKey = fromEnv
		}
	}
	if apiKey == "" && !spec.KeyOptional && !custom {
		if a.interactivePromptAvailable() {
			apiKey = a.promptSecret(fmt.Sprintf("API key for %s (%s): ", spec.Name, spec.KeyEnv))
		}
		if apiKey == "" {
			hint := "use --api-key <key>"
			if spec.KeyEnv != "" {
				hint = "set " + spec.KeyEnv + " or " + hint
			}
			return fmt.Sprintf("API key required for %s; %s", spec.ID, hint)
		}
	}
	style := strings.ToLower(strings.TrimSpace(promptStyle))
	if style == "" {
		style = "auto"
	}
	if prompt.NormalizeStyle(style) == prompt.StyleAuto && style != "auto" {
		return "unknown prompt style; use auto, aggressive, relaxed or guarded"
	}
	name := strings.TrimSpace(profile)
	if name == "" {
		name = spec.ID
		if name == "" {
			name = "custom"
		}
	}
	var fallbackProfiles []string
	for _, part := range splitCSV(fallbacks) {
		if part == name {
			continue
		}
		if _, exists := a.settings.Profiles[part]; !exists {
			return fmt.Sprintf("fallback profile %q does not exist; configure it first with /provider <id> --profile %s", part, part)
		}
		fallbackProfiles = append(fallbackProfiles, part)
	}
	p := settings.Profile{
		Provider:    spec.APIProvider,
		ProviderID:  spec.ID,
		BaseURL:     baseURL,
		APIKey:      apiKey,
		Model:       model,
		PromptStyle: style,
		Fallbacks:   fallbackProfiles,
	}
	if err := a.settings.SetProfile(name, p, true); err != nil {
		return err.Error()
	}
	if err := settings.Save(a.settings); err != nil {
		return "save failed: " + err.Error()
	}
	a.config.Profile = name
	a.config.Provider, a.config.BaseURL, a.config.APIKey, a.config.Model = "", "", "", ""
	a.config.PromptStyle, a.config.Fallbacks = "", ""
	if err := a.reloadRuntime(); err != nil {
		return "reload failed: " + err.Error()
	}
	if err := a.rebuildEngine(); err != nil {
		return "rebuild failed: " + err.Error()
	}
	category := providerpkg.Classify(spec.ID, baseURL, model)
	var b strings.Builder
	fmt.Fprintf(&b, "Provider configured.\n")
	fmt.Fprintf(&b, "  profile  : %s\n", name)
	fmt.Fprintf(&b, "  provider : %s (%s, category %s)\n", spec.ID, spec.APIProvider, category)
	fmt.Fprintf(&b, "  model    : %s\n", model)
	fmt.Fprintf(&b, "  context  : %s tokens (%s)\n", contextbudget.FormatTokens(a.effective.ContextWindow), a.effective.ContextWindowSource)
	fmt.Fprintf(&b, "  endpoint : %s\n", baseURL)
	fmt.Fprintf(&b, "  prompt   : %s (%s)\n", a.style, a.styleWhy)
	fmt.Fprintf(&b, "  API key  : %s\n", settings.MaskKey(apiKey))
	if len(fallbackProfiles) > 0 {
		fmt.Fprintf(&b, "  fallbacks: %s\n", strings.Join(fallbackProfiles, ", "))
	}
	return b.String()
}

func (a *App) interactivePromptAvailable() bool {
	return a.promptHook != nil || term.IsTerminal(int(os.Stdin.Fd()))
}

func (a *App) promptInput(label string) (string, error) {
	if a.promptHook != nil {
		return a.promptHook(label, false)
	}
	fmt.Fprint(os.Stdout, label)
	line, err := a.reader.ReadString('\n')
	if err != nil && strings.TrimSpace(line) == "" {
		if err == io.EOF {
			return "", nil
		}
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func (a *App) promptSecret(label string) string {
	if a.promptHook != nil {
		value, err := a.promptHook(label, true)
		if err != nil {
			return ""
		}
		return value
	}
	if a.interactivePromptAvailable() {
		fmt.Fprint(os.Stdout, label)
		data, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stdout)
		if err == nil {
			return strings.TrimSpace(string(data))
		}
	}
	value, _ := a.promptInput(label)
	return value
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
	a.refreshResidentTools()
	if err := a.rebuildEngine(); err != nil {
		return err.Error()
	}
	text := fmt.Sprintf("workflow set to %s", name)
	if strings.TrimSpace(promptText) != "" {
		a.pendingPrompt = strings.TrimSpace(promptText)
	}
	return text
}

func (a *App) permissionCommand(args []string) string {
	if len(args) == 0 {
		return "permission mode: " + string(a.permissionManager.GetMode()) + "\nAvailable: default, acceptEdits, bypassPermissions, plan"
	}
	raw := strings.ToLower(strings.TrimSpace(args[0]))
	switch raw {
	case "default", "acceptedits", "accept-edits", "bypasspermissions", "bypass-permissions", "yolo", "dontask", "dont-ask", "plan":
	default:
		return "unknown permission mode"
	}
	targetMode := parsePermissionMode(raw)
	if targetMode == types.PermissionModeBypassPermissions && !a.isBypassActive() {
		if !a.confirmSlashBypassPermissions() {
			return "cancelled: permission mode remains " + string(a.permissionManager.GetMode())
		}
		a.markBypassRatified()
	}
	canonical := string(targetMode)
	a.settings.PermissionMode = canonical
	if err := settings.Save(a.settings); err != nil {
		return err.Error()
	}
	a.config.PermissionMode = canonical
	a.applyPermissionMode()
	return "permission mode set to " + string(a.permissionManager.GetMode())
}

// confirmSlashBypassPermissions performs the synchronous secondary [y/N]
// confirmation when the operator selects `/permissions bypassPermissions`
// (either typed directly or chosen from the `/permissions` picker).
func (a *App) confirmSlashBypassPermissions() bool {
	if a.isBypassActive() {
		return true
	}
	card := approvalCard(
		"/permissions",
		"Enable bypassPermissions (auto-approve tool & scope prompts)",
		"Subsequent tool calls, file edits, and engagement updates run without prompts. Active RoE boundaries and hard shell-safety blocks stay enforced.",
	)
	label := "Confirm enabling bypassPermissions? [y/N]: "
	if a.promptHook != nil {
		ans, err := a.promptHook(card+"\n"+label, false)
		if err != nil {
			return false
		}
		v := strings.ToLower(strings.TrimSpace(ans))
		return v == "y" || v == "yes"
	}
	if a.config != nil && a.config.PrintMode {
		return false
	}
	if a.reader != nil || a.interactivePromptAvailable() {
		fmt.Fprintln(os.Stdout, card)
		ans, err := a.promptInput(label)
		if err != nil {
			return false
		}
		v := strings.ToLower(strings.TrimSpace(ans))
		return v == "y" || v == "yes"
	}
	return false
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
		yes := false
		names := []string{}
		for _, arg := range args[1:] {
			switch arg {
			case "--run":
				run = true
			case "--yes", "-y":
				// One-shot approval for this install only; never escalates the
				// whole session to AutoApprove.
				yes = true
			default:
				names = append(names, arg)
			}
		}
		return a.installPacks(names, run, yes)
	case "uninstall", "remove":
		if len(args) < 2 {
			return "usage: /tools uninstall <name>"
		}
		var b strings.Builder
		for _, name := range args[1:] {
			if err := a.catalog.Uninstall(name); err != nil {
				fmt.Fprintf(&b, "- %s: %v\n", name, err)
			} else {
				a.invalidateCatalogSummaryCache()
				fmt.Fprintf(&b, "- %s: uninstalled\n", name)
			}
		}
		return strings.TrimRight(b.String(), "\n")
	default:
		return "usage: /tools list|search|show|install|uninstall"
	}
}

func (a *App) installPacks(names []string, run, yes bool) string {
	var b strings.Builder
	for _, name := range names {
		result, err := a.catalog.Install(name, catalogInstallOptions(run, a, yes))
		a.invalidateCatalogSummaryCache()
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
			key := task.IssueKey
			if key == "" {
				key = task.ID
			}
			fmt.Fprintf(&b, "%-7s %-16s%s  %-11s  [%s]  findings=%d assets=%d\n",
				key, task.ID, mark, task.BoardStatus, task.Name, task.Stats.Findings, task.Stats.Assets)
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
		return fmt.Sprintf("%s (%s) %s\nboard=%s status=%s\ngoal=%s\nscope=%s\nfindings=%d assets=%d comments=%d",
			task.IssueKey, task.ID, task.Name, task.BoardStatus, task.Status, task.Goal, strings.Join(task.Scope, ", "), task.Stats.Findings, task.Stats.Assets, task.Stats.Comments)
	case "use":
		if len(args) < 2 {
			return "usage: /engagement use <id> [--fork]"
		}
		fork := false
		taskRef := ""
		for _, arg := range args[1:] {
			switch strings.ToLower(strings.TrimSpace(arg)) {
			case "--fork":
				fork = true
			case "":
			default:
				if taskRef == "" {
					taskRef = arg
				}
			}
		}
		if taskRef == "" {
			return "usage: /engagement use <id> [--fork]"
		}
		if fork {
			target, err := a.platform.Store().GetTask(context.Background(), taskRef)
			if err != nil {
				return err.Error()
			}
			var source *platform.Conversation
			if cur, ok := a.activeConversationSnapshot(context.Background()); ok {
				c := cur
				source = &c
			}
			if _, err := a.forkConversation(context.Background(), source, target.ID, ""); err != nil {
				return err.Error()
			}
		} else if err := a.bindTask(taskRef); err != nil {
			return err.Error()
		}
		a.taskMu.RLock()
		bound := a.task
		a.taskMu.RUnlock()
		if bound == nil {
			return fmt.Sprintf("bound engagement %s", taskRef)
		}
		msg := fmt.Sprintf("bound engagement %s (%s) — %s\nsession: %s", bound.IssueKey, bound.ID, bound.Name, a.currentConversationID())
		if title := a.activeConversationTitle(); title != "" {
			msg += " (" + title + ")"
		}
		if a.currentRunID() == "" {
			msg += "\nrun: none (starts on your next prompt)"
		}
		return msg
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
		return fmt.Sprintf("created and bound task %s (%s) — engagement bound to session %s", task.ID, task.Name, a.currentConversationID())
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

// exportEvidenceBundle writes the self-verifying ZIP evidence bundle (report +
// traffic + evidence + artifacts + SHA-256 manifest) to the working directory.
func (a *App) exportEvidenceBundle() string {
	ctx := context.Background()
	name, data, err := a.platform.ExportBundle(ctx, a.task.ID)
	if err != nil {
		return err.Error()
	}
	if strings.TrimSpace(name) == "" {
		name = a.task.ID + "-evidence.zip"
	}
	path := filepath.Join(a.config.Cwd, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return err.Error()
	}
	_, _ = a.platform.RecordActivity(ctx, platform.Activity{
		TaskID: a.task.ID, Kind: platform.ActivityReport, Title: "证据包已导出", Detail: path,
	})
	a.recordLink(path, fmt.Sprintf("%s evidence bundle (zip, SHA-256 manifest)", a.task.ID))
	return fmt.Sprintf("Evidence bundle written to %s (%d bytes; includes report, traffic.json, evidence.json, artifacts and SHA-256 manifest)", path, len(data))
}

func (a *App) reportCommand(args []string) string {
	if a.platform == nil {
		return "workspace unavailable"
	}
	if a.task == nil {
		return "no task bound; use /task use <id>"
	}
	format := "markdown"
	template := platform.ReportTemplateStandard
	positionals := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := strings.TrimSpace(args[i])
		lower := strings.ToLower(arg)
		switch {
		case lower == "--template" || lower == "-t":
			if i+1 >= len(args) {
				return "usage: /report [markdown|html|bundle] [standard|executive|technical] [--template <name>]"
			}
			i++
			template = strings.ToLower(strings.TrimSpace(args[i]))
		case strings.HasPrefix(lower, "--template="):
			template = strings.TrimSpace(lower[len("--template="):])
		case strings.HasPrefix(lower, "-t="):
			template = strings.TrimSpace(lower[len("-t="):])
		default:
			positionals = append(positionals, lower)
		}
	}
	if len(positionals) > 0 {
		format = positionals[0]
	}
	if len(positionals) > 1 {
		template = positionals[1]
	}
	if len(positionals) > 2 {
		return "usage: /report [markdown|html|bundle] [standard|executive|technical] [--template <name>]"
	}
	if format == "" || format == "md" {
		format = "markdown"
	}
	normalizedTemplate, terr := platform.NormalizeReportTemplate(template)
	if terr != nil {
		return terr.Error()
	}
	template = normalizedTemplate
	if format == "zip" || format == "bundle" || format == "evidence" {
		return a.exportEvidenceBundle()
	}
	if format == "sarif" {
		data, serr := a.platform.ExportSARIF(context.Background(), a.task.ID)
		if serr != nil {
			return serr.Error()
		}
		path := filepath.Join(a.config.Cwd, fmt.Sprintf("%s-report.sarif.json", a.task.ID))
		if err := os.WriteFile(path, data, 0o600); err != nil {
			return err.Error()
		}
		_, _ = a.platform.RecordActivity(context.Background(), platform.Activity{
			TaskID: a.task.ID, Kind: platform.ActivityReport, Title: "SARIF 2.1.0 报告已导出", Detail: path,
		})
		a.recordLink(path, fmt.Sprintf("%s report (sarif 2.1.0)", a.task.ID))
		verified, candidates := 0, 0
		if counts, cerr := a.platform.Store().FindingCounts(context.Background(), a.task.ID); cerr == nil {
			verified, candidates = counts.Verified, counts.Candidates
		}
		return fmt.Sprintf("SARIF 2.1.0 report written to %s (%d verified findings, %d unverified candidates summarized in properties)", path, verified, candidates)
	}
	report, err := a.platform.GenerateReportWithOptions(context.Background(), a.task.ID, format, platform.ReportOptions{Template: template})
	if err != nil {
		return err.Error()
	}
	ext := "md"
	if format == "html" {
		ext = "html"
	}
	suffix := ""
	if template != platform.ReportTemplateStandard {
		suffix = "-" + template
	}
	path := filepath.Join(a.config.Cwd, fmt.Sprintf("%s-report%s.%s", a.task.ID, suffix, ext))
	if err := os.WriteFile(path, []byte(report.Content), 0o600); err != nil {
		return err.Error()
	}
	_, _ = a.platform.RecordActivity(context.Background(), platform.Activity{
		TaskID: a.task.ID, Kind: platform.ActivityReport, Title: "报告已生成", Detail: path,
	})
	a.recordLink(path, fmt.Sprintf("%s report (%s, template=%s)", a.task.ID, format, template))
	candidates := 0
	if counts, cerr := a.platform.Store().FindingCounts(context.Background(), a.task.ID); cerr == nil {
		candidates = counts.Candidates
	}
	return fmt.Sprintf("report written to %s (%d verified findings, %d unverified candidates in appendix; template=%s)", path, report.FindingCount, candidates, template)
}

func (a *App) toggleMouseMode() string {
	next := !a.mouseSelectMode
	a.mouseSelectMode = next
	if next {
		return "🖱 Drag-to-copy selection ON — drag with left mouse button & release to auto-copy. Mouse capture intercepts trackpad/wheel scrolling; press Alt+M again to restore native scroll."
	}
	return "🖱 Drag-to-copy selection OFF — native terminal trackpad scrolling and scrollback restored (tip: press Ctrl+Y anytime to copy the latest code block)"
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
