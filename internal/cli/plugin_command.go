package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin"
	"github.com/expiol/pwnterm/internal/sandbox"
	"github.com/expiol/pwnterm/internal/tools"
	"github.com/expiol/pwnterm/internal/types"
)

// ---------------------------------------------------------------------------
// App wiring helpers

// PluginStore exposes the operator plugin registry to host subsystems (MCP/C2
// launchers, remote bridges). It is safe for concurrent use.
func (a *App) PluginStore() *plugin.Store {
	if a == nil {
		return nil
	}
	return a.pluginStore
}

// AuthorizedPluginSkills returns the `plugin:<id>` playbooks authorized for the
// active task. Used as the tools.PluginSkillProvider so the Skill tool lists
// and loads only task-authorized plugin playbooks (never auto-injected).
func (a *App) AuthorizedPluginSkills() []tools.SkillDefinition {
	if a == nil || a.pluginStore == nil {
		return nil
	}
	task, err := a.currentTaskForPluginGate()
	if err != nil || task == nil {
		return nil
	}
	playbooks, err := a.pluginStore.PlaybookSkillsForTask(*task)
	if err != nil {
		return nil
	}
	out := make([]tools.SkillDefinition, 0, len(playbooks))
	for _, p := range playbooks {
		out = append(out, tools.SkillDefinition{
			Name:        p.ID,
			Description: p.Description,
			Triggers:    p.Triggers,
			Priority:    p.Priority,
			Path:        p.Path,
			Source:      "plugin:" + p.PluginID,
			Content:     p.Content,
		})
	}
	return out
}

// currentTaskForPluginGate loads the active task FRESH from the workspace store
// so operator grants applied in this session (or another process/CLI) take
// effect immediately. Returns nil when no task is bound.
func (a *App) currentTaskForPluginGate() (*platform.Task, error) {
	if a == nil {
		return nil, nil
	}
	tid := a.activeTaskID()
	if tid == "" {
		return nil, nil
	}
	if a.platform != nil {
		t, err := a.platform.Store().GetTask(context.Background(), tid)
		if err != nil {
			return nil, fmt.Errorf("load active task %s for plugin authorization: %w", tid, err)
		}
		return &t, nil
	}
	a.taskMu.RLock()
	defer a.taskMu.RUnlock()
	if a.task == nil {
		return nil, nil
	}
	cp := *a.task
	return &cp, nil
}

// ---------------------------------------------------------------------------
// Model-side permission gate for plugin state and plugin-namespaced tools

// operatorOnlyPluginCommand reports whether a shell command invokes the
// operator-only plugin CLI (`pwnterm plugin ...`), the hidden adapter
// subcommand, or the operator-only adapter-skill install/uninstall path
// (`pwnterm tools install|uninstall|ai`) that writes SKILL.md into the
// operator home. Model-initiated shell commands must never install/enable/grant
// plugins or adapter skills. The model's only plugin install path is the
// dedicated plugin_install tool, which merely PROPOSES a bundled first-party
// install and requires live interactive operator approval every time (the
// shell guard stays fail-closed: no `pwnterm plugin ...` shell shortcut).
//
// This is a defense-in-depth text guard: `pwntermHomeReadBlock` already blocks
// any command referencing the PwnTerm home / PWNTERM_HOME. Shell obfuscation is
// out of scope for this text check, but the primary boundary is the
// live-interactive-operator approval precheck on plugin_install plus the
// operator-only CLI confirmation flow.
func operatorOnlyPluginCommand(command string) bool {
	if strings.TrimSpace(command) == "" {
		return false
	}
	segments := strings.FieldsFunc(command, func(r rune) bool {
		switch r {
		case ';', '&', '|', '\n', '(', ')':
			return true
		}
		return false
	})
	for _, segment := range segments {
		fields := strings.Fields(segment)
		i := 0
		for i < len(fields) {
			f := strings.Trim(fields[i], `"'`)
			low := strings.ToLower(f)
			if strings.Contains(f, "=") && !strings.HasPrefix(f, "-") {
				i++ // leading VAR=value assignment
				continue
			}
			switch low {
			case "sudo", "doas", "env", "command", "exec", "nohup", "time", "nice":
				i++ // command wrapper
				continue
			}
			if strings.HasPrefix(low, "-") {
				i++ // wrapper flag
				continue
			}
			break
		}
		if i >= len(fields) {
			continue
		}
		base := strings.Trim(fields[i], `"'`)
		if idx := strings.LastIndexAny(base, "/\\"); idx >= 0 {
			base = base[idx+1:]
		}
		base = strings.ToLower(base)
		if base != "pwnterm" && base != "pwnterm.exe" {
			continue
		}
		var words []string
		for _, f := range fields[i+1:] {
			if strings.HasPrefix(f, "-") || strings.HasPrefix(f, ">") || strings.HasPrefix(f, "<") {
				continue
			}
			words = append(words, strings.Trim(strings.ToLower(f), `"'`))
			if len(words) == 2 {
				break
			}
		}
		if len(words) == 0 {
			continue
		}
		sub := words[0]
		if sub == "plugin" || sub == "__plugin-adapter" {
			return true
		}
		if sub == "tools" && len(words) > 1 {
			switch words[1] {
			case "install", "uninstall", "ai":
				return true
			}
		}
	}
	return false
}

// pluginPermissionPrecheck runs from canUseTool BEFORE any allow / --yes /
// bypassPermissions fast path. It enforces:
//   - plugin_install requires a live interactive operator [y/N] approval for
//     a validated BUNDLED first-party request (see pluginInstallPrecheck);
//     --yes/AutoApprove/bypassPermissions cannot bypass it, non-interactive /
//     print / daemon / subagent / plan runs are denied, and the agent tool
//     never accepts secret values;
//   - configure_engagement allowed_plugins changes require a live interactive
//     operator [y/N] confirmation; --yes/AutoApprove/bypassPermissions cannot
//     widen the task plugin allowlist;
//   - model Bash/session commands invoking `pwnterm plugin ...` are denied
//     outright (operator-only CLI; the only agent path is the interactive
//     operator-approved plugin_install tool);
//   - `mcp__<plugin-id>__<tool>` calls require the plugin to be installed,
//     enabled and authorized for the active task;
//   - `c2_*` calls require at least one enabled c2-adapter plugin authorized
//     for the active task.
func (a *App) pluginPermissionPrecheck(ctx context.Context, toolName string, input json.RawMessage) (*types.PermissionDecision, error) {
	if a == nil {
		return nil, nil
	}
	deny := func(msg string) *types.PermissionDecision {
		return &types.PermissionDecision{Behavior: types.PermissionBehaviorDeny, Message: msg}
	}

	// v3.5.1 agent plugin_install: EVERY call requires a live interactive
	// operator approval for the exact bundled request; --yes/AutoApprove/
	// bypassPermissions never bypass and non-interactive/subagent/plan mode is
	// denied. Runs before any allow/--yes/bypass fast path (see
	// internal/cli/plugin_agent.go).
	if toolName == "plugin_install" {
		return a.pluginInstallPrecheck(ctx, input)
	}
	if toolName == tools.ToolInstallName {
		return a.toolInstallPrecheck(ctx, input)
	}

	if toolName == "configure_engagement" && len(input) > 0 {
		var req tools.EngagementConfigRequest
		if json.Unmarshal(input, &req) == nil && req.AllowedPlugins != nil {
			action := strings.ToLower(strings.TrimSpace(req.Action))
			if action == "" {
				action = "start_or_update"
			}
			if !pluginTaskPolicyActionAllowed(action) {
				return deny(fmt.Sprintf("allowed_plugins is only supported with action start_or_update, new or replace_scope (got %q)", req.Action)), nil
			}
			if a.pluginStore == nil {
				return deny("plugin registry unavailable: cannot change allowed_plugins"), nil
			}
			if err := a.validatePluginTaskPolicyRequest(req); err != nil {
				return deny(err.Error()), nil
			}
			detail := pluginTaskPolicyDetail(req)
			if !a.confirmInteractiveOnly(ctx, toolName, detail, "Change the task plugin allowlist: only operator-authorized plugins can be loaded/launched for this task; --yes/AutoApprove/bypassPermissions cannot grant plugins") {
				a.appendExecutionPolicyDecisionAudit(ctx, platform.DecisionDeny, "plugin.task_allowlist", "operator declined: "+detail, toolName, "")
				return deny("operator declined changing the task plugin allowlist: " + detail + " (the model cannot grant itself plugins; --yes cannot bypass)"), nil
			}
			a.appendExecutionPolicyDecisionAudit(ctx, platform.DecisionAllow, "plugin.task_allowlist", detail, toolName, "")
			return nil, nil
		}
	}

	if command, ok := shellDerivedCommand(toolName, input); ok && operatorOnlyPluginCommand(command) {
		reason := "plugin install/enable/disable/remove/task-authorization is operator-only; model-initiated `pwnterm plugin ...` shell commands are denied"
		a.appendExecutionPolicyDecisionAudit(ctx, platform.DecisionDeny, "plugin.operator_only_cli", reason, toolName, "")
		return deny(reason + " — ask the operator to run the command themselves"), nil
	}

	if strings.HasPrefix(toolName, "mcp__") && a.pluginStore != nil {
		// Match only against installed plugin ids (mcp__<plugin-id>__<tool>) so
		// ordinary MCP servers with underscores/different names are untouched.
		// Plugin ids are kebab-case and never contain underscores.
		pluginID := ""
		if entries, lerr := a.pluginStore.List(); lerr == nil {
			for _, e := range entries {
				if strings.HasPrefix(toolName, "mcp__"+e.ID+"__") {
					pluginID = e.ID
					break
				}
			}
		}
		if pluginID != "" {
			// Resolve the authorizing task from the execution context first
			// (sub-agent runs carry ProxyRunScope.TaskID), else the active task.
			task, terr := a.currentTaskForPluginGateContext(ctx)
			if terr != nil {
				return deny(terr.Error()), nil
			}
			if task == nil {
				return deny(fmt.Sprintf("plugin tool %s requires a bound task that authorizes plugin %s", toolName, pluginID)), nil
			}
			if err := a.pluginStore.PluginAuthorizedForTask(pluginID, *task); err != nil {
				a.appendPolicyDecisionAuditForTask(ctx, task.ID, platform.DecisionDeny, "plugin.tool_not_authorized", err.Error(), toolName, "")
				return deny(err.Error()), nil
			}
			// Read-only MCP tool gate: reject tools not declared read-only
			// by the manifest, enforce manifest scopeArgs against the task's
			// ScopePolicy, and apply the task's target approval gate for
			// target-bearing tools BEFORE any allow/bypass fast path. The call
			// path re-checks the same rules before one non-retried invocation.
			if perr := a.precheckPluginMCPCall(ctx, *task, toolName, input); perr != nil {
				a.appendPolicyDecisionAuditForTask(ctx, task.ID, platform.DecisionDeny, "plugin.mcp_tool_precheck", perr.Error(), toolName, "")
				return deny(perr.Error()), nil
			}
		}
	}

	// C2 broker gate (internal/cli/c2_broker.go): validate the SPECIFIC
	// target plugin and its declared c2.operations entry, then for
	// c2_task_execute / c2_task_stop require live interactive-only per-call
	// operator approval (--yes/AutoApprove/bypassPermissions cannot bypass;
	// non-interactive runs are denied) and issue a one-shot approval ticket.
	if strings.HasPrefix(toolName, "c2_") {
		return a.c2ToolPrecheck(ctx, toolName, input)
	}
	return nil, nil
}

func pluginTaskPolicyActionAllowed(action string) bool {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "", "start_or_update", "new", "replace_scope":
		return true
	default:
		return false
	}
}

func pluginTaskPolicyDetail(req tools.EngagementConfigRequest) string {
	if req.AllowedPlugins == nil {
		return "allowed_plugins=[]"
	}
	ids := plugin.NormalizeIDList(*req.AllowedPlugins)
	return "allowed_plugins=[" + strings.Join(ids, ",") + "]"
}

// validatePluginTaskPolicyRequest rejects unknown plugin ids in allowed_plugins.
// Every id must be installed in the operator plugin registry; installing stays
// operator-only (the agent can only propose a bundled plugin_install that the
// live operator must approve).
func (a *App) validatePluginTaskPolicyRequest(req tools.EngagementConfigRequest) error {
	if req.AllowedPlugins == nil {
		return nil
	}
	for _, raw := range *req.AllowedPlugins {
		id := plugin.NormalizePluginID(raw)
		if id == "" {
			continue
		}
		if err := plugin.ValidateID(id); err != nil {
			return fmt.Errorf("invalid allowed_plugins entry %q: %w", raw, err)
		}
		if _, err := a.pluginStore.Get(id); err != nil {
			return fmt.Errorf("unknown plugin %q in allowed_plugins: the operator must install it first (`pwnterm plugin install ...` or an approved plugin_install); the model cannot install plugins on its own", id)
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// /plugin slash command

func pluginUsage() string {
	return `Plugin quickstart (3 steps, operator-only):
  1. /plugin catalog                    see bundled first-party plugins and the real integration for each
     (or just ask the agent for the capability — it can plugin_search the catalog read-only)
  2. /plugin add mcp-cve-kb             bundled read-only MCP (or: /plugin setup c2-caldera --url https://caldera.example:8443)
     /plugin setup c2-caldera --url <url>   real Caldera C2; /plugin setup c2-sliver --config <cfg> --bridge-url <url>
  3. ask the agent to use the tool/skill the plugin printed (e.g. c2_list_sessions, mcp__mcp-cve-kb__lookup-cve)

Core PwnTerm tools work without plugins. Plugins are optional operator-configured integrations.

usage:
  /plugin [list]                              installed plugins + authorization for the active task
  /plugin catalog                            bundled first-party plugins: requirements, state, add/setup command
  /plugin add <bundled-id> [--task <ref>] [--dry-run] [--key <name|path>]
                                              install bundled plugin + enable + allow the task (default: active task)
  /plugin setup c2-caldera --url <url> [--task <ref>] [--dry-run] [--key <name|path>] [--no-store] [--api-key-env <VAR>]
  /plugin setup c2-sliver --config <cfg> --bridge-url <url> [--task <ref>] [--dry-run] [--key <name|path>] [--no-store] [--bridge-token-env <VAR>]
                                              configure the real C2 adapter (rewrites permissions.network; signs with your local operator key)
  /plugin secret set <id> <VAR> | clear <id> [VAR] | list <id>
                                              operator plugin-env secret store (0600; hidden prompt; values never shown)
  /plugin use <id|.pwnterm-plugin> [--task <ref>] [--dry-run] [--pubkey <file>] [--sha256 <hex>]
                                              verify + enable + allow the task (installs a bundle if needed)
  /plugin inspect <id> [--task <ref>]         concise summary: permissions/tools/signature/task auth
  /plugin doctor <id> [--task <ref>]          diagnose why a plugin is not usable + exact next command
  /plugin show <id>                           full manifest/lock/verification detail
  /plugin verify <id>                         re-hash manifest/files/archive/signature
  /plugin install <dir|zip|url|.pwnterm-plugin> [--sha256 <hex>] [--signature <file>] [--pubkey <file>]
  /plugin enable <id> | disable <id> | remove <id>
  /plugin task [list]                         per-task plugin grants
  /plugin task allow <plugin-id> <task-ref> [<task-ref>...]
  /plugin task deny  <plugin-id> <task-ref> [<task-ref>...]
  /plugin task restrict <plugin-id> <task-ref,...|none|clear>
  /plugin render <id> --task <task-ref> [--out <file>]
Arguments/flags are validated: unknown flags and extra args are rejected (never silently ignored).
--task <ref> overrides the active task; --dry-run prints the plan without changing anything.
Your own plugin: /plugin use <bundle|dir|zip> --task <ref>; build with pwnterm plugin keygen / sign / pack.
Bundles: signer must match <home>/plugin-keys/*.pub or be pinned with --pubkey (unknown executable signers are rejected; content packs print the fingerprint); optional --sha256 pins the embedded package digest.
All mutations are operator-only. The model can search the catalog (plugin_search, read-only) and PROPOSE installing a bundled first-party plugin (plugin_install), but every install prompts the live operator and needs a typed y — --yes/AutoApprove/bypassPermissions cannot bypass it, non-interactive/subagent/plan runs are denied, and the model never provides or reads secrets (the operator runs /plugin secret set <id> <VAR>). The model cannot enable, disable, remove, widen allowed_plugins or install arbitrary bundles on its own.
No task bound yet? /task use <task-ref> then /plugin use <id> (or pass --task <task-ref>).`
}

func (a *App) pluginCommand(args []string) string {
	if a.pluginStore == nil {
		return "✗ plugin registry unavailable"
	}
	if len(args) == 0 {
		return a.pluginListText("")
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	switch sub {
	case "list", "ls", "status":
		return a.pluginListText("")
	case "catalog", "examples":
		// "examples" is the hidden backwards-compatible alias.
		pos, _, flags, perr := tuiPluginArgs(args[1:], nil, []string{"--include-test"})
		if perr != nil {
			return tuiUsageError(pluginCatalogUsage, perr)
		}
		if len(pos) != 0 {
			return tuiUsageError(pluginCatalogUsage, fmt.Errorf("unexpected argument(s): %s", strings.Join(pos, " ")))
		}
		return a.pluginCatalogText(flags["--include-test"])
	case "add", "demo":
		// "demo" is the hidden deprecated alias for "add".
		if len(args) == 1 {
			return a.pluginCatalogText(false)
		}
		return a.pluginAddSlash(args[1:])
	case "setup":
		if len(args) < 2 {
			return "usage: " + pluginSetupUsage
		}
		return a.pluginSetupSlash(args[1:])
	case "secret":
		return a.pluginSecretSlash(args[1:])
	case "use":
		if len(args) < 2 {
			return "usage: " + pluginUseUsage
		}
		return a.pluginUseSlash(args[1:])
	case "inspect":
		if len(args) < 2 {
			return "usage: " + pluginInspectUsage
		}
		return a.pluginInspectSlash(args[1:])
	case "doctor", "diagnose":
		if len(args) < 2 {
			return "usage: " + pluginDoctorUsage
		}
		return a.pluginDoctorSlash(args[1:])
	case "show":
		if len(args) < 2 {
			return "usage: /plugin show <id>"
		}
		return a.pluginShowText(args[1])
	case "verify", "check":
		if len(args) < 2 {
			return "usage: /plugin verify <id>"
		}
		return a.pluginVerifyText(args[1])
	case "install":
		return a.pluginInstallSlash(args[1:])
	case "enable":
		if len(args) < 2 {
			return "usage: /plugin enable <id>"
		}
		entry, err := a.pluginStore.SetEnabled(args[1], true)
		if err != nil {
			return "✗ " + err.Error()
		}
		_ = a.pluginStore.AppendAudit("enable", entry, nil)
		// Re-enabling is an operator lifecycle change: clear any crash circuit
		// so the read-only MCP adapter may launch again.
		a.resetPluginMCPCircuit(entry.ID)
		return fmt.Sprintf("✓ plugin %s v%s enabled (still requires task authorization: /plugin task allow %s <task>)", entry.ID, entry.Version, entry.ID)
	case "disable":
		if len(args) < 2 {
			return "usage: /plugin disable <id>"
		}
		entry, err := a.pluginStore.SetEnabled(args[1], false)
		if err != nil {
			return "✗ " + err.Error()
		}
		_ = a.pluginStore.AppendAudit("disable", entry, nil)
		// Kill any live read-only MCP adapter process immediately.
		a.closePluginMCP(entry.ID)
		// Drop any pending one-shot C2 approval ticket for the disabled plugin.
		a.dropPluginC2Approvals(entry.ID)
		return fmt.Sprintf("✓ plugin %s v%s disabled (no task can load/launch it while disabled)", entry.ID, entry.Version)
	case "remove", "uninstall", "rm":
		if len(args) < 2 {
			return "usage: /plugin remove <id>"
		}
		entry, gerr := a.pluginStore.Get(args[1])
		if gerr != nil {
			return "✗ " + gerr.Error()
		}
		if err := a.pluginStore.Remove(args[1]); err != nil {
			return "✗ " + err.Error()
		}
		_ = a.pluginStore.AppendAudit("remove", entry, nil)
		// Kill the live adapter process before its package disappears.
		a.closePluginMCP(entry.ID)
		a.dropPluginC2Approvals(entry.ID)
		return fmt.Sprintf("✓ plugin %s v%s removed (packages, archive, signature, plugin-env secrets, lockfile entry). Task allowlists that still name it are ignored.", entry.ID, entry.Version)
	case "task", "tasks":
		return a.pluginTaskSlash(args[1:])
	case "render":
		return a.pluginRenderSlash(args[1:])
	case "help", "?":
		return pluginUsage()
	default:
		return pluginUsage()
	}
}

func (a *App) pluginListText(taskRef string) string {
	entries, err := a.pluginStore.List()
	if err != nil {
		return "✗ " + err.Error()
	}
	var task *platform.Task
	if a.platform != nil {
		if strings.TrimSpace(taskRef) != "" {
			if t, terr := a.platform.Store().GetTask(context.Background(), taskRef); terr == nil {
				task = &t
			}
		} else if t, terr := a.currentTaskForPluginGate(); terr == nil {
			task = t
		}
	}
	var b strings.Builder
	if len(entries) == 0 {
		b.WriteString("No extra plugins installed. Core PwnTerm tools work without plugins. Optional: real C2 (c2-caldera/c2-sliver), read-only MCP (mcp-cve-kb), playbooks/reports. Run `/plugin catalog`.\n")
	} else {
		fmt.Fprintf(&b, "%d installed plugin(s):\n", len(entries))
		for _, e := range entries {
			state := "disabled"
			if e.Enabled {
				state = "enabled"
			}
			auth := "not-authorized"
			if task == nil {
				auth = "no-task-bound"
			} else if a.pluginStore.PluginAuthorizedForTask(e.ID, *task) == nil {
				auth = "AUTHORIZED"
			}
			sig := string(e.SignatureStatus)
			if e.SignatureOfficial {
				sig += "/official"
			}
			allowed := "any"
			if e.TaskRestricted {
				allowed = "(none)"
				if len(e.AllowedTasks) > 0 {
					allowed = strings.Join(e.AllowedTasks, ",")
				}
			}
			fmt.Fprintf(&b, "- %s v%s [%s] %s sig=%s taskAuth=%s allowedTasks=%s — %s\n", e.ID, e.Version, e.Kind, state, sig, auth, allowed, e.Name)
			// Clear next-step hint for anything not yet usable for the active task.
			hint := ""
			switch {
			case task == nil:
				hint = fmt.Sprintf("bind a task (`/task use <task-ref>`), then `/plugin use %s`", e.ID)
			case auth == "AUTHORIZED":
				if m, merr := a.pluginStore.InstalledManifest(e.ID); merr == nil {
					hint = plugin.NextPromptForManifest(m, tuiTaskRef(task))
				}
			case !e.Enabled:
				hint = fmt.Sprintf("/plugin use %s  (verify + enable + allow active task %s in one step)", e.ID, tuiTaskRef(task))
			default:
				if aerr := a.pluginStore.PluginAuthorizedForTask(e.ID, *task); aerr != nil && e.TaskRestricted && strings.Contains(aerr.Error(), "restricted") {
					hint = fmt.Sprintf("plugin-side allowedTasks=%v blocks the active task: `/plugin task restrict %s --clear` (or `/plugin task restrict %s %s`)", e.AllowedTasks, e.ID, e.ID, tuiTaskRef(task))
				} else {
					hint = fmt.Sprintf("/plugin use %s  (allow active task %s in one step)", e.ID, tuiTaskRef(task))
				}
			}
			if hint != "" {
				fmt.Fprintf(&b, "    → next: %s\n", hint)
			}
		}
	}
	if task != nil {
		fmt.Fprintf(&b, "Active task %s (%s) allowedPlugins: %v\n", task.IssueKey, task.ID, plugin.NormalizeIDList(task.AllowedPlugins))
	} else {
		b.WriteString("No task bound: plugin playbooks/tools are not authorized until a task lists them. Run `/plugin catalog` → `/plugin add <id>` or `/plugin setup c2-caldera ...`, or bind a task with `/task use <task-ref>` and run `/plugin use <id>`.\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

func (a *App) pluginShowText(id string) string {
	entry, err := a.pluginStore.Get(id)
	if err != nil {
		return "✗ " + err.Error()
	}
	report, _ := a.pluginStore.Verify(id)
	var b strings.Builder
	fmt.Fprintf(&b, "Plugin %s v%s\n", entry.ID, entry.Version)
	fmt.Fprintf(&b, "  kind: %s | name: %s\n", entry.Kind, entry.Name)
	fmt.Fprintf(&b, "  enabled: %v | signature: %s", entry.Enabled, entry.SignatureStatus)
	if entry.SignatureAlgorithm != "" {
		fmt.Fprintf(&b, " (%s, key=%s, official=%v)", entry.SignatureAlgorithm, entry.SignerKeyID, entry.SignatureOfficial)
	}
	b.WriteString("\n")
	fmt.Fprintf(&b, "  source: %s (%s)\n", entry.Source, entry.SourceType)
	fmt.Fprintf(&b, "  archiveSha256: %s\n  manifestSha256: %s\n", entry.ArchiveSHA256, entry.ManifestSHA256)
	fmt.Fprintf(&b, "  pluginAllowedTasks: %v (taskRestricted=%v; empty + restricted means no tasks allowed)\n", entry.AllowedTasks, entry.TaskRestricted)
	fmt.Fprintf(&b, "  verify: %s", verifyLabel(report))
	if len(report.Warnings) > 0 {
		fmt.Fprintf(&b, " warnings=%v", report.Warnings)
	}
	b.WriteString("\n")
	if pkgDir, perr := a.pluginStore.PackageDir(entry.ID, entry.Version); perr == nil {
		fmt.Fprintf(&b, "  package: %s\n", pkgDir)
		if manifestBytes, rerr := os.ReadFile(filepath.Join(pkgDir, plugin.ManifestFileName)); rerr == nil {
			if m, merr := plugin.ParseManifest(manifestBytes); merr == nil {
				fmt.Fprintf(&b, "  description: %s\n", m.Description)
				fmt.Fprintf(&b, "  compat: %s | risk: %s | capabilities: %v\n", m.Compat.PwnTerm, m.RiskLevel, m.Capabilities)
				if m.Entrypoint != nil {
					fmt.Fprintf(&b, "  entrypoint: type=%s path=%s url=%s\n", m.Entrypoint.Type, m.Entrypoint.Path, m.Entrypoint.URL)
				}
				if m.Permissions != nil {
					fmt.Fprintf(&b, "  permissions: spawn=%v network=%v secrets=%v pluginData=%v\n", m.Permissions.Spawn, m.Permissions.Network, m.Permissions.Secrets, m.Permissions.PluginData)
				}
				if m.Kind == plugin.KindPlaybook && m.Playbook != nil {
					fmt.Fprintf(&b, "  playbook skill: %s (exposed only as %s when authorized)\n", m.Playbook.Skill, "plugin:"+m.ID)
				}
				if m.Kind == plugin.KindReport && m.Report != nil {
					fmt.Fprintf(&b, "  report template: %s (format=%s)\n", m.Report.Template, plugin.ReportFormat(&m))
				}
				if len(m.Tools) > 0 {
					b.WriteString("  tools (read-only):\n")
					for _, t := range m.Tools {
						fmt.Fprintf(&b, "    - %s readOnly=%v risk=%s scopeArgs=%v\n", t.Name, t.ReadOnly, t.Risk, t.ScopeArgs)
					}
				}
				if m.C2 != nil {
					fmt.Fprintf(&b, "  c2: provider=%s operations=%v\n", m.C2.Provider, m.C2.Operations)
				}
				sig := plugin.SignatureInfo{Status: entry.SignatureStatus, Algorithm: entry.SignatureAlgorithm, KeyID: entry.SignerKeyID, Official: entry.SignatureOfficial}
				if policy, lerr := plugin.ResolveLaunchPolicy(&m, sig); lerr == nil {
					sandboxKind := policy.SandboxKind
					if sandboxKind == "" && policy.SandboxRequired {
						if info, serr := sandbox.Detect(); serr == nil {
							sandboxKind = string(info.Backend)
						} else {
							sandboxKind = "unavailable"
						}
					}
					fmt.Fprintf(&b, "  launch: mode=%s executable=%v sandboxRequired=%v sandboxKind=%s\n", policy.Mode, policy.ExecutesCode(), policy.SandboxRequired, sandboxKind)
				} else {
					fmt.Fprintf(&b, "  launch: %v\n", lerr)
				}
			}
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

func verifyLabel(r plugin.VerifyReport) string {
	label := "ok"
	if !r.OK {
		label = "FAILED"
	}
	if r.OK {
		return fmt.Sprintf("%s (files=%d, archiveChecked=%v, signatureOk=%v)", label, r.CheckedFiles, r.ArchiveChecked, r.SignatureOK)
	}
	return fmt.Sprintf("%s: %s", label, strings.Join(r.Problems, "; "))
}

func (a *App) pluginVerifyText(id string) string {
	report, err := a.pluginStore.Verify(id)
	if err != nil && len(report.Problems) == 0 {
		return "✗ " + err.Error()
	}
	var b strings.Builder
	if report.OK {
		fmt.Fprintf(&b, "✓ plugin %s v%s verified: manifest=%s files=%d archiveOk=%v signatureOk=%v\n", report.ID, report.Version, report.ManifestSHA256, report.CheckedFiles, report.ArchiveOK, report.SignatureOK)
	} else {
		fmt.Fprintf(&b, "✗ plugin %s v%s FAILED verification:\n", report.ID, report.Version)
		for _, p := range report.Problems {
			fmt.Fprintf(&b, "  - %s\n", p)
		}
	}
	for _, w := range report.Warnings {
		fmt.Fprintf(&b, "  warning: %s\n", w)
	}
	return strings.TrimRight(b.String(), "\n")
}

// extractPluginFlags splits `--flag value` / `--flag=value` from positionals.
func extractPluginFlags(args []string, allowed ...string) ([]string, map[string]string, error) {
	want := map[string]bool{}
	for _, name := range allowed {
		want[name] = true
	}
	flags := map[string]string{}
	var positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if strings.HasPrefix(arg, "--") {
			name := arg
			inline := ""
			hasInline := false
			if idx := strings.Index(arg, "="); idx >= 0 {
				name, inline, hasInline = arg[:idx], arg[idx+1:], true
			}
			if !want[name] {
				return nil, nil, fmt.Errorf("unknown flag %s", name)
			}
			if hasInline {
				flags[name] = inline
				continue
			}
			if i+1 >= len(args) {
				return nil, nil, fmt.Errorf("flag %s requires a value", name)
			}
			i++
			flags[name] = args[i]
			continue
		}
		positional = append(positional, arg)
	}
	return positional, flags, nil
}

func (a *App) pluginInstallSlash(args []string) string {
	pos, flags, ferr := extractPluginFlags(args, "--sha256", "--signature", "--pubkey")
	if ferr != nil {
		return "✗ " + ferr.Error()
	}
	if len(pos) != 1 {
		return "usage: /plugin install <dir|zip|url|.pwnterm-plugin> [--sha256 <hex>] [--signature <file>] [--pubkey <file>]"
	}
	if plugin.IsBundlePath(pos[0]) || strings.HasSuffix(strings.ToLower(pos[0]), plugin.BundleExtension) {
		if strings.TrimSpace(flags["--signature"]) != "" {
			return "✗ a .pwnterm-plugin bundle carries its own detached signature: do not pass --signature (use --pubkey to pin the signer and/or --sha256 to pin the package digest)"
		}
		trustOpts, terr := a.tuiBundleTrustOptions(flags["--pubkey"], flags["--sha256"])
		if terr != nil {
			return "✗ " + terr.Error()
		}
		b, trust, oerr := plugin.OpenTrustedBundle(pos[0], trustOpts)
		if oerr != nil {
			return "✗ " + oerr.Error()
		}
		b.Cleanup()
		res, berr := a.pluginStore.InstallBundle(context.Background(), pos[0], trustOpts)
		if berr != nil {
			return "✗ " + berr.Error()
		}
		_ = a.pluginStore.AppendAudit("install", res.Entry, map[string]any{"sourceType": "bundle", "signerKeyId": res.Entry.SignerKeyID, "signerTrust": trust.Reason})
		return fmt.Sprintf("✓ installed %s v%s (%s, signature=%s, signer=%s official=false) from bundle; disabled by default.\n  signer trust: %s\nNext: /plugin use %s --task <task-ref> (verify + enable + allow the task in one step)", res.Entry.ID, res.Entry.Version, res.Entry.Kind, res.Entry.SignatureStatus, res.Entry.SignerKeyID, trust.Reason, res.Entry.ID)
	}
	opts := plugin.InstallOptions{Source: pos[0], SHA256: flags["--sha256"]}
	if sigPath := strings.TrimSpace(flags["--signature"]); sigPath != "" {
		data, rerr := os.ReadFile(sigPath)
		if rerr != nil {
			return "✗ read --signature: " + rerr.Error()
		}
		opts.Signature = data
	}
	if pubPath := strings.TrimSpace(flags["--pubkey"]); pubPath != "" {
		data, rerr := os.ReadFile(pubPath)
		if rerr != nil {
			return "✗ read --pubkey: " + rerr.Error()
		}
		key, kerr := plugin.ParseTrustedKey(data)
		if kerr != nil {
			return "✗ parse --pubkey: " + kerr.Error()
		}
		opts.TrustedKeys = append(opts.TrustedKeys, key)
	}
	res, ierr := a.pluginStore.Install(context.Background(), opts)
	if ierr != nil {
		return "✗ " + ierr.Error()
	}
	_ = a.pluginStore.AppendAudit("install", res.Entry, map[string]any{"sourceType": res.SourceType})
	next := "one step: /plugin use " + res.Entry.ID + " (verify + enable + allow the active task)"
	if res.Entry.Kind == plugin.KindPlaybook {
		next += " then ask the agent to load skill `plugin:" + res.Entry.ID + "`"
	}
	if res.Entry.Kind == plugin.KindReport {
		next += " then /plugin render " + res.Entry.ID + " --task <task>"
	}
	return fmt.Sprintf("✓ installed %s v%s (%s, signature=%s) disabled by default. Next: %s", res.Entry.ID, res.Entry.Version, res.Entry.Kind, res.Entry.SignatureStatus, next)
}

func (a *App) pluginTaskSlash(args []string) string {
	if a.platform == nil {
		return "✗ workspace database unavailable; task plugin grants require a workspace"
	}
	if len(args) == 0 || strings.EqualFold(args[0], "list") || strings.EqualFold(args[0], "ls") {
		grants, err := plugin.ListPluginTaskGrants(context.Background(), a.platform.Store(), a.pluginStore)
		if err != nil {
			return "✗ " + err.Error()
		}
		if len(grants) == 0 {
			return "No task plugin grants. Use `/plugin task allow <plugin-id> <task-ref>` (operator only)."
		}
		var b strings.Builder
		for _, g := range grants {
			fmt.Fprintf(&b, "- %s (%s) allowedPlugins=%v pluginAllowedTasks=%v — %s\n", g.IssueKey, g.TaskID, g.AllowedPlugins, g.PluginAllowedTasks, g.TaskName)
		}
		return strings.TrimRight(b.String(), "\n")
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]
	switch sub {
	case "allow", "grant":
		if len(rest) < 2 {
			return "usage: /plugin task allow <plugin-id> <task-ref> [<task-ref>...]"
		}
		id := rest[0]
		entry, gerr := a.pluginStore.Get(id)
		if gerr != nil {
			return "✗ " + gerr.Error()
		}
		var b strings.Builder
		for _, ref := range rest[1:] {
			if _, err := plugin.GrantPluginForTask(context.Background(), a.platform.Store(), a.pluginStore, id, ref); err != nil {
				fmt.Fprintf(&b, "✗ %s: %v\n", ref, err)
				continue
			}
			fmt.Fprintf(&b, "✓ plugin %s v%s allowed for task %s (task-side allowedPlugins; plugin-side restriction unchanged)\n", entry.ID, entry.Version, ref)
		}
		if updated, uerr := a.pluginStore.Get(id); uerr == nil {
			_ = a.pluginStore.AppendAudit("task_allow", updated, map[string]any{"tasks": rest[1:]})
		}
		a.reconcilePluginMCP()
		return strings.TrimRight(b.String(), "\n")
	case "deny", "revoke", "disallow":
		if len(rest) < 2 {
			return "usage: /plugin task deny <plugin-id> <task-ref> [<task-ref>...]"
		}
		id := rest[0]
		entry, gerr := a.pluginStore.Get(id)
		if gerr != nil {
			return "✗ " + gerr.Error()
		}
		var b strings.Builder
		for _, ref := range rest[1:] {
			if _, err := plugin.RevokePluginForTask(context.Background(), a.platform.Store(), a.pluginStore, id, ref); err != nil {
				fmt.Fprintf(&b, "✗ %s: %v\n", ref, err)
				continue
			}
			fmt.Fprintf(&b, "✓ plugin %s v%s revoked for task %s\n", entry.ID, entry.Version, ref)
		}
		if updated, uerr := a.pluginStore.Get(id); uerr == nil {
			_ = a.pluginStore.AppendAudit("task_deny", updated, map[string]any{"tasks": rest[1:]})
		}
		// A revoked plugin's pending C2 approval tickets are stale.
		a.dropPluginC2Approvals(id)
		a.reconcilePluginMCP()
		return strings.TrimRight(b.String(), "\n")
	case "restrict", "allowed-tasks":
		if len(rest) < 1 {
			return "usage: /plugin task restrict <plugin-id> <task-ref,...|none|clear>"
		}
		id := rest[0]
		var refs []string
		clearRestriction := false
		if len(rest) > 1 && (strings.EqualFold(rest[1], "clear") || strings.EqualFold(rest[1], "--clear")) {
			clearRestriction = true
		} else if len(rest) > 1 && !strings.EqualFold(rest[1], "none") {
			for _, part := range strings.Split(strings.Join(rest[1:], ","), ",") {
				if ref := strings.TrimSpace(part); ref != "" {
					refs = append(refs, ref)
				}
			}
		}
		var entry plugin.LockEntry
		var serr error
		if clearRestriction {
			entry, serr = a.pluginStore.ClearAllowedTasks(id)
		} else {
			entry, serr = a.pluginStore.SetAllowedTasks(id, refs)
		}
		if serr != nil {
			return "✗ " + serr.Error()
		}
		_ = a.pluginStore.AppendAudit("task_restrict", entry, map[string]any{"allowedTasks": entry.AllowedTasks, "taskRestricted": entry.TaskRestricted})
		a.dropPluginC2Approvals(id)
		a.reconcilePluginMCP()
		if clearRestriction {
			return fmt.Sprintf("✓ plugin %s plugin-side restriction cleared (allowedTasks=%v; task-side allowlist still applies)", entry.ID, entry.AllowedTasks)
		}
		return fmt.Sprintf("✓ plugin %s plugin-side allowedTasks=%v taskRestricted=%v (empty + restricted = no tasks allowed)", entry.ID, entry.AllowedTasks, entry.TaskRestricted)
	default:
		return "usage: /plugin task [list] | allow <plugin-id> <task-ref>... | deny <plugin-id> <task-ref>... | restrict <plugin-id> <task-ref,...|none|clear>"
	}
}

func (a *App) pluginRenderSlash(args []string) string {
	pos, flags, ferr := extractPluginFlags(args, "--task", "--out")
	if ferr != nil {
		return "✗ " + ferr.Error()
	}
	if len(pos) != 1 || strings.TrimSpace(flags["--task"]) == "" {
		return "usage: /plugin render <id> --task <task-ref> [--out <file>]"
	}
	if a.platform == nil {
		return "✗ workspace database unavailable"
	}
	out, err := plugin.RenderInstalledReport(context.Background(), a.pluginStore, a.platform.Store(), pos[0], flags["--task"])
	if err != nil {
		return "✗ " + err.Error()
	}
	if outPath := strings.TrimSpace(flags["--out"]); outPath != "" {
		if err := os.WriteFile(outPath, []byte(out), 0o600); err != nil {
			return "✗ write report: " + err.Error()
		}
		return fmt.Sprintf("✓ report rendered from plugin %s for task %s → %s (%d bytes)", pos[0], flags["--task"], outPath, len(out))
	}
	return out
}
