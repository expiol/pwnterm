package tools

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/expiol/pwnterm/internal/plugin"
	"github.com/expiol/pwnterm/internal/types"
)

// PluginAgent is the host-injected provider behind the agent-facing plugin
// tools. The CLI App implements it: plugin_search delegates to a read-only
// catalog search, while plugin_install is only reachable after the CLI
// permission precheck obtained a live interactive operator approval ticket for
// the exact request (internal/cli/plugin_agent.go).
//
// Both tools deliberately have no secret parameters: the model can never
// provide or read API keys/tokens; the operator sets them with
// /plugin secret set <id> <VAR>.
type PluginAgent interface {
	SearchPlugins(ctx context.Context, req plugin.AgentSearchRequest) (plugin.AgentSearchResult, error)
	InstallPlugin(ctx context.Context, req plugin.AgentInstallRequest) (plugin.AgentInstallResult, error)
}

// NewPluginAgentTools builds the two agent-facing plugin tools:
//
//	plugin_search  — read-only, resident, available to the main agent and subagents
//	plugin_install — main agent only; every call requires a live interactive
//	                 operator approval (the CLI precheck denies --yes /
//	                 AutoApprove / bypassPermissions / print / non-interactive /
//	                 subagent / plan mode and issues a one-shot ticket only
//	                 after the operator types y)
func NewPluginAgentTools(provider PluginAgent) []types.Tool {
	return []types.Tool{
		&pluginAgentTool{
			BaseTool: newPluginAgentBase(plugin.AgentSearchToolName, pluginSearchToolDescription, pluginSearchToolSchema(), true, true),
			run: func(ctx context.Context, raw json.RawMessage) (string, error) {
				req, derr := plugin.DecodeAgentSearchRequest(raw)
				if derr != nil {
					return "", derr
				}
				if provider == nil {
					return "", fmt.Errorf("plugin_search is unavailable: the plugin registry is not configured in this session")
				}
				res, err := provider.SearchPlugins(ctx, req)
				if err != nil {
					return "", err
				}
				return plugin.FormatAgentSearchResult(res), nil
			},
		},
		&pluginAgentTool{
			BaseTool: newPluginAgentBase(plugin.AgentInstallToolName, pluginInstallToolDescription, pluginInstallToolSchema(), false, false),
			run: func(ctx context.Context, raw json.RawMessage) (string, error) {
				req, derr := plugin.DecodeAgentInstallRequest(raw)
				if derr != nil {
					return "", derr
				}
				if provider == nil {
					return "", fmt.Errorf("plugin_install is unavailable: the plugin registry is not configured in this session")
				}
				res, err := provider.InstallPlugin(ctx, req)
				if err != nil {
					return "", err
				}
				return plugin.FormatAgentInstallResult(res), nil
			},
		},
	}
}

type pluginAgentTool struct {
	*BaseTool
	run func(ctx context.Context, raw json.RawMessage) (string, error)
}

func (t *pluginAgentTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	out, err := t.run(ctx, args)
	if err != nil {
		return nil, err
	}
	return &types.ToolResult{Output: out, ToolUseID: toolUseIDFromContext(toolCtx)}, nil
}

func newPluginAgentBase(name, description string, schema map[string]any, readOnly, concurrencySafe bool) *BaseTool {
	t := NewBaseTool(name, description)
	t.inputSchema = convertSchema(schema)
	t.isReadOnly = readOnly
	t.isConcurrencySafe = concurrencySafe
	t.isDestructive = false
	return t
}

const pluginSearchToolDescription = `Read-only search of PwnTerm's plugin catalog for a capability that is not in your core tools: C2/adversary-emulation adapters (Caldera, Sliver), CVE lookup (MCP), authorization/IDOR playbooks and report templates. Call this FIRST when the user asks for such a capability, or before telling the user it is unavailable. Returns bundled first-party catalog entries plus currently installed plugins with: id, kind, name, description, requirements, capabilities, installed/enabled state, task authorization for the executing task (delegated run task first, else active task; evaluated fresh), manifest-declared secret/env names with set/missing state (never values), and whether/how you may propose an install with plugin_install. Query matches id/name/description/capabilities/requirements/action keywords; omit query to list all real bundled plugins. Internal development adapters and arbitrary bundles are never returned. Read-only: it installs/enables/grants nothing. If a matching plugin is already installed + enabled + task-authorized, load and use its tools (ToolSearch if not in your tool list yet). If it is not installed and the user wants that capability, load plugin_install with ToolSearch (query \"plugin_install\") if it is not already in your tool list, then PROPOSE plugin_install — every install requires live interactive operator approval, and the operator (never you) sets secrets via /plugin secret set <id> <VAR>.`

const pluginInstallToolDescription = `Propose installing one BUNDLED first-party plugin for a task, after live interactive operator approval. Use only after plugin_search found the matching catalog plugin and the user wants that capability. Every call shows the live operator an approval card (plugin id/version/kind, bundled source + sha256, permissions/network/secret env names, task, url/config/bridge_url, action = install + enable + task allow) and installs ONLY if the operator types y at the live prompt. --yes / AutoApprove / bypassPermissions cannot bypass it; non-interactive/print/daemon runs are denied; subagents cannot call this tool; plan mode denies it. Only bundled first-party catalog ids are accepted: c2-caldera requires url; c2-sliver requires config (operator .cfg path) + bridge_url; mcp-cve-kb, playbook-authz-review and report-executive-brief take no parameters. Unknown ids, internal development adapters, arbitrary bundles/local dirs/URLs and unknown fields are rejected before any prompt or mutation. NEVER pass secrets/API keys/tokens — they are not parameters; the operator sets them with /plugin secret set <id> <VAR> (hidden prompt). A missing required secret does not block install: the result tells the operator the exact command. A valid task is required: pass task (PWN-N issue key or task id) or have an active/bound task. On success the plugin is installed + enabled + authorized for the task (idempotent verify/reuse; a different same-id package is never replaced); load its new tools with ToolSearch before calling them.`

func pluginSearchToolSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"query": map[string]any{
				"type":        "string",
				"description": `Capability keywords such as "caldera", "c2", "sliver", "cve", "mcp", "playbook", "report", "授权". Matches id/name/description/capabilities/requirements/action keywords. Omit to list all bundled first-party plugins.`,
			},
			"max_results": map[string]any{
				"type":        "integer",
				"description": "Maximum plugins to return (default 10, max 50).",
			},
			"include_installed": map[string]any{
				"type":        "boolean",
				"description": "Include installed non-bundled plugins (default true). Bundled catalog entries always appear with their installed state.",
			},
		},
	}
}

func pluginInstallToolSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"id": map[string]any{
				"type":        "string",
				"description": "Bundled first-party plugin id from plugin_search (e.g. mcp-cve-kb, playbook-authz-review, report-executive-brief, c2-caldera, c2-sliver). No arbitrary bundles/local dirs/URLs; internal development adapters are rejected.",
			},
			"task": map[string]any{
				"type":        "string",
				"description": "Optional task reference (PWN-N issue key or task id) to install and authorize for. Defaults to the task bound to this session. A valid existing task is required; bad tasks fail before any mutation.",
			},
			"url": map[string]any{
				"type":        "string",
				"description": "c2-caldera only: your Caldera server URL (https for non-loopback, loopback http allowed; no credentials, query string, fragment or path). permissions.network is rewritten to its host:port.",
			},
			"config": map[string]any{
				"type":        "string",
				"description": "c2-sliver only: path to the operator Sliver .cfg JSON. The core validates lhost/lport + PEM fields in memory; contents are never shown to the model.",
			},
			"bridge_url": map[string]any{
				"type":        "string",
				"description": "c2-sliver only: URL of the operator-run HTTP/JSON bridge (https for non-loopback, loopback http allowed; no credentials/query/fragment/path). permissions.network is rewritten to its host:port.",
			},
		},
		"required": []string{"id"},
	}
}
