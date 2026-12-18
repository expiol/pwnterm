package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/expiol/pwnterm/internal/types"
)

const toolConfigureRuntime = "configure_runtime"

// RuntimeConfigRequest captures natural-language adjustments to harness runtime
// settings, hard-pinned outbound egress proxy, context compaction, notification
// webhooks, and the optional remote viewer (everything outside model/API-key setup).
type RuntimeConfigRequest struct {
	Action string `json:"action"` // status | update | proxy | compact | notify | remote

	// Hard-pinned outbound egress proxy controls.
	ProxyAction     string `json:"proxy_action"` // status | probe | set | reconnect | clear | toggle_llm
	ProxyURL        string `json:"proxy_url"`
	ProxyIncludeLLM *bool  `json:"proxy_include_llm,omitempty"`
	ProxySave       bool   `json:"proxy_save,omitempty"`

	// Runtime & session settings.
	PromptStyle          string  `json:"prompt_style,omitempty"`
	Workflow             string  `json:"workflow,omitempty"`
	PermissionMode       string  `json:"permission_mode,omitempty"`
	MaxTurns             *int    `json:"max_turns,omitempty"`
	ContextWindow        *int    `json:"context_window,omitempty"`
	ContextReserveTokens *int    `json:"context_reserve_tokens,omitempty"`
	KeepRecentTokens     *int    `json:"keep_recent_tokens,omitempty"`
	CompactNow           bool    `json:"compact_now,omitempty"`
	Language             *string `json:"language,omitempty"`
	Cwd                  string  `json:"cwd,omitempty"`
	MouseSelect          *bool   `json:"mouse_select,omitempty"`
	RetryDisabled        *bool   `json:"retry_disabled,omitempty"`
	RetryMax             *int    `json:"retry_max,omitempty"`
	RetryBaseMs          *int    `json:"retry_base_ms,omitempty"`
	RetryMaxDelayMs      *int    `json:"retry_max_delay_ms,omitempty"`
	ProviderRetries      *int    `json:"provider_retries,omitempty"`

	// Notification channels (Webhook / Feishu).
	NotifyAction string   `json:"notify_action,omitempty"` // list | add | remove
	NotifyName   string   `json:"notify_name,omitempty"`
	NotifyKind   string   `json:"notify_kind,omitempty"` // webhook | feishu
	NotifyURL    string   `json:"notify_url,omitempty"`
	NotifySecret string   `json:"notify_secret,omitempty"`
	NotifyEvents []string `json:"notify_events,omitempty"`
	NotifyID     string   `json:"notify_id,omitempty"`

	// Optional remote companion & Cloud Kanban Hub (/remote).
	RemoteAction    string `json:"remote_action,omitempty"` // status | local | qr | connect | disconnect | deploy | download_ui | stop
	RemoteHubURL    string `json:"remote_hub_url,omitempty"`
	RemoteHubToken  string `json:"remote_hub_token,omitempty"`
	RemoteHubPin    string `json:"remote_hub_pin,omitempty"`
	RemoteRuntimeID string `json:"remote_runtime_id,omitempty"`
	CloudSSHHost    string `json:"cloud_ssh_host,omitempty"`
	CloudSSHPort    int    `json:"cloud_ssh_port,omitempty"`
	CloudSSHKey     string `json:"cloud_ssh_key,omitempty"`
	CloudDomain     string `json:"cloud_domain,omitempty"`
	CloudListenPort int    `json:"cloud_listen_port,omitempty"`
	CloudAdminUser  string `json:"cloud_admin_user,omitempty"`
	CloudAdminPass  string `json:"cloud_admin_pass,omitempty"`
}

// RuntimeController inspects or updates harness runtime settings and egress proxy state.
type RuntimeController interface {
	ConfigureRuntime(ctx context.Context, req RuntimeConfigRequest, canUseTool types.CanUseToolFunc) (string, error)
}

type configureRuntimeTool struct {
	*BaseTool
	controller RuntimeController
}

// NewConfigureRuntimeTool creates the natural-language runtime & egress proxy
// configuration tool.
func NewConfigureRuntimeTool(controller RuntimeController) types.Tool {
	if controller == nil {
		return nil
	}
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"action": map[string]any{
				"type":        "string",
				"enum":        []string{"status", "update", "proxy", "compact", "notify", "remote"},
				"description": "Operation: 'status' (inspect current proxy & runtime settings), 'update' (change runtime settings), 'proxy' (pin/reconnect/clear outbound egress proxy), 'compact' (compact conversation context now), 'notify' (manage webhook/feishu notifications), or 'remote' (manage optional browser/QR companion).",
			},
			"proxy_action": map[string]any{
				"type":        "string",
				"enum":        []string{"status", "probe", "set", "reconnect", "clear", "toggle_llm"},
				"description": "Outbound egress proxy operation: 'probe' (non-mutating connectivity pre-flight check: verifies proxy handshake, auto-detects socks5h vs http if scheme omitted, and tests whether the active Model API is reachable through it), 'set' (pin strict fail-closed egress proxy; disconnects trigger kill-switch & clear active connections/queue/scratchpad), 'reconnect' (re-probe and unlock after proxy recovers), 'clear' (unpin proxy and unlock), 'toggle_llm' (toggle whether LLM API calls also use the proxy), or 'status'.",
			},
			"proxy_url": map[string]any{
				"type":        "string",
				"description": "Upstream proxy URL when proxy_action='probe' or 'set', e.g. 'socks5h://127.0.0.1:7890', 'socks5://127.0.0.1:1080', 'http://127.0.0.1:8080', or bare '127.0.0.1:7890' (auto-detected).",
			},
			"proxy_include_llm": map[string]any{
				"type":        "boolean",
				"description": "When true, model API requests (DeepSeek/OpenAI/Claude/etc.) also route through the pinned proxy. Default false (only testing/tool egress is proxied).",
			},
			"proxy_save": map[string]any{
				"type":        "boolean",
				"description": "Persist proxy configuration to ~/.pwnterm/config.json across sessions (default false: session-only in memory, auto-cleared on exit).",
			},
			"prompt_style": map[string]any{
				"type":        "string",
				"enum":        []string{"auto", "aggressive", "relaxed", "guarded"},
				"description": "System prompt posture template.",
			},
			"workflow": map[string]any{
				"type":        "string",
				"enum":        []string{"attack", "recon", "audit", "analysis", "report"},
				"description": "Active engagement workflow mode.",
			},
			"permission_mode": map[string]any{
				"type":        "string",
				"enum":        []string{"default", "acceptEdits", "bypassPermissions", "plan"},
				"description": "Tool approval mode (escalating to acceptEdits or bypassPermissions prompts the operator once to confirm).",
			},
			"max_turns": map[string]any{
				"type":        "integer",
				"description": "Maximum agent loop turns per prompt (e.g. 100, 200).",
			},
			"context_window": map[string]any{
				"type":        "integer",
				"minimum":     0,
				"description": "Model context window in tokens (e.g. 300000 for 300k, 1000000 for 1m). Omit or set 0 for auto-detection from provider/model metadata; any positive value must be at least 2048. Auto-compaction triggers at window minus reserve tokens.",
			},
			"context_reserve_tokens": map[string]any{
				"type":        "integer",
				"minimum":     0,
				"description": "Tokens reserved below the context window for the model response (pi-style; default 16384).",
			},
			"keep_recent_tokens": map[string]any{
				"type":        "integer",
				"minimum":     0,
				"description": "Tokens of recent conversation kept verbatim during compaction (pi-style; default 20000).",
			},
			"compact_now": map[string]any{
				"type":        "boolean",
				"description": "Immediately compact older conversation turns into a structured summary.",
			},
			"language": map[string]any{
				"type":        "string",
				"description": "Preferred response language (e.g. 'Chinese', 'English', or '' for automatic).",
			},
			"cwd": map[string]any{
				"type":        "string",
				"description": "Switch the active session working directory.",
			},
			"mouse_select": map[string]any{
				"type":        "boolean",
				"description": "Enable or disable mouse drag-to-copy. Enabling mouse capture disables native terminal trackpad/wheel scrolling.",
			},
			"retry_disabled":     map[string]any{"type": "boolean", "description": "Disable or enable automatic turn retry."},
			"retry_max":          map[string]any{"type": "integer", "description": "Max turn retries on transient errors."},
			"retry_base_ms":      map[string]any{"type": "integer", "description": "Base retry backoff in milliseconds."},
			"retry_max_delay_ms": map[string]any{"type": "integer", "description": "Max retry backoff delay in milliseconds."},
			"provider_retries":   map[string]any{"type": "integer", "description": "Provider HTTP client retry count."},
			"notify_action": map[string]any{
				"type":        "string",
				"enum":        []string{"list", "add", "remove"},
				"description": "Manage signed Webhook or Feishu notification channels.",
			},
			"notify_name":   map[string]any{"type": "string"},
			"notify_kind":   map[string]any{"type": "string", "enum": []string{"webhook", "feishu"}},
			"notify_url":    map[string]any{"type": "string"},
			"notify_secret": map[string]any{"type": "string"},
			"notify_events": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"notify_id":     map[string]any{"type": "string"},
			"remote_action": map[string]any{
				"type":        "string",
				"enum":        []string{"status", "local", "qr", "connect", "disconnect", "deploy", "download_ui", "stop"},
				"description": "Control optional Kanban & Security Evidence Web Workspace ('local' opens browser on 127.0.0.1, 'qr' enables TLS 1.3 mobile QR pairing, 'connect' links this CLI as an online Runtime to an existing Cloud Hub, 'deploy' auto-provisions `pwnterm hub` onto an operator-provided Linux server over SSH and links this CLI, 'disconnect' unlinks Cloud Hub, 'stop' closes local listener).",
			},
			"remote_hub_url":    map[string]any{"type": "string", "description": "Remote `pwnterm hub` HTTPS URL when remote_action='connect'."},
			"remote_hub_token":  map[string]any{"type": "string", "description": "Runtime token (pwn_rt_... or ap_...) when remote_action='connect'."},
			"remote_hub_pin":    map[string]any{"type": "string", "description": "Optional 64-hex TLS 1.3 certificate SHA-256 fingerprint pin for self-signed Cloud Hub IPs."},
			"remote_runtime_id": map[string]any{"type": "string", "description": "Runtime ID printed by the Hub connect command (required for Hub-issued pre-bound pwn_rt_ tokens; optional for legacy tokens)."},
			"cloud_ssh_host":    map[string]any{"type": "string", "description": "SSH target (e.g. 'root@203.0.113.10') when remote_action='deploy' to auto-install and start `pwnterm hub` on the user's cloud server."},
			"cloud_ssh_port":    map[string]any{"type": "integer", "description": "Optional SSH port for cloud deployment (default 22)."},
			"cloud_ssh_key":     map[string]any{"type": "string", "description": "Optional path to SSH private key file for cloud deployment."},
			"cloud_domain":      map[string]any{"type": "string", "description": "Optional domain name pointing to the cloud server."},
			"cloud_listen_port": map[string]any{"type": "integer", "description": "HTTPS port for `pwnterm hub` on the cloud server (default 8787)."},
			"cloud_admin_user":  map[string]any{"type": "string", "description": "Admin username for the deployed Cloud Hub (default 'admin')."},
			"cloud_admin_pass":  map[string]any{"type": "string", "description": "Optional admin password (auto-generated securely if omitted)."},
		},
	}

	base := NewBaseTool(
		toolConfigureRuntime,
		"Inspect or configure PwnTerm runtime settings from natural language (everything except model/API-key setup): "+
			"hard-pin an outbound egress proxy (SOCKS5/HTTP with fail-closed kill-switch & optional LLM API routing), "+
			"adjust prompt_style, workflow, permission_mode, max_turns, token context_window/reserve/keep_recent, retry policy, language, cwd, mouse drag-copy, "+
			"trigger immediate context compaction, configure Feishu/Webhook alerts, or start/stop the optional remote companion.",
	)
	base.inputSchema = convertSchema(schema)
	base.isReadOnly = false
	return &configureRuntimeTool{
		BaseTool:   base,
		controller: controller,
	}
}

func (t *configureRuntimeTool) IsReadOnly(input json.RawMessage) bool {
	var req RuntimeConfigRequest
	if len(input) > 0 && json.Unmarshal(input, &req) == nil {
		act := strings.ToLower(strings.TrimSpace(req.Action))
		if act == "status" {
			return true
		}
		if act == "proxy" && strings.EqualFold(strings.TrimSpace(req.ProxyAction), "status") {
			return true
		}
	}
	return false
}

func (t *configureRuntimeTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	var req RuntimeConfigRequest
	if len(args) > 0 {
		if err := json.Unmarshal(args, &req); err != nil {
			return nil, fmt.Errorf("invalid input: %w", err)
		}
	}
	out, err := t.controller.ConfigureRuntime(ctx, req, canUseTool)
	if err != nil {
		return nil, err
	}
	return &types.ToolResult{
		Output:    out,
		ToolUseID: toolUseIDFromContext(toolCtx),
	}, nil
}
