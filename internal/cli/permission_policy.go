package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/tools"
	"github.com/expiol/pwnterm/internal/types"
)

// defaultAutoAllowedTools are safe or scope-enforced, low-risk operations that
// the default permission mode allows without an interactive prompt. Everything
// not listed here (and not explicitly allowed by an operator rule) is denied or
// confirmed. This is the explicit default policy replacing the previous
// "default ask falls through to allow" behaviour.
var defaultAutoAllowedTools = map[string]bool{
	// Read-only inspection and planning.
	"Read":            true,
	"Glob":            true,
	"Grep":            true,
	"LSP":             true,
	"TodoWrite":       true,
	"Skill":           true,
	"AskUserQuestion": true,
	"EnterPlanMode":   true,
	"ExitPlanMode":    true,
	"ToolSearch":      true,
	// Delegation; the sub-agent inherits the same permission checks.
	"Agent":         true,
	"browser_agent": true,
	// Background task inspection; TaskKill is confirmed separately.
	"TaskGet":  true,
	"TaskList": true,
	// Scope/egress-enforced network and engagement-workbench primitives. These
	// are the autonomous security workflow: asking for each finding or scoped
	// HTTP probe would make the product unusable, while scope and egress remain
	// enforced at the socket/proxy layer.
	"http_request":          true,
	"traffic_replay_matrix": true,
	// run_oracle sends only read-only GET/HEAD/OPTIONS probes through the same
	// scope/RoE egress gateway as http_request and only writes server-derived
	// evidence/verification state (no host filesystem/process access).
	"run_oracle": true,
	// Browser actions are routed through the same scope-enforced egress gateway
	// (and RoE precheck for navigations), so default mode can run them unattended.
	"browser": true,
	// Local engagement state mutations (no host filesystem/process access).
	"upsert_identity":     true,
	"list_identities":     true,
	"traffic_search":      true,
	"read_artifact_slice": true,
	"report_finding":      true,
	"insert_assets":       true,
	"list_findings":       true,
	"list_assets":         true,
	"record_fact":         true,
	"record_retest":       true,
	"propose_hypothesis":  true,
	"update_hypothesis":   true,
	"list_hypotheses":     true,
	// Custom-controlled tools: add_task_scope and tool_catalog carry their own
	// targeted confirmation logic before this policy runs.
	"add_task_scope": true,
	"tool_catalog":   true,
	// Persistent session & async listener lifecycle; session_open/session_send
	// are gated by the shared Bash safety classifier + active RoE PDP before this policy runs.
	"session_list":        true,
	"session_close":       true,
	"session_open":        true,
	"session_send":        true,
	"session_read":        true,
	"session_resize":      true,
	"session_attach_info": true,
	"listener_open":       true,
	"listener_list":       true,
	"listener_close":      true,
	// 2.0 World-model & evidence tools (local workspace mutations).
	"manage_criteria":   true,
	"record_evidence":   true,
	"sync_recon":        true,
	"record_graph_edge": true,
	"attack_paths":      true,
	"memory_note":       true,
}

// readOnlyAndDisallowedPrecheck enforces --readonly and --disallow-tools as a
// hard physical boundary before PermissionManager, --yes/AutoApprove,
// bypassPermissions, or any explicit allow rule can permit a tool call.
func (a *App) readOnlyAndDisallowedPrecheck(toolName string, input json.RawMessage) *types.PermissionDecision {
	if a == nil || a.config == nil {
		return nil
	}
	var aliases []string
	if a.toolRegistry != nil {
		if tl, ok := a.toolRegistry.Get(toolName); ok && tl != nil {
			aliases = tl.Aliases()
			if strings.TrimSpace(toolName) == "" {
				toolName = tl.Name()
			}
		}
	}
	if disallowed := a.disallowedTools(); len(disallowed) > 0 {
		if tools.IsDisallowedToolName(toolName, aliases, disallowed) {
			return &types.PermissionDecision{
				Behavior: types.PermissionBehaviorDeny,
				Message:  fmt.Sprintf("tool %q is disabled by --disallow-tools", toolName),
			}
		}
	}
	if a.config.ReadOnly {
		if tools.IsReadOnlyExcludedToolName(toolName) {
			return &types.PermissionDecision{
				Behavior: types.PermissionBehaviorDeny,
				Message:  fmt.Sprintf("tool %q is blocked in --readonly mode", toolName),
			}
		}
		for _, alias := range aliases {
			if tools.IsReadOnlyExcludedToolName(alias) {
				return &types.PermissionDecision{
					Behavior: types.PermissionBehaviorDeny,
					Message:  fmt.Sprintf("tool %q is blocked in --readonly mode", toolName),
				}
			}
		}
		if !tools.IsReadOnlySafeBuiltin(toolName) && !a.toolIsReadOnly(toolName, input) {
			return &types.PermissionDecision{
				Behavior: types.PermissionBehaviorDeny,
				Message:  fmt.Sprintf("tool %q is blocked in --readonly mode (not read-only)", toolName),
			}
		}
	}
	return nil
}

// toolIsReadOnly resolves the live tool metadata, including MCP readOnlyHint and
// per-input read-only decisions (for example configure_engagement list).
func (a *App) toolIsReadOnly(toolName string, input json.RawMessage) bool {
	if a == nil || a.toolRegistry == nil {
		return false
	}
	tool, ok := a.toolRegistry.Get(toolName)
	if !ok || tool == nil {
		// v3.3 read-only plugin MCP tools are exposed dynamically (not in the
		// static registry); consume the manifest-declared read-only flag so the
		// default policy treats an authorized plugin tool as read-only. The
		// plugin precheck still gates authorization before any allow path.
		return a.pluginMCPToolIsReadOnly(toolName)
	}
	return tool.IsReadOnly(input)
}

// shellDerivedCommand extracts the shell command from Bash or the persistent
// session tools so they share one BashCommandIsSafe policy.
func shellDerivedCommand(toolName string, input json.RawMessage) (string, bool) {
	switch toolName {
	case constants.ToolBash:
		var args struct {
			Command string `json:"command"`
		}
		if json.Unmarshal(input, &args) != nil {
			return "", true
		}
		return args.Command, true
	case "session_open":
		var args struct {
			Command string `json:"command"`
		}
		if json.Unmarshal(input, &args) != nil {
			return "", true
		}
		return args.Command, true
	case "session_send", "session_exec":
		var args struct {
			Input string `json:"input"`
		}
		if json.Unmarshal(input, &args) != nil {
			return "", true
		}
		return args.Input, true
	default:
		return "", false
	}
}

// applyDefaultToolPolicy handles the PermissionBehaviorAsk result with an
// explicit, documented policy. It returns a decision and whether policy handled
// the call (currently always true for default-ask calls).
func (a *App) applyDefaultToolPolicy(ctx context.Context, toolName string, input json.RawMessage, readOnly bool) *types.PermissionDecision {
	deny := func(msg string) *types.PermissionDecision {
		return &types.PermissionDecision{Behavior: types.PermissionBehaviorDeny, Message: msg}
	}
	allow := &types.PermissionDecision{Behavior: types.PermissionBehaviorAllow}

	// Browser file uploads read local files and send their contents to the
	// target page. Although browser actions are auto-allowed by default
	// (scope-enforced by the egress gateway), upload is a data-transfer action
	// and must be explicitly confirmed. The approval detail lists file base
	// names and the selector only -- never file contents or full paths. The
	// usual confirmation semantics apply: interactive operators get a one-off
	// [y/N] prompt, --yes / bypassPermissions auto-approve, and non-interactive
	// runs without --yes deny. Explicit allow rules still take precedence
	// because they are evaluated before the default policy.
	if toolName == constants.ToolBrowser {
		if detail, ok := browserProfileDeletePolicyDetail(input); ok {
			if !a.confirmSingleAction(ctx, toolName, detail, "Delete a named browser profile (credentials/localStorage)") {
				return deny("operator declined browser profile deletion: " + detail)
			}
			return allow
		}
		if detail, ok := browserUploadPolicyDetail(input); ok {
			if !a.confirmSingleAction(ctx, toolName, detail, "Upload local file(s) to a web page") {
				return deny("operator declined browser file upload: " + detail)
			}
			return allow
		}
	}

	// Tools that must be confirmed even when their static metadata marks them
	// read-only: WebFetch performs arbitrary outbound requests, and file edits
	// are gated by the operator in default mode. The switch also handles
	// configure_* and task-kill policies explicitly before the generic
	// read-only fast path.
	switch toolName {
	case constants.ToolBash, "session_open", "session_send", "session_exec", "add_task_scope", "tool_catalog":
		// Bash/session safety and the custom confirmation paths already ran in
		// canUseTool; reaching here means they were approved or safe.
		return allow

	case "propose_roe":
		// propose_roe drafts are persisted safely and confirmed inside proposeRoETool
		// via confirmRoEProposal (interactive-only, never bypassed by --yes).
		return allow

	case constants.ToolWebFetch:
		detail := compactPolicyDetail(input)
		if !a.confirmToolExecution(ctx, toolName, detail, "Fetch an arbitrary URL outside scope-enforced tools") {
			return deny("operator declined tool: " + toolName)
		}
		return allow

	case constants.ToolFileWrite, constants.ToolFileEdit, "MultiEdit":
		detail := compactPolicyDetail(input)
		if !a.confirmToolExecution(ctx, toolName, detail, "Modify workspace files") {
			return deny("operator declined tool: " + toolName)
		}
		return allow

	case "goal_met":
		detail := compactPolicyDetail(input)
		if !a.confirmToolExecution(ctx, toolName, detail, "Mark the engagement goal as met") {
			return deny("operator declined tool: " + toolName)
		}
		return allow

	case "configure_engagement":
		var req tools.EngagementConfigRequest
		_ = json.Unmarshal(input, &req)
		if !engagementRequestMutatesScope(req) {
			return allow
		}
		detail := engagementPolicyDetail(req)
		if !a.confirmSingleAction(ctx, toolName, detail, "Configure engagement goal/scope via agent") {
			return deny("operator declined engagement configuration: " + detail)
		}
		inc, _, _ := tools.NormalizeScopeEntries(req.IncludeScope, req.ExcludeScope)
		if len(inc) > 0 && !a.hasModifiedApprovalState(ctx) {
			a.rememberApprovedScopes(inc)
		}
		return allow

	case "configure_runtime":
		var req tools.RuntimeConfigRequest
		_ = json.Unmarshal(input, &req)
		if !runtimeRequestMutates(req) {
			return allow
		}
		detail := runtimePolicyDetail(req)
		if parsePermissionMode(req.PermissionMode) == types.PermissionModeBypassPermissions && !a.isBypassActive() {
			if !a.confirmBypassActivation(ctx, toolName, detail) {
				return deny("operator declined enabling bypassPermissions: " + detail)
			}
			return allow
		}
		if !a.confirmSingleAction(ctx, toolName, detail, "Change outbound proxy / runtime security settings via agent") {
			return deny("operator declined runtime configuration: " + detail)
		}
		return allow

	case "TaskKill":
		detail := compactPolicyDetail(input)
		if !a.confirmToolExecution(ctx, toolName, detail, "Stop a running background task") {
			return deny("operator declined stopping background task")
		}
		return allow
	}

	// A tool that declares itself read-only (MCP readOnlyHint, list_* tools,
	// configure_engagement list, configure_runtime status, etc.) is safe.
	if readOnly {
		return allow
	}

	if defaultAutoAllowedTools[toolName] {
		return allow
	}

	if strings.HasPrefix(toolName, "mcp__") {
		// Read-only MCP tools were handled above; mutating or unannotated tools
		// require explicit approval in the default mode.
		detail := compactPolicyDetail(input)
		if !a.confirmToolExecution(ctx, toolName, detail, "MCP tool is not annotated read-only") {
			return deny("operator declined MCP tool: " + toolName)
		}
		return allow
	}

	// Explicitly confirm every other tool: Write/Edit/MultiEdit, WebFetch,
	// unknown tools and anything new that has not been classified as safe.
	detail := compactPolicyDetail(input)
	if !a.confirmToolExecution(ctx, toolName, detail, "Tool is not in the default safe policy") {
		return deny("operator declined tool: " + toolName)
	}
	return allow
}

// engagementRequestMutatesScope reports whether a configure_engagement call
// creates a new task scope or alters authorized target/network boundaries.
// Board comments, status transitions, reports, and child sub-issues inheriting
// existing parent scope proceed without interrupting the operator.
func engagementRequestMutatesScope(req tools.EngagementConfigRequest) bool {
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = "start_or_update"
	}
	if len(req.IncludeScope) > 0 || len(req.ExcludeScope) > 0 || len(req.AllowedPorts) > 0 {
		return true
	}
	if req.AllowPrivateIPs != nil && *req.AllowPrivateIPs {
		return true
	}
	if ag := strings.TrimSpace(req.AutonomousGoal); ag != "" && !strings.EqualFold(ag, "clear") && !strings.EqualFold(ag, "off") && !strings.EqualFold(ag, "none") {
		return true
	}
	switch action {
	case "list", "comment", "report", "pause", "resume", "stop", "switch", "subtask":
		return false
	case "new", "replace_scope":
		return true
	case "start_or_update":
		return strings.TrimSpace(req.Goal) != ""
	default:
		return true
	}
}

// runtimeRequestMutates reports whether a configure_runtime request changes
// proxy/runtime security state (as opposed to status/compact reads).
func runtimeRequestMutates(req tools.RuntimeConfigRequest) bool {
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		switch {
		case req.ProxyAction != "" || strings.TrimSpace(req.ProxyURL) != "":
			action = "proxy"
		case req.NotifyAction != "":
			action = "notify"
		case req.RemoteAction != "":
			action = "remote"
		case req.NodeAction != "" || strings.TrimSpace(req.NodeTarget) != "":
			action = "fleet"
		case req.CompactNow && !hasRuntimeFieldUpdates(req):
			action = "compact"
		case hasRuntimeFieldUpdates(req):
			action = "update"
		default:
			action = "status"
		}
	}
	switch action {
	case "status", "compact":
		return false
	case "proxy":
		p := strings.ToLower(strings.TrimSpace(req.ProxyAction))
		if p == "status" || (p == "" && strings.TrimSpace(req.ProxyURL) == "" && req.ProxyIncludeLLM == nil) {
			return false
		}
		if p == "probe" && isLoopbackProxyCandidate(req.ProxyURL) {
			return false
		}
		return true
	case "notify":
		n := strings.ToLower(strings.TrimSpace(req.NotifyAction))
		return n != "" && n != "list" && n != "status"
	case "remote":
		r := strings.ToLower(strings.TrimSpace(req.RemoteAction))
		return r != "" && r != "status"
	case "fleet":
		n := strings.ToLower(strings.TrimSpace(req.NodeAction))
		return n != "" && n != "list" && n != "status"
	case "update":
		return hasRuntimeFieldUpdates(req)
	default:
		return true
	}
}

func isLoopbackProxyCandidate(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	if !strings.Contains(s, "://") {
		s = "socks5h://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func engagementPolicyDetail(req tools.EngagementConfigRequest) string {
	var parts []string
	action := strings.TrimSpace(req.Action)
	if action == "" {
		action = "start_or_update"
	}
	parts = append(parts, "action="+action)
	if strings.TrimSpace(req.TaskID) != "" {
		parts = append(parts, "task_id="+strings.TrimSpace(req.TaskID))
	}
	if strings.TrimSpace(req.Goal) != "" {
		parts = append(parts, "goal="+strings.TrimSpace(req.Goal))
	}
	if len(req.IncludeScope) > 0 {
		parts = append(parts, "include_scope="+strings.Join(req.IncludeScope, ","))
	}
	if len(req.ExcludeScope) > 0 {
		parts = append(parts, "exclude_scope="+strings.Join(req.ExcludeScope, ","))
	}
	if req.AllowPrivateIPs != nil {
		parts = append(parts, fmt.Sprintf("allow_private_ips=%v", *req.AllowPrivateIPs))
	}
	if len(req.AllowedPorts) > 0 {
		parts = append(parts, fmt.Sprintf("allowed_ports=%v", req.AllowedPorts))
	}
	if strings.TrimSpace(req.Workflow) != "" {
		parts = append(parts, "workflow="+strings.TrimSpace(req.Workflow))
	}
	if strings.TrimSpace(req.BoardStatus) != "" {
		parts = append(parts, "board_status="+strings.TrimSpace(req.BoardStatus))
	}
	if req.MaxCostUSD != nil {
		parts = append(parts, fmt.Sprintf("max_cost_usd=%g", *req.MaxCostUSD))
	}
	if req.MaxCostCNY != nil {
		parts = append(parts, fmt.Sprintf("max_cost_cny=%g", *req.MaxCostCNY))
	}
	if strings.TrimSpace(req.ReportFormat) != "" {
		parts = append(parts, "report_format="+strings.TrimSpace(req.ReportFormat))
	}
	if strings.TrimSpace(req.ReportTemplate) != "" {
		parts = append(parts, "report_template="+strings.TrimSpace(req.ReportTemplate))
	}
	return strings.Join(parts, "; ")
}

func runtimePolicyDetail(req tools.RuntimeConfigRequest) string {
	var parts []string
	if a := strings.TrimSpace(req.Action); a != "" {
		parts = append(parts, "action="+a)
	}
	if p := strings.TrimSpace(req.ProxyAction); p != "" {
		parts = append(parts, "proxy_action="+p)
	}
	if raw := strings.TrimSpace(req.ProxyURL); raw != "" {
		parts = append(parts, "proxy_url="+maskProxyURL(raw))
	}
	if req.ProxyIncludeLLM != nil {
		parts = append(parts, fmt.Sprintf("proxy_include_llm=%v", *req.ProxyIncludeLLM))
	}
	if req.ProxySave {
		parts = append(parts, "proxy_save=true")
	}
	if p := strings.TrimSpace(req.PermissionMode); p != "" {
		parts = append(parts, "permission_mode="+p)
	}
	if p := strings.TrimSpace(req.PromptStyle); p != "" {
		parts = append(parts, "prompt_style="+p)
	}
	if w := strings.TrimSpace(req.Workflow); w != "" {
		parts = append(parts, "workflow="+w)
	}
	if c := strings.TrimSpace(req.Cwd); c != "" {
		parts = append(parts, "cwd="+c)
	}
	if req.MaxTurns != nil {
		parts = append(parts, fmt.Sprintf("max_turns=%d", *req.MaxTurns))
	}
	if req.ContextWindow != nil {
		parts = append(parts, fmt.Sprintf("context_window=%d", *req.ContextWindow))
	}
	if req.NotifyAction != "" {
		parts = append(parts, "notify_action="+req.NotifyAction)
	}
	if req.NotifyURL != "" {
		parts = append(parts, "notify_url="+maskProxyURL(req.NotifyURL))
	}
	if req.NotifySecret != "" {
		parts = append(parts, "notify_secret=(set)")
	}
	if req.RemoteAction != "" {
		parts = append(parts, "remote_action="+req.RemoteAction)
	}
	if req.RemoteHubURL != "" {
		parts = append(parts, "remote_hub_url="+maskProxyURL(req.RemoteHubURL))
	}
	if req.RemoteHubToken != "" {
		parts = append(parts, "remote_hub_token=(set)")
	}
	if req.CloudSSHHost != "" {
		parts = append(parts, "cloud_ssh_host="+req.CloudSSHHost)
	}
	if req.CloudSSHPort != 0 {
		parts = append(parts, fmt.Sprintf("cloud_ssh_port=%d", req.CloudSSHPort))
	}
	if req.CloudSSHKey != "" {
		parts = append(parts, "cloud_ssh_key=(set)")
	}
	if req.CloudAdminUser != "" {
		parts = append(parts, "cloud_admin_user="+req.CloudAdminUser)
	}
	if req.CloudAdminPass != "" {
		parts = append(parts, "cloud_admin_pass=(set)")
	}
	if req.CloudDomain != "" {
		parts = append(parts, "cloud_domain="+req.CloudDomain)
	}
	if len(parts) == 0 {
		return compactPolicyDetail(mustJSON(req))
	}
	return strings.Join(parts, "; ")
}

// maskProxyURL keeps host/port visible for approval while hiding credentials.
func maskProxyURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	if u.User != nil {
		u.User = nil
		masked := u.String()
		if u.Scheme != "" {
			masked = strings.Replace(masked, u.Scheme+"://", u.Scheme+"://***@", 1)
		}
		return masked
	}
	return raw
}

// browserUploadPolicyDetail reports whether a browser tool call is the local
// file upload action and, if so, returns a confirmation detail built from the
// supplied file base names only (never file contents or full paths) plus the
// selector. Only the first MaxUploadFiles (8) names are shown.
func browserUploadPolicyDetail(input json.RawMessage) (string, bool) {
	var req struct {
		Action   string   `json:"action"`
		Selector string   `json:"selector"`
		Paths    []string `json:"paths"`
	}
	if len(input) == 0 || json.Unmarshal(input, &req) != nil {
		return "", false
	}
	if !strings.EqualFold(strings.TrimSpace(req.Action), "upload") {
		return "", false
	}
	names := make([]string, 0, len(req.Paths))
	for _, p := range req.Paths {
		p = strings.TrimSpace(strings.ReplaceAll(p, "\\", "/"))
		base := p
		if i := strings.LastIndex(base, "/"); i >= 0 {
			base = base[i+1:]
		}
		if base == "" || base == "." || base == ".." {
			base = "(unnamed)"
		}
		names = append(names, clipPolicyText(base, 80))
		if len(names) >= 8 {
			break
		}
	}
	detail := "action=upload"
	if sel := clipPolicyText(strings.TrimSpace(req.Selector), 160); sel != "" {
		detail += "; selector=" + sel
	}
	if len(names) == 0 {
		detail += "; files=(none provided)"
	} else {
		detail += fmt.Sprintf("; files=%d [%s]", len(names), strings.Join(names, ", "))
	}
	return detail, true
}

// browserProfileDeletePolicyDetail reports whether a browser tool call is the
// destructive local profile_delete action and returns a small confirmation
// detail (profile name only; cookie/localStorage contents are never read).
func browserProfileDeletePolicyDetail(input json.RawMessage) (string, bool) {
	var req struct {
		Action  string `json:"action"`
		Profile string `json:"profile"`
	}
	if len(input) == 0 || json.Unmarshal(input, &req) != nil {
		return "", false
	}
	if !strings.EqualFold(strings.TrimSpace(req.Action), "profile_delete") {
		return "", false
	}
	detail := "action=profile_delete"
	if p := clipPolicyText(strings.TrimSpace(req.Profile), 64); p != "" {
		detail += "; profile=" + p
	}
	return detail, true
}

// clipPolicyText truncates policy detail text to max bytes on a UTF-8 boundary.
func clipPolicyText(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && (s[cut]&0xc0) == 0x80 {
		cut--
	}
	return s[:cut] + "…"
}

func compactPolicyDetail(input json.RawMessage) string {
	text := strings.TrimSpace(string(input))
	if text == "" || text == "null" {
		return "(no arguments)"
	}
	runes := []rune(text)
	if len(runes) > 500 {
		return string(runes[:499]) + "…"
	}
	return text
}

func mustJSON(v any) json.RawMessage {
	data, _ := json.Marshal(v)
	return data
}
