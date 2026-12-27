package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/storage"
	"github.com/expiol/pwnterm/internal/tools"
	"github.com/expiol/pwnterm/internal/types"
)

// =============================================================================
// v3.2 Proxy Profiles — host-side routing, permission gate, audit and /proxy UX
// =============================================================================
//
// The App implements tools.ProxyRouteResolver. All profile policy lives here:
//   - override allowed only when a task is bound and the profile is the task
//     default or listed in allowed_proxy_profiles (and optional profile
//     allowedTasks permits that task);
//   - task allowlist changes require interactive operator confirmation and can
//     never be bypassed by --yes / AutoApprove / bypassPermissions;
//   - the global /proxy fail-closed kill-switch lock denies every profile route;
//   - no failure ever falls back to the default route or direct egress.

// loadProxyTask loads the task for a proxy decision, preferring the workspace
// store and falling back to the in-memory bound task copy.
func (a *App) loadProxyTask(ctx context.Context, taskID string) (platform.Task, error) {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return platform.Task{}, fmt.Errorf("no task id")
	}
	if a.platform != nil {
		if task, err := a.platform.Store().GetTask(ctx, taskID); err == nil {
			return task, nil
		}
	}
	a.taskMu.RLock()
	defer a.taskMu.RUnlock()
	if a.task != nil && (a.task.ID == taskID || strings.EqualFold(a.task.IssueKey, taskID)) {
		return *a.task, nil
	}
	return platform.Task{}, fmt.Errorf("task %q not found", taskID)
}

func (a *App) proxyProfileIDs() []string {
	if a.proxyRouter == nil {
		return nil
	}
	return a.proxyRouter.ProfileIDs()
}

func (a *App) proxyProfileExists(id string) bool {
	return a.proxyRouter != nil && a.proxyRouter.HasProfile(strings.TrimSpace(id))
}

func (a *App) proxyAvailableProfilesText() string {
	ids := a.proxyProfileIDs()
	if len(ids) == 0 {
		return "(none configured)"
	}
	return strings.Join(ids, ", ")
}

// ResolveProxyRoute implements tools.ProxyRouteResolver. Precedence is
// execution override > Agent-run inherited profile > task default > global
// /proxy default. Every profile choice is validated against the task binding
// and the global kill-switch lock.
func (a *App) ResolveProxyRoute(ctx context.Context, req tools.ProxyRouteRequest) (tools.ProxyRoute, error) {
	if a == nil {
		return tools.ProxyRoute{}, fmt.Errorf("proxy routing is unavailable")
	}
	scope := tools.ProxyRunScopeFrom(ctx)
	requested := strings.TrimSpace(req.Requested)
	inherited := strings.TrimSpace(req.Inherited)
	if inherited == "" {
		inherited = strings.TrimSpace(scope.InheritedProfile)
	}
	taskID := strings.TrimSpace(req.TaskID)
	if taskID == "" {
		taskID = strings.TrimSpace(scope.TaskID)
	}
	if taskID == "" {
		taskID = a.activeTaskID()
	}

	if requested != "" {
		return a.authorizeProxyProfileRoute(ctx, req.ToolName, requested, "execution", taskID)
	}
	if inherited != "" {
		return a.authorizeProxyProfileRoute(ctx, req.ToolName, inherited, "agent-inherit", taskID)
	}
	if taskID != "" {
		if task, err := a.loadProxyTask(ctx, taskID); err == nil {
			if def := strings.TrimSpace(task.DefaultProxyProfile); def != "" {
				return a.authorizeProxyProfileRoute(ctx, req.ToolName, def, "task-default", task.ID)
			}
		}
	}
	return tools.ProxyRoute{Source: "global", TaskID: taskID}, nil
}

func (a *App) authorizeProxyProfileRoute(ctx context.Context, toolName, profileID, source, taskID string) (tools.ProxyRoute, error) {
	profileID = strings.TrimSpace(profileID)
	if a.egressGateway != nil {
		if st := a.egressGateway.UpstreamStatus(); st.Locked {
			return tools.ProxyRoute{}, fmt.Errorf("proxy profile %q denied: the global /proxy kill-switch is LOCKED (%s); all profile overrides fail closed until the operator restores the global proxy with `/proxy reconnect` or `/proxy clear`", profileID, st.LockReason)
		}
	}
	if a.proxyRouter == nil {
		return tools.ProxyRoute{}, fmt.Errorf("proxy profile %q requested, but proxy profiles are not configured in this host", profileID)
	}
	if !a.proxyRouter.HasProfile(profileID) {
		return tools.ProxyRoute{}, fmt.Errorf("unknown proxy profile %q; available profiles: %s", profileID, a.proxyAvailableProfilesText())
	}
	def, _ := a.proxyRouter.ProfileDefinition(profileID)
	if def.IncludeLLM {
		return tools.ProxyRoute{}, fmt.Errorf("proxy profile %q sets includeLlm=true, which is not supported for named profiles in this slice", profileID)
	}
	if taskID == "" {
		return tools.ProxyRoute{}, fmt.Errorf("proxy profile %q requires a bound task: bind a task and add the profile to its allowed_proxy_profiles (operator: /proxy task set) before using it", profileID)
	}
	task, err := a.loadProxyTask(ctx, taskID)
	if err != nil {
		return tools.ProxyRoute{}, fmt.Errorf("proxy profile %q: %w", profileID, err)
	}
	if len(def.AllowedTasks) > 0 && !taskMatchesAllowedTasks(task, def.AllowedTasks) {
		return tools.ProxyRoute{}, fmt.Errorf("proxy profile %q is restricted to operator-allowed tasks and is not permitted for task %s", profileID, taskRef(task))
	}
	allowed := strings.TrimSpace(task.DefaultProxyProfile) == profileID || proxyListContains(task.AllowedProxyProfiles, profileID)
	if !allowed {
		allowedList := "none"
		if merged := proxyAllowedSet(task); len(merged) > 0 {
			allowedList = strings.Join(merged, ", ")
		}
		return tools.ProxyRoute{}, fmt.Errorf("proxy profile %q is not authorized for task %s (allowed: %s); the operator must add it to allowed_proxy_profiles (/proxy task set allowlist ...) — --yes/AutoApprove/bypassPermissions cannot widen this", profileID, taskRef(task), allowedList)
	}
	// Fail closed on a configuration error or an independent profile lock
	// (an earlier upstream failure on this profile).
	for _, st := range a.proxyRouter.Statuses() {
		if st.ID != profileID {
			continue
		}
		if st.Error != "" {
			return tools.ProxyRoute{}, fmt.Errorf("proxy profile %q is not usable: %s", profileID, st.Error)
		}
		if st.Locked {
			return tools.ProxyRoute{}, fmt.Errorf("proxy profile %q is locked after an upstream failure (%s); operator can run `/proxy profile reconnect %s`", profileID, st.LockReason, profileID)
		}
		scheme, host, _ := a.proxyRouter.ProfileEndpoint(profileID)
		return tools.ProxyRoute{ProfileID: profileID, Source: source, Scheme: scheme, Host: host, TaskID: task.ID}, nil
	}
	scheme, host, _ := a.proxyRouter.ProfileEndpoint(profileID)
	return tools.ProxyRoute{ProfileID: profileID, Source: source, Scheme: scheme, Host: host, TaskID: task.ID}, nil
}

func taskRef(task platform.Task) string {
	if strings.TrimSpace(task.IssueKey) != "" {
		return task.IssueKey + " (" + task.ID + ")"
	}
	return task.ID
}

func taskMatchesAllowedTasks(task platform.Task, allowed []string) bool {
	for _, candidate := range allowed {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			continue
		}
		if strings.EqualFold(candidate, task.ID) || strings.EqualFold(candidate, task.IssueKey) {
			return true
		}
	}
	return false
}

func proxyListContains(list []string, id string) bool {
	for _, item := range list {
		if strings.EqualFold(strings.TrimSpace(item), strings.TrimSpace(id)) {
			return true
		}
	}
	return false
}

// proxyAllowedSet returns the effective allowed set: allowed_proxy_profiles
// plus the task default (the operator-set default is always usable for its task).
func proxyAllowedSet(task platform.Task) []string {
	set := map[string]bool{}
	for _, id := range task.AllowedProxyProfiles {
		if id = strings.TrimSpace(id); id != "" {
			set[id] = true
		}
	}
	if def := strings.TrimSpace(task.DefaultProxyProfile); def != "" {
		set[def] = true
	}
	out := make([]string, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// proxyRouterTaskIDForRoute resolves the task that owns a route when the route
// itself did not carry one (defensive; ResolveProxyRoute normally sets TaskID).
func (a *App) proxyRouterTaskIDForRoute(ctx context.Context, route tools.ProxyRoute) string {
	if tid := strings.TrimSpace(route.TaskID); tid != "" {
		return tid
	}
	if scope := tools.ProxyRunScopeFrom(ctx); scope.TaskID != "" {
		return strings.TrimSpace(scope.TaskID)
	}
	return a.activeTaskID()
}

// DialProxyRoute routes a native-tool socket through the unified ProfileRouter
// dial path (same RoE/ScopePolicy/hostGuard/WAF/TrafficStore enforcement for
// the default route and every profile).
func (a *App) DialProxyRoute(ctx context.Context, route tools.ProxyRoute, targetForScope, addr string) (net.Conn, error) {
	if a == nil || a.proxyRouter == nil {
		return nil, fmt.Errorf("proxy routing is not initialized")
	}
	return a.proxyRouter.DialScoped(ctx, route.ProfileID, targetForScope, addr)
}

// ProxyRouteEnv points a Bash/session child environment at the profile
// gateway, keeping the global secret-env stripping already applied by the
// command env hook.
func (a *App) ProxyRouteEnv(ctx context.Context, route tools.ProxyRoute, env []string) ([]string, error) {
	if a == nil || a.proxyRouter == nil {
		if route.IsDefault() {
			return env, nil
		}
		return nil, fmt.Errorf("proxy routing is not initialized")
	}
	taskID := strings.TrimSpace(route.TaskID)
	if taskID == "" {
		taskID = a.proxyRouterTaskIDForRoute(ctx, route)
	}
	return a.proxyRouter.ApplyProfileEnv(ctx, route.ProfileID, taskID, env)
}

// BrowserProxyRoute returns the proxy URL for a browser launch. A named
// profile gets a short-lived per-session gateway (Chrome cannot answer a proxy
// auth challenge); the default route keeps the manager's base gateway URL.
func (a *App) BrowserProxyRoute(ctx context.Context, route tools.ProxyRoute) (string, func(), error) {
	if route.IsDefault() {
		return "", nil, nil
	}
	if a == nil || a.proxyRouter == nil {
		return "", nil, fmt.Errorf("proxy routing is not initialized")
	}
	taskID := strings.TrimSpace(route.TaskID)
	if taskID == "" {
		taskID = a.proxyRouterTaskIDForRoute(ctx, route)
	}
	gw, err := a.proxyRouter.NewBrowserSessionGateway(ctx, route.ProfileID, taskID)
	if err != nil {
		return "", nil, err
	}
	proxyURL := gw.HTTPProxyURL()
	return proxyURL, func() { a.proxyRouter.CloseBrowserSessionGateway(gw) }, nil
}

// auditProxyRouteSelection records a secret-free audit trail for every
// non-default route actually selected (execution override, run inheritance or
// task default). Only the profile id and scheme/host are recorded.
func (a *App) auditProxyRouteSelection(ctx context.Context, toolName string, route tools.ProxyRoute) {
	taskID := strings.TrimSpace(route.TaskID)
	if taskID == "" {
		taskID = a.activeTaskID()
	}
	detail := fmt.Sprintf("proxy_profile=%s source=%s endpoint=%s://%s tool=%s", route.ProfileID, route.Source, route.Scheme, route.Host, toolName)
	a.appendPolicyDecisionAudit(platform.DecisionAllow, "proxy.profile_route", detail, toolName, "")
	if a.platform == nil || taskID == "" {
		return
	}
	payload := map[string]any{
		"proxyProfile": route.ProfileID,
		"proxySource":  route.Source,
		"tool":         toolName,
	}
	if route.Scheme != "" {
		payload["proxyScheme"] = route.Scheme
	}
	if route.Host != "" {
		payload["proxyHost"] = route.Host
	}
	_, _ = a.platform.RecordActivity(ctx, platform.Activity{
		TaskID:  taskID,
		Kind:    platform.ActivityTool,
		Title:   "代理出口选择: " + route.ProfileID,
		Detail:  detail,
		Payload: payload,
	})
}

// proxyPermissionPrecheck is called from canUseTool BEFORE any auto-allow /
// bypass fast path. It enforces:
//   - structural proxy_profile rules (supported tool, browser open only,
//     node/via conflict) — explicit errors, never silent ignore;
//   - task policy mutations via configure_engagement require interactive-only
//     operator confirmation (never bypassed by --yes);
//   - effective route resolution for every supported network tool call
//     (allowlist, task binding, unknown profile, global lock) and the
//     secret-free audit record.
func (a *App) proxyPermissionPrecheck(ctx context.Context, toolName string, input json.RawMessage) (*types.PermissionDecision, error) {
	deny := func(msg string) *types.PermissionDecision {
		return &types.PermissionDecision{Behavior: types.PermissionBehaviorDeny, Message: msg}
	}
	if err := a.pwntermHomeReadBlock(toolName, input); err != nil {
		a.appendPolicyDecisionAudit(platform.DecisionDeny, "sensitive.pwnterm_home", err.Error(), toolName, "")
		return deny(err.Error()), nil
	}
	if err := tools.ValidateProxyProfileArg(toolName, input); err != nil {
		a.appendPolicyDecisionAudit(platform.DecisionDeny, "proxy.profile_arg", err.Error(), toolName, "")
		return deny(err.Error()), nil
	}
	if toolName == "configure_engagement" {
		var req tools.EngagementConfigRequest
		if json.Unmarshal(input, &req) == nil && (req.DefaultProxyProfile != nil || req.AllowedProxyProfiles != nil) {
			decision, err := a.proxyTaskPolicyGate(ctx, toolName, req)
			if decision != nil || err != nil {
				return decision, err
			}
		}
	}
	if !tools.ProxyProfileToolSupported(toolName) {
		return nil, nil
	}
	if toolName == "browser" {
		var in struct {
			Action string `json:"action"`
		}
		_ = json.Unmarshal(input, &in)
		// Proxy profiles bind at action=open; follow-up actions inherit the
		// session's bound profile and must not carry proxy_profile (already
		// rejected above if they do).
		if !strings.EqualFold(strings.TrimSpace(in.Action), "open") {
			return nil, nil
		}
	}
	requested, _, _ := tools.ExtractProxyProfileArg(input)
	scope := tools.ProxyRunScopeFrom(ctx)
	// Fleet node/via executions do not use the local task-default profile. Only
	// an explicit proxy_profile (or Agent run inheritance) conflicts with
	// node/via — those are handled by ValidateProxyProfileArg / the tool Call.
	// Skipping the local route resolution here keeps node/via tasks working
	// when the task has a default profile.
	node, via := tools.ExtractNodeViaArg(input)
	if requested == "" && scope.InheritedProfile == "" && (node != "" || via != "" || scope.RemotePinned) {
		return nil, nil
	}
	route, err := a.ResolveProxyRoute(ctx, tools.ProxyRouteRequest{
		ToolName:  toolName,
		Requested: requested,
		TaskID:    taskIDFromToolInput(input),
	})
	if err != nil {
		a.appendPolicyDecisionAudit(platform.DecisionDeny, "proxy.profile_route", err.Error(), toolName, "")
		return deny(err.Error()), nil
	}
	if !route.IsDefault() {
		a.auditProxyRouteSelection(ctx, toolName, route)
	}
	return nil, nil
}

// ProxyPermissionPrecheck is the exported host precheck used by external
// orchestrator/scheduler wiring (daemon/hub autopilot) so autonomous worker
// canUse callbacks cannot bypass proxy-profile allowlists, the global /proxy
// lock or the ~/.pwnterm guard.
func (a *App) ProxyPermissionPrecheck(ctx context.Context, toolName string, input json.RawMessage) (*types.PermissionDecision, error) {
	return a.proxyPermissionPrecheck(ctx, toolName, input)
}

// pwntermHomeReadBlock hard-blocks agent access to the entire PwnTerm home
// directory (~/.pwnterm, or PWNTERM_HOME), not just config.json: it holds
// operator proxy profile definitions (${ENV} references), provider credentials
// and other operator state. The block is independent of the taint guard (a
// fresh, untainted session cannot read or write these files through Read/
// Glob/Grep/Write/Edit/MultiEdit or via Bash/session commands). Touching the
// directory through shell commands is blocked as well because Bash is
// auto-allowed in default mode once its safety classifier passes.
func (a *App) pwntermHomeReadBlock(toolName string, input json.RawMessage) error {
	var pathFields, commandFields []string
	switch toolName {
	case constants.ToolFileRead:
		pathFields = []string{"target_file"}
	case constants.ToolFileWrite, constants.ToolFileEdit, "MultiEdit":
		pathFields = []string{"file_path"}
	case constants.ToolGlob:
		pathFields = []string{"target_directory", "pattern"}
	case constants.ToolGrep:
		pathFields = []string{"path", "glob", "pattern"}
	case constants.ToolBash:
		commandFields = []string{"command"}
	case "session_open":
		pathFields = []string{"cwd"}
		commandFields = []string{"command"}
	case "session_send", "session_exec":
		commandFields = []string{"input", "command"}
	case "plugin_install":
		// v3.5.1: the agent may propose a bundled plugin install, but the
		// c2-sliver config path must never point into the operator PwnTerm
		// home (~/.pwnterm / PWNTERM_HOME) or a symlink to it. Resolved with
		// the session cwd + symlink following by pwntermSensitivePath.
		pathFields = []string{"config"}
	case "ad_triage", "cloud_audit", "bin_triage":
		pathFields = []string{"path"}
	default:
		return nil
	}
	var fields map[string]json.RawMessage
	if len(input) == 0 || json.Unmarshal(input, &fields) != nil {
		return nil
	}
	cwd := ""
	if a != nil && a.config != nil {
		cwd = a.config.Cwd
	}
	// Path fields are resolved as filesystem paths (relative to the tool cwd,
	// with symlink resolution); command/input strings are matched textually
	// against the home path / env var / `.pwnterm` component. A literal command
	// like "printf ok" must NOT be treated as a relative path even when the
	// process cwd happens to be under PWNTERM_HOME (e.g. tests or operator cwd).
	blocked := false
	for _, name := range pathFields {
		raw, ok := fields[name]
		if !ok {
			continue
		}
		var value string
		if json.Unmarshal(raw, &value) == nil && value != "" && pwntermSensitivePath(value, cwd) {
			blocked = true
			break
		}
	}
	if !blocked {
		for _, name := range commandFields {
			raw, ok := fields[name]
			if !ok {
				continue
			}
			var value string
			if json.Unmarshal(raw, &value) == nil && value != "" && pwntermCommandTouchesHome(value) {
				blocked = true
				break
			}
		}
	}
	if blocked {
		return fmt.Errorf("access to the PwnTerm home directory (~/.pwnterm) is blocked for %s: operator proxy profiles/credentials and local config live there; ask the operator for the needed setting instead", toolName)
	}
	return nil
}

// pwntermCommandTouchesHome reports whether a shell/session command string
// references the PwnTerm home directory or its environment variable. It is
// deliberately conservative: `.pwnterm`, `PWNTERM_HOME` and the resolved home
// path (including the macOS /private symlink form) are treated as sensitive.
func pwntermCommandTouchesHome(value string) bool {
	lower := strings.ToLower(strings.TrimSpace(value))
	if lower == "" {
		return false
	}
	if strings.Contains(lower, ".pwnterm") || strings.Contains(lower, "pwnterm_home") {
		return true
	}
	layoutHome := filepath.Clean(storage.Current().Home)
	if layoutHome == "" || layoutHome == "." {
		return false
	}
	homes := []string{strings.ToLower(layoutHome)}
	if resolved, err := filepath.EvalSymlinks(layoutHome); err == nil && resolved != "" && resolved != layoutHome {
		homes = append(homes, strings.ToLower(filepath.Clean(resolved)))
	}
	for _, homeDir := range homes {
		if homeDir != "" && strings.Contains(lower, homeDir) {
			return true
		}
	}
	return false
}

// pwntermSensitivePath reports whether raw resolves under the PwnTerm home
// directory or references a .pwnterm path component.
func pwntermSensitivePath(raw, cwd string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false
	}
	raw = strings.TrimPrefix(raw, "file://")
	expanded := raw
	if strings.HasPrefix(expanded, "~/") || expanded == "~" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if expanded == "~" {
				expanded = home
			} else {
				expanded = filepath.Join(home, expanded[2:])
			}
		}
	}
	if strings.HasPrefix(expanded, "$HOME/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			expanded = filepath.Join(home, expanded[len("$HOME/"):])
		}
	}
	candidates := []string{expanded}
	if !filepath.IsAbs(expanded) {
		if cwd != "" {
			candidates = append(candidates, filepath.Join(cwd, expanded))
		}
		if wd, err := os.Getwd(); err == nil && wd != "" {
			candidates = append(candidates, filepath.Join(wd, expanded))
		}
	}
	layoutHome := filepath.Clean(storage.Current().Home)
	layoutHomes := []string{layoutHome}
	if resolved, err := filepath.EvalSymlinks(layoutHome); err == nil && resolved != layoutHome {
		// macOS /var → /private/var: compare against the resolved home too.
		layoutHomes = append(layoutHomes, resolved)
	}
	check := func(candidate string) bool {
		cleaned := filepath.Clean(candidate)
		for _, homeDir := range layoutHomes {
			if homeDir == "" || homeDir == "." {
				continue
			}
			if rel, err := filepath.Rel(homeDir, cleaned); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
				return true
			}
		}
		for _, part := range strings.Split(filepath.ToSlash(cleaned), "/") {
			if part == ".pwnterm" {
				return true
			}
		}
		return false
	}
	for _, candidate := range candidates {
		if check(candidate) {
			return true
		}
		// Follow symlinks (when the path exists) so a workspace symlink to
		// ~/.pwnterm cannot bypass the read guard.
		if resolved, err := filepath.EvalSymlinks(candidate); err == nil && check(resolved) {
			return true
		}
	}
	return false
}

func taskIDFromToolInput(input json.RawMessage) string {
	var fields struct {
		TaskID string `json:"task_id"`
	}
	_ = json.Unmarshal(input, &fields)
	return strings.TrimSpace(fields.TaskID)
}

// proxyTaskPolicyGate confirms a task default/allowlist mutation requested by
// the model. It is interactive-only so --yes / AutoApprove / bypassPermissions
// can never widen the task's egress authorization.
func (a *App) proxyTaskPolicyGate(ctx context.Context, toolName string, req tools.EngagementConfigRequest) (*types.PermissionDecision, error) {
	deny := func(msg string) *types.PermissionDecision {
		return &types.PermissionDecision{Behavior: types.PermissionBehaviorDeny, Message: msg}
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = "start_or_update"
	}
	if !proxyTaskPolicyActionAllowed(action) {
		msg := fmt.Sprintf("default_proxy_profile/allowed_proxy_profiles are only supported with action start_or_update, new or replace_scope (got %q)", action)
		return deny(msg), nil
	}
	if err := a.validateProxyTaskPolicyRequest(req); err != nil {
		return deny(err.Error()), nil
	}
	detail := proxyTaskPolicyDetail(req)
	if !a.confirmInteractiveOnly(ctx, toolName, detail, "Change task egress proxy default / allowlist (this narrows or widens which operator-defined proxy profiles the agent may use; --yes cannot bypass it)") {
		a.appendPolicyDecisionAudit(platform.DecisionDeny, "proxy.task_policy_change", "operator declined: "+detail, toolName, "")
		return deny("operator declined task proxy policy change: " + detail), nil
	}
	a.appendPolicyDecisionAudit(platform.DecisionAllow, "proxy.task_policy_change", detail, toolName, "")
	return nil, nil
}

func proxyTaskPolicyActionAllowed(action string) bool {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "", "start_or_update", "new", "replace_scope":
		return true
	default:
		return false
	}
}

func proxyTaskPolicyDetail(req tools.EngagementConfigRequest) string {
	parts := make([]string, 0, 2)
	if req.DefaultProxyProfile != nil {
		d := strings.TrimSpace(*req.DefaultProxyProfile)
		if d == "" {
			d = "(clear)"
		}
		parts = append(parts, "default_proxy_profile="+d)
	}
	if req.AllowedProxyProfiles != nil {
		parts = append(parts, "allowed_proxy_profiles=["+strings.Join(*req.AllowedProxyProfiles, ",")+"]")
	}
	return strings.Join(parts, "; ")
}

// validateProxyTaskPolicyRequest checks that every referenced profile exists.
func (a *App) validateProxyTaskPolicyRequest(req tools.EngagementConfigRequest) error {
	if req.DefaultProxyProfile != nil {
		id := strings.TrimSpace(*req.DefaultProxyProfile)
		if id != "" && !a.proxyProfileExists(id) {
			return fmt.Errorf("unknown default_proxy_profile %q; available profiles: %s", id, a.proxyAvailableProfilesText())
		}
	}
	if req.AllowedProxyProfiles != nil {
		for _, raw := range *req.AllowedProxyProfiles {
			id := strings.TrimSpace(raw)
			if id == "" {
				continue
			}
			if !a.proxyProfileExists(id) {
				return fmt.Errorf("unknown proxy profile %q in allowed_proxy_profiles; available profiles: %s", id, a.proxyAvailableProfilesText())
			}
		}
	}
	return nil
}

// applyProxyTaskPolicy computes the next (default, allowlist) with validation
// and the invariant default ∈ allowlist. It never silently drops a profile.
func (a *App) applyProxyTaskPolicy(existingDefault string, existingAllowed []string, req tools.EngagementConfigRequest) (string, []string, error) {
	nextDefault := strings.TrimSpace(existingDefault)
	if req.DefaultProxyProfile != nil {
		nextDefault = strings.TrimSpace(*req.DefaultProxyProfile)
	}
	nextAllowed := append([]string(nil), existingAllowed...)
	if req.AllowedProxyProfiles != nil {
		nextAllowed = append([]string(nil), (*req.AllowedProxyProfiles)...)
	}
	normalized := make([]string, 0, len(nextAllowed)+1)
	seen := map[string]bool{}
	for _, raw := range nextAllowed {
		id := strings.TrimSpace(raw)
		if id == "" || seen[id] {
			continue
		}
		if !a.proxyProfileExists(id) {
			return "", nil, fmt.Errorf("unknown proxy profile %q in allowed_proxy_profiles; available profiles: %s", id, a.proxyAvailableProfilesText())
		}
		seen[id] = true
		normalized = append(normalized, id)
	}
	if nextDefault != "" {
		if !a.proxyProfileExists(nextDefault) {
			return "", nil, fmt.Errorf("unknown default_proxy_profile %q; available profiles: %s", nextDefault, a.proxyAvailableProfilesText())
		}
		if !seen[nextDefault] {
			// A task default is always usable for its task; keep the stored
			// allowlist consistent by including it.
			normalized = append(normalized, nextDefault)
		}
	}
	sort.Strings(normalized)
	return nextDefault, normalized, nil
}

// stripProxySecretEnv removes every environment variable referenced as ${ENV}
// by any operator-defined proxy profile from a subprocess environment baseline
// (Bash, persistent sessions, MCP children). The model therefore cannot read
// proxy credentials via `env`.
func (a *App) stripProxySecretEnv(env []string) []string {
	if a == nil || a.proxyRouter == nil {
		return env
	}
	names := a.proxyRouter.SecretEnvNames()
	if len(names) == 0 {
		return env
	}
	blocked := make(map[string]bool, len(names))
	for _, n := range names {
		blocked[strings.ToUpper(strings.TrimSpace(n))] = true
	}
	out := make([]string, 0, len(env))
	for _, entry := range env {
		key, _, ok := strings.Cut(entry, "=")
		if ok && blocked[strings.ToUpper(strings.TrimSpace(key))] {
			continue
		}
		out = append(out, entry)
	}
	return out
}

// --- /proxy profiles & /proxy task operator commands ------------------------

func (a *App) proxyProfilesCommand(args []string) string {
	if a.proxyRouter == nil {
		return "proxy profiles unavailable (egress gateway not initialized)"
	}
	if len(args) > 0 {
		switch strings.ToLower(strings.TrimSpace(args[0])) {
		case "list", "ls", "status":
			// fall through to listing
		case "reconnect", "retry", "unlock", "reset":
			if len(args) < 2 {
				return "usage: /proxy profile reconnect <id>"
			}
			st, err := a.proxyRouter.ReconnectProfile(context.Background(), strings.TrimSpace(args[1]))
			if err != nil {
				return "✗ Proxy profile reconnect failed (still fail-closed): " + err.Error()
			}
			endpoint := st.Scheme + "://" + st.Host
			if endpoint == "://" {
				endpoint = "(invalid config)"
			}
			return fmt.Sprintf("✓ Proxy profile %q reconnected/unlocked: %s", st.ID, endpoint)
		default:
			return "usage: /proxy profiles | /proxy profile reconnect <id>"
		}
	}
	return a.proxyProfilesText()
}

func (a *App) proxyProfilesText() string {
	var b strings.Builder
	if a.egressGateway != nil {
		st := a.egressGateway.UpstreamStatus()
		state := "direct (no global /proxy pinned)"
		switch {
		case st.Locked:
			state = "LOCKED (kill-switch engaged — all profile overrides denied)"
		case st.Enabled:
			state = "pinned " + st.URL
		}
		fmt.Fprintf(&b, "Global /proxy route: %s\n", state)
	}
	statuses := a.proxyRouter.Statuses()
	if len(statuses) == 0 {
		b.WriteString("No proxy profiles configured. Add operator-defined entries under \"proxyProfiles\" in the 0600 ~/.pwnterm/config.json (see `/proxy profiles` and the built-in pwnterm-settings reference) and restart pwnterm.\n")
	} else {
		fmt.Fprintf(&b, "Proxy profiles (%d configured; secrets never shown):\n", len(statuses))
		for _, st := range statuses {
			endpoint := "(invalid config)"
			if st.Scheme != "" || st.Host != "" {
				endpoint = st.Scheme + "://" + st.Host
			}
			state := "configured"
			if st.Error != "" {
				state = "config-error"
			} else if st.Locked {
				state = "LOCKED"
			} else if st.Active {
				state = "active"
			}
			fmt.Fprintf(&b, "- %-16s %-34s remote_dns=%-5v auth=%-3v state=%s\n", st.ID, endpoint, st.RemoteDNS, st.HasAuth, state)
			if st.Description != "" {
				fmt.Fprintf(&b, "    %s\n", st.Description)
			}
			if len(st.AllowedTasks) > 0 {
				fmt.Fprintf(&b, "    allowedTasks: %s\n", strings.Join(st.AllowedTasks, ", "))
			}
			if st.Error != "" {
				fmt.Fprintf(&b, "    error: %s\n", st.Error)
			}
			if st.Locked && st.LockReason != "" {
				fmt.Fprintf(&b, "    lock: %s (recover: /proxy profile reconnect %s)\n", st.LockReason, st.ID)
			}
		}
	}
	a.taskMu.RLock()
	curTask := a.task
	var curTaskCopy platform.Task
	if curTask != nil {
		curTaskCopy = *curTask
	}
	a.taskMu.RUnlock()
	if curTask != nil {
		b.WriteString(a.proxyTaskSummary(curTaskCopy))
	} else {
		b.WriteString("Task proxy binding: no task bound (single overrides are denied until a task is bound).\n")
	}
	b.WriteString("Use `proxy_profile=<id>` on http_request, traffic_replay_matrix, WebFetch, Bash, session_open, browser open (session), or Agent/browser_agent (run inheritance).\n")
	return b.String()
}

func (a *App) proxyTaskSummary(task platform.Task) string {
	def := strings.TrimSpace(task.DefaultProxyProfile)
	allowed := proxyAllowedSet(task)
	if def == "" && len(allowed) == 0 {
		return fmt.Sprintf("Task %s proxy binding: none (global /proxy route only).\n", taskRef(task))
	}
	if def == "" {
		def = "(none)"
	}
	return fmt.Sprintf("Task %s proxy binding: default=%s allowed=[%s]\n", taskRef(task), def, strings.Join(allowed, ", "))
}

func (a *App) proxyTaskCommand(args []string) string {
	if a.platform == nil {
		return "proxy task unavailable: engagement workspace is not initialized"
	}
	a.taskMu.RLock()
	cur := a.task
	a.taskMu.RUnlock()
	if cur == nil {
		return "no task bound; bind a task first (e.g. /task switch PWN-1 or configure_engagement)"
	}
	sub := ""
	if len(args) > 0 {
		sub = strings.ToLower(strings.TrimSpace(args[0]))
	}
	switch sub {
	case "", "show", "status":
		return a.proxyTaskSummary(*cur) + "Use `/proxy task set default <id|none>` or `/proxy task set allowlist <id,id|none>` (operator only; `/proxy task clear` resets both)."
	case "clear":
		return a.applyProxyTaskOperatorUpdate(*cur, "", []string{}, true, true)
	case "set":
		if len(args) < 3 {
			return "usage: /proxy task set default <id|none> | /proxy task set allowlist <id,id|none> | /proxy task clear"
		}
		nextDefault := cur.DefaultProxyProfile
		nextAllowed := append([]string(nil), cur.AllowedProxyProfiles...)
		setDefault, setAllowed := false, false
		rest := args[1:]
		for len(rest) > 0 {
			key := strings.ToLower(strings.TrimSpace(rest[0]))
			if len(rest) < 2 {
				return "usage: /proxy task set default <id|none> | /proxy task set allowlist <id,id|none>"
			}
			val := strings.TrimSpace(rest[1])
			rest = rest[2:]
			switch key {
			case "default", "proxy_profile", "profile":
				nextDefault = val
				setDefault = true
				if strings.EqualFold(val, "none") || strings.EqualFold(val, "clear") || strings.EqualFold(val, "off") {
					nextDefault = ""
				}
			case "allowlist", "allowed", "allowed_profiles", "allowed_proxy_profiles":
				setAllowed = true
				nextAllowed = nil
				if !(strings.EqualFold(val, "none") || strings.EqualFold(val, "clear") || strings.EqualFold(val, "off")) {
					for _, part := range strings.Split(val, ",") {
						if id := strings.TrimSpace(part); id != "" {
							nextAllowed = append(nextAllowed, id)
						}
					}
				}
			default:
				return "usage: /proxy task set default <id|none> | /proxy task set allowlist <id,id|none>"
			}
		}
		if !setDefault && !setAllowed {
			return "usage: /proxy task set default <id|none> | /proxy task set allowlist <id,id|none>"
		}
		return a.applyProxyTaskOperatorUpdate(*cur, nextDefault, nextAllowed, setDefault, setAllowed)
	default:
		return "usage: /proxy task [show] | /proxy task set default <id|none> | /proxy task set allowlist <id,id|none> | /proxy task clear"
	}
}

func (a *App) applyProxyTaskOperatorUpdate(cur platform.Task, nextDefault string, nextAllowed []string, setDefault, setAllowed bool) string {
	req := tools.EngagementConfigRequest{}
	if setDefault {
		req.DefaultProxyProfile = &nextDefault
	}
	if setAllowed {
		req.AllowedProxyProfiles = &nextAllowed
	}
	def, allowed, err := a.applyProxyTaskPolicy(cur.DefaultProxyProfile, cur.AllowedProxyProfiles, req)
	if err != nil {
		return "✗ " + err.Error()
	}
	updated, err := a.platform.Store().UpdateTask(context.Background(), cur.ID, platform.UpdateTaskInput{
		DefaultProxyProfile:  &def,
		AllowedProxyProfiles: &allowed,
	})
	if err != nil {
		return "✗ update task proxy binding: " + err.Error()
	}
	a.taskMu.Lock()
	if a.task != nil && a.task.ID == updated.ID {
		a.task = &updated
	}
	a.taskMu.Unlock()
	_, _ = a.platform.RecordActivity(context.Background(), platform.Activity{
		TaskID:  updated.ID,
		Kind:    platform.ActivityTask,
		Title:   "更新任务代理出口绑定",
		Detail:  fmt.Sprintf("default_proxy_profile=%q allowed_proxy_profiles=[%s]", def, strings.Join(allowed, ", ")),
		Payload: map[string]any{"defaultProxyProfile": def, "allowedProxyProfiles": allowed, "by": "operator"},
	})
	return "✓ " + a.proxyTaskSummary(updated)
}
