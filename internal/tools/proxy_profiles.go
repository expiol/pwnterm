package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
)

// ProxyRoute is the resolved egress route for one tool execution/run. It is
// produced by the host-installed ProxyRouteResolver and carries only the
// operator-defined profile id and its secret-free scheme/host for attribution.
type ProxyRoute struct {
	ProfileID string
	// Source is "execution" (explicit tool arg), "agent-inherit" (run-level
	// Agent/browser_agent inheritance), "task-default" (task binding) or
	// "global" (current /proxy behaviour).
	Source string
	Scheme string
	Host   string
	// TaskID is the engagement task the route was authorized for (empty for the
	// unattached global route). Used for audit attribution.
	TaskID string
}

// IsDefault reports whether this route uses the default/global egress path.
func (r ProxyRoute) IsDefault() bool { return strings.TrimSpace(r.ProfileID) == "" }

// ProxyRouteRequest is what a tool (or the permission gate) asks the host to
// resolve/validate. TaskID may be empty; the host then falls back to the run
// scope in ctx and finally the active task.
type ProxyRouteRequest struct {
	ToolName  string
	Requested string
	Inherited string
	TaskID    string
}

// ProxyRouteResolver is implemented by the CLI host. It validates the
// task-default/allowed_proxy_profiles policy, enforces the global /proxy
// kill-switch lock, and provides the unified egress dial/env/browser paths.
type ProxyRouteResolver interface {
	ResolveProxyRoute(ctx context.Context, req ProxyRouteRequest) (ProxyRoute, error)
	DialProxyRoute(ctx context.Context, route ProxyRoute, targetForScope, addr string) (net.Conn, error)
	ProxyRouteEnv(ctx context.Context, route ProxyRoute, env []string) ([]string, error)
	// BrowserProxyRoute returns an HTTP proxy URL for a browser launch. For
	// named profiles the host creates a short-lived per-session gateway and
	// returns its cleanup func; for the default route it returns "" + nil.
	BrowserProxyRoute(ctx context.Context, route ProxyRoute) (proxyURL string, closeFn func(), err error)
}

// proxyProfileTools is the closed set of tool surfaces that understand the
// named-profile execution override. Passing proxy_profile to any other tool is
// an explicit error (never silently ignored).
var proxyProfileTools = map[string]bool{
	"http_request":          true,
	"traffic_replay_matrix": true,
	"raw_http_request":      true,
	"http_race_probe":       true,
	"ws_probe":              true,
	"WebFetch":              true,
	"Bash":                  true,
	"session_open":          true,
	"Agent":                 true,
	"browser_agent":         true,
	"browser":               true,
}

// ProxyProfileToolSupported reports whether toolName accepts proxy_profile.
func ProxyProfileToolSupported(toolName string) bool {
	return proxyProfileTools[strings.TrimSpace(toolName)]
}

// SupportedProxyProfileTools returns the sorted supported tool names for
// error messages/help.
func SupportedProxyProfileTools() []string {
	out := make([]string, 0, len(proxyProfileTools))
	for name := range proxyProfileTools {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

var proxyRouteMu sync.RWMutex
var proxyRouteResolver ProxyRouteResolver

// SetProxyRouteResolver installs the host route resolver used by every
// proxy-profile-aware tool. Passing nil restores legacy/no-profile behaviour.
func SetProxyRouteResolver(r ProxyRouteResolver) {
	proxyRouteMu.Lock()
	proxyRouteResolver = r
	proxyRouteMu.Unlock()
}

func currentProxyRouteResolver() ProxyRouteResolver {
	proxyRouteMu.RLock()
	r := proxyRouteResolver
	proxyRouteMu.RUnlock()
	return r
}

// ProxyRunScope is the per-run proxy context set by the host for an Agent /
// browser_agent run: the resolved task id and the run-level inherited profile.
// Child tool calls can override with an explicitly allowed profile.
type ProxyRunScope struct {
	TaskID           string
	RunID            string
	InheritedProfile string
	// RemotePinned is true when this run is pinned to a Fleet node or relay
	// (via): local task-default proxy profiles must not be applied to its tool
	// calls (they execute on the remote node/relay instead). Explicit
	// proxy_profile / Agent run inheritance still conflict with node/via and are
	// rejected by the tools.
	RemotePinned bool
	// Delegated marks a sub-agent / autonomous-worker run context. It is set by
	// the host even when the run has no task bound (TaskID empty), so
	// operator-approval-only tools such as plugin_install can deny delegated
	// runs by context rather than relying only on TaskID or tool visibility.
	Delegated bool
}

type proxyRunScopeKey struct{}

// WithProxyRunScope attaches the run-level proxy context to ctx.
func WithProxyRunScope(ctx context.Context, scope ProxyRunScope) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, proxyRunScopeKey{}, scope)
}

// ProxyRunScopeFrom returns the run-level proxy context, if any.
func ProxyRunScopeFrom(ctx context.Context) ProxyRunScope {
	if ctx == nil {
		return ProxyRunScope{}
	}
	scope, _ := ctx.Value(proxyRunScopeKey{}).(ProxyRunScope)
	return scope
}

// WithProxyTaskScope re-scopes ctx to a specific engagement task id while
// preserving any run-level inherited profile. HTTP tools use it so the host's
// egress policy resolvers enforce the task the tool call actually targets
// (including explicit task_id overrides in sub-agents), not just the active UI
// task.
func WithProxyTaskScope(ctx context.Context, taskID string) context.Context {
	scope := ProxyRunScopeFrom(ctx)
	scope.TaskID = strings.TrimSpace(taskID)
	return WithProxyRunScope(ctx, scope)
}

// ExtractProxyProfileArg extracts a top-level proxy_profile override from raw
// tool args. present is true only when a non-empty override was supplied.
func ExtractProxyProfileArg(input json.RawMessage) (value string, present bool, err error) {
	if len(strings.TrimSpace(string(input))) == 0 {
		return "", false, nil
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(input, &fields) != nil {
		return "", false, nil
	}
	raw, ok := fields["proxy_profile"]
	if !ok {
		return "", false, nil
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" || trimmed == `""` {
		return "", false, nil
	}
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", false, fmt.Errorf("proxy_profile must be a string profile id")
	}
	value = strings.TrimSpace(value)
	return value, value != "", nil
}

// ExtractNodeViaArg extracts the generic node/via args (used to reject
// node/via + proxy_profile combinations explicitly instead of ignoring one).
func ExtractNodeViaArg(input json.RawMessage) (node, via string) {
	if len(strings.TrimSpace(string(input))) == 0 {
		return "", ""
	}
	var fields struct {
		Node string `json:"node"`
		Via  string `json:"via"`
	}
	if json.Unmarshal(input, &fields) != nil {
		return "", ""
	}
	return strings.TrimSpace(fields.Node), strings.TrimSpace(fields.Via)
}

// ValidateProxyProfileArg enforces the supported-tool and node/via-conflict
// rules for a tool call. It returns nil when the tool call does not use
// proxy_profile, or when the override is structurally valid; policy checks
// (allowlist, global lock, unknown profile) are performed by the host resolver.
func ValidateProxyProfileArg(toolName string, input json.RawMessage) error {
	profile, present, err := ExtractProxyProfileArg(input)
	if err != nil {
		return err
	}
	if !present {
		return nil
	}
	if !ProxyProfileToolSupported(toolName) {
		return fmt.Errorf("proxy_profile is not supported by tool %q (supported: %s); raw proxy URLs are never accepted and unsupported tools are rejected explicitly", toolName, strings.Join(SupportedProxyProfileTools(), ", "))
	}
	node, via := ExtractNodeViaArg(input)
	if node != "" || via != "" {
		return fmt.Errorf("proxy_profile %q cannot be combined with node/via (node=%q via=%q); remote Fleet/drone proxy profiles are not supported in this slice", profile, node, via)
	}
	if toolName == "browser" {
		var b struct {
			Action string `json:"action"`
		}
		_ = json.Unmarshal(input, &b)
		if !strings.EqualFold(strings.TrimSpace(b.Action), "open") {
			return fmt.Errorf("proxy_profile is only supported with browser action=open (session-level binding); a browser session's proxy profile is immutable, so close and reopen to switch")
		}
	}
	return nil
}

// resolveProxyRouteForTool resolves the effective route for a tool Call. When
// no ProxyRouteResolver is installed (unit tests / headless hosts) it returns
// ok=false for the default route and an explicit error for an override
// request, so a caller can fall back to the legacy dial path without silently
// ignoring a profile.
func resolveProxyRouteForTool(ctx context.Context, toolName, requested, taskID string, remote bool) (route ProxyRoute, ok bool, err error) {
	r := currentProxyRouteResolver()
	requested = strings.TrimSpace(requested)
	scope := ProxyRunScopeFrom(ctx)
	if strings.TrimSpace(taskID) == "" {
		taskID = scope.TaskID
	}
	if remote && requested == "" && strings.TrimSpace(scope.InheritedProfile) == "" {
		// Fleet node/via execution (or a node-pinned run): the local
		// task-default profile must NOT be applied — the call runs on the
		// remote node/relay. Only an explicit override (or Agent run
		// inheritance) conflicts with node/via and the caller reports that as
		// an explicit error. Return the default route with ok=false so tools
		// keep their legacy node/via dial paths and do not error out.
		return ProxyRoute{Source: "global", TaskID: taskID}, false, nil
	}
	if r == nil {
		if requested != "" {
			return ProxyRoute{}, false, fmt.Errorf("proxy_profile %q requested, but proxy profiles are not configured in this host", requested)
		}
		return ProxyRoute{}, false, nil
	}
	route, err = r.ResolveProxyRoute(ctx, ProxyRouteRequest{
		ToolName:  toolName,
		Requested: requested,
		Inherited: scope.InheritedProfile,
		TaskID:    taskID,
	})
	if err != nil {
		return ProxyRoute{}, false, err
	}
	return route, true, nil
}
