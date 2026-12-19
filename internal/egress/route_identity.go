package egress

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"strings"
)

// boundTaskContextKey carries the engagement task a listener gateway request is
// bound to. Task-scoped proxy credentials (or a per-session fixed task binding)
// put it on the request context so the host's Resolver/RoEResolver enforce that
// task's ScopePolicy/RoE and TrafficStore rows are attributed to it — never to
// whichever task happens to be active in the UI.
type boundTaskContextKey struct{}

// WithBoundTask returns ctx carrying taskID as the egress-bound task.
func WithBoundTask(ctx context.Context, taskID string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return ctx
	}
	return context.WithValue(ctx, boundTaskContextKey{}, taskID)
}

// BoundTaskFromContext returns the listener-bound task id, if any.
func BoundTaskFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(boundTaskContextKey{}).(string)
	return strings.TrimSpace(v)
}

// IssueTaskToken registers (or returns the existing) per-task proxy credential
// for an authenticated listener gateway. The caller places the token in a child
// process's proxy URL as the password; the listener maps the token back to
// taskID instead of trusting a client-supplied username.
func (g *Gateway) IssueTaskToken(taskID string) string {
	if g == nil {
		return ""
	}
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return ""
	}
	g.taskTokenMu.Lock()
	defer g.taskTokenMu.Unlock()
	if g.taskTokens == nil {
		g.taskTokens = make(map[string]string)
	}
	if g.taskTokensByTask == nil {
		g.taskTokensByTask = make(map[string]string)
	}
	if token, ok := g.taskTokensByTask[taskID]; ok {
		return token
	}
	token := randomProxyToken()
	g.taskTokens[token] = taskID
	g.taskTokensByTask[taskID] = token
	return token
}

func (g *Gateway) lookupTaskToken(token string) (string, bool) {
	g.taskTokenMu.RLock()
	defer g.taskTokenMu.RUnlock()
	taskID, ok := g.taskTokens[token]
	return taskID, ok
}

// proxyAuthConfigured reports whether the listener requires proxy credentials
// (either the gateway's static token or any issued per-task token). The base
// global gateway has neither and keeps its existing unauthenticated behaviour.
func (g *Gateway) proxyAuthConfigured() bool {
	if g == nil {
		return false
	}
	if g.cfg.AuthToken != "" {
		return true
	}
	g.taskTokenMu.RLock()
	n := len(g.taskTokens)
	g.taskTokenMu.RUnlock()
	return n > 0
}

// authenticateProxyToken maps a presented proxy credential password to the
// task it binds. ok=false means authentication failed; ok=true with taskID ""
// means a static (unbound) gateway token.
func (g *Gateway) authenticateProxyToken(token string) (taskID string, ok bool) {
	token = strings.TrimSpace(token)
	if token == "" {
		return "", false
	}
	if tid, found := g.lookupTaskToken(token); found {
		return tid, true
	}
	if g.cfg.AuthToken != "" && subtle.ConstantTimeCompare([]byte(token), []byte(g.cfg.AuthToken)) == 1 {
		return "", true
	}
	return "", false
}

// proxyAuthIdentity parses an HTTP Proxy-Authorization header and returns the
// bound task (may be "") plus whether authentication succeeded. The username is
// ignored: task binding comes only from the server-issued token lookup.
func (g *Gateway) proxyAuthIdentity(header string) (taskID string, ok bool) {
	if !g.proxyAuthConfigured() {
		return "", true
	}
	parts := strings.SplitN(strings.TrimSpace(header), " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Basic") {
		return "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(parts[1]))
	if err != nil {
		return "", false
	}
	_, password, found := strings.Cut(string(decoded), ":")
	if !found {
		return "", false
	}
	return g.authenticateProxyToken(password)
}

// socksAuthIdentity validates SOCKS5 username/password auth; the password is
// the server-issued token and maps back to the bound task.
func (g *Gateway) socksAuthIdentity(password string) (string, bool) {
	if !g.proxyAuthConfigured() {
		return "", true
	}
	return g.authenticateProxyToken(password)
}

// boundTaskContext returns ctx carrying the task authenticated by the proxy
// credential, or the listener's fixed task binding (per-session browser
// gateway) when no credential task is present.
func (g *Gateway) boundTaskContext(ctx context.Context, credentialTaskID string) (context.Context, string) {
	taskID := strings.TrimSpace(credentialTaskID)
	if taskID == "" {
		taskID = strings.TrimSpace(g.cfg.BoundTaskID)
	}
	if taskID == "" {
		return ctx, ""
	}
	return WithBoundTask(ctx, taskID), taskID
}
