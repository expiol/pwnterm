package tools

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/browser"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
)

const (
	toolIdentitySession = "identity_session"
	toolIDFlowGraph     = "id_flow_graph"
	toolVulnIntel       = "vuln_intel"
)

// identityRenewalRecipe defines an in-scope HTTP refresh step that rotates
// expired JWT/Bearer tokens or session cookies in Go memory without exposing
// raw secrets to model stdout.
type identityRenewalRecipe struct {
	Method        string            `json:"method,omitempty"`
	URL           string            `json:"url"`
	Headers       map[string]string `json:"headers,omitempty"`
	Body          string            `json:"body,omitempty"`
	TokenJSONPath string            `json:"token_json_path,omitempty"`
	TargetHeader  string            `json:"target_header,omitempty"`
	HeaderPrefix  string            `json:"header_prefix,omitempty"`
	AdoptCookies  bool              `json:"adopt_cookies,omitempty"`
}

// =============================================================================
// 1. identity_session (Browser-to-Identity Sync, Canary Health Probe & Auto-Renewal)
// =============================================================================

type identitySessionTool struct {
	*BaseTool
	set                *platformToolset
	browser            *browser.Manager
	extractBrowserAuth func(ctx context.Context, sessionID string) (string, browser.AuthMaterial, error)
}

func newIdentitySessionTool(set *platformToolset, browserMgr *browser.Manager) *identitySessionTool {
	return &identitySessionTool{
		BaseTool: newPlatformBase(
			toolIdentitySession,
			"Manage authenticated role lifecycle: sync_from_browser (extract HttpOnly cookies + localStorage/sessionStorage Bearer/JWT tokens from a live browser session directly into identities without echoing secrets), "+
				"configure_lifecycle (attach tenant, canary_url, expected_status/marker, and an HTTP renewal_recipe), probe_health (verify session liveness via canary_url), or renew (execute renewal_recipe and bump session_version).",
			identitySessionSchema(),
		),
		set:     set,
		browser: browserMgr,
	}
}

func identitySessionSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"task_id": map[string]any{"type": "string", "description": "Optional task id (defaults to active task)"},
			"action": map[string]any{
				"type":        "string",
				"enum":        []string{"sync_from_browser", "configure_lifecycle", "probe_health", "renew"},
				"description": "Operation to perform.",
			},
			"role_name": map[string]any{
				"type":        "string",
				"description": "Target identity role_name (e.g. 'user_a', 'admin', 'tenant_b_member').",
			},
			"browser_session_id": map[string]any{
				"type":        "string",
				"description": "For sync_from_browser: browser session_id (omit to use the most recently opened local browser session).",
			},
			"storage_token_key": map[string]any{
				"type":        "string",
				"description": "For sync_from_browser: optional specific localStorage/sessionStorage key to promote to Authorization: Bearer (auto-detected when omitted).",
			},
			"target_header": map[string]any{
				"type":        "string",
				"description": "Header to receive extracted storage token (default 'Authorization' with 'Bearer ' prefix).",
			},
			"tenant": map[string]any{
				"type":        "string",
				"description": "Optional tenant/organization identifier associated with this role.",
			},
			"canary_url": map[string]any{
				"type":        "string",
				"description": "In-scope URL (e.g. https://api.example.com/api/v1/me) used to verify that the session is still authenticated.",
			},
			"expected_status": map[string]any{
				"type":        "integer",
				"description": "Expected HTTP status on canary_url when healthy (default 200).",
			},
			"expected_marker": map[string]any{
				"type":        "string",
				"description": "Optional substring expected in healthy canary response body.",
			},
			"auto_renew": map[string]any{
				"type":        "boolean",
				"description": "For probe_health: automatically run renewal_recipe if the canary check detects session expiry (default true).",
			},
			"renewal_recipe": map[string]any{
				"type":        "object",
				"description": "In-scope HTTP token/cookie refresh specification.",
				"properties": map[string]any{
					"method":          map[string]any{"type": "string", "description": "HTTP method (default POST)"},
					"url":             map[string]any{"type": "string", "description": "In-scope refresh endpoint URL"},
					"headers":         map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
					"body":            map[string]any{"type": "string"},
					"token_json_path": map[string]any{"type": "string", "description": "JSON dot path to rotated token (e.g. 'data.access_token' or 'token')"},
					"target_header":   map[string]any{"type": "string", "description": "Header to update with rotated token (default 'Authorization')"},
					"header_prefix":   map[string]any{"type": "string", "description": "Prefix before token value (default 'Bearer ' when target_header is Authorization)"},
					"adopt_cookies":   map[string]any{"type": "boolean", "description": "Merge Set-Cookie values from refresh response into identity cookies_raw (default true)"},
				},
			},
		},
		"required": []string{"action", "role_name"},
	}
}

func (t *identitySessionTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	if t == nil || t.set == nil || t.set.service == nil {
		return nil, fmt.Errorf("workspace is not available")
	}
	var in struct {
		TaskID           string                 `json:"task_id"`
		Action           string                 `json:"action"`
		RoleName         string                 `json:"role_name"`
		BrowserSessionID string                 `json:"browser_session_id"`
		StorageTokenKey  string                 `json:"storage_token_key"`
		TargetHeader     string                 `json:"target_header"`
		Tenant           string                 `json:"tenant"`
		CanaryURL        string                 `json:"canary_url"`
		ExpectedStatus   int                    `json:"expected_status"`
		ExpectedMarker   string                 `json:"expected_marker"`
		AutoRenew        *bool                  `json:"auto_renew"`
		RenewalRecipe    *identityRenewalRecipe `json:"renewal_recipe"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, fmt.Errorf("invalid identity_session input: %w", err)
	}
	roleName := strings.TrimSpace(in.RoleName)
	if roleName == "" || isUnauthRoleLabel(roleName) {
		return nil, fmt.Errorf("role_name must be a non-empty authenticated role name")
	}

	taskID, err := t.set.resolveTask(in.TaskID)
	if err != nil {
		return nil, err
	}
	ctx = WithProxyTaskScope(ctx, taskID)
	store := t.set.service.Store()
	task, err := store.GetTask(ctx, taskID)
	if err != nil {
		return nil, err
	}

	switch strings.ToLower(strings.TrimSpace(in.Action)) {
	case "sync_from_browser":
		if len(task.ScopePolicy.Include) == 0 {
			return nil, fmt.Errorf("task %s has no authorized scope; add scope before syncing browser credentials", task.ID)
		}
		var sessID string
		var mat browser.AuthMaterial
		if t.extractBrowserAuth != nil {
			var merr error
			sessID, mat, merr = t.extractBrowserAuth(ctx, in.BrowserSessionID)
			if merr != nil {
				return nil, fmt.Errorf("extract browser auth material: %w", merr)
			}
		} else {
			if t.browser == nil {
				return nil, fmt.Errorf("browser manager is unavailable in this session")
			}
			sess, serr := resolveLocalBrowserSession(t.browser, in.BrowserSessionID)
			if serr != nil {
				return nil, serr
			}
			var merr error
			mat, merr = sess.ExtractAuthMaterial(ctx)
			if merr != nil {
				return nil, fmt.Errorf("extract browser auth material: %w", merr)
			}
			sessID = sess.ID
		}

		pageURL := strings.TrimSpace(mat.PageURL)
		if pageURL == "" {
			return nil, fmt.Errorf("browser session %s has empty page_url; navigate to an in-scope target before syncing credentials", sessID)
		}
		pageParsed, perr := url.Parse(pageURL)
		if perr != nil || pageParsed.Host == "" || (pageParsed.Scheme != "http" && pageParsed.Scheme != "https") {
			return nil, fmt.Errorf("browser session %s page_url %q is not an http(s) URL", sessID, platform.RedactURL(pageURL))
		}
		if ok, reason := platform.EvaluateScope(task.ScopePolicy, pageURL); !ok {
			return nil, fmt.Errorf("browser session %s page_url %q is outside authorized scope (%s)", sessID, platform.RedactURL(pageURL), reason)
		}
		if gerr := enforceTargetGate(ctx, store, taskID, pageURL); gerr != nil {
			return nil, gerr
		}
		if strings.TrimSpace(in.CanaryURL) != "" {
			if ok, reason := platform.EvaluateScope(task.ScopePolicy, in.CanaryURL); !ok {
				return nil, fmt.Errorf("canary_url is outside authorized scope (%s)", reason)
			}
		}

		// Preserve existing headers/lifecycle metadata if identity already exists.
		existing, _ := store.GetIdentityByRole(ctx, taskID, roleName)
		hdrs := make(map[string]string, len(existing.Headers)+2)
		for k, v := range existing.Headers {
			hdrs[k] = v
		}

		var cookiePairs []string
		var cookieNames []string
		for _, c := range mat.Cookies {
			name := strings.TrimSpace(c.Name)
			val := strings.TrimSpace(c.Value)
			if name == "" || val == "" || strings.ContainsAny(name, ";\r\n\x00=") || strings.ContainsAny(val, ";\r\n\x00") {
				continue
			}
			if !cookieAllowedForPageAndScope(task.ScopePolicy, pageParsed, c.Domain) {
				continue
			}
			cookiePairs = append(cookiePairs, name+"="+val)
			cookieNames = append(cookieNames, name)
		}
		sort.Strings(cookieNames)
		cookiesRaw := existing.CookiesRaw
		if len(cookiePairs) > 0 {
			cookiesRaw = strings.Join(cookiePairs, "; ")
		}

		promotedKey, promotedVal := pickBestStorageToken(mat.StorageTokens, in.StorageTokenKey)
		targetHdr := strings.TrimSpace(in.TargetHeader)
		if targetHdr == "" {
			targetHdr = "Authorization"
		}
		if promotedVal != "" {
			if strings.EqualFold(targetHdr, "Authorization") && !strings.Contains(promotedVal, " ") {
				hdrs[targetHdr] = "Bearer " + promotedVal
			} else {
				hdrs[targetHdr] = promotedVal
			}
		}

		kind := existing.Kind
		if promotedVal != "" {
			kind = "bearer"
		} else if cookiesRaw != "" {
			kind = "cookie"
		} else if kind == "" {
			kind = "header_set"
		}

		saved, uerr := store.UpsertIdentity(ctx, platform.Identity{
			TaskID:         taskID,
			RoleName:       roleName,
			Kind:           kind,
			Headers:        hdrs,
			CookiesRaw:     cookiesRaw,
			Tenant:         firstNonEmptyString(in.Tenant, existing.Tenant),
			CanaryURL:      firstNonEmptyString(in.CanaryURL, existing.CanaryURL),
			ExpectedStatus: firstNonZeroInt(in.ExpectedStatus, existing.ExpectedStatus),
			ExpectedMarker: firstNonEmptyString(in.ExpectedMarker, existing.ExpectedMarker),
			Valid:          len(cookiePairs) > 0 || promotedVal != "",
			Source:         "browser:sync",
			Note:           fmt.Sprintf("synced from browser session %s (%s)", sessID, platform.RedactURL(pageURL)),
		})
		if uerr != nil {
			return nil, uerr
		}
		storageKeys := make([]string, 0, len(mat.StorageTokens))
		for k := range mat.StorageTokens {
			storageKeys = append(storageKeys, k)
		}
		sort.Strings(storageKeys)
		return jsonToolResult(toolCtx, map[string]any{
			"role_name":            saved.RoleName,
			"identity_id":          saved.ID,
			"kind":                 saved.Kind,
			"session_version":      saved.SessionVersion,
			"cookies_captured":     len(cookiePairs),
			"cookie_names":         cookieNames,
			"storage_keys_found":   storageKeys,
			"promoted_storage_key": promotedKey,
			"promoted_header":      boolString(promotedVal != "", targetHdr),
			"secrets_redacted":     true,
		})

	case "configure_lifecycle":
		existing, gerr := store.GetIdentityByRole(ctx, taskID, roleName)
		if gerr != nil {
			// Allow creating metadata stub if role hasn't been registered yet.
			existing = platform.Identity{TaskID: taskID, RoleName: roleName, Kind: "header_set", Valid: true}
		}
		if strings.TrimSpace(in.CanaryURL) != "" {
			if len(task.ScopePolicy.Include) == 0 {
				return nil, fmt.Errorf("task %s has no authorized scope; add scope before configuring canary_url", task.ID)
			}
			if ok, reason := platform.EvaluateScope(task.ScopePolicy, in.CanaryURL); !ok {
				return nil, fmt.Errorf("canary_url is outside authorized scope (%s)", reason)
			}
			existing.CanaryURL = strings.TrimSpace(in.CanaryURL)
		}
		if strings.TrimSpace(in.Tenant) != "" {
			existing.Tenant = strings.TrimSpace(in.Tenant)
		}
		if in.ExpectedStatus > 0 {
			existing.ExpectedStatus = in.ExpectedStatus
		} else if existing.ExpectedStatus == 0 && existing.CanaryURL != "" {
			existing.ExpectedStatus = http.StatusOK
		}
		if strings.TrimSpace(in.ExpectedMarker) != "" {
			existing.ExpectedMarker = in.ExpectedMarker
		}
		if in.RenewalRecipe != nil {
			if strings.TrimSpace(in.RenewalRecipe.URL) == "" {
				return nil, fmt.Errorf("renewal_recipe.url is required")
			}
			if len(task.ScopePolicy.Include) == 0 {
				return nil, fmt.Errorf("task %s has no authorized scope; add scope before configuring renewal_recipe.url", task.ID)
			}
			if ok, reason := platform.EvaluateScope(task.ScopePolicy, in.RenewalRecipe.URL); !ok {
				return nil, fmt.Errorf("renewal_recipe.url is outside authorized scope (%s)", reason)
			}
			rawRecipe, merr := json.Marshal(in.RenewalRecipe)
			if merr != nil {
				return nil, merr
			}
			existing.RenewalRecipeJSON = string(rawRecipe)
		}
		saved, uerr := store.UpsertIdentity(ctx, existing)
		if uerr != nil {
			return nil, uerr
		}
		return jsonToolResult(toolCtx, map[string]any{
			"role_name":          saved.RoleName,
			"tenant":             saved.Tenant,
			"canary_url":         platform.RedactURL(saved.CanaryURL),
			"expected_status":    saved.ExpectedStatus,
			"has_renewal_recipe": saved.RenewalRecipeJSON != "" && saved.RenewalRecipeJSON != "{}",
			"session_version":    saved.SessionVersion,
		})

	case "probe_health":
		ident, gerr := store.GetIdentityByRole(ctx, taskID, roleName)
		if gerr != nil {
			return nil, fmt.Errorf("identity %q not found; register with upsert_identity or sync_from_browser first", roleName)
		}
		canary := firstNonEmptyString(in.CanaryURL, ident.CanaryURL)
		if canary == "" {
			return nil, fmt.Errorf("canary_url is required (pass canary_url or set it via configure_lifecycle)")
		}
		expStatus := firstNonZeroInt(in.ExpectedStatus, ident.ExpectedStatus)
		if expStatus <= 0 {
			expStatus = http.StatusOK
		}
		expMarker := firstNonEmptyString(in.ExpectedMarker, ident.ExpectedMarker)

		healthy, status, detail, perr := probeIdentityCanary(ctx, store, task, ident, canary, expStatus, expMarker)
		if perr != nil {
			return nil, perr
		}
		renewed := false
		autoRenew := true
		if in.AutoRenew != nil {
			autoRenew = *in.AutoRenew
		}
		if !healthy && autoRenew && ident.RenewalRecipeJSON != "" && ident.RenewalRecipeJSON != "{}" {
			updatedIdent, rerr := executeIdentityRenewal(ctx, store, task, ident)
			if rerr == nil {
				renewed = true
				ident = updatedIdent
				healthy, status, detail, _ = probeIdentityCanary(ctx, store, task, ident, canary, expStatus, expMarker)
			} else {
				detail = detail + " (auto_renew failed: " + rerr.Error() + ")"
			}
		}
		updated, _ := store.RecordIdentityCheck(ctx, taskID, roleName, healthy, false)
		if updated.SessionVersion > 0 {
			ident.SessionVersion = updated.SessionVersion
		}
		return jsonToolResult(toolCtx, map[string]any{
			"role_name":       roleName,
			"healthy":         healthy,
			"renewed":         renewed,
			"status_code":     status,
			"detail":          detail,
			"session_version": ident.SessionVersion,
		})

	case "renew":
		ident, gerr := store.GetIdentityByRole(ctx, taskID, roleName)
		if gerr != nil {
			return nil, fmt.Errorf("identity %q not found", roleName)
		}
		if in.RenewalRecipe != nil {
			rawRecipe, merr := json.Marshal(in.RenewalRecipe)
			if merr != nil {
				return nil, merr
			}
			ident.RenewalRecipeJSON = string(rawRecipe)
		}
		updated, rerr := executeIdentityRenewal(ctx, store, task, ident)
		if rerr != nil {
			return nil, rerr
		}
		return jsonToolResult(toolCtx, map[string]any{
			"role_name":       updated.RoleName,
			"renewed":         true,
			"valid":           updated.Valid,
			"session_version": updated.SessionVersion,
		})

	default:
		return nil, fmt.Errorf("unsupported identity_session action %q", in.Action)
	}
}

func resolveLocalBrowserSession(mgr *browser.Manager, sessionID string) (*browser.Session, error) {
	if strings.TrimSpace(sessionID) != "" {
		sess, ok := mgr.Get(strings.TrimSpace(sessionID))
		if !ok || sess == nil {
			return nil, fmt.Errorf("browser session %q not found", sessionID)
		}
		return sess, nil
	}
	list := mgr.List()
	if len(list) == 0 {
		return nil, fmt.Errorf("no active local browser sessions found; open one with browser action=open first")
	}
	return list[len(list)-1], nil
}

// cookieAllowedForPageAndScope enforces RFC 6265 §5.1.3 domain-matching between
// a browser cookie's Domain attribute and pageParsed.Hostname() AND requires the
// cookie's domain to be non-empty and authorized by task.ScopePolicy.
func cookieAllowedForPageAndScope(policy platform.ScopePolicy, pageParsed *url.URL, rawCookieDomain string) bool {
	if pageParsed == nil || len(policy.Include) == 0 {
		return false
	}
	pageHost := strings.ToLower(strings.TrimSpace(pageParsed.Hostname()))
	if pageHost == "" {
		return false
	}
	trimmed := strings.ToLower(strings.TrimSpace(rawCookieDomain))
	if trimmed == "" {
		return false
	}
	cookieDom := strings.TrimPrefix(trimmed, ".")
	if cookieDom == "" || strings.HasPrefix(cookieDom, ".") || strings.HasSuffix(cookieDom, ".") {
		return false
	}
	if pageHost == cookieDom {
		ok, _ := platform.EvaluateScope(policy, pageParsed.String())
		return ok
	}
	if net.ParseIP(pageHost) != nil || !strings.Contains(cookieDom, ".") {
		return false
	}
	if !strings.HasSuffix(pageHost, "."+cookieDom) {
		return false
	}
	checkHost := cookieDom
	if port := pageParsed.Port(); port != "" {
		checkHost = net.JoinHostPort(cookieDom, port)
	}
	checkPath := pageParsed.EscapedPath()
	if checkPath == "" {
		checkPath = "/"
	}
	if ok, _ := platform.EvaluateScope(policy, pageParsed.Scheme+"://"+checkHost+checkPath); ok {
		return true
	}
	ok, _ := platform.EvaluateScope(policy, cookieDom)
	return ok
}

func pickBestStorageToken(tokens map[string]string, explicitKey string) (string, string) {
	if len(tokens) == 0 {
		return "", ""
	}
	if strings.TrimSpace(explicitKey) != "" {
		for k, v := range tokens {
			if strings.EqualFold(k, strings.TrimSpace(explicitKey)) || strings.HasSuffix(strings.ToLower(k), ":"+strings.ToLower(strings.TrimSpace(explicitKey))) {
				return k, strings.TrimSpace(v)
			}
		}
	}
	// Prefer 3-part JWT values ("eyJ...") first, then access_token / token / jwt keys.
	keys := make([]string, 0, len(tokens))
	for k := range tokens {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := strings.TrimSpace(tokens[k])
		if strings.HasPrefix(v, "eyJ") && strings.Count(v, ".") == 2 {
			return k, v
		}
	}
	for _, pref := range []string{"access_token", "id_token", "jwt", "token", "auth_token", "authorization"} {
		for _, k := range keys {
			if strings.Contains(strings.ToLower(k), pref) && strings.TrimSpace(tokens[k]) != "" {
				return k, strings.TrimSpace(tokens[k])
			}
		}
	}
	return keys[0], strings.TrimSpace(tokens[keys[0]])
}

func buildScopedIdentityHTTPClient(ctx context.Context, task platform.Task, targetURL string, timeout time.Duration) (*http.Client, error) {
	if len(task.ScopePolicy.Include) == 0 {
		return nil, fmt.Errorf("task %s has no authorized scope", task.ID)
	}
	if ok, reason := platform.EvaluateScope(task.ScopePolicy, targetURL); !ok {
		return nil, fmt.Errorf("target %q is outside authorized scope (%s)", platform.RedactURL(targetURL), reason)
	}
	proxyRoute, haveProxyRoute, proxyErr := resolveProxyRouteForTool(ctx, toolIdentitySession, "", task.ID, false)
	if proxyErr != nil {
		return nil, proxyErr
	}
	dialer := &net.Dialer{Timeout: timeout}
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
				if haveProxyRoute && !proxyRoute.IsDefault() {
					return currentProxyRouteResolver().DialProxyRoute(dialCtx, proxyRoute, targetURL, addr)
				}
				if conn, used, derr := dialScopedIfActive(dialCtx, targetURL, addr); used {
					return conn, derr
				}
				if conn, used, derr := dialPinnedEgressIfActive(dialCtx, targetURL, addr); used {
					return conn, derr
				}
				host, port, serr := net.SplitHostPort(addr)
				if serr != nil {
					host, port = addr, "80"
				}
				if ip := net.ParseIP(host); ip != nil {
					if ok, reason := platform.ValidateDialIP(task.ScopePolicy, host, ip); !ok {
						return nil, fmt.Errorf("scope IP guard blocked %s: %s", ip, reason)
					}
					return dialer.DialContext(dialCtx, network, net.JoinHostPort(ip.String(), port))
				}
				addrs, lerr := net.DefaultResolver.LookupIPAddr(dialCtx, host)
				if lerr != nil {
					return nil, lerr
				}
				for _, cand := range addrs {
					if ok, _ := platform.ValidateDialIP(task.ScopePolicy, host, cand.IP); ok {
						return dialer.DialContext(dialCtx, network, net.JoinHostPort(cand.IP.String(), port))
					}
				}
				return nil, fmt.Errorf("scope IP guard blocked resolved addresses for %s", host)
			},
		},
	}, nil
}

func probeIdentityCanary(ctx context.Context, store *platform.Store, task platform.Task, ident platform.Identity, canaryURL string, expStatus int, expMarker string) (bool, int, string, error) {
	if gerr := enforceTargetGate(ctx, store, task.ID, canaryURL); gerr != nil {
		return false, 0, "", gerr
	}
	client, err := buildScopedIdentityHTTPClient(ctx, task, canaryURL, 15*time.Second)
	if err != nil {
		return false, 0, "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, canaryURL, nil)
	if err != nil {
		return false, 0, "", err
	}
	for k, v := range ident.Headers {
		req.Header.Set(k, v)
	}
	if strings.TrimSpace(ident.CookiesRaw) != "" {
		req.Header.Set("Cookie", ident.CookiesRaw)
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, 0, "transport error: " + err.Error(), nil
	}
	defer resp.Body.Close()
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	bodyText := string(bodyBytes)

	if resp.StatusCode != expStatus {
		return false, resp.StatusCode, fmt.Sprintf("canary returned HTTP %d (expected %d)", resp.StatusCode, expStatus), nil
	}
	if expMarker != "" && !strings.Contains(bodyText, expMarker) {
		return false, resp.StatusCode, fmt.Sprintf("canary HTTP %d missing expected_marker %q", resp.StatusCode, expMarker), nil
	}
	return true, resp.StatusCode, "session healthy", nil
}

func executeIdentityRenewal(ctx context.Context, store *platform.Store, task platform.Task, ident platform.Identity) (platform.Identity, error) {
	if strings.TrimSpace(ident.RenewalRecipeJSON) == "" || strings.TrimSpace(ident.RenewalRecipeJSON) == "{}" {
		return ident, fmt.Errorf("identity %q has no renewal_recipe configured", ident.RoleName)
	}
	var recipe identityRenewalRecipe
	if err := json.Unmarshal([]byte(ident.RenewalRecipeJSON), &recipe); err != nil {
		return ident, fmt.Errorf("decode renewal_recipe: %w", err)
	}
	if strings.TrimSpace(recipe.URL) == "" {
		return ident, fmt.Errorf("renewal_recipe.url is empty")
	}
	if gerr := enforceTargetGate(ctx, store, task.ID, recipe.URL); gerr != nil {
		return ident, gerr
	}
	client, err := buildScopedIdentityHTTPClient(ctx, task, recipe.URL, 20*time.Second)
	if err != nil {
		return ident, err
	}
	method := strings.ToUpper(strings.TrimSpace(recipe.Method))
	if method == "" {
		method = http.MethodPost
	}
	req, err := http.NewRequestWithContext(ctx, method, recipe.URL, strings.NewReader(recipe.Body))
	if err != nil {
		return ident, err
	}
	for k, v := range ident.Headers {
		req.Header.Set(k, v)
	}
	if strings.TrimSpace(ident.CookiesRaw) != "" {
		req.Header.Set("Cookie", ident.CookiesRaw)
	}
	for k, v := range recipe.Headers {
		req.Header.Set(k, v)
	}
	if recipe.Body != "" && req.Header.Get("Content-Type") == "" && (strings.HasPrefix(strings.TrimSpace(recipe.Body), "{") || strings.HasPrefix(strings.TrimSpace(recipe.Body), "[")) {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := client.Do(req)
	if err != nil {
		return ident, fmt.Errorf("renewal HTTP request failed: %w", err)
	}
	defer resp.Body.Close()
	rawBody, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ident, fmt.Errorf("renewal endpoint returned HTTP %d", resp.StatusCode)
	}

	newHdrs := make(map[string]string, len(ident.Headers)+2)
	for k, v := range ident.Headers {
		newHdrs[k] = v
	}
	updatedAnything := false

	if strings.TrimSpace(recipe.TokenJSONPath) != "" {
		tokVal, ok := extractJSONDotPathScalar(rawBody, recipe.TokenJSONPath)
		if !ok || strings.TrimSpace(tokVal) == "" {
			return ident, fmt.Errorf("renewal response did not contain non-empty token at path %q", recipe.TokenJSONPath)
		}
		targetHdr := strings.TrimSpace(recipe.TargetHeader)
		if targetHdr == "" {
			targetHdr = "Authorization"
		}
		prefix := recipe.HeaderPrefix
		if prefix == "" && strings.EqualFold(targetHdr, "Authorization") && !strings.Contains(tokVal, " ") {
			prefix = "Bearer "
		}
		newHdrs[targetHdr] = prefix + tokVal
		updatedAnything = true
	}

	adoptCookies := recipe.AdoptCookies || strings.TrimSpace(recipe.TokenJSONPath) == ""
	newCookiesRaw := ident.CookiesRaw
	if adoptCookies && len(resp.Cookies()) > 0 {
		cookieMap := parseCookieHeaderMap(ident.CookiesRaw)
		for _, c := range resp.Cookies() {
			if c.Name != "" && c.Value != "" {
				cookieMap[c.Name] = c.Value
				updatedAnything = true
			}
		}
		newCookiesRaw = serializeCookieHeaderMap(cookieMap)
	}
	if !updatedAnything {
		return ident, fmt.Errorf("renewal response produced neither rotated token nor Set-Cookie headers")
	}

	ident.Headers = newHdrs
	ident.CookiesRaw = newCookiesRaw
	ident.Valid = true
	if _, uerr := store.UpsertIdentity(ctx, ident); uerr != nil {
		return ident, uerr
	}
	return store.RecordIdentityCheck(ctx, task.ID, ident.RoleName, true, true)
}

func extractJSONDotPathScalar(raw []byte, dotPath string) (string, bool) {
	var cur any
	if err := json.Unmarshal(raw, &cur); err != nil {
		return "", false
	}
	for _, seg := range strings.Split(strings.TrimSpace(dotPath), ".") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		m, ok := cur.(map[string]any)
		if !ok {
			return "", false
		}
		next, exists := m[seg]
		if !exists {
			return "", false
		}
		cur = next
	}
	switch v := cur.(type) {
	case string:
		return v, v != ""
	case float64:
		return fmt.Sprintf("%.0f", v), true
	default:
		return "", false
	}
}

func parseCookieHeaderMap(raw string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(raw, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && strings.TrimSpace(k) != "" {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}

func serializeCookieHeaderMap(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	pairs := make([]string, 0, len(keys))
	for _, k := range keys {
		pairs = append(pairs, k+"="+m[k])
	}
	return strings.Join(pairs, "; ")
}

func firstNonZeroInt(a, b int) int {
	if a != 0 {
		return a
	}
	return b
}

func boolString(cond bool, val string) string {
	if cond {
		return val
	}
	return ""
}

// =============================================================================
// 2. id_flow_graph (Cross-Endpoint Resource Object & Cross-Role ID Lookup)
// =============================================================================

type idFlowGraphTool struct {
	*BaseTool
	set *platformToolset
}

func newIDFlowGraphTool(set *platformToolset) *idFlowGraphTool {
	return &idFlowGraphTool{
		BaseTool: newReadOnlyPlatformBase(
			toolIDFlowGraph,
			"Query the passive cross-endpoint Object/ID Dataflow Graph built automatically from JSON HTTP/HTTPS responses. "+
				"Use action=cross_role_candidates before BOLA/IDOR testing to obtain real resource IDs (UUIDs, snowflake IDs, order_id, tenant objects) owned by other roles instead of guessing sequential integers.",
			idFlowGraphSchema(),
		),
		set: set,
	}
}

func idFlowGraphSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"task_id": map[string]any{"type": "string", "description": "Optional task id (defaults to active task)"},
			"action": map[string]any{
				"type":        "string",
				"enum":        []string{"list", "cross_role_candidates"},
				"description": "list (all observed resource IDs, optionally filtered by role_name / object_type) or cross_role_candidates (IDs observed by OTHER authenticated roles for BOLA/IDOR substitution).",
			},
			"requester_role": map[string]any{
				"type":        "string",
				"description": "For cross_role_candidates: the attacker role you will send requests as (returns IDs owned/observed by roles OTHER than requester_role).",
			},
			"role_name": map[string]any{
				"type":        "string",
				"description": "For list: optional owner role filter.",
			},
			"object_hint": map[string]any{
				"type":        "string",
				"description": "Optional resource type or field hint (e.g. 'order', 'invoice', 'user_id', 'document').",
			},
			"limit": map[string]any{
				"type":        "integer",
				"description": "Maximum items to return (default 25, max 100).",
			},
		},
	}
}

func (t *idFlowGraphTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	if t == nil || t.set == nil || t.set.service == nil {
		return nil, fmt.Errorf("workspace is not available")
	}
	var in struct {
		TaskID        string `json:"task_id"`
		Action        string `json:"action"`
		RequesterRole string `json:"requester_role"`
		RoleName      string `json:"role_name"`
		ObjectHint    string `json:"object_hint"`
		Limit         int    `json:"limit"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, fmt.Errorf("invalid id_flow_graph input: %w", err)
	}
	taskID, err := t.set.resolveTask(in.TaskID)
	if err != nil {
		return nil, err
	}
	limit := in.Limit
	if limit <= 0 {
		limit = 25
	}
	if limit > 100 {
		limit = 100
	}
	action := strings.ToLower(strings.TrimSpace(in.Action))
	if action == "" {
		if strings.TrimSpace(in.RequesterRole) != "" {
			action = "cross_role_candidates"
		} else {
			action = "list"
		}
	}

	store := t.set.service.Store()
	var items []platform.ResourceObject
	switch action {
	case "cross_role_candidates":
		if strings.TrimSpace(in.RequesterRole) == "" {
			return nil, fmt.Errorf("requester_role is required for action=cross_role_candidates")
		}
		items, err = store.CrossRoleCandidateIDs(ctx, taskID, in.RequesterRole, in.ObjectHint, limit)
	case "list":
		items, err = store.ListResourceObjects(ctx, taskID, in.RoleName, in.ObjectHint, limit)
	default:
		return nil, fmt.Errorf("unsupported id_flow_graph action %q", in.Action)
	}
	if err != nil {
		return nil, err
	}

	type itemView struct {
		RoleName        string `json:"role_name"`
		Tenant          string `json:"tenant,omitempty"`
		ObjectType      string `json:"object_type"`
		FieldName       string `json:"field_name"`
		ObservedID      string `json:"observed_id"`
		SourceURL       string `json:"source_url,omitempty"`
		SourceTrafficID string `json:"source_traffic_id,omitempty"`
	}
	views := make([]itemView, 0, len(items))
	for _, it := range items {
		views = append(views, itemView{
			RoleName:        it.RoleName,
			Tenant:          it.Tenant,
			ObjectType:      it.ObjectType,
			FieldName:       it.FieldName,
			ObservedID:      it.ObservedID,
			SourceURL:       platform.RedactURL(it.SourceURL),
			SourceTrafficID: it.SourceTrafficID,
		})
	}
	return jsonToolResult(toolCtx, map[string]any{
		"action": action,
		"count":  len(views),
		"items":  views,
	})
}

// =============================================================================
// 3. vuln_intel (Deterministic SemVer Lockfile & Dependency Advisory Matcher)
// =============================================================================

type vulnIntelTool struct {
	*BaseTool
	set *platformToolset
}

func newVulnIntelTool(set *platformToolset) *vulnIntelTool {
	return &vulnIntelTool{
		BaseTool: newPlatformBase(
			toolVulnIntel,
			"Deterministic SemVer dependency vulnerability matcher (zero keyword/LLM CVE guessing). "+
				"Parses package.json, package-lock.json, go.mod, requirements.txt, and composer.lock (from file/directory or inline content) and evaluates exact SemVer affected_ranges against built-in and task-imported advisories.",
			vulnIntelSchema(),
		),
		set: set,
	}
}

func vulnIntelSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"task_id": map[string]any{"type": "string", "description": "Optional task id (defaults to active task)"},
			"action": map[string]any{
				"type":        "string",
				"enum":        []string{"scan_manifests", "import_advisories", "list_advisories"},
				"description": "scan_manifests (parse lockfiles/manifests and match SemVer advisories), import_advisories (register custom OSV/CVE SemVer advisories), or list_advisories.",
			},
			"path": map[string]any{
				"type":        "string",
				"description": "For scan_manifests: local manifest file or source directory to walk for supported lockfiles.",
			},
			"filename": map[string]any{
				"type":        "string",
				"description": "For scan_manifests with inline content: manifest filename (e.g. 'package.json', 'go.mod', 'requirements.txt', 'composer.lock').",
			},
			"content": map[string]any{
				"type":        "string",
				"description": "For scan_manifests: inline manifest content.",
			},
			"include_dev": map[string]any{
				"type":        "boolean",
				"description": "Include devDependencies in vulnerability matching (default false to prioritize production attack surface).",
			},
			"advisories": map[string]any{
				"type":        "array",
				"description": "For import_advisories: list of SemVer advisory definitions.",
				"items": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"advisory_id":     map[string]any{"type": "string"},
						"cve_id":          map[string]any{"type": "string"},
						"ecosystem":       map[string]any{"type": "string", "enum": []string{"npm", "go", "pypi", "composer"}},
						"package_name":    map[string]any{"type": "string"},
						"affected_ranges": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"fixed_version":   map[string]any{"type": "string"},
						"severity":        map[string]any{"type": "string", "enum": []string{"critical", "high", "medium", "low", "info"}},
						"title":           map[string]any{"type": "string"},
					},
					"required": []string{"advisory_id", "ecosystem", "package_name", "affected_ranges"},
				},
			},
		},
	}
}

func (t *vulnIntelTool) IsReadOnly(input json.RawMessage) bool {
	var in struct {
		Action string `json:"action"`
	}
	if json.Unmarshal(input, &in) != nil {
		return false
	}
	act := strings.ToLower(strings.TrimSpace(in.Action))
	return act == "" || act == "scan_manifests" || act == "list_advisories"
}

func (t *vulnIntelTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	if t == nil || t.set == nil || t.set.service == nil {
		return nil, fmt.Errorf("workspace is not available")
	}
	var in struct {
		TaskID     string                  `json:"task_id"`
		Action     string                  `json:"action"`
		Path       string                  `json:"path"`
		Filename   string                  `json:"filename"`
		Content    string                  `json:"content"`
		IncludeDev bool                    `json:"include_dev"`
		Advisories []platform.VulnAdvisory `json:"advisories"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, fmt.Errorf("invalid vuln_intel input: %w", err)
	}
	taskID, err := t.set.resolveTask(in.TaskID)
	if err != nil {
		return nil, err
	}
	store := t.set.service.Store()

	action := strings.ToLower(strings.TrimSpace(in.Action))
	if action == "" {
		action = "scan_manifests"
	}

	switch action {
	case "import_advisories":
		if len(in.Advisories) == 0 {
			return nil, fmt.Errorf("advisories array is required for action=import_advisories")
		}
		n, uerr := store.UpsertVulnAdvisories(ctx, taskID, in.Advisories)
		if uerr != nil {
			return nil, uerr
		}
		return jsonToolResult(toolCtx, map[string]any{
			"imported": n,
		})

	case "list_advisories":
		custom, lerr := store.ListVulnAdvisories(ctx, taskID, "", "")
		if lerr != nil {
			return nil, lerr
		}
		builtins := platform.BuiltinVulnAdvisories()
		return jsonToolResult(toolCtx, map[string]any{
			"builtin_count": len(builtins),
			"task_count":    len(custom),
			"task_items":    custom,
		})

	case "scan_manifests":
		var allDeps []platform.DependencyItem
		var manifestsScanned []string

		if strings.TrimSpace(in.Content) != "" {
			fname := strings.TrimSpace(in.Filename)
			if fname == "" {
				fname = "package.json"
			}
			deps, perr := platform.ParseDependencyManifest(fname, in.Content)
			if perr != nil {
				return nil, perr
			}
			allDeps = append(allDeps, deps...)
			manifestsScanned = append(manifestsScanned, fname)
		} else if strings.TrimSpace(in.Path) != "" {
			absPath, aerr := filepath.Abs(strings.TrimSpace(in.Path))
			if aerr != nil {
				return nil, aerr
			}
			fi, serr := os.Stat(absPath)
			if serr != nil {
				return nil, serr
			}
			var files []string
			if !fi.IsDir() {
				files = append(files, absPath)
			} else {
				_ = filepath.WalkDir(absPath, func(p string, d fs.DirEntry, werr error) error {
					if werr != nil {
						return nil
					}
					if d.IsDir() {
						n := d.Name()
						if n == ".git" || n == "node_modules" || n == "vendor" || n == ".venv" || n == "venv" {
							return filepath.SkipDir
						}
						return nil
					}
					switch strings.ToLower(d.Name()) {
					case "package.json", "package-lock.json", "go.mod", "requirements.txt", "composer.lock":
						if len(files) < 64 {
							files = append(files, p)
						}
					}
					return nil
				})
			}
			for _, fp := range files {
				raw, rerr := os.ReadFile(fp)
				if rerr != nil || len(raw) > 8*1024*1024 {
					continue
				}
				deps, perr := platform.ParseDependencyManifest(filepath.Base(fp), string(raw))
				if perr != nil {
					continue
				}
				for i := range deps {
					deps[i].Source = fp
				}
				allDeps = append(allDeps, deps...)
				manifestsScanned = append(manifestsScanned, fp)
			}
		} else {
			return nil, fmt.Errorf("either path or content (+ filename) is required for action=scan_manifests")
		}

		filtered := make([]platform.DependencyItem, 0, len(allDeps))
		for _, d := range allDeps {
			if d.DevOnly && !in.IncludeDev {
				continue
			}
			filtered = append(filtered, d)
		}

		matches, merr := store.EvaluateDependencies(ctx, taskID, filtered, true)
		if merr != nil {
			return nil, merr
		}
		return jsonToolResult(toolCtx, map[string]any{
			"manifests_scanned":    manifestsScanned,
			"dependencies_checked": len(filtered),
			"matches_count":        len(matches),
			"matches":              matches,
		})

	default:
		return nil, fmt.Errorf("unsupported vuln_intel action %q", in.Action)
	}
}
