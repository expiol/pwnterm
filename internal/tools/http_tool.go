package tools

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/fleet"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
)

const (
	toolHTTPRequest  = "http_request"
	toolAddTaskScope = "add_task_scope"
)

const (
	maxHTTPResponseBytes = 512 * 1024
	maxHTTPOutputChars   = 12000
)

// httpRequestTool is the native, scope-aware request primitive. Unlike shelling
// out to curl it records every exchange in the workspace traffic table and
// refuses targets outside the task's authorized scope.
type httpRequestTool struct {
	*BaseTool
	set *platformToolset
}

func newHTTPRequestTool(set *platformToolset) *httpRequestTool {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"method":  map[string]any{"type": "string", "description": "HTTP method (default GET)"},
			"url":     map[string]any{"type": "string"},
			"headers": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
			"body":    map[string]any{"type": "string"},
			"timeout_seconds": map[string]any{
				"type": "integer", "description": "request timeout in seconds (default 20s)",
			},
			"insecure": map[string]any{
				"type": "boolean", "description": "skip TLS verification (default true for lab targets)",
			},
			"follow_redirects": map[string]any{
				"type": "boolean", "description": "follow 3xx redirects (default false so Location stays visible)",
			},
			"node": map[string]any{
				"type": "string", "description": "optional fleet node ID, @name, or role to send this HTTP request from",
			},
			"via": map[string]any{
				"type": "string", "description": "optional relay/gateway node ID or @name to tunnel this HTTP request through",
			},
			"proxy_profile": map[string]any{
				"type": "string", "description": "Egress proxy profile id for this call (task allowlist; not with node/via). Omit for task-default/global.",
			},
			"role": map[string]any{
				"type": "string",
				"description": "Optional identity role for endpoint×role coverage. A registered role name attaches that identity's headers/cookie and records traffic.identity_role = that role name. " +
					"'unauth' (or anonymous) strips credential/session headers and records identity_role = 'unauth'. " +
					"When omitted, a request with no credential-like header is recorded as 'unauth'; a request carrying raw auth headers is recorded with identity_role = '' (unattributed, never guessed).",
			},
			"mutator_id": map[string]any{
				"type":        "string",
				"description": "Optional task-scoped request_mutator name or ID to sign/transform the request after role headers/cookies are attached.",
			},
			"force_retest": map[string]any{
				"type":        "boolean",
				"description": "Bypass the recent-duplicate GET/HEAD preflight and send a fresh request. Use only when the target state changed or a fresh confirmation/retest is explicitly needed; otherwise reuse the returned recent traffic_id.",
			},
		},
		"required": []string{"url"},
	}
	return &httpRequestTool{BaseTool: newPlatformBase(toolHTTPRequest,
		"Send an HTTP request to an in-scope target and record it in the workspace traffic table. "+
			"Refuses hosts outside the task's authorized scope. Prefer this over curl for anything worth keeping as evidence.", schema), set: set}
}

func (t *httpRequestTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		Method          string            `json:"method"`
		URL             string            `json:"url"`
		Headers         map[string]string `json:"headers"`
		Body            string            `json:"body"`
		TimeoutSeconds  int               `json:"timeout_seconds"`
		Insecure        *bool             `json:"insecure"`
		FollowRedirects bool              `json:"follow_redirects"`
		Node            string            `json:"node,omitempty"`
		Via             string            `json:"via,omitempty"`
		ProxyProfile    string            `json:"proxy_profile,omitempty"`
		Role            string            `json:"role,omitempty"`
		MutatorID       string            `json:"mutator_id,omitempty"`
		ForceRetest     bool              `json:"force_retest,omitempty"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("invalid input: %w", err)
	}
	rawURL := strings.TrimSpace(input.URL)
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return nil, fmt.Errorf("url must be an absolute http(s) URL")
	}
	taskID, err := t.set.resolveTask("")
	if err != nil {
		return nil, err
	}
	ctx = WithProxyTaskScope(ctx, taskID)
	task, err := t.set.service.Store().GetTask(ctx, taskID)
	if err != nil {
		return nil, err
	}
	if len(task.ScopePolicy.Include) == 0 {
		return nil, fmt.Errorf("task %s has no authorized scope; ask the operator to add one via add_task_scope first", task.ID)
	}
	if ok, reason := platform.EvaluateScope(task.ScopePolicy, rawURL); !ok {
		return nil, fmt.Errorf("target %q is outside the authorized scope (%s); call add_task_scope to request expansion",
			parsed.Host, reason)
	}
	explicitHeaders := len(input.Headers) > 0
	effectiveHeaders, identityRole, roleErr := t.applyHTTPRequestRole(ctx, taskID, input.Role, input.Headers)
	if roleErr != nil {
		return nil, roleErr
	}
	input.Headers = effectiveHeaders

	method := strings.ToUpper(strings.TrimSpace(input.Method))
	if method == "" {
		method = http.MethodGet
	}
	if strings.TrimSpace(input.MutatorID) != "" {
		reqPath := parsed.RequestURI()
		if reqPath == "" {
			reqPath = "/"
		}
		mutOut, merr := applyTaskRequestMutator(ctx, t.set.service.Store(), taskID, input.MutatorID, mutatorRequestInput{
			Method:  method,
			URL:     rawURL,
			Path:    reqPath,
			Headers: input.Headers,
			Body:    input.Body,
		})
		if merr != nil {
			return nil, merr
		}
		input.Headers = mutOut.Headers
		input.Body = mutOut.Body
		outPath := mutOut.Path
		if outPath == "" {
			outPath = reqPath
		}
		validatedURL, reparsed, _, verr := validateMutatedTargetURL(ctx, t.set.service.Store(), task, parsed, reqPath, outPath, false)
		if verr != nil {
			return nil, fmt.Errorf("request_mutator %q target validation failed: %w", input.MutatorID, verr)
		}
		rawURL = validatedURL
		parsed = reparsed
	}
	timeout := time.Duration(input.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	targetNode, targetVia := effectiveNodeAndVia(input.Node, input.Via, t.set.pinnedNode, t.set.pinnedVia)
	proxyRoute, haveProxyRoute, proxyErr := resolveProxyRouteForTool(ctx, toolHTTPRequest, input.ProxyProfile, taskID, targetNode != "" || targetVia != "")
	if proxyErr != nil {
		return nil, proxyErr
	}
	if !proxyRoute.IsDefault() && (targetNode != "" || targetVia != "") {
		return nil, fmt.Errorf("proxy_profile %q cannot be combined with node/via (node=%q via=%q); remote Fleet/drone proxy profiles are not supported in this slice", proxyRoute.ProfileID, targetNode, targetVia)
	}
	// Duplicate-probe preflight: concurrent runs frequently re-send the same
	// unauth GET while one of them has just captured the exchange. Reuse the
	// recent traffic instead of adding noise, but keep force_retest for real
	// retests/state changes and skip all non-trivial request shapes.
	if !input.ForceRetest && !explicitHeaders && !input.FollowRedirects &&
		strings.TrimSpace(input.MutatorID) == "" && strings.TrimSpace(input.ProxyProfile) == "" &&
		targetNode == "" && targetVia == "" && proxyRoute.IsDefault() && !haveProxyRoute {
		if recent, age, ok := recentDuplicateGET(ctx, t.set.service.Store(), taskID, method, rawURL, identityRole); ok {
			return &types.ToolResult{Output: formatHTTPDuplicateReuse(*recent, age), ToolUseID: toolUseID(toolCtx)}, nil
		}
	}

	// Remote node execution path via FleetExecutor.
	if targetNode != "" {
		if t.set.fleet == nil {
			return nil, fmt.Errorf("fleet node %q requested, but no fleet coordinator is active", targetNode)
		}
		roe, rerr := t.set.service.Store().GetActiveRoE(ctx, taskID)
		if rerr != nil {
			return nil, fmt.Errorf("cannot load active RoE for task %s: %w", taskID, rerr)
		}
		roeHash := roe.Hash
		remoteResp, rerr := t.set.fleet.HTTPRequestOnNode(ctx, targetNode, targetVia, fleet.RemoteHTTPRequest{
			TaskID:          taskID,
			Method:          method,
			URL:             rawURL,
			Headers:         input.Headers,
			Body:            input.Body,
			FollowRedirects: input.FollowRedirects,
			MaxBytes:        maxHTTPResponseBytes,
			TimeoutSec:      int(timeout.Seconds()),
			ViaRuntimeID:    targetVia,
			RoEHash:         roeHash,
		})
		if rerr != nil {
			_, _ = t.set.service.RecordActivity(ctx, platform.Activity{
				TaskID: taskID, Kind: platform.ActivityError, Title: "HTTP 请求失败",
				Detail: method + " " + platform.RedactURL(rawURL) + " (@" + targetNode + ") — " + rerr.Error(),
			})
			return nil, fmt.Errorf("remote request failed on %s: %w", targetNode, rerr)
		}
		recRuntimeID := firstNonEmptyString(remoteResp.RuntimeID, targetNode)
		recViaID := firstNonEmptyString(remoteResp.ViaRuntimeID, targetVia)
		respHdrText := remoteResp.RawRespHeaders
		if respHdrText == "" && len(remoteResp.ResponseHeaders) > 0 {
			respHdrText = mapToHeaderText(platform.RedactHeadersMap(remoteResp.ResponseHeaders))
		}
		reqHdrMap := headerTextToMap(remoteResp.RawReqHeaders)
		if len(reqHdrMap) == 0 {
			reqHdrMap = input.Headers
		}
		if reqHdrMap == nil {
			reqHdrMap = map[string]string{}
		}
		if parsed.Host != "" {
			reqHdrMap["Host"] = parsed.Host
		}
		body := remoteResp.Body
		if remoteResp.Truncated && !strings.HasSuffix(body, "...[truncated]") {
			body += "\n...[truncated]"
		}
		// Drone http_request is a synchronous RPC: persist the sole canonical
		// coordinator-side traffic row here (with Host and credential redaction)
		// rather than also accepting a drone traffic sync_delta for the exchange.
		traffic, terr := t.set.service.Store().AddTraffic(ctx, platform.Traffic{
			TaskID:          taskID,
			Method:          method,
			URL:             rawURL,
			Host:            parsed.Host,
			Path:            parsed.Path,
			StatusCode:      remoteResp.StatusCode,
			RequestHeaders:  mapToHeaderText(platform.RedactHeadersMap(reqHdrMap)),
			RequestBody:     input.Body,
			ResponseHeaders: respHdrText,
			ResponseBody:    body,
			DurationMS:      remoteResp.DurationMS,
			Source:          "tool",
			IdentityRole:    identityRole,
			RuntimeID:       recRuntimeID,
			ViaRuntimeID:    recViaID,
		})
		if terr == nil {
			_, _ = t.set.service.RecordActivity(ctx, platform.Activity{
				TaskID: taskID, Kind: platform.ActivityTool, Title: "HTTP " + method + " " + parsed.Host,
				Detail: fmt.Sprintf("%d · %dms · @%s", remoteResp.StatusCode, remoteResp.DurationMS, recRuntimeID),
				Payload: map[string]any{
					"trafficId":    traffic.ID,
					"url":          platform.RedactURL(rawURL),
					"status":       remoteResp.StatusCode,
					"runtimeId":    recRuntimeID,
					"viaRuntimeId": recViaID,
				},
			})
		}
		var out strings.Builder
		out.WriteString(formatFleetRouteTag(recRuntimeID, recViaID))
		statusText := remoteResp.Status
		if statusText == "" {
			statusText = http.StatusText(remoteResp.StatusCode)
		}
		fmt.Fprintf(&out, "HTTP %d %s (%d ms) [traffic_id=%s]\n", remoteResp.StatusCode, statusText, remoteResp.DurationMS, traffic.ID)
		if len(remoteResp.ResponseHeaders) > 0 {
			keys := make([]string, 0, len(remoteResp.ResponseHeaders))
			for k := range remoteResp.ResponseHeaders {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				fmt.Fprintf(&out, "%s: %s\n", k, platform.RedactHeaderValue(k, remoteResp.ResponseHeaders[k]))
			}
		} else if respHdrText != "" {
			out.WriteString(strings.TrimRight(respHdrText, "\n") + "\n")
		}
		out.WriteString("\n")
		out.WriteString(clipString(body, maxHTTPOutputChars))
		return &types.ToolResult{Output: out.String(), ToolUseID: toolCtx.ToolUseId}, nil
	}

	resolvedLocalVia := ""
	if targetVia != "" {
		if t.set.fleet == nil {
			return nil, fmt.Errorf("relay node %q requested, but no fleet coordinator is active", targetVia)
		}
		if vNode, ok := t.set.fleet.ResolveNode(ctx, targetVia); ok {
			resolvedLocalVia = vNode.ID
		} else {
			resolvedLocalVia = targetVia
		}
	}
	insecure := true
	if input.Insecure != nil {
		insecure = *input.Insecure
	}
	reqCtx := withDialTargetURL(ctx, rawURL)
	request, err := http.NewRequestWithContext(reqCtx, method, rawURL, strings.NewReader(input.Body))
	if err != nil {
		return nil, err
	}
	for key, value := range input.Headers {
		request.Header.Set(key, value)
	}
	if request.Header.Get("User-Agent") == "" {
		request.Header.Set("User-Agent", "PwnTerm-Go/2")
	}

	dialer := &net.Dialer{Timeout: timeout}
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:             nil,
			ForceAttemptHTTP2: true,
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: insecure},
			DialContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
				targetForScope := dialTargetURLFrom(dialCtx, rawURL)
				if resolvedLocalVia != "" && t.set.fleet != nil {
					return t.set.fleet.DialViaNode(dialCtx, resolvedLocalVia, taskID, targetForScope, addr)
				}
				if haveProxyRoute {
					return currentProxyRouteResolver().DialProxyRoute(dialCtx, proxyRoute, targetForScope, addr)
				}
				if conn, used, sErr := dialScopedIfActive(dialCtx, targetForScope, addr); used {
					return conn, sErr
				}
				if conn, used, pErr := dialPinnedEgressIfActive(dialCtx, targetForScope, addr); used {
					return conn, pErr
				}
				host, port, splitErr := net.SplitHostPort(addr)
				if splitErr != nil {
					host = addr
					port = "80"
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
				var lastReason string
				for _, candidate := range addrs {
					if ok, reason := platform.ValidateDialIP(task.ScopePolicy, host, candidate.IP); ok {
						return dialer.DialContext(dialCtx, network, net.JoinHostPort(candidate.IP.String(), port))
					} else {
						lastReason = reason
					}
				}
				return nil, fmt.Errorf("scope IP guard blocked %s: %s", host, lastReason)
			},
		},
	}
	if !input.FollowRedirects {
		client.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
	} else {
		client.CheckRedirect = func(nextReq *http.Request, via []*http.Request) error {
			if len(via) > 10 {
				return fmt.Errorf("too many redirects")
			}
			if ok, reason := platform.EvaluateScope(task.ScopePolicy, nextReq.URL.String()); !ok {
				return fmt.Errorf("redirect target %q is outside the authorized scope (%s)",
					nextReq.URL.Host, reason)
			}
			*nextReq = *nextReq.WithContext(withDialTargetURL(nextReq.Context(), nextReq.URL.String()))
			return nil
		}
	}

	start := time.Now()
	response, err := client.Do(request)
	if err != nil {
		_, _ = t.set.service.RecordActivity(ctx, platform.Activity{
			TaskID: taskID, Kind: platform.ActivityError, Title: "HTTP 请求失败",
			Detail: method + " " + platform.RedactURL(rawURL) + " — " + err.Error(),
		})
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(response.Body, maxHTTPResponseBytes+1))
	truncated := len(raw) > maxHTTPResponseBytes
	if truncated {
		raw = raw[:maxHTTPResponseBytes]
	}
	elapsed := time.Since(start).Milliseconds()
	body := string(raw)
	if truncated {
		body += "\n...[truncated]"
	}

	traffic, terr := t.set.service.Store().AddTraffic(ctx, platform.Traffic{
		TaskID:          taskID,
		Method:          method,
		URL:             rawURL,
		Host:            parsed.Host,
		Path:            parsed.Path,
		StatusCode:      response.StatusCode,
		RequestHeaders:  wireRequestHeaders(parsed.Host, request.Header, input.Headers),
		RequestBody:     input.Body,
		ResponseHeaders: headerToText(response.Header),
		ResponseBody:    body,
		DurationMS:      elapsed,
		Source:          "tool",
		ProxyProfile:    proxyRoute.ProfileID,
		IdentityRole:    identityRole,
		ViaRuntimeID:    resolvedLocalVia,
	})
	if terr == nil {
		payload := map[string]any{"trafficId": traffic.ID, "url": platform.RedactURL(rawURL), "status": response.StatusCode}
		if resolvedLocalVia != "" {
			payload["viaRuntimeId"] = resolvedLocalVia
		}
		addProxyRoutePayload(payload, proxyRoute)
		_, _ = t.set.service.RecordActivity(ctx, platform.Activity{
			TaskID: taskID, Kind: platform.ActivityTool, Title: "HTTP " + method + " " + parsed.Host,
			Detail:  fmt.Sprintf("%d · %dms", response.StatusCode, elapsed),
			Payload: payload,
		})
	}

	var out strings.Builder
	out.WriteString(formatFleetRouteTag("", resolvedLocalVia))
	fmt.Fprintf(&out, "HTTP %d %s (%d ms)\n", response.StatusCode, http.StatusText(response.StatusCode), elapsed)
	keys := make([]string, 0, len(response.Header))
	for key := range response.Header {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		value := strings.Join(response.Header[key], ", ")
		fmt.Fprintf(&out, "%s: %s\n", key, platform.RedactHeaderValue(key, value))
	}
	out.WriteString("\n")
	out.WriteString(clipString(body, maxHTTPOutputChars))
	if terr == nil {
		fmt.Fprintf(&out, "\n\n[traffic %s]", traffic.ID)
	}
	return &types.ToolResult{Output: out.String(), ToolUseID: toolCtx.ToolUseId}, nil
}

// applyHTTPRequestRole resolves the optional role argument of http_request.
// It returns the effective headers and the identity_role to persist on traffic:
//
//   - role = a registered identity role: that identity's headers and cookie are
//     attached (overriding any caller-supplied credential headers) and its
//     registered role name is recorded;
//   - role = "unauth"/"anonymous"/...: credential/session-shaped headers are
//     stripped and "unauth" is recorded;
//   - role omitted: no identity lookup. A request without credential-like
//     headers is recorded as "unauth"; a request with raw auth headers is
//     recorded as "" (unattributed) because a credential supplied inline
//     cannot be safely mapped to a registered role. Use role= to attribute it.
func (t *httpRequestTool) applyHTTPRequestRole(ctx context.Context, taskID, role string, headers map[string]string) (map[string]string, string, error) {
	effective := make(map[string]string, len(headers)+4)
	for name, value := range headers {
		effective[name] = value
	}
	role = strings.TrimSpace(role)
	if role == "" {
		if requestHasCredentialHeader(effective) {
			return effective, "", nil
		}
		return effective, platform.EndpointRoleUnauth, nil
	}
	if isUnauthRoleLabel(role) {
		return stripUnauthHeaders(effective), platform.EndpointRoleUnauth, nil
	}
	ident, err := t.set.service.Store().GetIdentityByRole(ctx, taskID, role)
	if err != nil {
		// Accept case-insensitive role labels (e.g. "Admin" for "admin").
		if identities, lerr := t.set.service.Store().ListIdentities(ctx, taskID); lerr == nil {
			for _, candidate := range identities {
				if strings.EqualFold(strings.TrimSpace(candidate.RoleName), role) {
					ident, err = candidate, nil
					break
				}
			}
		}
	}
	if err != nil {
		return nil, "", fmt.Errorf("identity role %q is not registered for this task; call upsert_identity first, or use role=\"unauth\" for a credential-stripped request", role)
	}
	for name, value := range ident.Headers {
		effective[name] = value
	}
	if ident.CookiesRaw != "" {
		effective["Cookie"] = ident.CookiesRaw
	}
	return effective, ident.RoleName, nil
}

// addProxyRoutePayload adds secret-free egress attribution (profile id plus
// scheme/host only) to a tool activity payload.
func addProxyRoutePayload(payload map[string]any, route ProxyRoute) {
	if payload == nil || route.IsDefault() {
		return
	}
	payload["proxyProfile"] = route.ProfileID
	payload["proxySource"] = route.Source
	if route.Scheme != "" {
		payload["proxyScheme"] = route.Scheme
	}
	if route.Host != "" {
		payload["proxyHost"] = route.Host
	}
}

// addTaskScopeTool lets the agent request an explicit scope expansion. The
// operator approves it through the normal permission prompt.
type addTaskScopeTool struct {
	*BaseTool
	set *platformToolset
}

func newAddTaskScopeTool(set *platformToolset) *addTaskScopeTool {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"target": map[string]any{"type": "string", "description": "domain, URL, IP or CIDR to add"},
			"reason": map[string]any{"type": "string"},
		},
		"required": []string{"target"},
	}
	return &addTaskScopeTool{BaseTool: newPlatformBase(toolAddTaskScope,
		"Request that a target be added to the task's authorized scope. Requires operator approval; use when a needed host is outside the current scope.", schema), set: set}
}

func (t *addTaskScopeTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		Target string `json:"target"`
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("invalid input: %w", err)
	}
	target := strings.TrimSpace(input.Target)
	if target == "" {
		return nil, fmt.Errorf("target is required")
	}
	taskID, err := t.set.resolveTask("")
	if err != nil {
		return nil, err
	}
	task, err := t.set.service.Store().GetTask(ctx, taskID)
	if err != nil {
		return nil, err
	}
	if platform.ScopeAllows(task.Scope, target) {
		return &types.ToolResult{
			Output:    fmt.Sprintf("%s is already covered by the task scope", target),
			ToolUseID: toolCtx.ToolUseId,
		}, nil
	}
	if canUseTool != nil {
		decision, derr := canUseTool(ctx, toolAddTaskScope, args)
		if derr != nil {
			return nil, derr
		}
		if decision == nil || decision.Behavior == types.PermissionBehaviorDeny {
			return nil, fmt.Errorf("scope expansion denied by operator")
		}
	}

	scope := append(append([]string(nil), task.Scope...), target)
	updated, err := t.set.service.Store().UpdateTask(ctx, taskID, platform.UpdateTaskInput{Scope: &scope})
	if err != nil {
		return nil, err
	}
	_, _ = t.set.service.RecordActivity(ctx, platform.Activity{
		TaskID: taskID, Kind: platform.ActivityTask, Title: "新增授权范围：" + target,
		Detail: strings.TrimSpace(input.Reason), Payload: map[string]any{"scope": updated.Scope},
	})
	return &types.ToolResult{
		Output:    fmt.Sprintf("Scope updated (%d entries): %s", len(updated.Scope), strings.Join(updated.Scope, ", ")),
		ToolUseID: toolCtx.ToolUseId,
	}, nil
}

func mapToHeaderText(headers map[string]string) string {
	if len(headers) == 0 {
		return ""
	}
	keys := make([]string, 0, len(headers))
	for key := range headers {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, key := range keys {
		b.WriteString(key)
		b.WriteString(": ")
		b.WriteString(headers[key])
		b.WriteString("\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

// wireRequestHeaders renders the effective sent request headers (Host, outgoing
// request headers including User-Agent, and caller-supplied headers) redacted, so
// Traffic.RequestHeaders is never blank.
func wireRequestHeaders(host string, header http.Header, input map[string]string) string {
	m := make(map[string]string, len(header)+len(input)+1)
	for k, vs := range header {
		if len(vs) > 0 {
			m[k] = vs[0]
		}
	}
	for k, v := range input {
		m[k] = v
	}
	if host != "" {
		m["Host"] = host
	}
	return mapToHeaderText(platform.RedactHeadersMap(m))
}

// headerTextToMap parses a "Key: Value\n" header block into a map, ignoring
// malformed lines. It is used to redact remote wire headers before persistence.
func headerTextToMap(text string) map[string]string {
	m := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		m[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return m
}

func headerToText(header http.Header) string {
	if len(header) == 0 {
		return ""
	}
	keys := make([]string, 0, len(header))
	for key := range header {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, key := range keys {
		for _, value := range header[key] {
			b.WriteString(key)
			b.WriteString(": ")
			b.WriteString(value)
			b.WriteString("\n")
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

func clipString(value string, limit int) string {
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	return string(runes[:limit]) + "\n...[truncated]"
}
