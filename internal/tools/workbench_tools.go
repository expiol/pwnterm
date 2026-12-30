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

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/runtime"
	"github.com/expiol/pwnterm/internal/types"
)

const (
	toolUpsertIdentity      = "upsert_identity"
	toolListIdentities      = "list_identities"
	toolTrafficSearch       = "traffic_search"
	toolTrafficReplayMatrix = "traffic_replay_matrix"
	toolProposeHypothesis   = "propose_hypothesis"
	toolUpdateHypothesis    = "update_hypothesis"
	toolListHypotheses      = "list_hypotheses"
	toolReadArtifactSlice   = "read_artifact_slice"
	toolSessionOpen         = "session_open"
	toolSessionList         = "session_list"
	toolSessionClose        = "session_close"
)

// NewWorkbenchTools builds the v4 domain-workbench primitives (identities,
// traffic search & multi-role authorization diff matrix, hypothesis tree,
// cold artifact slicing, and persistent interactive sessions).
func NewWorkbenchTools(set *platformToolset, sessions *runtime.SessionManager) []types.Tool {
	var out []types.Tool
	if set != nil {
		out = append(out,
			&upsertIdentityTool{BaseTool: newPlatformBase(toolUpsertIdentity,
				"Register or update a named authentication identity (role_name such as 'admin', 'user_a', 'unauth') with headers/cookies in the task workspace for multi-identity authorization testing.", upsertIdentitySchema()), set: set},
			&listIdentitiesTool{BaseTool: newReadOnlyPlatformBase(toolListIdentities,
				"List named authentication identities registered for the current task (secrets redacted).", map[string]any{"type": "object", "properties": map[string]any{}}), set: set},
			&trafficSearchTool{BaseTool: newReadOnlyPlatformBase(toolTrafficSearch,
				"Search recorded HTTP traffic (from http_request and tools routed through the egress proxy) by host, URL/path query, or limit.", trafficSearchSchema()), set: set},
			&trafficReplayMatrixTool{BaseTool: newPlatformBase(toolTrafficReplayMatrix,
				"Replay a baseline HTTP request (by traffic_id or explicit method+url) across multiple registered identity roles (plus 'unauth') and compute a structural status/length/JSON-key comparison matrix to verify IDOR / broken access control.", trafficReplayMatrixSchema()), set: set},
			newRunOracleTool(set),
			&proposeHypothesisTool{BaseTool: newPlatformBase(toolProposeHypothesis,
				"Propose a structured investigation hypothesis in the task's attack graph (supports domain routing and SAST->DAST source_loc handoff).", proposeHypothesisSchema()), set: set},
			&updateHypothesisTool{BaseTool: newPlatformBase(toolUpdateHypothesis,
				"Update a hypothesis status (pending|running|verified|falsified|stalled) and record its conclusion so falsified dead-ends are not repeated.", updateHypothesisSchema()), set: set},
			&listHypothesesTool{BaseTool: newReadOnlyPlatformBase(toolListHypotheses,
				"List investigation hypotheses in the task's attack graph, optionally filtered by status.", listSchema([]string{"status"})), set: set},
			&readArtifactSliceTool{BaseTool: newReadOnlyPlatformBase(toolReadArtifactSlice,
				"Read a byte slice from a cold-stored raw tool output artifact by artifact_id and offset.", readArtifactSliceSchema()), set: set},
		)
	}
	if sessions != nil {
		activeTaskID := func() string {
			id, _ := resolveSessionTask(set)
			return id
		}
		out = append(out, NewSessionV2Tools(sessions, activeTaskID)...)
	}
	return out
}

// ---------------------------------------------------------------------------
// Schemas

func upsertIdentitySchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"role_name":   map[string]any{"type": "string", "description": "e.g. admin, user_a, user_b, tenant_viewer"},
			"kind":        map[string]any{"type": "string", "enum": []string{"header_set", "cookie", "bearer", "basic"}},
			"headers":     map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
			"cookies_raw": map[string]any{"type": "string", "description": "optional Cookie header value"},
			"note":        map[string]any{"type": "string"},
		},
		"required": []string{"role_name"},
	}
}

func trafficSearchSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"host":   map[string]any{"type": "string", "description": "hostname or host:port; a bare hostname also matches records with an explicit port"},
			"status": map[string]any{"type": "integer", "description": "optional HTTP status code filter (for example 200 or 403)"},
			"query":  map[string]any{"type": "string", "description": "URL or path substring"},
			"limit":  map[string]any{"type": "integer", "description": "default 20, max 50"},
		},
	}
}

func trafficReplayMatrixSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"traffic_id":       map[string]any{"type": "string", "description": "existing recorded traffic id to use as baseline"},
			"method":           map[string]any{"type": "string", "description": "HTTP method override (or required when traffic_id is omitted)"},
			"url":              map[string]any{"type": "string", "description": "target URL override (or required when traffic_id is omitted)"},
			"body":             map[string]any{"type": "string"},
			"headers":          map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
			"roles":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "identity role_names to test (use 'unauth' for stripped credentials)"},
			"timeout_seconds":  map[string]any{"type": "integer"},
			"follow_redirects": map[string]any{"type": "boolean"},
			"proxy_profile":    map[string]any{"type": "string", "description": "Optional operator-defined egress proxy profile id for the whole replay matrix (task allowlist applies)."},
			"mutator_id":       map[string]any{"type": "string", "description": "Optional task-scoped request_mutator name or ID applied per role after injecting that role's credentials."},
			"object_hint":      map[string]any{"type": "string", "description": "Optional resource object hint (e.g. 'order', 'invoice') to display known cross-role IDs from the passive ID flow graph."},
		},
		"required": []string{"roles"},
	}
}

func proposeHypothesisSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"title":        map[string]any{"type": "string"},
			"domain":       map[string]any{"type": "string", "enum": []string{"web", "sast", "infra", "reverse", "cloud"}},
			"target_value": map[string]any{"type": "string", "description": "URL, host:port, file path, or binary symbol"},
			"rationale":    map[string]any{"type": "string"},
			"priority":     map[string]any{"type": "integer", "description": "1..100 (default 50)"},
			"risk_level":   map[string]any{"type": "string", "enum": []string{"L0", "L1", "L2", "L3"}},
			"source_loc":   map[string]any{"type": "string", "description": "optional white-box file:line anchor"},
			"depends_on": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "optional same-task prerequisite hypothesis ids (max 16, no cycles). This branch is only dispatched after every prerequisite has status=verified AND trusted evidence (deterministic_rule/operator); immutable after creation.",
			},
		},
		"required": []string{"title"},
	}
}

func updateHypothesisSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"hypothesis_id": map[string]any{"type": "string"},
			"status":        map[string]any{"type": "string", "enum": []string{"pending", "running", "verified", "falsified", "stalled"}},
			"conclusion":    map[string]any{"type": "string"},
			"finding_id":    map[string]any{"type": "string"},
			"evidence_ids": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "optional evidence ids (evd_ or trf_) supporting or contradicting this hypothesis",
			},
			"artifact_ids": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "optional cold artifact ids to bind as evidence for this hypothesis",
			},
			"traffic_ids": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "optional traffic ids (trf_) to auto-materialize as control_verified or finding_proof evidence",
			},
		},
		"required": []string{"hypothesis_id", "status"},
	}
}

func readArtifactSliceSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"artifact_id": map[string]any{"type": "string"},
			"offset":      map[string]any{"type": "integer", "description": "byte offset (default 0)"},
			"max_bytes":   map[string]any{"type": "integer", "description": "bytes to read (default 16384, max 65536)"},
		},
		"required": []string{"artifact_id"},
	}
}

func sessionCloseSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"session_id": map[string]any{"type": "string"},
		},
		"required": []string{"session_id"},
	}
}

// ---------------------------------------------------------------------------
// Implementations

type upsertIdentityTool struct {
	*BaseTool
	set *platformToolset
}

func (t *upsertIdentityTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	var in struct {
		TaskID     string            `json:"task_id"`
		RoleName   string            `json:"role_name"`
		Kind       string            `json:"kind"`
		Headers    map[string]string `json:"headers"`
		CookiesRaw string            `json:"cookies_raw"`
		Note       string            `json:"note"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, fmt.Errorf("invalid input: %w", err)
	}
	taskID, err := t.set.resolveTask(in.TaskID)
	if err != nil {
		return nil, err
	}
	ident, err := t.set.service.Store().UpsertIdentity(ctx, platform.Identity{
		TaskID:     taskID,
		RoleName:   in.RoleName,
		Kind:       in.Kind,
		Headers:    in.Headers,
		CookiesRaw: in.CookiesRaw,
		Note:       in.Note,
		Valid:      true,
		Source:     "agent",
	})
	if err != nil {
		return nil, err
	}
	return &types.ToolResult{
		Output:    fmt.Sprintf("Identity saved: role=%s (kind=%s, id=%s)", ident.RoleName, ident.Kind, ident.ID),
		ToolUseID: toolUseIDFromContext(toolCtx),
	}, nil
}

type listIdentitiesTool struct {
	*BaseTool
	set *platformToolset
}

func (t *listIdentitiesTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	var in struct {
		TaskID string `json:"task_id"`
	}
	_ = json.Unmarshal(args, &in)
	taskID, err := t.set.resolveTask(in.TaskID)
	if err != nil {
		return nil, err
	}
	items, err := t.set.service.Store().ListIdentities(ctx, taskID)
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return &types.ToolResult{Output: "No identities registered yet. Use upsert_identity to register roles.", ToolUseID: toolUseIDFromContext(toolCtx)}, nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d registered identity role(s):\n", len(items))
	for _, item := range items {
		hdrKeys := make([]string, 0, len(item.Headers))
		for k := range item.Headers {
			hdrKeys = append(hdrKeys, k)
		}
		sort.Strings(hdrKeys)
		fmt.Fprintf(&b, "- %s (%s, valid=%v, headers=%v) %s\n", item.RoleName, item.Kind, item.Valid, hdrKeys, item.Note)
	}
	return &types.ToolResult{Output: strings.TrimRight(b.String(), "\n"), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
}

type trafficSearchTool struct {
	*BaseTool
	set *platformToolset
}

func (t *trafficSearchTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	var in struct {
		TaskID string `json:"task_id"`
		Host   string `json:"host"`
		Status int    `json:"status"`
		Query  string `json:"query"`
		Limit  int    `json:"limit"`
	}
	_ = json.Unmarshal(args, &in)
	taskID, err := t.set.resolveTask(in.TaskID)
	if err != nil {
		return nil, err
	}
	if in.Limit <= 0 || in.Limit > 50 {
		in.Limit = 20
	}
	rows, err := t.set.service.Store().ListTraffic(ctx, platform.TrafficFilter{
		TaskID: taskID,
		Host:   in.Host,
		Status: in.Status,
		Query:  in.Query,
		Limit:  in.Limit,
	})
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return &types.ToolResult{Output: "No matching traffic recorded yet.", ToolUseID: toolUseIDFromContext(toolCtx)}, nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d traffic record(s):\n", len(rows))
	for _, r := range rows {
		fmt.Fprintf(&b, "- [%s] %s %s -> %d (%d bytes, %dms, src=%s)\n",
			r.ID, r.Method, r.URL, r.StatusCode, len(r.ResponseBody), r.DurationMS, r.Source)
	}
	return &types.ToolResult{Output: strings.TrimRight(b.String(), "\n"), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
}

type trafficReplayMatrixTool struct {
	*BaseTool
	set *platformToolset
}

type replayOutcome struct {
	Role       string
	TrafficID  string
	StatusCode int
	BodyBytes  int
	JSONKeys   []string
	Preview    string
	Err        string
}

func (t *trafficReplayMatrixTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	var in struct {
		TaskID          string            `json:"task_id"`
		TrafficID       string            `json:"traffic_id"`
		Method          string            `json:"method"`
		URL             string            `json:"url"`
		Body            *string           `json:"body"`
		Headers         map[string]string `json:"headers"`
		Roles           []string          `json:"roles"`
		TimeoutSeconds  int               `json:"timeout_seconds"`
		FollowRedirects bool              `json:"follow_redirects"`
		ProxyProfile    string            `json:"proxy_profile,omitempty"`
		MutatorID       string            `json:"mutator_id,omitempty"`
		ObjectHint      string            `json:"object_hint,omitempty"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, fmt.Errorf("invalid input: %w", err)
	}
	if len(in.Roles) == 0 {
		return nil, fmt.Errorf("roles must contain at least one identity name (e.g. ['admin', 'user_a', 'unauth'])")
	}
	taskID, err := t.set.resolveTask(in.TaskID)
	if err != nil {
		return nil, err
	}
	ctx = WithProxyTaskScope(ctx, taskID)
	task, err := t.set.service.Store().GetTask(ctx, taskID)
	if err != nil {
		return nil, err
	}
	if len(task.ScopePolicy.Include) == 0 {
		return nil, fmt.Errorf("task %s has no authorized scope", task.ID)
	}

	method := strings.ToUpper(strings.TrimSpace(in.Method))
	rawURL := strings.TrimSpace(in.URL)
	reqBody := ""
	baseHeaders := map[string]string{}

	if strings.TrimSpace(in.TrafficID) != "" {
		base, gerr := t.set.service.Store().GetTraffic(ctx, in.TrafficID)
		if gerr != nil {
			return nil, fmt.Errorf("load baseline traffic %s: %w", in.TrafficID, gerr)
		}
		if method == "" {
			method = base.Method
		}
		if rawURL == "" {
			rawURL = base.URL
		}
		reqBody = base.RequestBody
		for _, line := range strings.Split(base.RequestHeaders, "\n") {
			if k, v, ok := strings.Cut(line, ":"); ok {
				k = strings.TrimSpace(k)
				v = strings.TrimSpace(v)
				if k != "" && !strings.Contains(v, "<redacted>") {
					baseHeaders[k] = v
				}
			}
		}
	}
	if in.Body != nil {
		reqBody = *in.Body
	}
	for k, v := range in.Headers {
		baseHeaders[k] = v
	}
	if method == "" {
		method = http.MethodGet
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return nil, fmt.Errorf("valid http(s) url or traffic_id is required")
	}
	if ok, reason := platform.EvaluateScope(task.ScopePolicy, rawURL); !ok {
		return nil, fmt.Errorf("target %q is outside the authorized scope (%s)", parsed.Host, reason)
	}
	proxyRoute, haveProxyRoute, proxyErr := resolveProxyRouteForTool(ctx, toolTrafficReplayMatrix, in.ProxyProfile, taskID, false)
	if proxyErr != nil {
		return nil, proxyErr
	}

	timeout := time.Duration(in.TimeoutSeconds) * time.Second
	if timeout <= 0 || timeout > 60*time.Second {
		timeout = 20 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout}
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
				targetForScope := dialTargetURLFrom(dialCtx, rawURL)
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
	}
	if !in.FollowRedirects {
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	} else {
		client.CheckRedirect = func(nextReq *http.Request, via []*http.Request) error {
			if len(via) > 10 {
				return fmt.Errorf("too many redirects")
			}
			if ok, reason := platform.EvaluateScope(task.ScopePolicy, nextReq.URL.String()); !ok {
				return fmt.Errorf("redirect target %q is outside the authorized scope (%s)", nextReq.URL.Host, reason)
			}
			*nextReq = *nextReq.WithContext(withDialTargetURL(nextReq.Context(), nextReq.URL.String()))
			return nil
		}
	}

	var outcomes []replayOutcome
	for _, role := range in.Roles {
		role = strings.TrimSpace(role)
		if role == "" {
			continue
		}
		hdrs := make(map[string]string, len(baseHeaders)+4)
		for k, v := range baseHeaders {
			hdrs[k] = v
		}
		if isUnauthRoleLabel(role) {
			// The credential-stripped role must not forward any auth/session
			// header, including custom ones such as X-Session-Id or X-Auth-User.
			hdrs = stripUnauthHeaders(hdrs)
		} else {
			ident, ierr := t.set.service.Store().GetIdentityByRole(ctx, taskID, role)
			if ierr != nil {
				outcomes = append(outcomes, replayOutcome{Role: role, Err: fmt.Sprintf("identity %q not found", role)})
				continue
			}
			for k, v := range ident.Headers {
				hdrs[k] = v
			}
			if ident.CookiesRaw != "" {
				hdrs["Cookie"] = ident.CookiesRaw
			}
		}

		roleURL := rawURL
		roleBody := reqBody
		roleParsed := parsed
		if strings.TrimSpace(in.MutatorID) != "" {
			reqPath := parsed.RequestURI()
			if reqPath == "" {
				reqPath = "/"
			}
			mutOut, merr := applyTaskRequestMutator(ctx, t.set.service.Store(), taskID, in.MutatorID, mutatorRequestInput{
				Method:  method,
				URL:     roleURL,
				Path:    reqPath,
				Headers: hdrs,
				Body:    roleBody,
			})
			if merr != nil {
				return nil, fmt.Errorf("request_mutator %q failed for role %q: %w", in.MutatorID, role, merr)
			}
			hdrs = mutOut.Headers
			roleBody = mutOut.Body
			outPath := mutOut.Path
			if outPath == "" {
				outPath = reqPath
			}
			validatedURL, rp, _, verr := validateMutatedTargetURL(ctx, t.set.service.Store(), task, parsed, reqPath, outPath, false)
			if verr != nil {
				return nil, fmt.Errorf("request_mutator %q target validation failed for role %q: %w", in.MutatorID, role, verr)
			}
			roleURL = validatedURL
			roleParsed = rp
		}

		req, rerr := http.NewRequestWithContext(withDialTargetURL(ctx, roleURL), method, roleURL, strings.NewReader(roleBody))
		if rerr != nil {
			outcomes = append(outcomes, replayOutcome{Role: role, Err: rerr.Error()})
			continue
		}
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		start := time.Now()
		resp, derr := client.Do(req)
		if derr != nil {
			outcomes = append(outcomes, replayOutcome{Role: role, Err: derr.Error()})
			continue
		}
		rawResp, _ := io.ReadAll(io.LimitReader(resp.Body, maxHTTPResponseBytes))
		_ = resp.Body.Close()
		elapsed := time.Since(start).Milliseconds()

		trf, _ := t.set.service.Store().AddTraffic(ctx, platform.Traffic{
			TaskID:          taskID,
			Method:          method,
			URL:             roleURL,
			Host:            roleParsed.Host,
			Path:            roleParsed.Path,
			StatusCode:      resp.StatusCode,
			RequestHeaders:  wireRequestHeaders(roleParsed.Host, nil, hdrs),
			RequestBody:     roleBody,
			ResponseHeaders: headerToText(resp.Header),
			ResponseBody:    string(rawResp),
			DurationMS:      elapsed,
			Source:          "replay:" + role,
			ProxyProfile:    proxyRoute.ProfileID,
			IdentityRole:    replayIdentityRole(role),
		})

		outcomes = append(outcomes, replayOutcome{
			Role:       role,
			TrafficID:  trf.ID,
			StatusCode: resp.StatusCode,
			BodyBytes:  len(rawResp),
			JSONKeys:   extractTopJSONKeys(rawResp),
			Preview:    singleLinePreview(string(rawResp), 140),
		})
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Authorization Replay Matrix: %s %s\n", method, platform.RedactURL(rawURL))
	b.WriteString("| Role | Status | Bytes | JSON Keys | Traffic ID | Preview / Error |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- |\n")
	for _, o := range outcomes {
		if o.Err != "" {
			fmt.Fprintf(&b, "| %s | ERR | - | - | - | %s |\n", o.Role, o.Err)
			continue
		}
		keys := "-"
		if len(o.JSONKeys) > 0 {
			keys = strings.Join(o.JSONKeys, ",")
		}
		fmt.Fprintf(&b, "| %s | %d | %d | %s | %s | %s |\n",
			o.Role, o.StatusCode, o.BodyBytes, keys, o.TrafficID, o.Preview)
	}
	if strings.TrimSpace(in.ObjectHint) != "" && len(in.Roles) > 0 {
		if cands, cerr := t.set.service.Store().CrossRoleCandidateIDs(ctx, taskID, in.Roles[len(in.Roles)-1], in.ObjectHint, 6); cerr == nil && len(cands) > 0 {
			b.WriteString("\nObserved Cross-Role Resource IDs (from ID Flow Graph):\n")
			for _, c := range cands {
				fmt.Fprintf(&b, "- owner=%s type=%s field=%s id=%s\n", c.RoleName, c.ObjectType, c.FieldName, c.ObservedID)
			}
		}
	}

	category := classifyMatrix(outcomes)
	matrixContent := b.String()
	ev, aerr := t.set.service.Store().AddEvidence(ctx, platform.Evidence{
		TaskID:   taskID,
		Kind:     platform.EvidenceAuthMatrix,
		Category: category,
		Title:    fmt.Sprintf("Authorization Replay Matrix: %s %s", method, platform.RedactURL(rawURL)),
		Claim:    matrixSummary(outcomes),
		ReproCmd: platform.BuildCurlRepro(method, rawURL, mapToHeaderText(platform.RedactHeadersMap(baseHeaders)), reqBody),
		Content:  matrixContent,
		Meta: &platform.EvidenceMeta{Matrix: &platform.EvidenceMatrixMeta{
			Method:     method,
			URL:        rawURL,
			TrafficIDs: matrixTrafficIDs(outcomes),
			Rows:       matrixRows(outcomes),
			Summary:    matrixSummary(outcomes),
		}},
		SourceTool: "traffic_replay_matrix",
		Host:       parsed.Host,
		Trust:      platform.TrustTarget,
	})
	if aerr == nil {
		fmt.Fprintf(&b, "\n[evidence recorded: %s · category=%s]", ev.ID, ev.Category)
	}

	return &types.ToolResult{Output: b.String(), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
}

func extractTopJSONKeys(raw []byte) []string {
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil || len(obj) == 0 {
		return nil
	}
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) > 8 {
		keys = append(keys[:8], "…")
	}
	return keys
}

func classifyMatrix(outcomes []replayOutcome) string {
	unauthBlocked := false
	var auth2xx []replayOutcome
	for _, o := range outcomes {
		if o.Err != "" {
			continue
		}
		role := strings.ToLower(strings.TrimSpace(o.Role))
		if role == "unauth" || role == "anonymous" {
			if o.StatusCode == 401 || o.StatusCode == 403 {
				unauthBlocked = true
			}
			continue
		}
		if o.StatusCode >= 200 && o.StatusCode < 300 && o.BodyBytes > 0 {
			auth2xx = append(auth2xx, o)
		}
	}
	if unauthBlocked {
		if len(auth2xx) >= 2 && matrixRowsShareKeys(auth2xx) {
			return platform.EvidenceCategoryFindingProof
		}
		if len(auth2xx) >= 1 {
			return platform.EvidenceCategoryControlVerified
		}
	}
	return platform.EvidenceCategorySurfaceProof
}

func matrixRowsShareKeys(rows []replayOutcome) bool {
	keyCount := map[string]int{}
	rowsWithKeys := 0
	for _, r := range rows {
		if len(r.JSONKeys) == 0 {
			continue
		}
		rowsWithKeys++
		for _, k := range r.JSONKeys {
			keyCount[k]++
		}
	}
	if rowsWithKeys < 2 {
		return false
	}
	for _, n := range keyCount {
		if n >= 2 {
			return true
		}
	}
	return false
}

func matrixRows(outcomes []replayOutcome) []platform.EvidenceMatrixRow {
	rows := make([]platform.EvidenceMatrixRow, 0, len(outcomes))
	for _, o := range outcomes {
		rows = append(rows, platform.EvidenceMatrixRow{
			Role:       o.Role,
			StatusCode: o.StatusCode,
			BodyBytes:  o.BodyBytes,
			JSONKeys:   o.JSONKeys,
			TrafficID:  o.TrafficID,
			Preview:    o.Preview,
			Error:      o.Err,
		})
	}
	return rows
}

func matrixTrafficIDs(outcomes []replayOutcome) []string {
	var ids []string
	for _, o := range outcomes {
		if o.TrafficID != "" {
			ids = append(ids, o.TrafficID)
		}
	}
	return ids
}

// replayIdentityRole normalizes the role label recorded on a replayed traffic
// row. Any casing of "unauth" and the "anonymous" aliases are normalized to the
// canonical lowercase "unauth"; everything else is stored as supplied so it
// can be matched against the registered identity role name.
func replayIdentityRole(role string) string {
	role = strings.TrimSpace(role)
	if isUnauthRoleLabel(role) {
		return platform.EndpointRoleUnauth
	}
	return role
}

func matrixSummary(outcomes []replayOutcome) string {
	parts := make([]string, 0, len(outcomes))
	for _, o := range outcomes {
		if o.Err != "" {
			parts = append(parts, o.Role+"=ERR")
			continue
		}
		parts = append(parts, fmt.Sprintf("%s=%d", o.Role, o.StatusCode))
	}
	return strings.Join(parts, ", ")
}

func singleLinePreview(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	s = strings.ReplaceAll(s, "|", "\\|")
	if len(s) > max {
		return s[:max] + "…"
	}
	return s
}

type proposeHypothesisTool struct {
	*BaseTool
	set *platformToolset
}

// activeHypothesisStatuses are the workflow states that still represent a live
// exploration branch. Only these participate in propose_hypothesis dedupe:
// verified/falsified/stalled branches are historical and may be retried with a
// new mechanism.
var activeHypothesisStatuses = []string{
	platform.HypothesisPending,
	platform.HypothesisRunning,
	platform.HypothesisWaitingApproval,
}

// normalizeHypothesisKey lowercases, trims and collapses internal whitespace.
// Title matching is intentionally exact after normalization: no fuzzy
// similarity, so distinct but similar branches are never suppressed.
func normalizeHypothesisKey(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(s), " "))
}

// normalizeHypothesisDomain mirrors CreateHypothesis's default domain so an
// omitted domain still matches an existing branch stored with "web".
func normalizeHypothesisDomain(s string) string {
	s = normalizeHypothesisKey(s)
	if s == "" {
		s = "web"
	}
	return s
}

// findActiveDuplicateHypothesis reports an existing active branch of taskID
// whose normalized (domain, target_value, title) matches the proposed one.
// Only active statuses are queried; terminal branches never block a retry.
func findActiveDuplicateHypothesis(ctx context.Context, store *platform.Store, taskID, domain, targetValue, title string) (platform.Hypothesis, bool, error) {
	wantDomain := normalizeHypothesisDomain(domain)
	wantTarget := normalizeHypothesisKey(targetValue)
	wantTitle := normalizeHypothesisKey(title)
	for _, status := range activeHypothesisStatuses {
		items, err := store.ListHypotheses(ctx, taskID, status, 500)
		if err != nil {
			return platform.Hypothesis{}, false, err
		}
		for _, h := range items {
			if normalizeHypothesisDomain(h.Domain) != wantDomain ||
				normalizeHypothesisKey(h.TargetValue) != wantTarget ||
				normalizeHypothesisKey(h.Title) != wantTitle {
				continue
			}
			return h, true, nil
		}
	}
	return platform.Hypothesis{}, false, nil
}

func (t *proposeHypothesisTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	var in struct {
		TaskID      string   `json:"task_id"`
		Title       string   `json:"title"`
		Domain      string   `json:"domain"`
		TargetValue string   `json:"target_value"`
		Rationale   string   `json:"rationale"`
		Priority    int      `json:"priority"`
		RiskLevel   string   `json:"risk_level"`
		SourceLoc   string   `json:"source_loc"`
		DependsOn   []string `json:"depends_on"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, fmt.Errorf("invalid input: %w", err)
	}
	taskID, err := t.set.resolveTask(in.TaskID)
	if err != nil {
		return nil, err
	}
	store := t.set.service.Store()
	if existing, dup, derr := findActiveDuplicateHypothesis(ctx, store, taskID, in.Domain, in.TargetValue, in.Title); derr != nil {
		return nil, derr
	} else if dup {
		return &types.ToolResult{
			Output: fmt.Sprintf("Duplicate active hypothesis not created: existing hypothesis %q (id=%s, status=%s, domain=%s, target=%s) is already active. Use update_hypothesis with hypothesis_id=%s to extend or advance it instead of proposing a duplicate branch.",
				existing.Title, existing.ID, existing.Status, existing.Domain, existing.TargetValue, existing.ID),
			ToolUseID: toolUseIDFromContext(toolCtx),
		}, nil
	}
	h, err := store.CreateHypothesis(ctx, platform.Hypothesis{
		TaskID:      taskID,
		Domain:      in.Domain,
		TargetValue: in.TargetValue,
		Title:       in.Title,
		Rationale:   in.Rationale,
		Priority:    in.Priority,
		RiskLevel:   in.RiskLevel,
		SourceLoc:   in.SourceLoc,
		DependsOn:   in.DependsOn,
	})
	if err != nil {
		return nil, err
	}
	_, _ = t.set.service.RecordActivity(ctx, platform.Activity{
		TaskID:  taskID,
		Kind:    platform.ActivityTask,
		Title:   fmt.Sprintf("新增假设 [%s/%s] %s", h.Domain, h.RiskLevel, h.Title),
		Detail:  h.TargetValue,
		Payload: map[string]any{"hypothesisId": h.ID, "domain": h.Domain, "riskLevel": h.RiskLevel},
	})
	return &types.ToolResult{
		Output:    fmt.Sprintf("Hypothesis queued: %s (id=%s, domain=%s, risk=%s, priority=%d)", h.Title, h.ID, h.Domain, h.RiskLevel, h.Priority),
		ToolUseID: toolUseIDFromContext(toolCtx),
	}, nil
}

type updateHypothesisTool struct {
	*BaseTool
	set *platformToolset
}

func (t *updateHypothesisTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	var in struct {
		HypothesisID string   `json:"hypothesis_id"`
		Status       string   `json:"status"`
		Conclusion   string   `json:"conclusion"`
		FindingID    string   `json:"finding_id"`
		EvidenceIDs  []string `json:"evidence_ids"`
		ArtifactIDs  []string `json:"artifact_ids"`
		TrafficIDs   []string `json:"traffic_ids"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, fmt.Errorf("invalid input: %w", err)
	}
	store := t.set.service.Store()
	h, err := store.GetHypothesis(ctx, in.HypothesisID)
	if err != nil {
		return nil, err
	}
	h.Status = strings.ToLower(strings.TrimSpace(in.Status))
	if in.Conclusion != "" {
		h.Conclusion = in.Conclusion
	}
	if in.FindingID != "" {
		h.FindingID = in.FindingID
	}
	updated, err := store.UpdateHypothesis(ctx, h)
	if err != nil {
		return nil, err
	}
	relation := "supports"
	if updated.Status == platform.HypothesisFalsified {
		relation = "contradicts"
	}
	var evdRefs, trfRefs []string
	for _, id := range uniqueStrings(nil, in.EvidenceIDs...) {
		if strings.HasPrefix(strings.TrimSpace(id), "trf_") {
			trfRefs = append(trfRefs, strings.TrimSpace(id))
		} else {
			evdRefs = append(evdRefs, strings.TrimSpace(id))
		}
	}
	trfRefs = append(trfRefs, in.TrafficIDs...)
	evidenceIDs := evdRefs
	for _, rawID := range uniqueStrings(nil, trfRefs...) {
		tr, terr := store.GetTraffic(ctx, rawID)
		if terr != nil || tr.TaskID != updated.TaskID {
			continue
		}
		cat := platform.EvidenceCategorySurfaceProof
		if updated.Status == platform.HypothesisFalsified {
			cat = platform.EvidenceCategoryControlVerified
		} else if updated.FindingID != "" {
			cat = platform.EvidenceCategoryFindingProof
		}
		ev := platform.BuildTrafficEvidence(tr, cat, "", updated.Conclusion, "")
		if id, ok := dedupeEvidenceID(ctx, store, updated.TaskID, ev); ok {
			evidenceIDs = uniqueStrings(evidenceIDs, id)
		} else if added, aerr := store.AddEvidence(ctx, ev); aerr == nil {
			evidenceIDs = uniqueStrings(evidenceIDs, added.ID)
		}
	}
	if len(in.ArtifactIDs) > 0 {
		artEvidenceIDs, aerr := ensureEvidenceForArtifacts(ctx, store, updated.TaskID, in.ArtifactIDs, "Hypothesis: "+updated.Title, updated.TargetValue)
		if aerr != nil {
			return nil, aerr
		}
		evidenceIDs = uniqueStrings(evidenceIDs, artEvidenceIDs...)
	}
	for _, evidenceID := range evidenceIDs {
		if err := store.LinkEvidence(ctx, platform.EvidenceLink{
			EvidenceID: evidenceID,
			TargetKind: "hypothesis",
			TargetID:   updated.ID,
			Relation:   relation,
			CreatedBy:  "agent",
		}); err != nil {
			return nil, err
		}
	}
	return &types.ToolResult{
		Output:    fmt.Sprintf("Hypothesis %s -> %s (%s)", updated.ID, updated.Status, updated.Conclusion),
		ToolUseID: toolUseIDFromContext(toolCtx),
	}, nil
}

type listHypothesesTool struct {
	*BaseTool
	set *platformToolset
}

func (t *listHypothesesTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	var in struct {
		TaskID string `json:"task_id"`
		Status string `json:"status"`
		Limit  int    `json:"limit"`
	}
	_ = json.Unmarshal(args, &in)
	taskID, err := t.set.resolveTask(in.TaskID)
	if err != nil {
		return nil, err
	}
	items, err := t.set.service.Store().ListHypothesisViews(ctx, taskID, in.Status, in.Limit)
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return &types.ToolResult{Output: "No hypotheses recorded for this task.", ToolUseID: toolUseIDFromContext(toolCtx)}, nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d hypothesis node(s):\n", len(items))
	for _, h := range items {
		extra := ""
		if h.SourceLoc != "" {
			extra += " src=" + h.SourceLoc
		}
		if h.Conclusion != "" {
			extra += " -> " + h.Conclusion
		}
		fmt.Fprintf(&b, "- [%s] (%s/%s p=%d) %s @ %s (id=%s) depends_on=[%s] ready=%v evidence=%s%s\n",
			h.Status, h.Domain, h.RiskLevel, h.Priority, h.Title, h.TargetValue, h.ID,
			strings.Join(h.DependsOn, ","), h.Ready, h.EvidenceGrade, extra)
		if len(h.Blockers) > 0 {
			fmt.Fprintf(&b, "    blockers: %s\n", strings.Join(h.Blockers, "; "))
		}
	}
	return &types.ToolResult{Output: strings.TrimRight(b.String(), "\n"), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
}

type readArtifactSliceTool struct {
	*BaseTool
	set *platformToolset
}

func (t *readArtifactSliceTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	var in struct {
		ArtifactID string `json:"artifact_id"`
		Offset     int64  `json:"offset"`
		MaxBytes   int    `json:"max_bytes"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, fmt.Errorf("invalid input: %w", err)
	}
	slice, art, err := t.set.service.Store().ReadArtifactSlice(ctx, in.ArtifactID, in.Offset, in.MaxBytes)
	if err != nil {
		return nil, err
	}
	header := fmt.Sprintf("[artifact %s · tool=%s · offset=%d · total=%d bytes]\n", art.ID, art.ToolName, in.Offset, art.ByteSize)
	return &types.ToolResult{Output: header + slice, ToolUseID: toolUseIDFromContext(toolCtx)}, nil
}

// ---------------------------------------------------------------------------
// Persistent Interactive Session Tools

// resolveSessionTask requires a task-bound session for every persistent-session
// operation. Without this, an unbound or low-privilege branch could list, drive
// or close sessions belonging to another engagement task.
func resolveSessionTask(set *platformToolset) (string, error) {
	if set == nil {
		return "", fmt.Errorf("persistent session tools require a task-bound session")
	}
	taskID, err := set.resolveTask("")
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(taskID) == "" {
		return "", fmt.Errorf("persistent session tools require a task context")
	}
	return strings.TrimSpace(taskID), nil
}
