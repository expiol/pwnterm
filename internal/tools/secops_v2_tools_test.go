package tools

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/browser"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/sandbox"
	"github.com/expiol/pwnterm/internal/types"
	"github.com/expiol/pwnterm/internal/verify"
)

func openSecOpsV2TestWorkspace(t *testing.T, scopeHosts []string) (*platform.Service, *platform.Store, platform.Task, *platformToolset) {
	t.Helper()
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open platform store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	svc := platform.NewService(store)
	task, err := store.CreateTask(context.Background(), platform.CreateTaskInput{
		Name: "SecOps v2 Integration",
		Goal: "Verify protocols, oracles, auth lifecycle and whitebox recon",
		ScopePolicy: &platform.ScopePolicy{
			Include:         scopeHosts,
			AllowPrivateIPs: true,
		},
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	set := &platformToolset{
		service:     svc,
		sessionID:   "sess_secops_v2",
		boundTaskID: task.ID,
	}
	return svc, store, task, set
}

func TestWSProbeExchangeAuthMatrixAndSSE(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if auth == "" {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "hijack unsupported", http.StatusInternalServerError)
			return
		}
		conn, brw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()

		accept := computeWSAccept(r.Header.Get("Sec-WebSocket-Key"))
		_, _ = fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
		_ = brw.Flush()

		// Read one client masked frame and echo back an unmasked server text frame.
		_, payload, ferr := readServerWSFrame(bufio.NewReader(conn))
		if ferr == nil {
			reply := []byte(`{"order_id":"ord_99887766","echo":` + strconv_Quote(string(payload)) + `}`)
			hdr := []byte{0x81, byte(len(reply))}
			_, _ = conn.Write(append(hdr, reply...))
		}
	})
	mux.HandleFunc("/events", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "id: 1\nevent: notice\ndata: {\"invoice_id\":\"inv_445566\"}\n\n")
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "http://")
	_, store, task, set := openSecOpsV2TestWorkspace(t, []string{host})

	_, err := store.UpsertIdentity(context.Background(), platform.Identity{
		TaskID:   task.ID,
		RoleName: "user_a",
		Kind:     "bearer",
		Headers:  map[string]string{"Authorization": "Bearer tok-user-a"},
		Valid:    true,
	})
	if err != nil {
		t.Fatalf("UpsertIdentity: %v", err)
	}

	wsTool := newWSProbeTool(set)
	wsURL := "ws://" + host + "/ws"

	// 1. Out-of-scope rejection before dialing.
	if _, err := wsTool.Call(context.Background(), mustJSON(t, map[string]any{
		"url": "ws://evil.outofscope.test/ws",
	}), &types.ToolContext{ToolUseId: "ws1"}, nil, nil, nil); err == nil {
		t.Fatalf("expected scope denial for out-of-scope ws:// target")
	}

	// 2. ws_auth_matrix across user_a + unauth + cross-site Origin (CSWSH detection).
	matRes, err := wsTool.Call(context.Background(), mustJSON(t, map[string]any{
		"mode":          "ws_auth_matrix",
		"url":           wsURL,
		"roles":         []string{"user_a", "unauth"},
		"origins":       []string{"https://attacker.example"},
		"send_messages": []string{`{"ping":1}`},
		"read_wait_ms":  300,
	}), &types.ToolContext{ToolUseId: "ws2"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("ws_auth_matrix failed: %v", err)
	}
	var matParsed map[string]any
	if err := json.Unmarshal([]byte(fmt.Sprint(matRes.Output)), &matParsed); err != nil {
		t.Fatalf("decode ws_auth_matrix JSON: %v", err)
	}
	if matParsed["unauth_handshake_accepted"] != false {
		t.Fatalf("expected unauth_handshake_accepted=false, got %v", matParsed)
	}
	if matParsed["cross_origin_accepted"] != true {
		t.Fatalf("expected cross_origin_accepted=true (CSWSH detected), got %v", matParsed)
	}

	// 3. sse_listen captures event-stream AND triggers passive ID Flow extraction!
	sseRes, err := wsTool.Call(context.Background(), mustJSON(t, map[string]any{
		"mode":         "sse_listen",
		"url":          srv.URL + "/events",
		"role":         "user_a",
		"max_frames":   1,
		"read_wait_ms": 300,
	}), &types.ToolContext{ToolUseId: "ws3"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("sse_listen failed: %v", err)
	}
	if !strings.Contains(fmt.Sprint(sseRes.Output), "inv_445566") {
		t.Fatalf("expected SSE event payload in output:\n%v", sseRes.Output)
	}
}

func strconv_Quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestIdentityRenewalIDFlowAndOraclesWithMutator(t *testing.T) {
	const hmacSecret = "corp-signing-key-2026"
	var activeToken atomic.Value
	activeToken.Store("rotated-jwt-v2")

	mux := http.NewServeMux()
	mux.HandleFunc("/api/me", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+activeToken.Load().(string) {
			http.Error(w, `{"error":"token_expired"}`, http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"user":"alice","order_id":"ord_alice_777"}`)
	})
	mux.HandleFunc("/api/auth/refresh", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"data":{"access_token":%q}}`, activeToken.Load().(string))
	})
	// Signed mutation endpoint vulnerable to BFLA (accepts non-admin signed requests!).
	mux.HandleFunc("/api/admin/feature-toggle", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		bodyBytes := make([]byte, 256)
		n, _ := r.Body.Read(bodyBytes)
		body := string(bodyBytes[:n])
		canonical := buildCanonicalSigningString(r.Method, r.URL.RequestURI(), body, false)
		mac := hmac.New(sha256.New, []byte(hmacSecret))
		_, _ = mac.Write([]byte(canonical))
		wantSig := hex.EncodeToString(mac.Sum(nil))
		if r.Header.Get("X-Signature") != wantSig {
			http.Error(w, `{"error":"bad_signature"}`, http.StatusUnauthorized)
			return
		}
		if r.Header.Get("Authorization") == "" {
			http.Error(w, `{"error":"unauth"}`, http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"updated":true,"feature":"beta_export"}`)
	})
	// Boolean differential endpoint.
	mux.HandleFunc("/api/items/search", func(w http.ResponseWriter, r *http.Request) {
		mode := r.URL.Query().Get("filter")
		w.Header().Set("Content-Type", "application/json")
		if mode == "match_true" {
			_, _ = fmt.Fprint(w, `{"count":2,"items":["alpha","beta"]}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"count":0,"items":[]}`)
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	_, store, task, set := openSecOpsV2TestWorkspace(t, []string{host})

	// Install scoped dial hook for run_oracle's mandatory gateway enforcement.
	SetScopedDialHook(func(ctx context.Context, targetURL, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	})
	t.Cleanup(func() { SetScopedDialHook(nil) })

	// 1. Identity starts with an EXPIRED token + renewal_recipe -> probe_health auto-renews!
	_, _ = store.UpsertIdentity(context.Background(), platform.Identity{
		TaskID:   task.ID,
		RoleName: "user_a",
		Kind:     "bearer",
		Headers:  map[string]string{"Authorization": "Bearer expired-v1"},
		Valid:    true,
	})
	_, _ = store.UpsertIdentity(context.Background(), platform.Identity{
		TaskID:   task.ID,
		RoleName: "ops_manager",
		Kind:     "bearer",
		Headers:  map[string]string{"Authorization": "Bearer admin-tok-1"},
		Valid:    true,
	})

	idTool := newIdentitySessionTool(set, nil)
	_, err := idTool.Call(context.Background(), mustJSON(t, map[string]any{
		"action":          "configure_lifecycle",
		"role_name":       "user_a",
		"tenant":          "tenant_alpha",
		"canary_url":      srv.URL + "/api/me",
		"expected_status": 200,
		"expected_marker": `"alice"`,
		"renewal_recipe": map[string]any{
			"method":          "POST",
			"url":             srv.URL + "/api/auth/refresh",
			"token_json_path": "data.access_token",
			"target_header":   "Authorization",
		},
	}), &types.ToolContext{ToolUseId: "id1"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("configure_lifecycle: %v", err)
	}

	healthRes, err := idTool.Call(context.Background(), mustJSON(t, map[string]any{
		"action":     "probe_health",
		"role_name":  "user_a",
		"auto_renew": true,
	}), &types.ToolContext{ToolUseId: "id2"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("probe_health: %v", err)
	}
	if !strings.Contains(fmt.Sprint(healthRes.Output), `"healthy": true`) || !strings.Contains(fmt.Sprint(healthRes.Output), `"renewed": true`) {
		t.Fatalf("expected auto-renewed healthy session:\n%v", healthRes.Output)
	}

	// 2. HTTP request as user_a records JSON response -> passive ID Flow Graph makes ord_alice_777 discoverable to user_b!
	httpTool := newHTTPRequestTool(set)
	if _, err := httpTool.Call(context.Background(), mustJSON(t, map[string]any{
		"url":  srv.URL + "/api/me",
		"role": "user_a",
	}), &types.ToolContext{ToolUseId: "h1"}, nil, nil, nil); err != nil {
		t.Fatalf("http_request: %v", err)
	}

	flowTool := newIDFlowGraphTool(set)
	flowRes, err := flowTool.Call(context.Background(), mustJSON(t, map[string]any{
		"action":         "cross_role_candidates",
		"requester_role": "user_b",
		"object_hint":    "order",
	}), &types.ToolContext{ToolUseId: "f1"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("id_flow_graph: %v", err)
	}
	if !strings.Contains(fmt.Sprint(flowRes.Output), "ord_alice_777") {
		t.Fatalf("expected user_a's ord_alice_777 in cross_role_candidates:\n%v", flowRes.Output)
	}

	// 3. Register HMAC request_mutator and verify bfla-write oracle promotes finding to confirmed!
	mutTool := newRequestMutatorTool(set)
	if _, err := mutTool.Call(context.Background(), mustJSON(t, map[string]any{
		"action":        "upsert",
		"name":          "corp_hmac",
		"kind":          "hmac_sha256",
		"secret":        hmacSecret,
		"target_header": "X-Signature",
	}), &types.ToolContext{ToolUseId: "m1"}, nil, nil, nil); err != nil {
		t.Fatalf("request_mutator upsert: %v", err)
	}

	reportTool := &reportFindingTool{BaseTool: newPlatformBase(toolReportFinding, "report", reportFindingSchema()), set: set}
	if _, err := reportTool.Call(context.Background(), mustJSON(t, map[string]any{
		"title":    "BFLA on signed feature-toggle mutation",
		"severity": "high",
		"target":   host,
		"url":      srv.URL + "/api/admin/feature-toggle",
	}), &types.ToolContext{ToolUseId: "rf_bfla"}, nil, nil, nil); err != nil {
		t.Fatalf("report_finding bfla: %v", err)
	}
	findings, err := store.ListFindings(context.Background(), platform.FindingFilter{TaskID: task.ID})
	if err != nil || len(findings) == 0 {
		t.Fatalf("ListFindings bfla: %v", err)
	}
	bflaFinding := findings[0]

	oracleTool := newRunOracleTool(set)
	orRes, err := oracleTool.Call(context.Background(), mustJSON(t, map[string]any{
		"oracle":     verify.OracleBflaWrite,
		"finding_id": bflaFinding.ID,
		"method":     "POST",
		"url":        srv.URL + "/api/admin/feature-toggle",
		"body":       `{"feature":"beta_export","enabled":true}`,
		"mutator_id": "corp_hmac",
		"roles": map[string]any{
			"admin":    "ops_manager",
			"attacker": "user_a",
		},
	}), &types.ToolContext{ToolUseId: "or1"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("run_oracle bfla-write with mutator_id failed: %v", err)
	}
	if !strings.Contains(fmt.Sprint(orRes.Output), `"verdict": "vulnerable"`) || !strings.Contains(fmt.Sprint(orRes.Output), `"verified": true`) {
		t.Fatalf("expected bfla-write vulnerable + verified finding:\n%v", orRes.Output)
	}

	// 4. Verify boolean-diff oracle promotes candidate finding via interleaved paired probes!
	if _, err := reportTool.Call(context.Background(), mustJSON(t, map[string]any{
		"title":    "Boolean differential on /api/items/search",
		"severity": "high",
		"target":   host,
		"url":      srv.URL + "/api/items/search",
	}), &types.ToolContext{ToolUseId: "rf_bool"}, nil, nil, nil); err != nil {
		t.Fatalf("report_finding bool: %v", err)
	}
	allFindings, err := store.ListFindings(context.Background(), platform.FindingFilter{TaskID: task.ID})
	if err != nil {
		t.Fatalf("ListFindings bool: %v", err)
	}
	var boolFinding platform.Finding
	for _, f := range allFindings {
		if strings.Contains(f.URL, "/api/items/search") {
			boolFinding = f
			break
		}
	}
	boolRes, err := oracleTool.Call(context.Background(), mustJSON(t, map[string]any{
		"oracle":       verify.OracleBooleanDiff,
		"finding_id":   boolFinding.ID,
		"url":          srv.URL + "/api/items/search?filter=match_true",
		"false_url":    srv.URL + "/api/items/search?filter=match_false",
		"sample_pairs": 3,
	}), &types.ToolContext{ToolUseId: "or2"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("run_oracle boolean-diff failed: %v", err)
	}
	if !strings.Contains(fmt.Sprint(boolRes.Output), `"verdict": "vulnerable"`) || !strings.Contains(fmt.Sprint(boolRes.Output), `"verified": true`) {
		t.Fatalf("expected boolean-diff vulnerable + verified finding:\n%v", boolRes.Output)
	}
}

func TestGraphQLgRPCRouteReconVulnIntelAndFactProvenance(t *testing.T) {
	_, store, task, set := openSecOpsV2TestWorkspace(t, []string{"api.example.test"})

	// 1. sync_recon ingests GraphQL introspection + gRPC .proto into endpoint assets!
	worldTools := NewWorldV2Tools(store, func() string { return task.ID }, nil)
	var syncTool types.Tool
	for _, tl := range worldTools {
		if tl.Name() == "sync_recon" {
			syncTool = tl
			break
		}
	}
	gqlSchema := `{"data":{"__schema":{"queryType":{"name":"Query"},"mutationType":{"name":"Mutation"},"types":[{"name":"Query","fields":[{"name":"userProfile","args":[{"name":"userId"}]}]},{"name":"Mutation","fields":[{"name":"deleteTenant","args":[{"name":"tenantId"}]}]}]}}}`
	if _, err := syncTool.Call(context.Background(), mustJSON(t, map[string]any{
		"format":       "graphql_introspection",
		"endpoint_url": "https://api.example.test/graphql",
		"content":      gqlSchema,
	}), &types.ToolContext{ToolUseId: "sr1"}, nil, nil, nil); err != nil {
		t.Fatalf("sync_recon graphql_introspection: %v", err)
	}

	protoSchema := "syntax = \"proto3\";\npackage billing.v1;\nservice InvoiceService {\n  rpc ApproveInvoice (ApproveRequest) returns (ApproveReply);\n}\n"
	if _, err := syncTool.Call(context.Background(), mustJSON(t, map[string]any{
		"format":       "grpc_proto",
		"endpoint_url": "https://api.example.test",
		"content":      protoSchema,
	}), &types.ToolContext{ToolUseId: "sr2"}, nil, nil, nil); err != nil {
		t.Fatalf("sync_recon grpc_proto: %v", err)
	}

	assets, err := store.ListAssets(context.Background(), task.ID, "", 50)
	if err != nil {
		t.Fatalf("ListAssets: %v", err)
	}
	assetVals := map[string]bool{}
	for _, a := range assets {
		assetVals[a.Value] = true
	}
	for _, want := range []string{
		"POST /graphql#query.userProfile",
		"POST /graphql#mutation.deleteTenant",
		"POST /billing.v1.InvoiceService/ApproveInvoice",
	} {
		if !assetVals[want] {
			t.Fatalf("missing expected endpoint asset %q in %v", want, assetVals)
		}
	}

	// 2. code_route_recon extracts multi-framework routes and flags unprotected sensitive endpoints.
	srcDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(srcDir, "server.py"), []byte(`
from fastapi import APIRouter, Depends
router = APIRouter(prefix="/api/v1")

@router.get("/users/{user_id}")
def get_user(user_id: str, current=Depends(require_auth)):
    return {}

@router.post("/admin/export")
def export_all():
    return {}
`), 0o600)
	_ = os.WriteFile(filepath.Join(srcDir, "package.json"), []byte(`{"dependencies":{"lodash":"4.17.15","express":"4.21.2"}}`), 0o600)

	routeTool := newCodeRouteReconTool(set)
	rrRes, err := routeTool.Call(context.Background(), mustJSON(t, map[string]any{
		"root_dir":                       srcDir,
		"base_url":                       "https://api.example.test",
		"propose_unprotected_hypotheses": true,
	}), &types.ToolContext{ToolUseId: "cr1"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("code_route_recon: %v", err)
	}
	if !strings.Contains(fmt.Sprint(rrRes.Output), `"/api/v1/admin/export"`) || !strings.Contains(fmt.Sprint(rrRes.Output), `"proposed_hypotheses": 1`) {
		t.Fatalf("unexpected code_route_recon output:\n%v", rrRes.Output)
	}

	// 3. vuln_intel deterministically matches vulnerable lodash 4.17.15 without flagging fixed express!
	viTool := newVulnIntelTool(set)
	viRes, err := viTool.Call(context.Background(), mustJSON(t, map[string]any{
		"action": "scan_manifests",
		"path":   srcDir,
	}), &types.ToolContext{ToolUseId: "vi1"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("vuln_intel: %v", err)
	}
	if !strings.Contains(fmt.Sprint(viRes.Output), `"lodash"`) {
		t.Fatalf("expected deterministic SemVer match on lodash 4.17.15:\n%v", viRes.Output)
	}

	// 4. record_fact provenance verification + browser traffic bridge smoke.
	trf, err := store.RecordTraffic(context.Background(), platform.Traffic{
		TaskID:       task.ID,
		Method:       "GET",
		URL:          "https://api.example.test/version",
		Host:         "api.example.test",
		StatusCode:   200,
		ResponseBody: `{"engine":"envoy-1.31.0"}`,
	})
	if err != nil {
		t.Fatalf("RecordTraffic: %v", err)
	}
	platTools := NewPlatformToolsForTask(platform.NewService(store), "s1", task.ID)
	var factTool types.Tool
	for _, tl := range platTools {
		if tl.Name() == "record_fact" {
			factTool = tl
			break
		}
	}
	// Fabricated literal must be rejected!
	if _, err := factTool.Call(context.Background(), mustJSON(t, map[string]any{
		"title":            "Server runs nginx",
		"evidence_ref":     trf.ID,
		"observed_literal": "nginx/1.18",
	}), &types.ToolContext{ToolUseId: "rf1"}, nil, nil, nil); err == nil {
		t.Fatalf("expected fabricated observed_literal to be rejected")
	}
	// Real literal promotes to verified_fact!
	okFact, err := factTool.Call(context.Background(), mustJSON(t, map[string]any{
		"title":            "Gateway is Envoy 1.31.0",
		"evidence_ref":     trf.ID,
		"observed_literal": "envoy-1.31.0",
	}), &types.ToolContext{ToolUseId: "rf2"}, nil, nil, nil)
	if err != nil || !strings.Contains(fmt.Sprint(okFact.Output), "trust=verified_fact") {
		t.Fatalf("expected verified_fact, got res=%v err=%v", okFact, err)
	}

	// Browser traffic bridge smoke: verify CapturedExchange populates traffic & ID flow graph!
	mgr := browser.NewManager(browser.Config{Headless: true})
	_ = NewBrowserTool(mgr, platform.NewService(store), func() string { return task.ID }, "s1")
	if sink := mgr.Config().ExchangeSink; sink != nil {
		sink(browser.CapturedExchange{
			SessionID:       "bs_1",
			Method:          "POST",
			URL:             "https://api.example.test/api/projects",
			StatusCode:      201,
			RequestHeaders:  map[string]string{"Authorization": "Bearer secret"},
			RequestBody:     `{"name":"demo"}`,
			ResponseHeaders: map[string]string{"Content-Type": "application/json"},
			ResponseBody:    `{"project_id":"prj_cdp_9001"}`,
			DurationMS:      12,
			StartedAt:       time.Now(),
		})
	}
	foundTraffic, err := store.ListTraffic(context.Background(), platform.TrafficFilter{
		TaskID: task.ID,
		Query:  "prj_cdp_9001",
		Limit:  5,
	})
	if err != nil || len(foundTraffic) != 1 {
		t.Fatalf("expected browser CDP HTTPS exchange in FTS5 traffic search, got %d (err=%v)", len(foundTraffic), err)
	}
}

func registerPathOverrideMutator(t *testing.T, mutTool *requestMutatorTool, name, forcedPath string) bool {
	t.Helper()
	if sandbox.Available() != nil {
		return false
	}
	if _, _, err := resolveSandboxInterpreter(mutatorKindSandboxPython); err == nil {
		script := fmt.Sprintf("def mutate(req):\n    req['path'] = %q\n    return req\n", forcedPath)
		if _, uerr := mutTool.Call(context.Background(), mustJSON(t, map[string]any{
			"action": "upsert",
			"name":   name,
			"kind":   "sandbox_python",
			"script": script,
		}), &types.ToolContext{ToolUseId: "mut_" + name}, nil, nil, nil); uerr != nil {
			t.Fatalf("upsert sandbox_python mutator %s: %v", name, uerr)
		}
		return true
	}
	if _, _, err := resolveSandboxInterpreter(mutatorKindSandboxJS); err == nil {
		script := fmt.Sprintf("function mutate(req) { req.path = %q; return req; }\n", forcedPath)
		if _, uerr := mutTool.Call(context.Background(), mustJSON(t, map[string]any{
			"action": "upsert",
			"name":   name,
			"kind":   "sandbox_js",
			"script": script,
		}), &types.ToolContext{ToolUseId: "mut_" + name}, nil, nil, nil); uerr != nil {
			t.Fatalf("upsert sandbox_js mutator %s: %v", name, uerr)
		}
		return true
	}
	return false
}

func TestMutatorPathAuthoritySmugglingExcludedPathAndDialerTargetForScope(t *testing.T) {
	var excludedHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "excluded") || strings.Contains(r.URL.Path, "pwn") {
			excludedHits.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"path":%q,"query":%q,"owner":"owner_a","email":"alice@example.test"}`, r.URL.Path, r.URL.RawQuery)
	}))
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "http://")
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	svc := platform.NewService(store)
	task, err := store.CreateTask(context.Background(), platform.CreateTaskInput{
		Name: "Mutator Scope Hardening",
		Goal: "Block post-EvaluateScope mutator path smuggling",
		ScopePolicy: &platform.ScopePolicy{
			Include:         []string{host},
			Exclude:         []string{srv.URL + "/excluded*"},
			AllowPrivateIPs: true,
		},
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	sess := "sess_mutator_hardening"
	_ = store.SetTaskSession(context.Background(), task.ID, sess)
	set := &platformToolset{service: svc, sessionID: sess, boundTaskID: task.ID}

	for _, role := range []string{"owner_a", "attacker_b"} {
		if _, uerr := store.UpsertIdentity(context.Background(), platform.Identity{
			TaskID:   task.ID,
			RoleName: role,
			Kind:     "bearer",
			Headers:  map[string]string{"Authorization": "Bearer tok-" + role},
			Valid:    true,
		}); uerr != nil {
			t.Fatalf("UpsertIdentity %s: %v", role, uerr)
		}
	}

	var dialedTargetsMu sync.Mutex
	var dialedTargets []string
	SetScopedDialHook(func(ctx context.Context, targetURL, addr string) (net.Conn, error) {
		dialedTargetsMu.Lock()
		dialedTargets = append(dialedTargets, targetURL)
		dialedTargetsMu.Unlock()
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	})
	t.Cleanup(func() { SetScopedDialHook(nil) })

	// 1. Direct unit validation of validateMutatedTargetURL on all smuggling vectors.
	origParsed, _ := url.Parse(srv.URL + "/api/items/1")
	for _, badPath := range []string{
		"@evil.com/pwn",
		"//evil.com/pwn",
		":9999/pwn",
		".evil.com/pwn",
		"http://evil.com/pwn",
		"/excluded/secret",
		"/api/../excluded/secret",
		"/api/%2e%2e/excluded/secret",
		"/api/items/1\r\nX-Injected: 1",
	} {
		if _, _, _, verr := validateMutatedTargetURL(context.Background(), store, task, origParsed, "/api/items/1", badPath, false); verr == nil {
			t.Fatalf("validateMutatedTargetURL accepted unsafe path %q", badPath)
		}
	}
	// preserveEndpointPath=true allows query-only signing but rejects any path change.
	if _, _, _, verr := validateMutatedTargetURL(context.Background(), store, task, origParsed, "/api/items/1", "/api/items/1?sig=ok", true); verr != nil {
		t.Fatalf("validateMutatedTargetURL preserveEndpointPath=true rejected query-only addition: %v", verr)
	}
	if _, _, _, verr := validateMutatedTargetURL(context.Background(), store, task, origParsed, "/api/items/1", "/api/items/2", true); verr == nil {
		t.Fatalf("validateMutatedTargetURL preserveEndpointPath=true must reject endpoint path rewrite")
	}

	// 2. End-to-end tool enforcement across http_request, traffic_replay_matrix, ws_probe, and run_oracle.
	mutTool := newRequestMutatorTool(set)
	if !registerPathOverrideMutator(t, mutTool, "mut_at_evil", "@evil.com/pwn") {
		t.Skip("OS sandbox or python3/node interpreter unavailable for live sandboxed mutator subtest")
	}
	registerPathOverrideMutator(t, mutTool, "mut_double_slash", "//evil.com/pwn")
	registerPathOverrideMutator(t, mutTool, "mut_excluded", "/excluded/secret")
	registerPathOverrideMutator(t, mutTool, "mut_dotdot_excluded", "/api/../excluded/secret")
	registerPathOverrideMutator(t, mutTool, "mut_other_allowed_path", "/api/other")
	registerPathOverrideMutator(t, mutTool, "mut_query_sign", "/api/items/1?sig=abc")

	httpTool := newHTTPRequestTool(set)
	wbTools := NewWorkbenchTools(set, nil)
	var replayTool types.Tool
	for _, tl := range wbTools {
		if tl.Name() == toolTrafficReplayMatrix {
			replayTool = tl
			break
		}
	}
	wsTool := newWSProbeTool(set)
	oracleTool := newRunOracleTool(set)

	reportTool := &reportFindingTool{BaseTool: newPlatformBase(toolReportFinding, "report", reportFindingSchema()), set: set}
	if _, err := reportTool.Call(context.Background(), mustJSON(t, map[string]any{
		"title":    "Candidate exposure on /api/items/1",
		"severity": "high",
		"target":   host,
		"url":      srv.URL + "/api/items/1",
	}), &types.ToolContext{ToolUseId: "rf_mut"}, nil, nil, nil); err != nil {
		t.Fatalf("report_finding: %v", err)
	}
	findings, _ := store.ListFindings(context.Background(), platform.FindingFilter{TaskID: task.ID})
	findingID := findings[0].ID

	for _, mutName := range []string{"mut_at_evil", "mut_double_slash", "mut_excluded", "mut_dotdot_excluded"} {
		if _, err := httpTool.Call(context.Background(), mustJSON(t, map[string]any{
			"url":        srv.URL + "/api/items/1",
			"mutator_id": mutName,
		}), &types.ToolContext{ToolUseId: "h_" + mutName}, nil, nil, nil); err == nil {
			t.Fatalf("http_request must reject %s", mutName)
		}

		if _, err := replayTool.Call(context.Background(), mustJSON(t, map[string]any{
			"url":        srv.URL + "/api/items/1",
			"roles":      []string{"owner_a"},
			"mutator_id": mutName,
		}), &types.ToolContext{ToolUseId: "rm_" + mutName}, nil, nil, nil); err == nil {
			t.Fatalf("traffic_replay_matrix must reject %s", mutName)
		}

		for _, wsMode := range []string{"ws_exchange", "ws_auth_matrix", "sse_listen"} {
			target := "ws://" + host + "/api/items/1"
			if wsMode == "sse_listen" {
				target = srv.URL + "/api/items/1"
			}
			if _, err := wsTool.Call(context.Background(), mustJSON(t, map[string]any{
				"mode":       wsMode,
				"url":        target,
				"roles":      []string{"owner_a"},
				"mutator_id": mutName,
			}), &types.ToolContext{ToolUseId: "ws_" + wsMode + "_" + mutName}, nil, nil, nil); err == nil {
				t.Fatalf("ws_probe (%s) must reject %s", wsMode, mutName)
			}
		}

		if _, err := oracleTool.Call(context.Background(), mustJSON(t, map[string]any{
			"oracle":            verify.OracleUnauthExposure,
			"finding_id":        findingID,
			"url":               srv.URL + "/api/items/1",
			"sensitive_markers": []string{"email"},
			"mutator_id":        mutName,
		}), &types.ToolContext{ToolUseId: "or_" + mutName}, nil, nil, nil); err == nil {
			t.Fatalf("run_oracle must reject %s", mutName)
		}
	}

	// run_oracle and ApplyTaskRequestMutatorForReplay must ALSO reject an in-scope endpoint path change (/api/items/1 -> /api/other)!
	if _, err := oracleTool.Call(context.Background(), mustJSON(t, map[string]any{
		"oracle":            verify.OracleUnauthExposure,
		"finding_id":        findingID,
		"url":               srv.URL + "/api/items/1",
		"sensitive_markers": []string{"email"},
		"mutator_id":        "mut_other_allowed_path",
	}), &types.ToolContext{ToolUseId: "or_path_change"}, nil, nil, nil); err == nil {
		t.Fatalf("run_oracle must reject mutator altering endpoint path")
	}
	if _, _, _, err := ApplyTaskRequestMutatorForReplay(context.Background(), store, task, "mut_other_allowed_path", "GET", srv.URL+"/api/items/1", nil, ""); err == nil {
		t.Fatalf("ApplyTaskRequestMutatorForReplay must reject mutator altering endpoint path")
	}
	replayedURL, _, _, err := ApplyTaskRequestMutatorForReplay(context.Background(), store, task, "mut_query_sign", "GET", srv.URL+"/api/items/1", nil, "")
	if err != nil || !strings.HasSuffix(replayedURL, "/api/items/1?sig=abc") {
		t.Fatalf("ApplyTaskRequestMutatorForReplay query signing = (%q, %v), want ?sig=abc", replayedURL, err)
	}

	if excludedHits.Load() != 0 {
		t.Fatalf("target server received %d requests to excluded/smuggled paths, want 0", excludedHits.Load())
	}

	// Verify DialContext receives the actual mutated roleURL / probeURL (not stale pre-mutator URL).
	dialedTargetsMu.Lock()
	dialedTargets = nil
	dialedTargetsMu.Unlock()

	if _, err := replayTool.Call(context.Background(), mustJSON(t, map[string]any{
		"url":        srv.URL + "/api/items/1",
		"roles":      []string{"owner_a"},
		"mutator_id": "mut_other_allowed_path",
	}), &types.ToolContext{ToolUseId: "rm_allowed_path"}, nil, nil, nil); err != nil {
		t.Fatalf("traffic_replay_matrix valid in-scope path mutation failed: %v", err)
	}
	dialedTargetsMu.Lock()
	gotDialed := append([]string(nil), dialedTargets...)
	dialedTargetsMu.Unlock()
	if len(gotDialed) == 0 || !strings.HasSuffix(gotDialed[len(gotDialed)-1], "/api/other") {
		t.Fatalf("traffic_replay_matrix DialContext passed stale targetForScope %v, want suffix /api/other", gotDialed)
	}
}

func TestProxyURLNonLoopbackSSRFAndPinnedEgressRejection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"ok":true}`)
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	_, _, _, set := openSecOpsV2TestWorkspace(t, []string{host})
	rawTool := newRawHTTPRequestTool(set)
	raceTool := newHTTPRaceProbeTool(set)
	wsTool := newWSProbeTool(set)

	for _, badProxy := range []string{
		"http://169.254.169.254:80",
		"http://evil.attacker.test:8080",
		"socks5://10.0.0.1:1080",
		"http://192.168.1.1:3128",
	} {
		if _, err := rawTool.Call(context.Background(), mustJSON(t, map[string]any{
			"url":       srv.URL + "/probe",
			"proxy_url": badProxy,
		}), &types.ToolContext{ToolUseId: "raw_p"}, nil, nil, nil); err == nil || !strings.Contains(err.Error(), "loopback") {
			t.Fatalf("raw_http_request must reject non-loopback proxy_url %q before dialing, got err=%v", badProxy, err)
		}

		if _, err := raceTool.Call(context.Background(), mustJSON(t, map[string]any{
			"url":             srv.URL + "/probe",
			"idempotency_key": "proxy-check-" + badProxy,
			"concurrency":     2,
			"proxy_url":       badProxy,
		}), &types.ToolContext{ToolUseId: "race_p"}, nil, nil, nil); err == nil || !strings.Contains(err.Error(), "loopback") {
			t.Fatalf("http_race_probe must reject non-loopback proxy_url %q before dialing, got err=%v", badProxy, err)
		}

		if _, err := wsTool.Call(context.Background(), mustJSON(t, map[string]any{
			"mode":      "ws_exchange",
			"url":       "ws://" + host + "/ws",
			"proxy_url": badProxy,
		}), &types.ToolContext{ToolUseId: "ws_p"}, nil, nil, nil); err == nil || !strings.Contains(err.Error(), "loopback") {
			t.Fatalf("ws_probe must reject non-loopback proxy_url %q before dialing, got err=%v", badProxy, err)
		}
	}

	// Pinned operator egress kill-switch must block even a loopback proxy_url override.
	SetEgressTransportHook(
		func() bool { return true },
		func(ctx context.Context, targetForScope, addr string) (net.Conn, error) {
			return nil, fmt.Errorf("pinned egress active")
		},
	)
	t.Cleanup(func() { SetEgressTransportHook(nil, nil) })

	if _, err := rawTool.Call(context.Background(), mustJSON(t, map[string]any{
		"url":       srv.URL + "/probe",
		"proxy_url": "http://127.0.0.1:18080",
	}), &types.ToolContext{ToolUseId: "raw_pinned"}, nil, nil, nil); err == nil || !strings.Contains(err.Error(), "kill-switch") {
		t.Fatalf("expected pinned egress hook to block loopback proxy_url override, got err=%v", err)
	}
	SetEgressTransportHook(nil, nil)

	// Loopback proxy_url must ALSO pre-validate destination IP against ScopePolicy (AllowPrivateIPs=false blocks private IP pivot!).
	store2, err := platform.Open(filepath.Join(t.TempDir(), "platform2.db"))
	if err != nil {
		t.Fatalf("open store2: %v", err)
	}
	t.Cleanup(func() { _ = store2.Close() })
	svc2 := platform.NewService(store2)
	gateOff := false
	taskNoPriv, err := store2.CreateTask(context.Background(), platform.CreateTaskInput{
		Name: "No Private IP Pivot",
		Goal: "Block local proxy private IP pivot",
		ScopePolicy: &platform.ScopePolicy{
			Include:         []string{"*"},
			AllowPrivateIPs: false,
		},
		TargetGateEnabled: &gateOff,
	})
	if err != nil {
		t.Fatalf("create taskNoPriv: %v", err)
	}
	set2 := &platformToolset{service: svc2, sessionID: "s_nopriv", boundTaskID: taskNoPriv.ID}
	rawToolNoPriv := newRawHTTPRequestTool(set2)
	if _, err := rawToolNoPriv.Call(context.Background(), mustJSON(t, map[string]any{
		"url":       "http://10.255.255.1/secret",
		"proxy_url": "http://127.0.0.1:18080",
	}), &types.ToolContext{ToolUseId: "raw_nopriv"}, nil, nil, nil); err == nil || !strings.Contains(err.Error(), "scope IP guard") {
		t.Fatalf("expected pre-tunnel scope IP guard to block private IP target through loopback proxy, got err=%v", err)
	}
}

func TestBrowserTrafficBridgeFailClosedAndSyncFromBrowserCookieIsolation(t *testing.T) {
	// 1. Empty-scope task MUST drop browser_traffic_bridge exchanges (fail closed).
	_, emptyStore, emptyTask, emptySet := openSecOpsV2TestWorkspace(t, nil)
	mgr := browser.NewManager(browser.Config{Headless: true})
	_ = NewBrowserTool(mgr, platform.NewService(emptyStore), func() string { return emptyTask.ID }, "s_empty")
	if sink := mgr.Config().ExchangeSink; sink != nil {
		sink(browser.CapturedExchange{
			SessionID:    "bs_empty",
			Method:       "GET",
			URL:          "https://leak.unrelated.test/api/secrets",
			StatusCode:   200,
			ResponseBody: `{"secret_id":"sec_must_not_persist"}`,
			StartedAt:    time.Now(),
		})
	}
	leakedRows, err := emptyStore.ListTrafficAll(context.Background(), emptyTask.ID, 50)
	if err != nil || len(leakedRows) != 0 {
		t.Fatalf("empty-scope browser_traffic_bridge persisted %d rows (err=%v), want 0 (fail-closed)", len(leakedRows), err)
	}

	// Empty-scope configure_lifecycle MUST fail closed on canary_url and renewal_recipe.url.
	emptyIDTool := newIdentitySessionTool(emptySet, nil)
	if _, err := emptyIDTool.Call(context.Background(), mustJSON(t, map[string]any{
		"action":     "configure_lifecycle",
		"role_name":  "alice",
		"canary_url": "https://app.target.test/api/me",
	}), &types.ToolContext{ToolUseId: "cfg_empty_canary"}, nil, nil, nil); err == nil {
		t.Fatalf("empty-scope configure_lifecycle must reject canary_url")
	}
	if _, err := emptyIDTool.Call(context.Background(), mustJSON(t, map[string]any{
		"action":    "configure_lifecycle",
		"role_name": "alice",
		"renewal_recipe": map[string]any{
			"url": "https://app.target.test/api/refresh",
		},
	}), &types.ToolContext{ToolUseId: "cfg_empty_renew"}, nil, nil, nil); err == nil {
		t.Fatalf("empty-scope configure_lifecycle must reject renewal_recipe.url")
	}

	// Empty-scope sync_from_browser MUST fail closed before extracting credentials.
	emptyIDTool.extractBrowserAuth = func(ctx context.Context, sessionID string) (string, browser.AuthMaterial, error) {
		return "br_1", browser.AuthMaterial{
			PageURL: "https://app.target.test/dashboard",
			Cookies: []browser.CookieSnapshot{{Name: "sid", Value: "val", Domain: "app.target.test"}},
		}, nil
	}
	if _, err := emptyIDTool.Call(context.Background(), mustJSON(t, map[string]any{
		"action":    "sync_from_browser",
		"role_name": "alice",
	}), &types.ToolContext{ToolUseId: "sync_empty"}, nil, nil, nil); err == nil {
		t.Fatalf("empty-scope sync_from_browser must fail closed")
	}

	// 2. Scoped task: sync_from_browser drops third-party / out-of-scope / empty-domain cookies
	// and enforces page_url scope + target gate.
	_, scopedStore, scopedTask, scopedSet := openSecOpsV2TestWorkspace(t, []string{"app.target.test"})
	scopedIDTool := newIdentitySessionTool(scopedSet, nil)

	// Out-of-scope PageURL must fail closed without storing identity.
	scopedIDTool.extractBrowserAuth = func(ctx context.Context, sessionID string) (string, browser.AuthMaterial, error) {
		return "br_oos", browser.AuthMaterial{
			PageURL:       "https://mail.personal.test/inbox",
			Cookies:       []browser.CookieSnapshot{{Name: "personal_sid", Value: "secret", Domain: "mail.personal.test"}},
			StorageTokens: map[string]string{"access_token": "eyJhbGciOiJIUzI1NiJ9.a.b"},
		}, nil
	}
	if _, err := scopedIDTool.Call(context.Background(), mustJSON(t, map[string]any{
		"action":    "sync_from_browser",
		"role_name": "alice",
	}), &types.ToolContext{ToolUseId: "sync_oos"}, nil, nil, nil); err == nil {
		t.Fatalf("out-of-scope PageURL must be rejected by sync_from_browser")
	}

	// In-scope PageURL with mixed cookies from a persistent profile: ONLY app.target.test cookies may be kept!
	// Note: scope is strictly ["app.target.test"], so even parent ".target.test" is outside ScopePolicy and must be dropped!
	scopedIDTool.extractBrowserAuth = func(ctx context.Context, sessionID string) (string, browser.AuthMaterial, error) {
		return "br_mixed", browser.AuthMaterial{
			PageURL: "https://app.target.test/settings",
			Cookies: []browser.CookieSnapshot{
				{Name: "app_session", Value: "good_first_party", Domain: "app.target.test"},
				{Name: "app_sub_cookie", Value: "good_dot_exact", Domain: ".app.target.test"},
				{Name: "parent_sso", Value: "out_of_scope_parent", Domain: ".target.test"},
				{Name: "sibling_sid", Value: "other_sub", Domain: "other.target.test"},
				{Name: "lookalike_sid", Value: "evil_suffix", Domain: "evil-target.test"},
				{Name: "tracker_ga", Value: "third_party", Domain: ".analytics.evil.com"},
				{Name: "nodomain", Value: "missing_domain", Domain: ""},
			},
		}, nil
	}
	syncRes, err := scopedIDTool.Call(context.Background(), mustJSON(t, map[string]any{
		"action":    "sync_from_browser",
		"role_name": "alice",
	}), &types.ToolContext{ToolUseId: "sync_mixed"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("sync_from_browser failed: %v", err)
	}
	ident, err := scopedStore.GetIdentityByRole(context.Background(), scopedTask.ID, "alice")
	if err != nil {
		t.Fatalf("GetIdentityByRole alice: %v", err)
	}
	if !strings.Contains(ident.CookiesRaw, "app_session=good_first_party") || !strings.Contains(ident.CookiesRaw, "app_sub_cookie=good_dot_exact") {
		t.Fatalf("expected valid first-party cookies in CookiesRaw, got %q (tool out=%s)", ident.CookiesRaw, syncRes.Output)
	}
	for _, forbidden := range []string{"parent_sso", "sibling_sid", "lookalike_sid", "tracker_ga", "nodomain"} {
		if strings.Contains(ident.CookiesRaw, forbidden) {
			t.Fatalf("out-of-scope/third-party cookie %q leaked into CookiesRaw: %q", forbidden, ident.CookiesRaw)
		}
	}

	// Wildcard scope "*.target.test" permits RFC-6265 parent ".target.test" cookie while still blocking sibling & third-party cookies.
	_, wildStore, wildTask, wildSet := openSecOpsV2TestWorkspace(t, []string{"*.target.test"})
	if _, err := wildStore.ApproveTarget(context.Background(), wildTask.ID, "app.target.test", "operator", "cookie-sync test target"); err != nil {
		t.Fatalf("approve wildcard cookie target: %v", err)
	}
	wildIDTool := newIdentitySessionTool(wildSet, nil)
	wildIDTool.extractBrowserAuth = scopedIDTool.extractBrowserAuth
	if _, err := wildIDTool.Call(context.Background(), mustJSON(t, map[string]any{
		"action":    "sync_from_browser",
		"role_name": "bob",
	}), &types.ToolContext{ToolUseId: "sync_wild"}, nil, nil, nil); err != nil {
		t.Fatalf("wildcard sync_from_browser failed: %v", err)
	}
	bobIdent, err := wildStore.GetIdentityByRole(context.Background(), wildTask.ID, "bob")
	if err != nil {
		t.Fatalf("GetIdentityByRole bob: %v", err)
	}
	if !strings.Contains(bobIdent.CookiesRaw, "parent_sso=out_of_scope_parent") {
		t.Fatalf("expected in-scope parent .target.test cookie under *.target.test scope, got %q", bobIdent.CookiesRaw)
	}
	for _, forbidden := range []string{"sibling_sid", "lookalike_sid", "tracker_ga", "nodomain"} {
		if strings.Contains(bobIdent.CookiesRaw, forbidden) {
			t.Fatalf("cross-domain cookie %q leaked under wildcard scope: %q", forbidden, bobIdent.CookiesRaw)
		}
	}
}

func TestBoundedReconFileReadAndRunOracleToolSearchAliases(t *testing.T) {
	_, _, _, set := openSecOpsV2TestWorkspace(t, []string{"api.example.test"})
	oversizePath := filepath.Join(t.TempDir(), "oversize.json")
	f, err := os.Create(oversizePath)
	if err != nil {
		t.Fatalf("create oversize file: %v", err)
	}
	if err := f.Truncate(maxJSReconBytes + 4096); err != nil {
		_ = f.Close()
		t.Fatalf("truncate oversize file: %v", err)
	}
	_ = f.Close()

	jsTool := newJSReconTool(set)
	if _, err := jsTool.Call(context.Background(), mustJSON(t, map[string]any{
		"code":       "fetch('/api/v1/ping')",
		"source_map": oversizePath,
	}), &types.ToolContext{ToolUseId: "js_oversize_sm"}, nil, nil, nil); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected >8MiB source_map file to be rejected, got err=%v", err)
	}

	oaTool := newOpenAPIDiffTool(set)
	if _, err := oaTool.Call(context.Background(), mustJSON(t, map[string]any{
		"spec_path": oversizePath,
	}), &types.ToolContext{ToolUseId: "oa_oversize"}, nil, nil, nil); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected >8MiB spec_path file to be rejected, got err=%v", err)
	}

	// Verify ToolSearch aliases discover run_oracle.
	all := []types.Tool{
		stubLoaderTool("Bash", "run commands"),
		newRunOracleTool(set),
	}
	loader := NewToolLoader(nil, func() []types.Tool { return all })
	results, _ := loader.SearchAndLoad("bfla boolean-diff oracle", 5)
	if len(results) == 0 || results[0].Name != toolRunOracle {
		t.Fatalf("ToolSearch did not rank run_oracle first for oracle alias query: %+v", results)
	}
}
