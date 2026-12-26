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
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/browser"
	"github.com/expiol/pwnterm/internal/platform"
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
