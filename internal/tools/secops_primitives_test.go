package tools

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/egress"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/sandbox"
	"github.com/expiol/pwnterm/internal/types"
	"github.com/expiol/pwnterm/internal/verify"
)

type secOpsTestEnv struct {
	t       *testing.T
	ctx     context.Context
	store   *platform.Store
	service *platform.Service
	task    platform.Task
	set     *platformToolset
	tools   map[string]types.Tool
}

func newSecOpsTestEnv(t *testing.T, allowPrivate bool, include ...string) *secOpsTestEnv {
	t.Helper()
	ctx := context.Background()
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	svc := platform.NewService(store)
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Goal: "secops primitives integration test",
		ScopePolicy: &platform.ScopePolicy{
			Include:         include,
			AllowPrivateIPs: allowPrivate,
		},
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	sess := "sess_secops_" + platform.NewID("s")
	if err := store.SetTaskSession(ctx, task.ID, sess); err != nil {
		t.Fatalf("set task session: %v", err)
	}
	set := &platformToolset{
		service:     svc,
		sessionID:   sess,
		boundTaskID: task.ID,
	}
	tm := map[string]types.Tool{}
	for _, tl := range NewPlatformToolsForTask(svc, sess, task.ID) {
		tm[tl.Name()] = tl
	}
	for _, tl := range NewWorkbenchTools(set, nil) {
		tm[tl.Name()] = tl
	}
	for _, tl := range NewOASTTools(set) {
		tm[tl.Name()] = tl
	}
	for _, tl := range NewSecOpsTools(set) {
		tm[tl.Name()] = tl
	}
	return &secOpsTestEnv{
		t: t, ctx: ctx, store: store, service: svc, task: task, set: set, tools: tm,
	}
}

func (e *secOpsTestEnv) callJSON(toolName string, args map[string]any) (map[string]any, error) {
	e.t.Helper()
	tl := e.tools[toolName]
	if tl == nil {
		e.t.Fatalf("tool %q not registered", toolName)
	}
	raw, err := json.Marshal(args)
	if err != nil {
		e.t.Fatalf("marshal args for %s: %v", toolName, err)
	}
	res, err := tl.Call(e.ctx, raw, &types.ToolContext{ToolUseId: "tu_" + toolName}, nil, nil, nil)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if uerr := json.Unmarshal([]byte(fmt.Sprint(res.Output)), &out); uerr != nil {
		e.t.Fatalf("%s output is not JSON: %v\n%s", toolName, uerr, res.Output)
	}
	return out, nil
}

func (e *secOpsTestEnv) mustJSON(toolName string, args map[string]any) map[string]any {
	e.t.Helper()
	out, err := e.callJSON(toolName, args)
	if err != nil {
		e.t.Fatalf("%s failed: %v", toolName, err)
	}
	return out
}

// startRawTCPHTTPServer runs a single-shot or multi-connection raw TCP HTTP/1.1 fixture
// so tests can inspect exact uncollapsed wire request lines and send malformed framing.
func startRawTCPHTTPServer(t *testing.T, handler func(conn net.Conn, firstLine string, rawHeaders string)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen raw tcp: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				br := bufio.NewReader(c)
				firstLine, _ := br.ReadString('\n')
				var hdrs strings.Builder
				for {
					line, rerr := br.ReadString('\n')
					if rerr != nil || line == "\r\n" || line == "\n" {
						break
					}
					hdrs.WriteString(line)
				}
				handler(c, strings.TrimRight(firstLine, "\r\n"), hdrs.String())
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func TestOASTToolsAndRunOracleOASTCallbackE2E(t *testing.T) {
	env := newSecOpsTestEnv(t, true, "127.0.0.1")

	targetURL := "http://127.0.0.1:9999/api/v1/webhooks/preview"
	reportTool := env.tools[toolReportFinding]
	rawFindingArgs, _ := json.Marshal(map[string]any{
		"title":       "Blind SSRF via webhook preview callback",
		"severity":    "high",
		"target":      "127.0.0.1",
		"url":         targetURL,
		"category":    "ssrf",
		"description": "candidate awaiting OAST callback verification",
	})
	if _, err := reportTool.Call(env.ctx, rawFindingArgs, &types.ToolContext{ToolUseId: "tu_rf"}, nil, nil, nil); err != nil {
		t.Fatalf("report_finding: %v", err)
	}
	findings, err := env.store.ListFindings(env.ctx, platform.FindingFilter{TaskID: env.task.ID})
	if err != nil || len(findings) != 1 {
		t.Fatalf("findings = %+v (err=%v)", findings, err)
	}
	finding := findings[0]

	allocOut := env.mustJSON(toolOASTAllocate, map[string]any{
		"finding_id":  finding.ID,
		"label":       "webhook-ssrf",
		"ttl_seconds": 120,
	})
	interactionID := fmt.Sprint(allocOut["interaction_id"])
	cbURL := fmt.Sprint(allocOut["callback_url"])
	if interactionID == "" || !strings.Contains(cbURL, "/cb/") {
		t.Fatalf("unexpected oast_allocate output: %+v", allocOut)
	}

	// Before any callback arrives, run_oracle(oast-callback) yields insufficient and keeps candidate status.
	beforeOracle := env.mustJSON(toolRunOracle, map[string]any{
		"oracle":         verify.OracleOASTCallback,
		"finding_id":     finding.ID,
		"interaction_id": interactionID,
		"url":            targetURL,
	})
	if fmt.Sprint(beforeOracle["verdict"]) != verify.VerdictInsufficient {
		t.Fatalf("untriggered oast-callback verdict = %v, want insufficient", beforeOracle["verdict"])
	}
	if truth, _ := env.store.EvaluateFindingVerification(env.ctx, finding); truth.Verified {
		t.Fatalf("finding must not verify before callback arrives")
	}

	// Simulate target making out-of-band HTTP callback carrying sensitive headers.
	req, _ := http.NewRequestWithContext(env.ctx, http.MethodPost, cbURL, strings.NewReader(`{"event":"webhook.test"}`))
	req.Header.Set("Authorization", "Bearer leaked_internal_token")
	req.Header.Set("Cookie", "internal_sid=topsecret")
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("send callback: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	pollOut := env.mustJSON(toolOASTPoll, map[string]any{
		"interaction_id": interactionID,
		"wait_seconds":   2,
	})
	if int(pollOut["hmac_verified_count"].(float64)) != 1 {
		t.Fatalf("expected 1 hmac_verified callback in oast_poll: %+v", pollOut)
	}
	rawPollJSON, _ := json.Marshal(pollOut)
	if strings.Contains(string(rawPollJSON), "leaked_internal_token") || strings.Contains(string(rawPollJSON), "topsecret") {
		t.Fatalf("oast_poll leaked Authorization/Cookie values: %s", rawPollJSON)
	}

	// Run oast-callback oracle -> verdict vulnerable -> finding promoted to confirmed!
	afterOracle := env.mustJSON(toolRunOracle, map[string]any{
		"oracle":         verify.OracleOASTCallback,
		"finding_id":     finding.ID,
		"interaction_id": interactionID,
		"url":            targetURL,
	})
	if fmt.Sprint(afterOracle["verdict"]) != verify.VerdictVulnerable {
		t.Fatalf("triggered oast-callback verdict = %v, want vulnerable: %+v", afterOracle["verdict"], afterOracle)
	}
	freshFinding, err := env.store.GetFinding(env.ctx, finding.ID)
	if err != nil || freshFinding.Status != platform.FindingConfirmed {
		t.Fatalf("finding status = %q (err=%v), want confirmed", freshFinding.Status, err)
	}
	truth, err := env.store.EvaluateFindingVerification(env.ctx, freshFinding)
	if err != nil || !truth.Verified {
		t.Fatalf("EvaluateFindingVerification = %+v (err=%v), want Verified=true", truth, err)
	}
}

func TestRawHTTPRequestExactPathFramingScopeGateAndProxy(t *testing.T) {
	var receivedReqLine atomic.Value
	addr := startRawTCPHTTPServer(t, func(conn net.Conn, firstLine string, rawHeaders string) {
		receivedReqLine.Store(firstLine)
		switch {
		case strings.Contains(firstLine, "/framing/te-and-cl"):
			_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n5\r\nhello\r\n0\r\n\r\n")
		case strings.Contains(firstLine, "/framing/conflicting-cl"):
			_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 8\r\n\r\ntestdata")
		case strings.Contains(firstLine, "/framing/huge-header"):
			huge := strings.Repeat("A", 65*1024)
			_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nX-Huge: "+huge+"\r\nContent-Length: 2\r\n\r\nok")
		case strings.Contains(firstLine, "/framing/too-many-1xx"):
			for i := 0; i < 33; i++ {
				_, _ = io.WriteString(conn, "HTTP/1.1 100 Continue\r\n\r\n")
			}
			_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
		case strings.Contains(firstLine, "/chunked-ok"):
			_, _ = io.WriteString(conn, "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6;ext=1\r\nhello \r\n5\r\nworld\r\n0\r\nX-Trailer: done\r\n\r\n")
		default:
			_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}")
		}
	})

	env := newSecOpsTestEnv(t, true,
		"http://"+addr+"/api",
		"http://"+addr+"/chunked-ok",
		"http://"+addr+"/framing",
		"http://"+addr+"/via-socks",
	)

	// 1. Exact dot-segment and double-slash preservation on wire for allowed paths.
	rawPath := "/api/v1/../v2//items/%2e%2e/status?raw=1"
	out := env.mustJSON(toolRawHTTPRequest, map[string]any{
		"method": "GET",
		"url":    "http://" + addr + rawPath,
	})
	if got := fmt.Sprint(receivedReqLine.Load()); got != "GET "+rawPath+" HTTP/1.1" {
		t.Fatalf("wire request line = %q, want exact %q", got, "GET "+rawPath+" HTTP/1.1")
	}
	if int(out["status_code"].(float64)) != 200 || fmt.Sprint(out["traffic_id"]) == "" {
		t.Fatalf("unexpected raw_http_request output: %+v", out)
	}

	// 2. Dot-segment escape out of /api into /admin is blocked before dial!
	if _, err := env.callJSON(toolRawHTTPRequest, map[string]any{
		"url": "http://" + addr + "/api/../admin/secret",
	}); err == nil || !strings.Contains(err.Error(), "outside the authorized scope") {
		t.Fatalf("dot-segment path escaping /api into /admin must be rejected, got err=%v", err)
	}

	// 3. Target approval gate blocks a denied/pending host before dial.
	if _, err := env.store.DenyTarget(env.ctx, env.task.ID, "denied.example.test", "operator", "off-limits"); err != nil {
		t.Fatalf("DenyTarget: %v", err)
	}
	withWildcard := []string{
		"http://" + addr + "/api",
		"http://" + addr + "/chunked-ok",
		"http://" + addr + "/framing",
		"http://" + addr + "/via-socks",
		"*.example.test",
	}
	_, _ = env.store.UpdateTask(env.ctx, env.task.ID, platform.UpdateTaskInput{Scope: &withWildcard})
	if _, err := env.callJSON(toolRawHTTPRequest, map[string]any{
		"url": "http://denied.example.test/api",
	}); err == nil || !strings.Contains(err.Error(), "target approval gate") {
		t.Fatalf("denied target gate host must be blocked before dial, got err=%v", err)
	}

	// 4. Chunked decoding + 1xx interim handling succeeds.
	chunkOut := env.mustJSON(toolRawHTTPRequest, map[string]any{
		"url": "http://" + addr + "/chunked-ok",
	})
	if fmt.Sprint(chunkOut["body_preview"]) != "hello world" || int(chunkOut["interim_1xx_count"].(float64)) != 1 {
		t.Fatalf("chunked + 1xx output = %+v", chunkOut)
	}

	// 5. Framing violations are rejected cleanly.
	for _, tc := range []struct {
		path   string
		substr string
	}{
		{"/framing/te-and-cl", "Transfer-Encoding and Content-Length"},
		{"/framing/conflicting-cl", "conflicting Content-Length"},
		{"/framing/huge-header", "65536 byte limit"},
		{"/framing/too-many-1xx", "1xx interim"},
	} {
		_, ferr := env.callJSON(toolRawHTTPRequest, map[string]any{
			"url": "http://" + addr + tc.path,
		})
		if ferr == nil || !strings.Contains(ferr.Error(), tc.substr) {
			t.Fatalf("framing case %s error = %v, want substring %q", tc.path, ferr, tc.substr)
		}
	}

	// 6. SOCKS5 and HTTP CONNECT proxy routing via in-process egress.Gateway works end-to-end.
	hostScope := []string{"127.0.0.1"}
	_, _ = env.store.UpdateTask(env.ctx, env.task.ID, platform.UpdateTaskInput{Scope: &hostScope})
	gw, err := egress.New(env.ctx, egress.Config{
		TrafficStore: env.store,
		Resolver: func(context.Context) (string, platform.ScopePolicy, bool, error) {
			fresh, gerr := env.store.GetTask(env.ctx, env.task.ID)
			return fresh.ID, fresh.ScopePolicy, true, gerr
		},
	})
	if err != nil {
		t.Fatalf("start egress gateway: %v", err)
	}
	defer gw.Close()

	socksOut := env.mustJSON(toolRawHTTPRequest, map[string]any{
		"url":       "http://" + addr + "/via-socks",
		"proxy_url": gw.SOCKS5ProxyURL(),
	})
	if int(socksOut["status_code"].(float64)) != 200 {
		t.Fatalf("SOCKS5 routed raw_http_request failed: %+v", socksOut)
	}

	connectOut := env.mustJSON(toolRawHTTPRequest, map[string]any{
		"url":       "http://" + addr + "/via-http-connect",
		"proxy_url": gw.HTTPProxyURL(),
	})
	if int(connectOut["status_code"].(float64)) != 200 {
		t.Fatalf("HTTP CONNECT routed raw_http_request failed: %+v", connectOut)
	}
}

func TestHTTPRaceProbeBarrierIdempotencyAndTraffic(t *testing.T) {
	var hits atomic.Int32
	var redeemed atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if redeemed.CompareAndSwap(false, true) {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"redeemed":true}`)
			return
		}
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, `{"redeemed":false}`)
	}))
	defer srv.Close()

	env := newSecOpsTestEnv(t, true, "127.0.0.1")

	// Bounds check (< 2 and > 20 rejected).
	if _, err := env.callJSON(toolHTTPRaceProbe, map[string]any{
		"url": srv.URL + "/redeem", "idempotency_key": "k-bad-1", "concurrency": 1,
	}); err == nil {
		t.Fatalf("concurrency=1 must be rejected")
	}
	if _, err := env.callJSON(toolHTTPRaceProbe, map[string]any{
		"url": srv.URL + "/redeem", "idempotency_key": "k-bad-2", "concurrency": 21,
	}); err == nil {
		t.Fatalf("concurrency=21 must be rejected")
	}

	// Barrier race probe with concurrency=6.
	raceArgs := map[string]any{
		"method":          "POST",
		"url":             srv.URL + "/redeem",
		"body":            `{"coupon":"ONCE2026"}`,
		"concurrency":     6,
		"idempotency_key": "coupon-race-01",
	}
	out := env.mustJSON(toolHTTPRaceProbe, raceArgs)
	if hits.Load() != 6 {
		t.Fatalf("server hits = %d, want 6", hits.Load())
	}
	if out["responses_diverged"] != true {
		t.Fatalf("expected responses_diverged=true (one 200 and five 409s), got %+v", out)
	}
	statusHist := out["status_histogram"].(map[string]any)
	if int(statusHist["200"].(float64)) != 1 || int(statusHist["409"].(float64)) != 5 {
		t.Fatalf("unexpected status_histogram: %+v", statusHist)
	}
	trfIDs := out["traffic_ids"].([]any)
	if len(trfIDs) != 6 {
		t.Fatalf("expected 6 recorded traffic rows, got %d", len(trfIDs))
	}

	// Identical idempotency_key replay returns cached result without sending new requests.
	replayOut := env.mustJSON(toolHTTPRaceProbe, raceArgs)
	if replayOut["replayed_from_cache"] != true || hits.Load() != 6 {
		t.Fatalf("identical idempotency replay should hit cache (replayed=%v hits=%d)", replayOut["replayed_from_cache"], hits.Load())
	}

	// Conflicting payload with same idempotency_key returns 409 conflict without sending requests.
	conflictArgs := map[string]any{
		"method":          "POST",
		"url":             srv.URL + "/redeem",
		"body":            `{"coupon":"DIFFERENT"}`,
		"concurrency":     6,
		"idempotency_key": "coupon-race-01",
	}
	if _, err := env.callJSON(toolHTTPRaceProbe, conflictArgs); err == nil || !strings.Contains(err.Error(), "409 conflict") {
		t.Fatalf("conflicting idempotency_key reuse error = %v, want 409 conflict", err)
	}
	if hits.Load() != 6 {
		t.Fatalf("conflicting idempotency_key must not hit server: hits=%d", hits.Load())
	}
}

func TestRequestMutatorRecipesRedactionAndOfflineSandbox(t *testing.T) {
	const signingSecret = "top_secret_hmac_key_do_not_leak"

	var verifiedSig atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		canonical := buildCanonicalSigningString(r.Method, r.URL.RequestURI(), string(body), false)
		mac := hmac.New(sha256.New, []byte(signingSecret))
		_, _ = mac.Write([]byte(canonical))
		want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if r.Header.Get("X-Api-Sig") == want {
			verifiedSig.Store(true)
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"signed":true}`)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"signed":false}`)
	}))
	defer srv.Close()

	env := newSecOpsTestEnv(t, true, "127.0.0.1")

	// 1. Declarative hmac_sha256 upsert, secret redaction in list/test_run, and wire integration with raw_http_request.
	upOut := env.mustJSON(toolRequestMutator, map[string]any{
		"action":        "upsert",
		"name":          "api-hmac",
		"kind":          "hmac_sha256",
		"secret":        signingSecret,
		"target_header": "X-Api-Sig",
		"prefix":        "sha256=",
	})
	if strings.Contains(fmt.Sprint(upOut), signingSecret) {
		t.Fatalf("upsert output leaked secret: %+v", upOut)
	}

	testRunOut := env.mustJSON(toolRequestMutator, map[string]any{
		"action": "test_run",
		"name":   "api-hmac",
		"sample_request": map[string]any{
			"method":  "POST",
			"path":    "/v1/pay?z=9&a=1",
			"headers": map[string]any{"Authorization": "Bearer live_tok"},
			"body":    `{"amount":100}`,
		},
	})
	rawTestRun, _ := json.Marshal(testRunOut)
	if strings.Contains(string(rawTestRun), signingSecret) || strings.Contains(string(rawTestRun), "live_tok") {
		t.Fatalf("test_run leaked signing secret or Authorization token: %s", rawTestRun)
	}
	if !strings.Contains(fmt.Sprint(testRunOut["canonical_preview"]), "POST\n/v1/pay\na=1&z=9\n{\"amount\":100}") {
		t.Fatalf("unexpected canonical_preview: %v", testRunOut["canonical_preview"])
	}

	// Send live raw_http_request signed by mutator_id="api-hmac".
	reqOut := env.mustJSON(toolRawHTTPRequest, map[string]any{
		"method":     "POST",
		"url":        srv.URL + "/v1/orders?b=2&a=1",
		"body":       `{"sku":"pro"}`,
		"mutator_id": "api-hmac",
	})
	if !verifiedSig.Load() || int(reqOut["status_code"].(float64)) != 200 {
		t.Fatalf("server did not verify mutator signature: %+v", reqOut)
	}

	// Also exercise sha256_kv_sorted, md5_kv_join, hmac_sha1, and timestamp_nonce recipes.
	for _, kind := range []string{"hmac_sha1", "sha256_kv_sorted", "md5_kv_join", "timestamp_nonce"} {
		name := "rec-" + kind
		env.mustJSON(toolRequestMutator, map[string]any{
			"action": "upsert", "name": name, "kind": kind, "secret": signingSecret,
		})
		env.mustJSON(toolRequestMutator, map[string]any{
			"action": "test_run", "name": name,
		})
	}

	// 2. Fail-closed verification when OS sandbox is unavailable.
	env.mustJSON(toolRequestMutator, map[string]any{
		"action": "upsert",
		"name":   "py-signer",
		"kind":   "sandbox_python",
		"script": `
def mutate(req):
    digest = hashlib.sha256(req["body"].encode("utf-8")).hexdigest()
    req["headers"]["X-Body-Sha256"] = digest
    return req
`,
	})
	func() {
		restore := sandbox.ForcedUnavailableForTest("simulated missing sandbox")
		defer restore()
		_, serr := env.callJSON(toolRequestMutator, map[string]any{
			"action": "test_run",
			"name":   "py-signer",
		})
		if serr == nil || !strings.Contains(serr.Error(), "fail-closed") {
			t.Fatalf("sandbox_python must fail closed when sandbox.Available() != nil, got err=%v", serr)
		}
	}()

	// 3. Real OS-sandboxed transforms (when host sandbox + interpreter exist).
	if sandbox.Available() == nil {
		if _, err := exec.LookPath("python3"); err == nil {
			pyOut := env.mustJSON(toolRequestMutator, map[string]any{
				"action": "test_run",
				"name":   "py-signer",
				"sample_request": map[string]any{
					"method": "POST", "path": "/sign", "body": "hello-sandbox",
				},
			})
			mutReq := pyOut["mutated_request"].(map[string]any)
			hdrs := mutReq["headers"].(map[string]any)
			wantSum := sha256.Sum256([]byte("hello-sandbox"))
			if fmt.Sprint(hdrs["X-Body-Sha256"]) != hex.EncodeToString(wantSum[:]) {
				t.Fatalf("sandbox_python header = %v, want %x", hdrs["X-Body-Sha256"], wantSum)
			}

			// Outbound network from sandbox_python must be blocked by OS sandbox (Network: false).
			env.mustJSON(toolRequestMutator, map[string]any{
				"action": "upsert",
				"name":   "py-net-escape",
				"kind":   "sandbox_python",
				"script": fmt.Sprintf(`
import socket
def mutate(req):
    s = socket.create_connection(("127.0.0.1", %s), timeout=1.0)
    s.close()
    return req
`, strings.Split(srv.Listener.Addr().String(), ":")[1]),
			})
			if _, nerr := env.callJSON(toolRequestMutator, map[string]any{
				"action": "test_run", "name": "py-net-escape",
			}); nerr == nil {
				t.Fatalf("sandbox_python network escape succeeded; Network=false must block socket connect")
			}

			// Output > 64 KiB cap must fail closed.
			env.mustJSON(toolRequestMutator, map[string]any{
				"action": "upsert",
				"name":   "py-flood",
				"kind":   "sandbox_python",
				"script": `
def mutate(req):
    req["body"] = "A" * 90000
    return req
`,
			})
			if _, ferr := env.callJSON(toolRequestMutator, map[string]any{
				"action": "test_run", "name": "py-flood",
			}); ferr == nil || !strings.Contains(ferr.Error(), "exceeded") {
				t.Fatalf("sandbox_python >64KiB output error = %v, want exceeded cap", ferr)
			}
		}

		if _, _, nerr := resolveSandboxInterpreter(mutatorKindSandboxJS); nerr == nil {
			env.mustJSON(toolRequestMutator, map[string]any{
				"action": "upsert",
				"name":   "js-signer",
				"kind":   "sandbox_js",
				"script": `
function mutate(req) {
  req.headers["X-JS-Hash"] = crypto.createHash("sha256").update(req.body).digest("hex");
  return req;
}
`,
			})
			jsOut := env.mustJSON(toolRequestMutator, map[string]any{
				"action": "test_run",
				"name":   "js-signer",
				"sample_request": map[string]any{
					"method": "POST", "path": "/js", "body": "js-payload",
				},
			})
			hdrs := jsOut["mutated_request"].(map[string]any)["headers"].(map[string]any)
			want := sha256.Sum256([]byte("js-payload"))
			if fmt.Sprint(hdrs["X-JS-Hash"]) != hex.EncodeToString(want[:]) {
				t.Fatalf("sandbox_js header = %v, want %x", hdrs["X-JS-Hash"], want)
			}
		}
	}
}

func TestJSReconTokenizerSourceMapVLQAndAssetSeeding(t *testing.T) {
	env := newSecOpsTestEnv(t, true, "app.acme.test")

	// Embed a valid SourceMap v3 with Base64 VLQ ("AAAA;AACA,GAAG") and a malicious "../../etc/passwd" source path.
	smJSON := `{
		"version": 3,
		"file": "app.bundle.js",
		"sourceRoot": "",
		"sources": ["webpack:///src/api/client.ts", "../../etc/passwd", "/../secret/keys.ts"],
		"sourcesContent": ["export const hidden = () => fetch('/api/v1/from-sourcemap?debug_flag=1');", "", ""],
		"names": ["client"],
		"mappings": "AAAA;AACA,GAAG"
	}`
	smDataURI := "data:application/json;base64," + base64.StdEncoding.EncodeToString([]byte(smJSON))

	jsBundle := `
// Fake comment that must be ignored: fetch("/api/v1/comment_decoy")
/* Block comment decoy: axios.get("/api/v1/block_decoy") */
const mathCheck = total / count / 2; // division, NOT regex!
const routeRegex = /\/api\/v1\/regex_not_unterminated/i;

const apiClient = axios.create({ baseURL: "/api/v2" });
async function checkout(userId, item) {
  await apiClient.post("/orders", { skuId: item, couponCode: "SAVE" }, {
    headers: { "X-Tenant-Token": "redacted", "Authorization": "Bearer tok" },
    params: { dry_run: true }
  });
  await fetch(` + "`/api/v1/users/${userId}/profile?include_perms=1`" + `, {
    method: "PATCH",
    headers: { "X-CSRF-Token": "abc" },
    body: JSON.stringify({ displayName: "alice", roleOverride: "admin" })
  });
  const xhr = new XMLHttpRequest();
  xhr.open("DELETE", "/api/v1/sessions/current");
  xhr.setRequestHeader("X-Session-Key", "s");
  await trpc.billing.createPortalSession.useMutation({ returnUrl: "/" });
  await fetch("https://telemetry.thirdparty.invalid/api/v1/events");
}
const pkg = {
  "name": "acme-web",
  "dependencies": {
    "axios": "^1.7.2",
    "@trpc/client": "10.45.2"
  }
};
//# sourceMappingURL=` + smDataURI + "\n"

	out := env.mustJSON(toolJSRecon, map[string]any{
		"code":        jsBundle,
		"base_url":    "https://app.acme.test",
		"seed_assets": true,
	})

	rawOut, _ := json.Marshal(out)
	outStr := string(rawOut)
	for _, decoy := range []string{"comment_decoy", "block_decoy"} {
		if strings.Contains(outStr, decoy) {
			t.Fatalf("tokenizer failed to strip comment decoy %q: %s", decoy, outStr)
		}
	}
	for _, want := range []string{
		"/api/v2/orders",
		"/api/v1/users/{param}/profile",
		"/api/v1/sessions/current",
		"/api/trpc/billing.createPortalSession",
		"/api/v1/from-sourcemap",
		"billing.createPortalSession",
		"X-Tenant-Token",
		"X-CSRF-Token",
		"X-Session-Key",
		"couponCode",
		"roleOverride",
		"include_perms",
		"debug_flag",
		"@trpc/client",
	} {
		if !strings.Contains(outStr, want) {
			t.Fatalf("js_recon output missing expected extracted item %q:\n%s", want, outStr)
		}
	}

	sm := out["source_map"].(map[string]any)
	if int(sm["decoded_segments"].(float64)) != 3 {
		t.Fatalf("expected 3 decoded VLQ segments, got %+v", sm)
	}
	blocked := fmt.Sprint(sm["blocked_source_paths"])
	if !strings.Contains(blocked, "../../etc/passwd") {
		t.Fatalf("expected ../../etc/passwd traversal to be blocked: %+v", sm)
	}

	// Only in-scope app.acme.test endpoints may be seeded into Store assets; thirdparty.invalid must be excluded.
	assets, err := env.store.ListAssets(env.ctx, env.task.ID, "", 100)
	if err != nil {
		t.Fatalf("ListAssets: %v", err)
	}
	if len(assets) == 0 {
		t.Fatalf("expected in-scope endpoints to be seeded into assets")
	}
	for _, a := range assets {
		if strings.Contains(a.URL, "thirdparty.invalid") || strings.Contains(a.Value, "thirdparty.invalid") {
			t.Fatalf("out-of-scope endpoint leaked into workspace assets: %+v", a)
		}
	}
}

func TestOpenAPIDiffInternalRefsCycleSafetyExternalRefusalAndCategories(t *testing.T) {
	env := newSecOpsTestEnv(t, true, "api.acme.test")

	// 1. External $ref (http:// or file://) MUST be refused to prevent SSRF / file read.
	for _, extRef := range []string{
		"http://169.254.169.254/latest/meta-data/",
		"https://evil.example/schema.json#/User",
		"file:///etc/passwd",
		"../other.json#/User",
	} {
		maliciousSpec := fmt.Sprintf(`{
			"openapi": "3.0.3",
			"info": {"title": "SSRFAttempt", "version": "1.0"},
			"paths": {"/users": {"get": {"responses": {"200": {"$ref": %q}}}}}
		}`, extRef)
		if _, err := env.callJSON(toolOpenAPIDiff, map[string]any{"spec": maliciousSpec}); err == nil || !strings.Contains(err.Error(), "external $ref") {
			t.Fatalf("external $ref %q must be refused, got err=%v", extRef, err)
		}
	}

	// 2. Valid OpenAPI 3.0 spec with internal #/components/... $refs AND a cyclic schema Node -> Node.
	spec := `{
		"openapi": "3.0.3",
		"info": {"title": "Acme API", "version": "1.0"},
		"servers": [{"url": "https://api.acme.test/api/v1"}],
		"security": [{"bearerAuth": []}],
		"paths": {
			"/items/{id}": {
				"get": {
					"parameters": [{"$ref": "#/components/parameters/FormatParam"}],
					"responses": {"200": {"description": "ok"}}
				},
				"post": {
					"requestBody": {
						"content": {
							"application/json": {
								"schema": {"$ref": "#/components/schemas/Node"}
							}
						}
					},
					"responses": {"201": {"description": "created"}}
				}
			},
			"/admin/export": {
				"delete": {
					"responses": {"204": {"description": "deleted"}}
				}
			}
		},
		"components": {
			"parameters": {
				"FormatParam": {"name": "format", "in": "query", "schema": {"type": "string"}}
			},
			"schemas": {
				"Node": {
					"type": "object",
					"properties": {
						"name": {"type": "string"},
						"parent": {"$ref": "#/components/schemas/Node"}
					}
				}
			}
		}
	}`

	// Record traffic exercising:
	// - shadow/undocumented endpoint GET /api/v1/internal/debug
	// - undocumented query+header+body params + unauthenticated 200 on auth-required POST /api/v1/items/42 + undocumented status 200 (spec declares 201)
	_, err := env.store.AddTraffic(env.ctx, platform.Traffic{
		TaskID:       env.task.ID,
		Method:       "GET",
		URL:          "https://api.acme.test/api/v1/internal/debug",
		Host:         "api.acme.test",
		Path:         "/api/v1/internal/debug",
		StatusCode:   200,
		IdentityRole: "unauth",
	})
	if err != nil {
		t.Fatalf("AddTraffic shadow: %v", err)
	}
	_, err = env.store.AddTraffic(env.ctx, platform.Traffic{
		TaskID:         env.task.ID,
		Method:         "POST",
		URL:            "https://api.acme.test/api/v1/items/42?undoc_q=1",
		Host:           "api.acme.test",
		Path:           "/api/v1/items/42",
		StatusCode:     200, // spec only declares 201!
		RequestHeaders: "Host: api.acme.test\nX-Debug-Bypass: 1",
		RequestBody:    `{"name":"widget","isAdminFlag":true}`,
		IdentityRole:   "unauth", // spec requires bearerAuth!
	})
	if err != nil {
		t.Fatalf("AddTraffic drift: %v", err)
	}

	diffOut := env.mustJSON(toolOpenAPIDiff, map[string]any{"spec": spec})

	if diffOut["difference_is_not_vulnerability"] != true {
		t.Fatalf("difference_is_not_vulnerability must be true: %+v", diffOut)
	}
	if len(diffOut["undocumented_exchange"].([]any)) != 1 {
		t.Fatalf("expected 1 undocumented_exchange (/api/v1/internal/debug), got %+v", diffOut["undocumented_exchange"])
	}
	if len(diffOut["undocumented_parameter"].([]any)) != 1 {
		t.Fatalf("expected 1 undocumented_parameter entry, got %+v", diffOut["undocumented_parameter"])
	}
	paramDump := fmt.Sprint(diffOut["undocumented_parameter"])
	for _, wantP := range []string{"query:undoc_q", "header:X-Debug-Bypass", "body:isAdminFlag"} {
		if !strings.Contains(paramDump, wantP) {
			t.Fatalf("undocumented_parameter missing %q: %s", wantP, paramDump)
		}
	}
	if len(diffOut["authentication_difference"].([]any)) != 1 {
		t.Fatalf("expected 1 authentication_difference (unauth 200 on bearerAuth endpoint), got %+v", diffOut["authentication_difference"])
	}
	if len(diffOut["undocumented_response_status"].([]any)) != 1 {
		t.Fatalf("expected 1 undocumented_response_status (200 vs declared 201), got %+v", diffOut["undocumented_response_status"])
	}
	missing := fmt.Sprint(diffOut["missing_declared_operations"])
	if !strings.Contains(missing, "DELETE /api/v1/admin/export") || !strings.Contains(missing, "GET /api/v1/items/{id}") {
		t.Fatalf("missing_declared_operations = %s, want DELETE /api/v1/admin/export and GET /api/v1/items/{id}", missing)
	}
}
