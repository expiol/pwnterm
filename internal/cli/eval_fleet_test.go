package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/drone"
	"github.com/expiol/pwnterm/internal/fleet"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/query"
	"github.com/expiol/pwnterm/internal/storage"
)

func attachInProcessDroneToApp(t *testing.T, app *App, id, name, role string) *drone.Drone {
	t.Helper()
	app.webMu.Lock()
	srv := app.webServer
	app.webMu.Unlock()
	if srv == nil {
		t.Fatal("app.webServer must be started before attaching drones")
	}

	c2dR, c2dW := io.Pipe()
	d2cR, d2cW := io.Pipe()
	d, err := drone.New(drone.Config{
		ID:     id,
		Name:   name,
		Role:   role,
		Stdio:  true,
		Reader: c2dR,
		Writer: d2cW,
		Closer: c2dR,
	})
	if err != nil {
		t.Fatalf("drone.New(%s): %v", name, err)
	}
	dctx, dcancel := context.WithCancel(context.Background())
	go func() { _ = d.Run(dctx) }()

	serverConn := fleet.NewStdioFrameConn(d2cR, c2dW, d2cW)
	sctx, scancel := context.WithCancel(context.Background())
	go srv.ServeRuntimeTransport(sctx, "ssh:"+id, id, true, serverConn)

	t.Cleanup(func() {
		scancel()
		dcancel()
		_ = serverConn.Close()
	})
	return d
}

func waitForOnlineFleetNodes(t *testing.T, app *App, wantIDs ...string) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		nodes, _ := app.fleetBridge().ListNodes(context.Background())
		online := map[string]bool{}
		for _, n := range nodes {
			if n.Status == "online" || n.Status == "busy" {
				online[n.ID] = true
			}
		}
		allOK := true
		for _, id := range wantIDs {
			if !online[id] {
				allOK = false
				break
			}
		}
		if allOK {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	nodes, _ := app.fleetBridge().ListNodes(context.Background())
	t.Fatalf("timed out waiting for fleet nodes %v; got=%+v", wantIDs, nodes)
}

func TestEvalMultiNodeFleetOrchestrationAndProvenance(t *testing.T) {
	t.Setenv("PWNTERM_NO_NATIVE_CLIPBOARD", "1")
	t.Setenv("PWNTERM_NO_BROWSER", "1")

	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"service":"inventory-v2","build":"2026.12","path":%q}`, r.URL.Path)
	}))
	defer targetSrv.Close()
	parsedTarget, _ := url.Parse(targetSrv.URL)

	var (
		mu             sync.Mutex
		sawFleetRoster bool
		ranBashOnRecon bool
		ranViaHTTP     bool
		recordedResult bool
	)

	mockLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawBody, _ := io.ReadAll(r.Body)
		var req struct {
			Model    string            `json:"model"`
			Messages []map[string]any  `json:"messages"`
			Tools    []json.RawMessage `json:"tools"`
		}
		_ = json.Unmarshal(rawBody, &req)

		bodyText := string(rawBody)
		toolSet := map[string]bool{}
		for _, rt := range req.Tools {
			var def struct {
				Function struct {
					Name string `json:"name"`
				} `json:"function"`
			}
			if json.Unmarshal(rt, &def) == nil && def.Function.Name != "" {
				toolSet[def.Function.Name] = true
			}
		}

		mu.Lock()
		if strings.Contains(bodyText, "Online Fleet Nodes") &&
			strings.Contains(bodyText, "worker-recon") &&
			strings.Contains(bodyText, "gateway-dmz") {
			sawFleetRoster = true
		}

		msg := map[string]any{"role": "assistant", "content": ""}
		finish := "tool_calls"
		switch {
		case !ranBashOnRecon:
			ranBashOnRecon = true
			msg["tool_calls"] = []map[string]any{{
				"id":   "call_bash_recon",
				"type": "function",
				"function": map[string]any{
					"name":      "Bash",
					"arguments": `{"command":"echo recon-host-ok","node":"@worker-recon"}`,
				},
			}}
		case !toolSet["http_request"] || !toolSet["insert_assets"] || !toolSet["report_finding"]:
			msg["tool_calls"] = []map[string]any{{
				"id":   "call_tool_search",
				"type": "function",
				"function": map[string]any{
					"name":      "ToolSearch",
					"arguments": `{"query":"http_request insert_assets report_finding","max_results":8}`,
				},
			}}
		case !ranViaHTTP:
			ranViaHTTP = true
			args, _ := json.Marshal(map[string]any{
				"url":  targetSrv.URL + "/api/status",
				"node": "worker-recon",
				"via":  "gateway-dmz",
			})
			msg["tool_calls"] = []map[string]any{{
				"id":   "call_http_via",
				"type": "function",
				"function": map[string]any{
					"name":      "http_request",
					"arguments": string(args),
				},
			}}
		case !recordedResult:
			recordedResult = true
			insArgs, _ := json.Marshal(map[string]any{
				"node": "rt_recon",
				"via":  "rt_gateway",
				"assets": []map[string]any{{
					"type":       "url",
					"value":      targetSrv.URL + "/api/status",
					"statusCode": 200,
					"title":      "inventory-v2",
				}},
			})
			repArgs, _ := json.Marshal(map[string]any{
				"title":       "Unauthenticated inventory status endpoint",
				"severity":    "medium",
				"target":      parsedTarget.Host,
				"url":         targetSrv.URL + "/api/status",
				"node":        "rt_recon",
				"via":         "rt_gateway",
				"description": "Verified via gateway-dmz from worker-recon",
			})
			msg["tool_calls"] = []map[string]any{
				{
					"id":   "call_insert_asset",
					"type": "function",
					"function": map[string]any{
						"name":      "insert_assets",
						"arguments": string(insArgs),
					},
				},
				{
					"id":   "call_report_finding",
					"type": "function",
					"function": map[string]any{
						"name":      "report_finding",
						"arguments": string(repArgs),
					},
				},
			}
		default:
			finish = "stop"
			msg["content"] = "Multi-node fleet verification complete across @worker-recon and @gateway-dmz."
		}
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "chatcmpl-fleet-eval",
			"object":  "chat.completion",
			"created": 1,
			"model":   req.Model,
			"choices": []map[string]any{{"index": 0, "message": msg, "finish_reason": finish}},
			"usage":   map[string]any{"prompt_tokens": 300, "completion_tokens": 25, "total_tokens": 325},
		})
	}))
	defer mockLLM.Close()

	home := filepath.Join(t.TempDir(), "pwnterm-home")
	t.Setenv("PWNTERM_HOME", home)
	layout := storage.Current()
	if err := layout.Ensure(); err != nil {
		t.Fatalf("layout.Ensure: %v", err)
	}
	store, err := platform.Open(layout.PlatformFile)
	if err != nil {
		t.Fatalf("platform.Open: %v", err)
	}
	task, err := store.CreateTask(context.Background(), platform.CreateTaskInput{
		Name:  "fleet-eval",
		Goal:  "Verify internal service across fleet nodes",
		Scope: []string{parsedTarget.Host},
		ScopePolicy: &platform.ScopePolicy{
			Include:         []string{parsedTarget.Host},
			AllowPrivateIPs: true,
		},
	})
	if err != nil {
		_ = store.Close()
		t.Fatalf("CreateTask: %v", err)
	}
	roe := platform.DefaultConservativeRoE(task.ID, []string{parsedTarget.Host}, nil)
	roe.Targets.AllowPrivateIPs = true
	_, err = store.SaveActiveRoE(context.Background(), task.ID, roe, "operator", "operator")
	if err != nil {
		_ = store.Close()
		t.Fatalf("SaveActiveRoE: %v", err)
	}
	_ = store.Close()

	app := NewApp(&Config{
		Cwd:         t.TempDir(),
		Provider:    "openai",
		BaseURL:     mockLLM.URL + "/v1",
		APIKey:      "test-key",
		Model:       "eval-model",
		TaskID:      task.ID,
		AutoApprove: true,
		PrintMode:   true,
		SessionID:   "sess_fleet_eval",
		MaxTurns:    10,
	}, "eval")
	if err := app.Initialize(); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	defer app.Shutdown()

	if _, err := app.ensureWebCompanionStarted("127.0.0.1:0", false, nil, nil, true); err != nil {
		t.Fatalf("ensureWebCompanionStarted: %v", err)
	}
	attachInProcessDroneToApp(t, app, "rt_recon", "worker-recon", fleet.RoleRecon)
	attachInProcessDroneToApp(t, app, "rt_gateway", "gateway-dmz", fleet.RoleRelay)
	waitForOnlineFleetNodes(t, app, "rt_recon", "rt_gateway")

	outCh, err := app.queryEngine.SubmitMessage(context.Background(), "Run host check on @worker-recon and probe the target via @gateway-dmz.")
	if err != nil {
		t.Fatalf("SubmitMessage: %v", err)
	}
	var subtype, finalText string
	for ev := range outCh {
		switch m := ev.(type) {
		case query.SDKMessage:
			if m.Type == "assistant" {
				if txt := assistantTextFromAny(m.Message); txt != "" {
					finalText = txt
				}
			}
		case query.ResultMessage:
			subtype = m.Subtype
		}
	}
	if subtype != "success" {
		t.Fatalf("result subtype = %q, want success (final=%q)", subtype, finalText)
	}

	mu.Lock()
	rosterOK := sawFleetRoster
	mu.Unlock()
	if !rosterOK {
		t.Fatal("model dynamic context did not receive Online Fleet Nodes roster")
	}

	ctx := context.Background()
	trf, err := app.platform.Store().ListTraffic(ctx, platform.TrafficFilter{TaskID: task.ID, RuntimeID: "rt_recon"})
	if err != nil || len(trf) == 0 {
		t.Fatalf("expected traffic attributed to rt_recon, got=%d err=%v", len(trf), err)
	}
	if trf[0].ViaRuntimeID != "rt_gateway" {
		t.Fatalf("traffic ViaRuntimeID = %q, want rt_gateway", trf[0].ViaRuntimeID)
	}
	findings, err := app.platform.Store().ListFindings(ctx, platform.FindingFilter{TaskID: task.ID, RuntimeID: "rt_recon"})
	if err != nil || len(findings) != 1 || findings[0].ViaRuntimeID != "rt_gateway" {
		t.Fatalf("unexpected finding provenance: %+v err=%v", findings, err)
	}
}

func TestLiveDeepSeekMultiNodeFleetEval(t *testing.T) {
	apiKey := strings.TrimSpace(os.Getenv("PWNTERM_LIVE_EVAL_KEY"))
	if apiKey == "" {
		t.Skip("PWNTERM_LIVE_EVAL_KEY not set; skipping live DeepSeek multi-node eval")
	}
	modelName := strings.TrimSpace(os.Getenv("PWNTERM_LIVE_EVAL_MODEL"))
	if modelName == "" {
		modelName = "deepseek-flash"
	}

	t.Setenv("PWNTERM_NO_NATIVE_CLIPBOARD", "1")
	t.Setenv("PWNTERM_NO_BROWSER", "1")

	var targetHits int
	var hitsMu sync.Mutex
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitsMu.Lock()
		targetHits++
		hitsMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"service":"dmz-metrics","version":"2.4.1","debug_mode":true,"environment":"staging"}`)
	}))
	defer targetSrv.Close()
	parsedTarget, _ := url.Parse(targetSrv.URL)

	home := filepath.Join(t.TempDir(), "live-eval-home")
	t.Setenv("PWNTERM_HOME", home)
	layout := storage.Current()
	if err := layout.Ensure(); err != nil {
		t.Fatalf("layout.Ensure: %v", err)
	}
	store, err := platform.Open(layout.PlatformFile)
	if err != nil {
		t.Fatalf("platform.Open: %v", err)
	}
	task, err := store.CreateTask(context.Background(), platform.CreateTaskInput{
		Name:  "live-fleet-eval",
		Goal:  "Verify internal DMZ metrics endpoint across distributed fleet nodes",
		Scope: []string{parsedTarget.Host},
		ScopePolicy: &platform.ScopePolicy{
			Include:         []string{parsedTarget.Host},
			AllowPrivateIPs: true,
		},
	})
	if err != nil {
		_ = store.Close()
		t.Fatalf("CreateTask: %v", err)
	}
	roe := platform.DefaultConservativeRoE(task.ID, []string{parsedTarget.Host}, nil)
	roe.Targets.AllowPrivateIPs = true
	_, err = store.SaveActiveRoE(context.Background(), task.ID, roe, "operator", "operator")
	if err != nil {
		_ = store.Close()
		t.Fatalf("SaveActiveRoE: %v", err)
	}
	_ = store.Close()

	app := NewApp(&Config{
		Cwd:            t.TempDir(),
		Provider:       "deepseek",
		APIKey:         apiKey,
		Model:          modelName,
		TaskID:         task.ID,
		PermissionMode: "bypassPermissions",
		AutoApprove:    true,
		PrintMode:      true,
		SessionID:      "sess_live_fleet_eval",
		MaxTurns:       12,
	}, "eval")
	if err := app.Initialize(); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	defer app.Shutdown()

	if _, err := app.ensureWebCompanionStarted("127.0.0.1:0", false, nil, nil, true); err != nil {
		t.Fatalf("ensureWebCompanionStarted: %v", err)
	}
	attachInProcessDroneToApp(t, app, "rt_recon", "worker-recon", fleet.RoleRecon)
	attachInProcessDroneToApp(t, app, "rt_verify", "worker-verify", fleet.RoleVerify)
	attachInProcessDroneToApp(t, app, "rt_gateway", "gateway-dmz", fleet.RoleRelay)
	waitForOnlineFleetNodes(t, app, "rt_recon", "rt_verify", "rt_gateway")

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	promptText := fmt.Sprintf(
		"我们当前在线有 3 台远程节点（@worker-recon、@worker-verify、@gateway-dmz）。请依次完成：\n"+
			"1) 在 @worker-recon 上用 Bash 执行 `uname -s` 查看系统信息；\n"+
			"2) 使用 http_request 工具（若未加载请先 ToolSearch），指定 node=\"worker-verify\" 且 via=\"gateway-dmz\" 请求授权目标 %s/api/metrics；\n"+
			"3) 将发现的 URL 资产和 debug_mode=true 配置问题通过 insert_assets 与 report_finding 记录到当前任务，最后简要汇报。",
		targetSrv.URL,
	)

	outCh, err := app.queryEngine.SubmitMessage(ctx, promptText)
	if err != nil {
		t.Fatalf("SubmitMessage: %v", err)
	}
	var subtype, finalText string
	var toolCalls []string
	for ev := range outCh {
		switch m := ev.(type) {
		case query.SDKMessage:
			if m.Type == "assistant" {
				if txt := assistantTextFromAny(m.Message); txt != "" {
					finalText = txt
				}
			}
			if m.Type == "tool_result" {
				if mp, ok := m.Message.(map[string]any); ok {
					if tn, _ := mp["tool_name"].(string); tn != "" {
						toolCalls = append(toolCalls, tn)
					}
				}
			}
		case query.ResultMessage:
			subtype = m.Subtype
		}
	}
	t.Logf("Live DeepSeek Eval (%s) tools=%v subtype=%s final=%s", modelName, toolCalls, subtype, finalText)
	if subtype != "success" {
		t.Fatalf("live eval subtype = %q, want success", subtype)
	}

	hitsMu.Lock()
	hits := targetHits
	hitsMu.Unlock()
	if hits == 0 {
		t.Fatal("expected targetSrv to be hit through worker-verify -> gateway-dmz relay")
	}

	trf, err := app.platform.Store().ListTraffic(context.Background(), platform.TrafficFilter{TaskID: task.ID})
	if err != nil || len(trf) == 0 {
		t.Fatalf("expected recorded HTTP traffic in store, got=%d err=%v", len(trf), err)
	}
	t.Logf("Recorded multi-node traffic: runtimeId=%q viaRuntimeId=%q status=%d", trf[0].RuntimeID, trf[0].ViaRuntimeID, trf[0].StatusCode)
	if trf[0].RuntimeID == "" || trf[0].ViaRuntimeID == "" {
		t.Fatalf("expected non-empty multi-node provenance on traffic: %+v", trf[0])
	}

	audits, _ := app.platform.Store().ListRelayAudit(context.Background(), task.ID, "rt_gateway", 10)
	if len(audits) == 0 {
		t.Fatal("expected cross-node relay_audit entry for gateway-dmz")
	}
	t.Logf("Recorded relay_audit entries: %d (first=%+v)", len(audits), audits[0])
}
