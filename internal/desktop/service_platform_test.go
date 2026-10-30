package desktop

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"autopentest-go/internal/capture"
	"autopentest-go/internal/platform"
)

func newPlatformTestService(t *testing.T) *Service {
	t.Helper()
	t.Setenv("AUTOPENTEST_HOME", t.TempDir())
	service := NewService()
	t.Cleanup(func() { service.Shutdown(context.Background()) })
	if service.platform == nil {
		t.Fatal("platform service should open with a writable home")
	}
	return service
}

func TestPlatformTaskWorkspaceFlow(t *testing.T) {
	service := newPlatformTestService(t)

	task, err := service.CreateTask(CreateTaskInput{
		Goal:  "评估 example.com 的外部攻击面",
		Scope: []string{"example.com", "*.example.com"},
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	if task.Stats.Assets != 0 || task.Status != platform.TaskQueued {
		t.Fatalf("unexpected task: %+v", task)
	}

	finding, err := service.CreateFinding(Finding{
		TaskID: task.ID, Title: "反射型 XSS", Severity: "high", Target: "www.example.com",
		Reproduction: "打开构造链接", Remediation: "编码输出",
	})
	if err != nil {
		t.Fatalf("create finding: %v", err)
	}
	if finding.ID == "" || finding.Severity != platform.SeverityHigh {
		t.Fatalf("unexpected finding: %+v", finding)
	}

	asset, err := service.UpsertAsset(Asset{TaskID: task.ID, Type: platform.AssetDomain, Value: "www.example.com"})
	if err != nil {
		t.Fatalf("upsert asset: %v", err)
	}
	if asset.ID == "" {
		t.Fatal("asset id missing")
	}

	detail, err := service.GetTaskDetail(task.ID)
	if err != nil {
		t.Fatalf("task detail: %v", err)
	}
	if len(detail.Findings) != 1 || len(detail.Assets) != 1 {
		t.Fatalf("detail did not include records: %+v", detail)
	}
	if len(detail.Activity) < 2 {
		t.Fatalf("expected activity entries, got %+v", detail.Activity)
	}
	if len(detail.Graph.Nodes) < 2 || len(detail.Graph.Edges) != 1 {
		t.Fatalf("finding should be linked to the goal node: %+v", detail.Graph)
	}

	report, err := service.GenerateReport(task.ID, "markdown")
	if err != nil {
		t.Fatalf("generate report: %v", err)
	}
	if !strings.Contains(report.Content, "反射型 XSS") || report.FindingCount != 1 {
		t.Fatalf("report missing finding: %+v", report)
	}
	full, err := service.GetReport(report.ID)
	if err != nil || full.Content == "" {
		t.Fatalf("get report: %+v %v", full, err)
	}

	stats, err := service.GetWorkspaceStats()
	if err != nil {
		t.Fatalf("stats: %v", err)
	}
	if stats.Tasks != 1 || stats.Assets != 1 || stats.Findings != 1 || stats.High != 1 {
		t.Fatalf("stats wrong: %+v", stats)
	}

	if err := service.DeleteTask(task.ID); err != nil {
		t.Fatalf("delete task: %v", err)
	}
	if _, err := service.GetTask(task.ID); err == nil {
		t.Fatal("deleted task should not be readable")
	}
}

func TestPlatformApprovalQueue(t *testing.T) {
	service := newPlatformTestService(t)
	approval, err := service.platform.Store().CreateApproval(context.Background(), platform.Approval{
		ToolName: "Bash", ToolInput: `{"command":"nmap -sV example.com"}`, ToolUseID: "tu-1", SessionID: "s-1",
	})
	if err != nil {
		t.Fatalf("create approval: %v", err)
	}
	if n, err := service.platform.Store().PendingApprovalCount(context.Background(), ""); err != nil || n != 1 {
		t.Fatalf("pending count = %d, %v", n, err)
	}
	decided, err := service.RespondApproval(approval.ID, "approved", "ok")
	if err != nil {
		t.Fatalf("respond approval: %v", err)
	}
	if decided.Status != platform.ApprovalApproved || decided.DecidedAt == nil {
		t.Fatalf("approval not decided: %+v", decided)
	}
	if _, err := service.RespondApproval(approval.ID, "denied", ""); err == nil {
		t.Fatal("second decision should fail")
	}
}

func TestChatEventsMirrorIntoTaskTimeline(t *testing.T) {
	service := newPlatformTestService(t)
	task, err := service.CreateTask(CreateTaskInput{Goal: "mirror events"})
	if err != nil {
		t.Fatal(err)
	}
	session := service.memory.StartSession()
	if err := service.platform.Store().SetTaskSession(context.Background(), task.ID, session.ID); err != nil {
		t.Fatal(err)
	}

	service.emitChatEventForSession(session.ID, ChatMessage{
		Type: "tool_call", TurnID: "turn-1", ToolName: "Bash",
		ToolUseID: "tu-1", ToolInput: `{"command":"nmap -sV example.com"}`, Content: "Calling Bash",
	})
	service.emitChatEventForSession(session.ID, ChatMessage{
		Type: "tool", TurnID: "turn-1", ToolName: "Bash", ToolUseID: "tu-1", Content: "22/tcp open ssh",
	})
	service.emitChatEventForSession(session.ID, ChatMessage{
		Type: "text", TurnID: "turn-1", Role: "assistant", Content: "发现 22 端口开放",
	})
	// Deltas must not be mirrored (token-level noise).
	service.emitChatEventForSession(session.ID, ChatMessage{Type: "delta", TurnID: "turn-1", Content: "..."})

	items, err := service.ListActivity(task.ID, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	tools, messages := 0, 0
	for _, item := range items {
		switch item.Kind {
		case "tool":
			tools++
		case "message":
			messages++
		}
	}
	if tools != 2 || messages != 1 {
		t.Fatalf("expected 2 tool + 1 message activity, got %d/%d (%+v)", tools, messages, items)
	}
}

func TestCaptureLifecycleAndReplay(t *testing.T) {
	service := newPlatformTestService(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	_ = listener.Close()

	task, err := service.CreateTask(CreateTaskInput{Goal: "capture"})
	if err != nil {
		t.Fatal(err)
	}
	status, err := service.StartCapture(task.ID, addr)
	if err != nil {
		t.Fatalf("start capture: %v", err)
	}
	if !status.Running || status.Addr != addr || status.CACertPath == "" {
		t.Fatalf("unexpected capture status: %+v", status)
	}
	if _, err := os.Stat(status.CACertPath); err != nil {
		t.Fatalf("CA cert missing: %v", err)
	}
	if got := service.CaptureStatus(); !got.Running {
		t.Fatalf("status should report running: %+v", got)
	}
	if err := service.StopCapture(); err != nil {
		t.Fatalf("stop capture: %v", err)
	}
	if got := service.CaptureStatus(); got.Running {
		t.Fatalf("status should report stopped: %+v", got)
	}

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "pong")
	}))
	defer target.Close()
	record, err := service.ReplayTraffic(capture.ReplayInput{TaskID: task.ID, Method: "GET", URL: target.URL + "/ping"})
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if record.StatusCode != 200 || record.ResponseBody != "pong" || record.Source != "replay" {
		t.Fatalf("unexpected replay: %+v", record)
	}
	items, _ := service.ListTraffic(TrafficFilter{TaskID: task.ID})
	if len(items) != 1 {
		t.Fatalf("replay should be stored: %d", len(items))
	}
}

func TestAutoContinueDecision(t *testing.T) {
	running := platform.Task{Status: platform.TaskRunning, AutoRun: true}
	if ok, reason := autoContinueDecision(running, 8); !ok {
		t.Fatalf("running task should continue: %s", reason)
	}
	paused := running
	paused.Status = platform.TaskPaused
	if ok, _ := autoContinueDecision(paused, 8); ok {
		t.Fatal("paused task must not continue")
	}
	disabled := running
	disabled.AutoRun = false
	if ok, _ := autoContinueDecision(disabled, 8); ok {
		t.Fatal("auto-run disabled must not continue")
	}
	exhausted := running
	exhausted.AutoTurns = 8
	if ok, reason := autoContinueDecision(exhausted, 8); ok || reason != "turn limit reached" {
		t.Fatalf("limit not enforced: ok=%v reason=%s", ok, reason)
	}
}

func TestUnattendedLoopStopsAtLimit(t *testing.T) {
	service := newPlatformTestService(t)
	var calls atomic.Int32
	service.streamRunner = func(ctx context.Context, sessionID, turnID, prompt string, attachments []ChatAttachment) (*ChatMessage, error) {
		calls.Add(1)
		return &ChatMessage{
			Type: "text", Role: "assistant", ID: turnID + "-done",
			TurnID: turnID, Content: "round finished", Timestamp: time.Now().UnixMilli(),
		}, nil
	}
	task, err := service.CreateTask(CreateTaskInput{Goal: "loop until limit"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.StartTask(task.ID); err != nil {
		t.Fatalf("start task: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	var final platform.Task
	for time.Now().Before(deadline) {
		current, err := service.GetTask(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		final = current
		if current.Status == platform.TaskPaused {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if final.Status != platform.TaskPaused {
		t.Fatalf("task should pause at the turn limit, got %s after %d turns", final.Status, calls.Load())
	}
	if final.AutoTurns != maxAutoTurns {
		t.Fatalf("auto turns = %d, want %d", final.AutoTurns, maxAutoTurns)
	}
	if int(calls.Load()) != maxAutoTurns+1 {
		t.Fatalf("stream runs = %d, want %d", calls.Load(), maxAutoTurns+1)
	}
	if final.AutoRun {
		t.Fatal("auto-run should be disabled after hitting the limit")
	}
}

func TestStopSessionPausesBoundTask(t *testing.T) {
	service := newPlatformTestService(t)
	task, err := service.CreateTask(CreateTaskInput{Goal: "stop me"})
	if err != nil {
		t.Fatal(err)
	}
	session := service.memory.StartSession()
	if err := service.platform.Store().SetTaskSession(context.Background(), task.ID, session.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.platform.Store().SetTaskStatus(context.Background(), task.ID, platform.TaskRunning); err != nil {
		t.Fatal(err)
	}
	if err := service.platform.Store().SetTaskAutoRun(context.Background(), task.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := service.StopSession(session.ID); err != nil {
		t.Fatalf("stop session: %v", err)
	}
	updated, err := service.GetTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Status != platform.TaskPaused || updated.AutoRun {
		t.Fatalf("stopping the session should pause the task: %+v", updated)
	}
}

func TestLLMProfileResolution(t *testing.T) {
	service := newPlatformTestService(t)
	settings := service.GetSettings()
	session := service.memory.StartSession()
	if effective := service.GetEffectiveLLM(session.ID); effective.Source != "settings" || effective.Provider != settings.Provider {
		t.Fatalf("unbound session should use app settings: %+v", effective)
	}

	defaultProfile, err := service.SaveLLMProfile(LLMProfile{
		Name: "默认网关", Provider: "openai", BaseURL: "http://127.0.0.1:8765", APIKey: "k1", Model: "gw-model", IsDefault: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	effective := service.GetEffectiveLLM(session.ID)
	if effective.Source != "default" || effective.Provider != "openai" || effective.Model != "gw-model" {
		t.Fatalf("default profile not applied: %+v", effective)
	}
	resolved := service.applyLLMProfile(settings, session.ID)
	if resolved.Provider != "openai" || resolved.APIKey != "k1" || resolved.Model != "gw-model" || resolved.BaseURL != "http://127.0.0.1:8765" {
		t.Fatalf("settings overlay wrong: %+v", resolved)
	}

	taskProfile, err := service.SaveLLMProfile(LLMProfile{
		Name: "任务专用", Provider: "anthropic", Model: "task-model", APIKey: "k2",
	})
	if err != nil {
		t.Fatal(err)
	}
	task, err := service.CreateTask(CreateTaskInput{Goal: "with profile", LLMProfileID: taskProfile.ID})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.platform.Store().SetTaskSession(context.Background(), task.ID, session.ID); err != nil {
		t.Fatal(err)
	}
	effective = service.GetEffectiveLLM(session.ID)
	if effective.Source != "task" || effective.ProfileID != taskProfile.ID || effective.Model != "task-model" {
		t.Fatalf("task profile not preferred: %+v", effective)
	}
	resolved = service.applyLLMProfile(settings, session.ID)
	if resolved.Model != "task-model" || resolved.Provider != "anthropic" {
		t.Fatalf("task overlay wrong: %+v", resolved)
	}

	// Deleting the task profile falls back to the default profile.
	if err := service.DeleteLLMProfile(taskProfile.ID); err != nil {
		t.Fatal(err)
	}
	effective = service.GetEffectiveLLM(session.ID)
	if effective.Source != "default" || effective.ProfileID != defaultProfile.ID {
		t.Fatalf("fallback to default failed: %+v", effective)
	}
}

func TestExportFindingsCSVAndBundle(t *testing.T) {
	service := newPlatformTestService(t)
	task, err := service.CreateTask(CreateTaskInput{Goal: "export"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.CreateFinding(Finding{TaskID: task.ID, Title: "CSV 注入", Severity: "high"}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	csvPath := filepath.Join(dir, "findings.csv")
	got, err := service.ExportFindingsCSV(task.ID, csvPath)
	if err != nil || got != csvPath {
		t.Fatalf("export csv: %q %v", got, err)
	}
	data, err := os.ReadFile(csvPath)
	if err != nil || !strings.Contains(string(data), "CSV 注入") {
		t.Fatalf("csv content: %v", err)
	}

	zipPath := filepath.Join(dir, "bundle.zip")
	if _, err := service.ExportTaskBundle(task.ID, zipPath); err != nil {
		t.Fatalf("export bundle: %v", err)
	}
	info, err := os.Stat(zipPath)
	if err != nil || info.Size() == 0 {
		t.Fatalf("bundle file: %v", err)
	}
	activity, _ := service.ListActivity(task.ID, 0, 20)
	exports := 0
	for _, item := range activity {
		if strings.HasPrefix(item.Title, "导出：") {
			exports++
		}
	}
	if exports != 2 {
		t.Fatalf("export activity = %d, want 2 (%+v)", exports, activity)
	}
}

func TestCaptureRulesReloadIntoRecorder(t *testing.T) {
	service := newPlatformTestService(t)
	rule, err := service.SaveCaptureRule(CaptureRule{Pattern: "*.noise.example.com", Action: "block", Note: "noise"})
	if err != nil {
		t.Fatalf("save rule: %v", err)
	}
	rules, err := service.ListCaptureRules()
	if err != nil || len(rules) != 1 || rules[0].ID != rule.ID {
		t.Fatalf("list rules: %+v %v", rules, err)
	}
	applied := service.captureService().Rules()
	if len(applied) != 1 || applied[0].Pattern != "*.noise.example.com" {
		t.Fatalf("recorder did not receive rules: %+v", applied)
	}
	if err := service.DeleteCaptureRule(rule.ID); err != nil {
		t.Fatal(err)
	}
	if applied := service.captureService().Rules(); len(applied) != 0 {
		t.Fatalf("recorder should drop deleted rule: %+v", applied)
	}
}

func TestFindingNotificationDelivery(t *testing.T) {
	service := newPlatformTestService(t)
	received := make(chan map[string]any, 4)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var payload map[string]any
		_ = json.Unmarshal(body, &payload)
		received <- payload
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	if _, err := service.SaveNotifyChannel(NotifyChannel{
		Name: "test hook", Kind: "webhook", URL: server.URL, Events: []string{"finding"}, Enabled: true,
	}); err != nil {
		t.Fatalf("save channel: %v", err)
	}
	task, err := service.CreateTask(CreateTaskInput{Goal: "notify"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.CreateFinding(Finding{TaskID: task.ID, Title: "RCE", Severity: "critical", Target: "api.example.com"}); err != nil {
		t.Fatalf("create finding: %v", err)
	}

	select {
	case payload := <-received:
		if payload["event"] != "finding" || payload["severity"] != "critical" {
			t.Fatalf("unexpected notification: %+v", payload)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("notification was not delivered")
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		deliveries, _ := service.ListNotifyDeliveries(10)
		if len(deliveries) == 1 && deliveries[0].Status == "delivered" {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	deliveries, _ := service.ListNotifyDeliveries(10)
	t.Fatalf("delivery not recorded: %+v", deliveries)
}
