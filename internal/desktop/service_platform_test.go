package desktop

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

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
