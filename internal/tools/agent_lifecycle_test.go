package tools

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/tasks"
	"github.com/expiol/pwnterm/internal/types"
)

func newAgentTestManager() *tasks.Manager {
	return tasks.NewManager(types.NewAppStateStore())
}

func backgroundAgentArgs(desc string) json.RawMessage {
	raw, _ := json.Marshal(map[string]any{
		"description":       desc,
		"prompt":            "do the delegated work",
		"run_in_background": true,
	})
	return raw
}

func extractAgentTaskID(t *testing.T, output string) string {
	t.Helper()
	idx := strings.Index(output, "Task ID: ")
	if idx < 0 {
		t.Fatalf("no Task ID in output: %q", output)
	}
	id := strings.TrimSpace(output[idx+len("Task ID: "):])
	if nl := strings.IndexByte(id, '\n'); nl >= 0 {
		id = id[:nl]
	}
	return strings.TrimSpace(id)
}

func waitAgentTaskTerminal(t *testing.T, mgr *tasks.Manager, id string, timeout time.Duration) tasks.TaskState {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		task := mgr.GetTask(id)
		if task != nil && types.IsTerminalTaskStatus(types.TaskStatus(task.GetBase().Status)) {
			return task
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("task %s did not reach terminal state within %s: %+v", id, timeout, mgr.GetTask(id))
	return nil
}

func TestAgentToolBackgroundConcurrencyLimit(t *testing.T) {
	t.Setenv("PWNTERM_BG_AGENT_MAX", "1")
	t.Setenv("PWNTERM_BG_AGENT_TIMEOUT_MS", "")
	mgr := newAgentTestManager()
	release := make(chan struct{})
	tool := NewAgentTool(mgr, func(ctx context.Context, run AgentRunRequest, prompt string) (string, error) {
		select {
		case <-release:
		case <-ctx.Done():
			return "", ctx.Err()
		}
		return "Implemented the requested handler and verified it with focused tests.", nil
	})

	res1, err := tool.Call(context.Background(), backgroundAgentArgs("first"), &types.ToolContext{ToolUseId: "bg-1"}, nil, nil, nil)
	if err != nil || res1.Error != nil {
		t.Fatalf("first background call = %+v, err=%v", res1, err)
	}
	firstID := extractAgentTaskID(t, res1.Output.(string))

	res2, err := tool.Call(context.Background(), backgroundAgentArgs("second"), &types.ToolContext{ToolUseId: "bg-2"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("second call returned error: %v", err)
	}
	if res2.Error == nil || !strings.Contains(res2.Error.Error(), "limit reached") {
		t.Fatalf("second call result = %+v, want background agent limit error", res2)
	}
	if mgr.CountRunningBackgroundAgents() != 1 {
		t.Fatalf("running background agents = %d, want 1", mgr.CountRunningBackgroundAgents())
	}

	close(release)
	waitAgentTaskTerminal(t, mgr, firstID, 3*time.Second)
	if got := mgr.CountRunningBackgroundAgents(); got != 0 {
		t.Fatalf("running background agents after completion = %d, want 0", got)
	}

	// Capacity is available again once the first run completes.
	res3, err := tool.Call(context.Background(), backgroundAgentArgs("third"), &types.ToolContext{ToolUseId: "bg-3"}, nil, nil, nil)
	if err != nil || res3.Error != nil {
		t.Fatalf("third background call = %+v, err=%v", res3, err)
	}
	thirdID := extractAgentTaskID(t, res3.Output.(string))
	waitAgentTaskTerminal(t, mgr, thirdID, 3*time.Second)
}

func TestAgentToolBackgroundTimeoutEnforced(t *testing.T) {
	t.Setenv("PWNTERM_BG_AGENT_MAX", "2")
	t.Setenv("PWNTERM_BG_AGENT_TIMEOUT_MS", "80")
	mgr := newAgentTestManager()
	tool := NewAgentTool(mgr, func(ctx context.Context, run AgentRunRequest, prompt string) (string, error) {
		<-ctx.Done()
		return "", ctx.Err()
	})
	res, err := tool.Call(context.Background(), backgroundAgentArgs("slow"), &types.ToolContext{ToolUseId: "bg-to"}, nil, nil, nil)
	if err != nil || res.Error != nil {
		t.Fatalf("background call = %+v, err=%v", res, err)
	}
	id := extractAgentTaskID(t, res.Output.(string))
	task := waitAgentTaskTerminal(t, mgr, id, 3*time.Second)
	agentTask, ok := task.(*tasks.LocalAgentTaskState)
	if !ok {
		t.Fatalf("task type = %T, want *LocalAgentTaskState", task)
	}
	if agentTask.Status != tasks.TaskStatusFailed {
		t.Fatalf("status = %q, want failed", agentTask.Status)
	}
	if !strings.Contains(agentTask.Error, "time limit") {
		t.Fatalf("error = %q, want time limit message", agentTask.Error)
	}
}

func TestAgentToolKilledTaskReportsKilledAndNotifiesOnce(t *testing.T) {
	t.Setenv("PWNTERM_BG_AGENT_MAX", "2")
	t.Setenv("PWNTERM_BG_AGENT_TIMEOUT_MS", "")
	mgr := newAgentTestManager()
	started := make(chan struct{}, 1)
	tool := NewAgentTool(mgr, func(ctx context.Context, run AgentRunRequest, prompt string) (string, error) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return "", ctx.Err()
	})
	taskGet := NewTaskGetTool(mgr)

	res, err := tool.Call(context.Background(), backgroundAgentArgs("killable"), &types.ToolContext{ToolUseId: "bg-kill"}, nil, nil, nil)
	if err != nil || res.Error != nil {
		t.Fatalf("background call = %+v, err=%v", res, err)
	}
	id := extractAgentTaskID(t, res.Output.(string))
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("background runner did not start")
	}
	// Drain creation notifications.
	for len(mgr.Notifications()) > 0 {
		<-mgr.Notifications()
	}
	if err := mgr.KillTask(id); err != nil {
		t.Fatalf("KillTask: %v", err)
	}
	got, err := taskGet.Call(context.Background(), json.RawMessage(`{"task_id":"`+id+`"}`), &types.ToolContext{ToolUseId: "tg-1"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("TaskGet error: %v", err)
	}
	if got.Error != nil {
		t.Fatalf("TaskGet returned error result for killed task: %v", got.Error)
	}
	text := got.Output.(string)
	if !strings.Contains(text, "was killed") {
		t.Fatalf("TaskGet output = %q, want killed status", text)
	}
	if strings.Contains(text, "still running") {
		t.Fatalf("killed TaskGet reported still running: %q", text)
	}

	// Wait past the terminal-notification polling window and count terminal
	// notifications: KillTask must produce exactly one, not a duplicate failure.
	time.Sleep(450 * time.Millisecond)
	terminal := 0
	for len(mgr.Notifications()) > 0 {
		n := <-mgr.Notifications()
		if n.TaskID != id {
			continue
		}
		switch n.Status {
		case "killed", "completed", "failed":
			terminal++
		}
	}
	if terminal != 1 {
		t.Fatalf("terminal notifications for killed task = %d, want exactly 1", terminal)
	}
}

func TestSubAgentToolsExcludePrivilegedTools(t *testing.T) {
	ctx := context.Background()
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	svc := platform.NewService(store)
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "parent goal", Scope: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	host := HostTools{
		Platform:  svc,
		SessionID: "sess_sub",
		TaskID:    task.ID,
	}
	names := map[string]bool{}
	for _, tool := range SubAgentTools(host) {
		names[tool.Name()] = true
	}
	for _, forbidden := range []string{"goal_met", constants.ToolTaskKill, "add_task_scope", constants.ToolAgent} {
		if names[forbidden] {
			t.Errorf("sub-agent tool set includes privileged tool %q", forbidden)
		}
	}
	for _, required := range []string{constants.ToolBash, constants.ToolFileRead, constants.ToolTaskGet, constants.ToolTaskList} {
		if !names[required] {
			t.Errorf("sub-agent tool set is missing core tool %q", required)
		}
	}
	if constants.AsyncAgentAllowedTools["goal_met"] {
		t.Fatal("AsyncAgentAllowedTools still allows goal_met")
	}
}
