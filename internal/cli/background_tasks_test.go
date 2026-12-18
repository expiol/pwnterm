package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/tasks"
	"github.com/expiol/pwnterm/internal/types"
)

func TestLineEditorBackgroundKeySemantics(t *testing.T) {
	ed := &lineEditor{app: &App{}}

	// Ctrl+B while busy = Claude Code-compatible background request.
	if action := ed.handleKey(keyEvent{kind: keyCtrlB}, true); !action.background || action.openLinks {
		t.Fatalf("Ctrl+B busy action = %+v, want background only", action)
	}
	// Ctrl+B while idle is inert.
	if action := ed.handleKey(keyEvent{kind: keyCtrlB}, false); action.background || action.openLinks || action.submit != "" {
		t.Fatalf("Ctrl+B idle action = %+v, want inert", action)
	}
	// Ctrl+O stays PwnTerm's /open shortcut, even while busy.
	if action := ed.handleKey(keyEvent{kind: keyCtrlO}, true); !action.openLinks || action.background {
		t.Fatalf("Ctrl+O busy action = %+v, want openLinks only", action)
	}
	// Esc interrupts without ever requesting exit; Ctrl+C keeps the emergency exit.
	esc := ed.handleKey(keyEvent{kind: keyEsc}, true)
	if !esc.interrupt || esc.forceExit {
		t.Fatalf("Esc busy action = %+v, want interrupt without forceExit", esc)
	}
	ctrlC := ed.handleKey(keyEvent{kind: keyCtrlC}, true)
	if !ctrlC.interrupt || !ctrlC.forceExit {
		t.Fatalf("Ctrl+C busy action = %+v, want interrupt with forceExit", ctrlC)
	}
}

func TestTUIBackgroundsRunningBashWithCtrlB(t *testing.T) {
	h := newTUIHarness(t)
	dir := h.app.config.Cwd
	marker := filepath.Join(dir, "tui-bg.marker")
	command := "printf 'tui-start\\n'; printf 'tui-start\\n' >> " + marker + "; sleep 1.0; printf 'tui-done\\n'; printf 'tui-done\\n' >> " + marker
	args, _ := json.Marshal(map[string]any{
		"command":     command,
		"description": "TUI background command",
	})

	h.typeText("start a slow command\r")
	first := h.nextCall()
	first.message = map[string]any{
		"role":    "assistant",
		"content": nil,
		"tool_calls": []map[string]any{{
			"id":   "call_bg_1",
			"type": "function",
			"function": map[string]any{
				"name":      "Bash",
				"arguments": string(args),
			},
		}},
	}
	close(first.gate)
	waitContains(t, h.buf, "Working")
	// Claude Code-style contextual hint appears directly under the running
	// command while Ctrl+B can actually detach it.
	waitContains(t, h.buf, "Ctrl+B to run in background")
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if data, err := os.ReadFile(marker); err == nil && strings.Contains(string(data), "tui-start") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if data, _ := os.ReadFile(marker); !strings.Contains(string(data), "tui-start") {
		t.Fatalf("Bash command did not start before Ctrl+B; output:\n%s", h.buf.String())
	}

	// Press Ctrl+B (retry briefly until the Bash tool has armed its signal).
	bgDeadline := time.Now().Add(3 * time.Second)
	for {
		h.press(keyCtrlB)
		if strings.Contains(h.buf.String(), "Backgrounding current command") {
			break
		}
		if time.Now().After(bgDeadline) {
			t.Fatalf("Ctrl+B did not background the running command; output:\n%s", h.buf.String())
		}
		time.Sleep(25 * time.Millisecond)
	}

	second := h.nextCall()
	if !strings.Contains(second.body, "Command running in background") && !strings.Contains(second.body, "Task ID:") {
		t.Fatalf("second model request missing background tool result: %s", second.body)
	}
	second.reply = "BG_DISPATCHED"
	close(second.gate)
	waitContains(t, h.buf, "BG_DISPATCHED")

	// The detached command keeps running and completes in the background.
	taskDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(taskDeadline) {
		if data, err := os.ReadFile(marker); err == nil && strings.Contains(string(data), "tui-done") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if data, _ := os.ReadFile(marker); !strings.Contains(string(data), "tui-done") {
		t.Fatalf("detached command did not finish; output:\n%s", h.buf.String())
	}
	waitContains(t, h.buf, "background task-")
	h.finishWithExit(t)
}

func TestJobsCommandListsOutputsAndKillsBackgroundTasks(t *testing.T) {
	t.Setenv("PWNTERM_HOME", t.TempDir())
	manager := tasks.NewManager(types.NewAppStateStore())
	app := &App{taskManager: manager}

	if out := app.jobsCommand(nil); !strings.Contains(out, "No background tasks") {
		t.Fatalf("/jobs empty = %q", out)
	}

	// A short completed task.
	task, err := manager.SpawnLocalShell(context.Background(), "printf done", t.TempDir(), "jobs output test", true)
	if err != nil {
		t.Fatalf("SpawnLocalShell: %v", err)
	}
	if err := manager.StartShellExecution(context.Background(), task.ID, func(ctx context.Context, _ *tasks.LocalShellTaskState) (*int, error) {
		code := 0
		return &code, nil
	}); err != nil {
		t.Fatalf("StartShellExecution: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cur := manager.PeekTask(task.ID); cur != nil && types.IsTerminalTaskStatus(types.TaskStatus(cur.GetBase().Status)) {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	// Write a log entry so /jobs output can render it.
	logPath := tasks.GetTaskOutputPath(task.ID)
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		t.Fatalf("create task log dir: %v", err)
	}
	if err := os.WriteFile(logPath, []byte("jobs-output-line\n"), 0o600); err != nil {
		t.Fatalf("write task log: %v", err)
	}
	out := app.jobsCommand([]string{"output", task.ID})
	for _, want := range []string{task.ID, "completed", "jobs-output-line"} {
		if !strings.Contains(out, want) {
			t.Fatalf("/jobs output missing %q:\n%s", want, out)
		}
	}
	list := app.jobsCommand([]string{"list"})
	if !strings.Contains(list, task.ID) || !strings.Contains(list, "jobs output test") {
		t.Fatalf("/jobs list = %q", list)
	}

	// A long-running task that /jobs kill terminates.
	running, err := manager.SpawnLocalShell(context.Background(), "sleep 30", t.TempDir(), "kill me", true)
	if err != nil {
		t.Fatalf("SpawnLocalShell(running): %v", err)
	}
	if err := manager.StartShellExecution(context.Background(), running.ID, func(ctx context.Context, _ *tasks.LocalShellTaskState) (*int, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}); err != nil {
		t.Fatalf("StartShellExecution(running): %v", err)
	}
	waitForCondition(t, 3*time.Second, "running task visible", func() bool {
		cur := manager.PeekTask(running.ID)
		return cur != nil && cur.GetBase().Status == types.TaskStatusRunning
	})
	if label := app.backgroundTasksLabel(); !strings.Contains(label, "⚙ 1 bg") || !strings.Contains(label, "/jobs") {
		t.Fatalf("backgroundTasksLabel = %q", label)
	}
	if status := app.backgroundTasksStatusLine(); !strings.Contains(status, "◎ 1 background task still running") || !strings.Contains(status, "/jobs") {
		t.Fatalf("backgroundTasksStatusLine = %q", status)
	}
	killOut := app.jobsCommand([]string{"kill", running.ID})
	if !strings.Contains(killOut, "killed") {
		t.Fatalf("/jobs kill = %q", killOut)
	}
	waitForCondition(t, 3*time.Second, "killed task terminal", func() bool {
		cur := manager.PeekTask(running.ID)
		return cur != nil && types.IsTerminalTaskStatus(types.TaskStatus(cur.GetBase().Status))
	})
	if out := app.jobsCommand([]string{"kill", running.ID}); !strings.Contains(out, "already") {
		t.Fatalf("/jobs kill terminal = %q", out)
	}
	if out := app.jobsCommand([]string{"bogus"}); !strings.Contains(out, "usage:") {
		t.Fatalf("/jobs invalid = %q", out)
	}
}

func waitForCondition(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}
