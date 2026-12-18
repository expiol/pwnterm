package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/tasks"
	"github.com/expiol/pwnterm/internal/types"
)

var taskIDPattern = regexp.MustCompile(`Task ID: (\S+)`)

func backgroundTestEnv(t *testing.T) {
	t.Helper()
	t.Setenv("PWNTERM_HOME", t.TempDir())
}

func extractTaskID(t *testing.T, output string) string {
	t.Helper()
	match := taskIDPattern.FindStringSubmatch(output)
	if len(match) < 2 {
		t.Fatalf("output does not contain a task ID:\n%s", output)
	}
	return strings.TrimSpace(match[1])
}

func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func waitTaskTerminal(t *testing.T, manager *tasks.Manager, taskID string, timeout time.Duration) types.TaskState {
	t.Helper()
	var result types.TaskState
	waitFor(t, timeout, "task "+taskID+" to finish", func() bool {
		task := manager.PeekTask(taskID)
		if task == nil {
			return false
		}
		if !types.IsTerminalTaskStatus(types.TaskStatus(task.GetBase().Status)) {
			return false
		}
		result = task
		return true
	})
	return result
}

func nextTerminalNotification(t *testing.T, manager *tasks.Manager, timeout time.Duration) tasks.TaskNotification {
	t.Helper()
	deadline := time.After(timeout)
	for {
		select {
		case n := <-manager.Notifications():
			if types.IsTerminalTaskStatus(types.TaskStatus(n.Status)) {
				return n
			}
		case <-deadline:
			t.Fatalf("timed out waiting for a terminal task notification")
		}
	}
}

func processAlive(pid int) bool {
	if runtime.GOOS == "windows" {
		return false
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return proc.Signal(syscall.Signal(0)) == nil
}

func testChildGone(t *testing.T, dir string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("process-group assertions are Unix-only")
	}
	pidPath := filepath.Join(dir, "child.pid")
	var pid int
	waitFor(t, 3*time.Second, "child pid file", func() bool {
		data, err := os.ReadFile(pidPath)
		if err != nil {
			return false
		}
		parsed, err := strconv.Atoi(strings.TrimSpace(string(data)))
		if err != nil {
			return false
		}
		pid = parsed
		return true
	})
	waitFor(t, 3*time.Second, "child process to exit", func() bool {
		return !processAlive(pid)
	})
}

func TestBashRunInBackgroundRegistersTaskAndSupportsTaskTools(t *testing.T) {
	backgroundTestEnv(t)
	manager := tasks.NewManager(types.NewAppStateStore())
	tool := NewBashToolWithManager(manager)

	args, _ := json.Marshal(map[string]any{
		"command":           "printf 'bg-start\\n'; sleep 0.15; printf 'bg-done\\n'",
		"run_in_background": true,
		"description":       "background echo test",
	})
	result, err := tool.Call(context.Background(), args, &types.ToolContext{ToolUseId: "tu-bg"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("Call() error = %v", err)
	}
	if result == nil || result.Error != nil {
		t.Fatalf("Call() result = %#v, want background start", result)
	}
	output, _ := result.Output.(string)
	if !strings.Contains(output, "Command running in background") {
		t.Fatalf("background output = %q", output)
	}
	taskID := extractTaskID(t, output)

	notification := nextTerminalNotification(t, manager, 5*time.Second)
	if notification.TaskID != taskID {
		t.Fatalf("notification task = %q, want %q", notification.TaskID, taskID)
	}
	if notification.ToolUseID != "tu-bg" {
		t.Fatalf("notification ToolUseID = %q, want tu-bg", notification.ToolUseID)
	}
	if notification.ExitCode == nil || *notification.ExitCode != 0 {
		t.Fatalf("notification exit code = %v, want 0", notification.ExitCode)
	}

	final := waitTaskTerminal(t, manager, taskID, 5*time.Second)
	if final.GetBase().Status != tasks.TaskStatusCompleted {
		t.Fatalf("task status = %s, want completed", final.GetBase().Status)
	}
	if shell, ok := final.(*tasks.LocalShellTaskState); !ok || shell.ExitCode == nil || *shell.ExitCode != 0 {
		t.Fatalf("shell task state = %#v, want exit code 0", final)
	}
	logData, err := os.ReadFile(tasks.GetTaskOutputPath(taskID))
	if err != nil {
		t.Fatalf("read task log: %v", err)
	}
	if !strings.Contains(string(logData), "bg-start") || !strings.Contains(string(logData), "bg-done") {
		t.Fatalf("task log missing command output: %q", string(logData))
	}
	if info, err := os.Stat(tasks.GetTaskOutputPath(taskID)); err == nil {
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Fatalf("task log permissions = %o, want 600", info.Mode().Perm())
		}
	}

	getTool := NewTaskGetTool(manager)
	getResult, err := getTool.Call(context.Background(), json.RawMessage(`{"task_id":"`+taskID+`"}`), &types.ToolContext{ToolUseId: "tu-get"}, nil, nil, nil)
	if err != nil || getResult.Error != nil {
		t.Fatalf("TaskGet error = %v / %v", err, getResult.Error)
	}
	getOut, _ := getResult.Output.(string)
	for _, want := range []string{"completed", "exit code 0", "bg-start", "bg-done"} {
		if !strings.Contains(getOut, want) {
			t.Fatalf("TaskGet output missing %q:\n%s", want, getOut)
		}
	}

	listTool := NewTaskListTool(manager)
	listResult, err := listTool.Call(context.Background(), json.RawMessage(`{}`), &types.ToolContext{ToolUseId: "tu-list"}, nil, nil, nil)
	if err != nil || listResult.Error != nil {
		t.Fatalf("TaskList error = %v / %v", err, listResult.Error)
	}
	listOut, _ := listResult.Output.(string)
	for _, want := range []string{taskID, "bash", "completed", "background echo test"} {
		if !strings.Contains(listOut, want) {
			t.Fatalf("TaskList output missing %q:\n%s", want, listOut)
		}
	}
}

func TestBashCtrlBDetachesRunningCommandWithoutCancelling(t *testing.T) {
	backgroundTestEnv(t)
	dir := t.TempDir()
	manager := tasks.NewManager(types.NewAppStateStore())
	control := types.NewBackgroundControl()
	if control.RequestBackground() {
		t.Fatal("RequestBackground() before arming = true, want false")
	}
	tool := NewBashToolWithManager(manager)
	args, _ := json.Marshal(map[string]any{
		"command": "printf 'start\\n'; printf 'start\\n' >> marker; sleep 0.7; printf 'done\\n'; printf 'done\\n' >> marker",
	})
	type callResult struct {
		result *types.ToolResult
		err    error
	}
	done := make(chan callResult, 1)
	start := time.Now()
	go func() {
		res, err := tool.Call(context.Background(), args, &types.ToolContext{
			ToolUseId:  "tu-detach",
			Options:    types.ToolOptions{Cwd: dir},
			Background: control,
		}, nil, nil, nil)
		done <- callResult{res, err}
	}()
	marker := filepath.Join(dir, "marker")
	waitFor(t, 3*time.Second, "command start marker", func() bool {
		data, _ := os.ReadFile(marker)
		return strings.Contains(string(data), "start")
	})
	// Give the tool a moment to arm its background channel.
	waitFor(t, 2*time.Second, "background control armed", func() bool {
		return control.RequestBackground()
	})
	select {
	case got := <-done:
		if got.err != nil {
			t.Fatalf("detached Call() error = %v", got.err)
		}
		if got.result == nil || got.result.Error != nil {
			t.Fatalf("detached Call() result = %#v", got.result)
		}
		output, _ := got.result.Output.(string)
		if !strings.Contains(output, "moved this running command to the background with Ctrl+B") {
			t.Fatalf("detach output = %q", output)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("backgrounding took %v, want prompt return before command completion", elapsed)
		}
		taskID := extractTaskID(t, output)
		waitFor(t, 3*time.Second, "detached command completion", func() bool {
			data, _ := os.ReadFile(marker)
			return strings.Contains(string(data), "done")
		})
		final := waitTaskTerminal(t, manager, taskID, 5*time.Second)
		if final.GetBase().Status != tasks.TaskStatusCompleted {
			t.Fatalf("detached task status = %s, want completed", final.GetBase().Status)
		}
		logData, _ := os.ReadFile(tasks.GetTaskOutputPath(taskID))
		if !strings.Contains(string(logData), "start") || !strings.Contains(string(logData), "done") {
			t.Fatalf("detached log missing output: %q", string(logData))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Ctrl+B background request did not return the tool call promptly")
	}
}

func TestBashInterruptCancelsProcessTree(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("process-group assertions are Unix-only")
	}
	backgroundTestEnv(t)
	dir := t.TempDir()
	manager := tasks.NewManager(types.NewAppStateStore())
	tool := NewBashToolWithManager(manager)
	ctx, cancel := context.WithCancel(context.Background())
	args, _ := json.Marshal(map[string]any{
		"command": "sleep 30 & echo $! > child.pid; wait",
	})
	done := make(chan *types.ToolResult, 1)
	go func() {
		res, _ := tool.Call(ctx, args, &types.ToolContext{ToolUseId: "tu-esc", Options: types.ToolOptions{Cwd: dir}}, nil, nil, nil)
		done <- res
	}()
	// Wait until the child pid has been recorded.
	waitFor(t, 3*time.Second, "child pid file", func() bool {
		_, err := os.Stat(filepath.Join(dir, "child.pid"))
		return err == nil
	})
	start := time.Now()
	cancel()
	select {
	case res := <-done:
		if res == nil || res.Error == nil || !strings.Contains(res.Error.Error(), "command interrupted") {
			t.Fatalf("result = %#v, want interrupted error", res)
		}
		if elapsed := time.Since(start); elapsed > 3*time.Second {
			t.Fatalf("interrupt took %v, want prompt process-tree termination", elapsed)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("Esc cancellation did not interrupt the running command")
	}
	testChildGone(t, dir)
}

func TestBashTimeoutKillsProcessTree(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("process-group assertions are Unix-only")
	}
	backgroundTestEnv(t)
	dir := t.TempDir()
	tool := NewBashToolWithManager(tasks.NewManager(types.NewAppStateStore()))
	args, _ := json.Marshal(map[string]any{
		"command": "sleep 30 & echo $! > child.pid; wait",
		"timeout": 150,
	})
	start := time.Now()
	res, err := tool.Call(context.Background(), args, &types.ToolContext{ToolUseId: "tu-timeout", Options: types.ToolOptions{Cwd: dir}}, nil, nil, nil)
	if err != nil {
		t.Fatalf("Call() error = %v", err)
	}
	if res == nil || res.Error == nil || !strings.Contains(res.Error.Error(), "timed out after 150ms") {
		t.Fatalf("result = %#v, want timeout error", res)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("timeout took %v, want bounded cancellation", elapsed)
	}
	testChildGone(t, dir)
}

func TestBashBackgroundTimeoutAndTaskKill(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("process-group assertions are Unix-only")
	}
	backgroundTestEnv(t)
	dir := t.TempDir()
	manager := tasks.NewManager(types.NewAppStateStore())
	tool := NewBashToolWithManager(manager)
	getTool := NewTaskGetTool(manager)
	killTool := NewTaskKillTool(manager)

	// 1. Background time limit fails the task with a clear error.
	args, _ := json.Marshal(map[string]any{
		"command":           "sleep 30",
		"run_in_background": true,
		"timeout":           200,
		"description":       "background timeout",
	})
	res, err := tool.Call(context.Background(), args, &types.ToolContext{ToolUseId: "tu-bg-timeout"}, nil, nil, nil)
	if err != nil || res == nil || res.Error != nil {
		t.Fatalf("background timeout Call() = %#v, err=%v", res, err)
	}
	timeoutID := extractTaskID(t, res.Output.(string))
	final := waitTaskTerminal(t, manager, timeoutID, 5*time.Second)
	if final.GetBase().Status != tasks.TaskStatusFailed {
		t.Fatalf("timed-out background status = %s, want failed", final.GetBase().Status)
	}
	getRes, _ := getTool.Call(context.Background(), json.RawMessage(`{"task_id":"`+timeoutID+`"}`), &types.ToolContext{ToolUseId: "tu-get-timeout"}, nil, nil, nil)
	if out, _ := getRes.Output.(string); !strings.Contains(out, "failed") || !strings.Contains(out, "time limit") {
		t.Fatalf("TaskGet timeout output = %q, want failure + time limit", out)
	}

	// 2. TaskKill terminates a running background command and its child tree.
	args, _ = json.Marshal(map[string]any{
		"command":           "sleep 30 & echo $! > child.pid; wait",
		"run_in_background": true,
		"description":       "background kill",
	})
	res, err = tool.Call(context.Background(), args, &types.ToolContext{ToolUseId: "tu-bg-kill", Options: types.ToolOptions{Cwd: dir}}, nil, nil, nil)
	if err != nil || res == nil || res.Error != nil {
		t.Fatalf("background kill Call() = %#v, err=%v", res, err)
	}
	killID := extractTaskID(t, res.Output.(string))
	waitFor(t, 3*time.Second, "child pid for kill test", func() bool {
		_, err := os.Stat(filepath.Join(dir, "child.pid"))
		return err == nil
	})
	killRes, err := killTool.Call(context.Background(), json.RawMessage(`{"task_id":"`+killID+`"}`), &types.ToolContext{ToolUseId: "tu-kill"}, nil, nil, nil)
	if err != nil || killRes.Error != nil {
		t.Fatalf("TaskKill error = %v / %v", err, killRes.Error)
	}
	if out, _ := killRes.Output.(string); !strings.Contains(out, "killed") {
		t.Fatalf("TaskKill output = %q", out)
	}
	final = waitTaskTerminal(t, manager, killID, 5*time.Second)
	if final.GetBase().Status != tasks.TaskStatusKilled {
		t.Fatalf("killed background status = %s, want killed", final.GetBase().Status)
	}
	testChildGone(t, dir)

	// 3. Kill on a terminal task is idempotent and reports the existing state.
	again, err := killTool.Call(context.Background(), json.RawMessage(`{"task_id":"`+killID+`"}`), &types.ToolContext{ToolUseId: "tu-kill-again"}, nil, nil, nil)
	if err != nil || again.Error != nil {
		t.Fatalf("second TaskKill error = %v / %v", err, again.Error)
	}
	if out, _ := again.Output.(string); !strings.Contains(out, "already killed") {
		t.Fatalf("second TaskKill output = %q", out)
	}
}

func TestBashBackgroundTimeoutZeroMeansNoTaskLimit(t *testing.T) {
	backgroundTestEnv(t)
	manager := tasks.NewManager(types.NewAppStateStore())
	tool := NewBashToolWithManager(manager)
	args, _ := json.Marshal(map[string]any{
		"command":           "printf 'no-limit-ok\n'",
		"run_in_background": true,
		"timeout":           0,
		"description":       "server mode no timeout",
	})
	res, err := tool.Call(context.Background(), args, &types.ToolContext{ToolUseId: "tu-bg-zero"}, nil, nil, nil)
	if err != nil || res == nil || res.Error != nil {
		t.Fatalf("background timeout=0 Call = %#v, err=%v", res, err)
	}
	if out, _ := res.Output.(string); !strings.Contains(out, "no task time limit") {
		t.Fatalf("timeout=0 output = %q, want no-task-time-limit note", out)
	}
	taskID := extractTaskID(t, res.Output.(string))
	final := waitTaskTerminal(t, manager, taskID, 5*time.Second)
	if final.GetBase().Status != tasks.TaskStatusCompleted {
		t.Fatalf("timeout=0 task status = %s, want completed", final.GetBase().Status)
	}
	// Foreground timeout=0 remains invalid (only background may disable the limit).
	bad, _ := tool.Call(context.Background(), json.RawMessage(`{"command":"printf nope","timeout":0}`), &types.ToolContext{ToolUseId: "tu-fg-zero"}, nil, nil, nil)
	if bad == nil || bad.Error == nil || !strings.Contains(bad.Error.Error(), "timeout must be between 1 and") {
		t.Fatalf("foreground timeout=0 result = %#v, want validation error", bad)
	}
}

func TestTaskListFiltersAndUnknownStatus(t *testing.T) {
	backgroundTestEnv(t)
	manager := tasks.NewManager(types.NewAppStateStore())
	tool := NewBashToolWithManager(manager)
	args, _ := json.Marshal(map[string]any{
		"command":           "printf done",
		"run_in_background": true,
	})
	res, err := tool.Call(context.Background(), args, &types.ToolContext{ToolUseId: "tu-list-filter"}, nil, nil, nil)
	if err != nil || res == nil || res.Error != nil {
		t.Fatalf("background Call() = %#v, err=%v", res, err)
	}
	taskID := extractTaskID(t, res.Output.(string))
	waitTaskTerminal(t, manager, taskID, 5*time.Second)

	listTool := NewTaskListTool(manager)
	completed, _ := listTool.Call(context.Background(), json.RawMessage(`{"status":"completed"}`), &types.ToolContext{ToolUseId: "tu-list-completed"}, nil, nil, nil)
	if out, _ := completed.Output.(string); !strings.Contains(out, taskID) {
		t.Fatalf("completed filter missing task: %q", out)
	}
	running, _ := listTool.Call(context.Background(), json.RawMessage(`{"status":"running"}`), &types.ToolContext{ToolUseId: "tu-list-running"}, nil, nil, nil)
	if out, _ := running.Output.(string); !strings.Contains(out, "No background tasks with status") {
		t.Fatalf("running filter should be empty: %q", out)
	}
	bad, _ := listTool.Call(context.Background(), json.RawMessage(`{"status":"bogus"}`), &types.ToolContext{ToolUseId: "tu-list-bad"}, nil, nil, nil)
	if bad == nil || bad.Error == nil {
		t.Fatalf("invalid status should return an error, got %#v", bad)
	}
}

func TestTaskGetWaitMSWaitsForCompletionAndHonorsTimeout(t *testing.T) {
	backgroundTestEnv(t)
	manager := tasks.NewManager(types.NewAppStateStore())
	tool := NewBashToolWithManager(manager)
	getTool := NewTaskGetTool(manager)
	args, _ := json.Marshal(map[string]any{
		"command":           "sleep 0.25; printf 'waited-output\\n'",
		"run_in_background": true,
		"description":       "wait test",
	})
	res, err := tool.Call(context.Background(), args, &types.ToolContext{ToolUseId: "tu-wait"}, nil, nil, nil)
	if err != nil || res == nil || res.Error != nil {
		t.Fatalf("background Call = %#v, err=%v", res, err)
	}
	taskID := extractTaskID(t, res.Output.(string))

	// wait_ms blocks until completion and returns the final output/exit code.
	start := time.Now()
	getRes, err := getTool.Call(context.Background(), json.RawMessage(`{"task_id":"`+taskID+`","wait_ms":3000}`), &types.ToolContext{ToolUseId: "tu-get-wait"}, nil, nil, nil)
	if err != nil || getRes.Error != nil {
		t.Fatalf("TaskGet wait error = %v / %v", err, getRes.Error)
	}
	if elapsed := time.Since(start); elapsed < 200*time.Millisecond {
		t.Fatalf("TaskGet wait returned after %v, want it to wait for the running task", elapsed)
	}
	out, _ := getRes.Output.(string)
	for _, want := range []string{"completed", "exit code 0", "waited-output"} {
		if !strings.Contains(out, want) {
			t.Fatalf("TaskGet wait output missing %q:\n%s", want, out)
		}
	}

	// A short wait returns a running snapshot plus wait note, then the task can
	// still be inspected/stopped normally.
	args, _ = json.Marshal(map[string]any{
		"command":           "sleep 5",
		"run_in_background": true,
		"description":       "wait timeout",
	})
	res, err = tool.Call(context.Background(), args, &types.ToolContext{ToolUseId: "tu-wait-timeout"}, nil, nil, nil)
	if err != nil || res == nil || res.Error != nil {
		t.Fatalf("second background Call = %#v, err=%v", res, err)
	}
	slowID := extractTaskID(t, res.Output.(string))
	start = time.Now()
	short, err := getTool.Call(context.Background(), json.RawMessage(`{"task_id":"`+slowID+`","wait_ms":120}`), &types.ToolContext{ToolUseId: "tu-get-short"}, nil, nil, nil)
	if err != nil || short.Error != nil {
		t.Fatalf("short wait error = %v / %v", err, short.Error)
	}
	if elapsed := time.Since(start); elapsed < 100*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("short wait elapsed = %v, want ~120ms", elapsed)
	}
	if shortOut, _ := short.Output.(string); !strings.Contains(shortOut, "still running") || !strings.Contains(shortOut, "waited 120ms") {
		t.Fatalf("short wait output = %q, want running + waited note", shortOut)
	}
	if err := manager.KillTask(slowID); err != nil {
		t.Fatalf("KillTask: %v", err)
	}
	waitTaskTerminal(t, manager, slowID, 5*time.Second)

	// Out-of-range wait_ms is rejected before waiting.
	bad, err := getTool.Call(context.Background(), json.RawMessage(`{"task_id":"`+slowID+`","wait_ms":600001}`), &types.ToolContext{ToolUseId: "tu-get-bad"}, nil, nil, nil)
	if err != nil || bad.Error == nil || !strings.Contains(bad.Error.Error(), "wait_ms must be between") {
		t.Fatalf("invalid wait_ms result = %#v, err=%v", bad, err)
	}
}
