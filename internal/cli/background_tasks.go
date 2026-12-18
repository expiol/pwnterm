package cli

import (
	"fmt"
	"sort"
	"strings"

	"github.com/expiol/pwnterm/internal/tasks"
	"github.com/expiol/pwnterm/internal/types"
)

// CanBackground reports whether the active foreground run (Bash or Agent) can
// currently be moved to the background with Ctrl+B.
func (a *App) CanBackground() bool {
	return a != nil && a.queryEngine != nil && a.queryEngine.CanBackground()
}

// backgroundTasksLabel returns a compact footer indicator when background
// tasks are still running; empty when none are active.
func (a *App) backgroundTasksLabel() string {
	if a == nil || a.taskManager == nil {
		return ""
	}
	running := 0
	for _, task := range a.taskManager.GetAllTasks() {
		if task == nil {
			continue
		}
		if !types.IsTerminalTaskStatus(types.TaskStatus(task.GetBase().Status)) {
			running++
		}
	}
	if running == 0 {
		return ""
	}
	return fmt.Sprintf("⚙ %d bg · /jobs", running)
}

// backgroundTasksStatusLine returns a persistent idle status cue above the
// composer while background work is still running (Grok-style "still running"
// line). Empty when idle with no background work.
func (a *App) backgroundTasksStatusLine() string {
	if a == nil || a.taskManager == nil {
		return ""
	}
	running := 0
	for _, task := range a.taskManager.GetAllTasks() {
		if task == nil {
			continue
		}
		if !types.IsTerminalTaskStatus(types.TaskStatus(task.GetBase().Status)) {
			running++
		}
	}
	if running == 0 {
		return ""
	}
	label := "background tasks"
	if running == 1 {
		label = "background task"
	}
	return fmt.Sprintf("◎ %d %s still running · /jobs", running, label)
}

// jobsCommand implements /jobs (alias /bg) for listing, inspecting and killing
// background Bash commands and agents. /tasks remains the engagement-task
// command, so background jobs use their own namespace.
func (a *App) jobsCommand(args []string) string {
	if a.taskManager == nil {
		return "background task manager unavailable"
	}
	// Opportunistic retention cleanup whenever the operator inspects jobs.
	a.taskManager.Cleanup(tasks.DefaultTaskRetention)
	if len(args) == 0 || args[0] == "list" || args[0] == "ls" {
		return a.jobsList("")
	}
	sub := strings.ToLower(args[0])
	switch sub {
	case "output", "show", "log", "get":
		if len(args) < 2 {
			return "usage: /jobs output <task-id>"
		}
		id := strings.TrimSpace(args[1])
		task := a.taskManager.PeekTask(id)
		if task == nil {
			return fmt.Sprintf("background task %s not found", id)
		}
		return a.jobsOutput(task)
	case "kill", "stop":
		if len(args) < 2 {
			return "usage: /jobs kill <task-id>"
		}
		id := strings.TrimSpace(args[1])
		task := a.taskManager.PeekTask(id)
		if task == nil {
			return fmt.Sprintf("background task %s not found", id)
		}
		base := task.GetBase()
		if types.IsTerminalTaskStatus(types.TaskStatus(base.Status)) {
			return fmt.Sprintf("task %s is already %s", id, base.Status)
		}
		if err := a.taskManager.KillTask(id); err != nil {
			return fmt.Sprintf("failed to kill task %s: %v", id, err)
		}
		return fmt.Sprintf("killed background task %s — process group terminated · /jobs output %s", id, id)
	case "all":
		return a.jobsList("")
	default:
		// Treat an unknown single argument that looks like a task ID as output.
		if strings.HasPrefix(args[0], "task-") {
			task := a.taskManager.PeekTask(args[0])
			if task != nil {
				return a.jobsOutput(task)
			}
		}
		return "usage: /jobs [list] | /jobs output <task-id> | /jobs kill <task-id>"
	}
}

func (a *App) jobsList(statusFilter string) string {
	all := a.taskManager.GetAllTasks()
	list := make([]types.TaskState, 0, len(all))
	for _, task := range all {
		if task == nil {
			continue
		}
		status := string(task.GetBase().Status)
		if statusFilter != "" && !strings.EqualFold(status, statusFilter) {
			continue
		}
		list = append(list, task)
	}
	sort.SliceStable(list, func(i, j int) bool {
		return list[i].GetBase().StartTime.Before(list[j].GetBase().StartTime)
	})
	if len(list) == 0 {
		return "No background tasks. Start one with Bash run_in_background, or press Ctrl+B while a command runs."
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Background tasks (%d):\n", len(list))
	for _, task := range list {
		base := task.GetBase()
		typeName := strings.TrimPrefix(string(base.Type), "local_")
		exit := ""
		if shellTask, ok := task.(*tasks.LocalShellTaskState); ok && shellTask.ExitCode != nil {
			exit = fmt.Sprintf(" exit=%d", *shellTask.ExitCode)
		}
		desc := strings.TrimSpace(base.Description)
		if desc == "" {
			desc = "(no description)"
		}
		fmt.Fprintf(&b, "%-28s %-6s %-9s%s  %s\n", base.ID, typeName, base.Status, exit, desc)
	}
	b.WriteString("Inspect: /jobs output <id> · Stop: /jobs kill <id>")
	return b.String()
}

func (a *App) jobsOutput(task types.TaskState) string {
	base := task.GetBase()
	output, truncated, err := tasks.ReadTaskOutputBounded(base.ID, 64*1024)
	output = strings.TrimRight(output, "\n")
	var b strings.Builder
	status := string(base.Status)
	switch task := task.(type) {
	case *tasks.LocalShellTaskState:
		fmt.Fprintf(&b, "task %s · shell · %s", base.ID, status)
		if task.ExitCode != nil {
			fmt.Fprintf(&b, " · exit=%d", *task.ExitCode)
		}
		if strings.TrimSpace(task.Error) != "" {
			fmt.Fprintf(&b, " · error=%s", strings.TrimSpace(task.Error))
		}
	case *tasks.LocalAgentTaskState:
		fmt.Fprintf(&b, "task %s · agent · %s", base.ID, status)
		if strings.TrimSpace(task.Error) != "" {
			fmt.Fprintf(&b, " · error=%s", strings.TrimSpace(task.Error))
		}
	default:
		fmt.Fprintf(&b, "task %s · %s · %s", base.ID, base.Type, status)
	}
	if desc := strings.TrimSpace(base.Description); desc != "" {
		fmt.Fprintf(&b, "\ndesc: %s", desc)
	}
	fmt.Fprintf(&b, "\nlog: %s", tasks.GetTaskOutputPath(base.ID))
	if err != nil {
		fmt.Fprintf(&b, "\n(output log unavailable: %v)", err)
	} else if strings.TrimSpace(output) == "" {
		if types.IsTerminalTaskStatus(types.TaskStatus(status)) {
			b.WriteString("\n(no output)")
		} else {
			b.WriteString("\n(no output yet)")
		}
	} else {
		b.WriteString("\n--- output ---\n")
		b.WriteString(output)
		if truncated {
			b.WriteString("\n… output truncated; open the log file for the complete output")
		}
	}
	return b.String()
}
