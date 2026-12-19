package plugin

import (
	"context"
	"os"
	"strings"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/storage"
)

// PlaybookSkillsForTaskRef resolves task-scoped plugin playbooks for an explicit
// task reference using the process workspace (PWNTERM_HOME): it opens the
// platform DB, loads the task and applies the same four-layer gate
// (installed → enabled → task.AllowedPlugins + plugin allowedTasks → verified
// package) as Store.PlaybookSkillsForTask.
//
// It exists for CONTEXT-SCOPED tool calls (Agent runs/subagents and scheduler
// workers carry tools.ProxyRunScope.TaskID) so a run for task B never lists or
// loads task A's playbooks just because task A is the interactive App's active
// task. When no workspace DB / task exists it returns (nil, nil) so callers fail
// closed (no plugin playbooks) rather than falling back to another task.
func PlaybookSkillsForTaskRef(taskRef string) ([]PlaybookSkill, error) {
	taskRef = strings.TrimSpace(taskRef)
	if taskRef == "" {
		return nil, nil
	}
	layout := storage.Current()
	if strings.TrimSpace(layout.PlatformFile) == "" {
		return nil, nil
	}
	if _, err := os.Stat(layout.PlatformFile); err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	ps, err := platform.Open(layout.PlatformFile)
	if err != nil {
		return nil, err
	}
	defer func() { _ = ps.Close() }()
	task, err := ps.GetTask(context.Background(), taskRef)
	if err != nil {
		return nil, err
	}
	store := NewStore(layout.Home)
	return store.PlaybookSkillsForTask(task)
}
