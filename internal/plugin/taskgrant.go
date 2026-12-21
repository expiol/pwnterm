package plugin

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/expiol/pwnterm/internal/platform"
)

// LookupTaskForPluginGrant resolves an operator-supplied task reference
// (canonical task id or PWN-N issue key) to a task. It is the pre-mutation
// validation used by `plugin use`, `plugin add`, `plugin setup`, `plugin inspect`,
// `plugin doctor` and the /plugin slash commands so a typo in --task never
// installs/enables/grants anything.
func LookupTaskForPluginGrant(ctx context.Context, ps *platform.Store, ref string) (platform.Task, error) {
	ref = strings.TrimSpace(ref)
	if ps == nil {
		return platform.Task{}, fmt.Errorf("task %q cannot be checked: no workspace database (create one with `pwnterm task create --goal ...`)", ref)
	}
	if ref == "" {
		return platform.Task{}, fmt.Errorf("task reference is empty")
	}
	task, err := ps.GetTask(ctx, ref)
	if err != nil {
		return platform.Task{}, fmt.Errorf("task %q not found: %w — create one with `pwnterm task create --goal ...` or list tasks with `pwnterm task list`", ref, err)
	}
	return task, nil
}

// TaskGrant is the operator-owned plugin authorization state for one task.
type TaskGrant struct {
	TaskID         string   `json:"taskId"`
	IssueKey       string   `json:"issueKey,omitempty"`
	TaskName       string   `json:"taskName,omitempty"`
	AllowedPlugins []string `json:"allowedPlugins,omitempty"`
	// PluginAllowedTasks lists plugins whose ACTIVE plugin-side allowedTasks
	// restriction covers this task (informational; the restriction itself is
	// managed only by SetAllowedTasks/ClearAllowedTasks, i.e. `plugin task
	// restrict`).
	PluginAllowedTasks []string `json:"pluginAllowedTasks,omitempty"`
}

// GrantPluginForTask is the operator grant used by `pwnterm plugin task allow`
// and `/plugin task allow`. It ONLY adds the plugin id to the task's
// tasks.allowed_plugins_json allowlist.
//
// It deliberately does NOT modify the plugin-side lockfile allowedTasks
// restriction: `plugin task allow|deny` manage the task side only, and
// `plugin task restrict` is the single owner of lock.AllowedTasks. This fixes
// two bugs in the original implementation:
//   - granting a plugin to one task used to silently narrow an existing
//     task-authorized plugin to that task (adding task X to allowedTasks);
//   - revoking the last task cleared allowedTasks to [], which the old
//     "empty = unrestricted" rule inverted into allowing every task.
//
// There is no model-reachable path to this function: configure_engagement's
// allowed_plugins requires live interactive confirmation and only updates the
// task side; the model cannot grant itself plugins.
func GrantPluginForTask(ctx context.Context, ps *platform.Store, s *Store, pluginID, taskRef string) (TaskGrant, error) {
	if ps == nil || s == nil {
		return TaskGrant{}, fmt.Errorf("platform store and plugin store are required")
	}
	id := NormalizePluginID(pluginID)
	if _, err := s.Get(id); err != nil {
		return TaskGrant{}, err
	}
	task, err := ps.GetTask(ctx, taskRef)
	if err != nil {
		return TaskGrant{}, fmt.Errorf("load task %s: %w", taskRef, err)
	}
	nextPlugins := NormalizeIDList(append(append([]string(nil), task.AllowedPlugins...), id))
	updatedTask, err := ps.UpdateTask(ctx, task.ID, platform.UpdateTaskInput{AllowedPlugins: &nextPlugins})
	if err != nil {
		return TaskGrant{}, fmt.Errorf("update task allowed plugins: %w", err)
	}
	grant := buildTaskGrant(updatedTask)
	grant.PluginAllowedTasks = restrictedPluginsCoveringTask(updatedTask, s)
	return grant, nil
}

// RevokePluginForTask removes the plugin from the task's allowedPlugins only.
// It never touches the plugin-side lockfile allowedTasks restriction, so
// revoking one task's grant cannot silently invert an operator restriction or
// affect other tasks' grants.
func RevokePluginForTask(ctx context.Context, ps *platform.Store, s *Store, pluginID, taskRef string) (TaskGrant, error) {
	if ps == nil || s == nil {
		return TaskGrant{}, fmt.Errorf("platform store and plugin store are required")
	}
	id := NormalizePluginID(pluginID)
	if _, err := s.Get(id); err != nil {
		return TaskGrant{}, err
	}
	task, err := ps.GetTask(ctx, taskRef)
	if err != nil {
		return TaskGrant{}, fmt.Errorf("load task %s: %w", taskRef, err)
	}
	prevPlugins := append([]string(nil), task.AllowedPlugins...)
	nextPlugins := make([]string, 0, len(prevPlugins))
	for _, raw := range prevPlugins {
		if strings.EqualFold(strings.TrimSpace(raw), id) {
			continue
		}
		nextPlugins = append(nextPlugins, raw)
	}
	nextPlugins = NormalizeIDList(nextPlugins)
	updatedTask, err := ps.UpdateTask(ctx, task.ID, platform.UpdateTaskInput{AllowedPlugins: &nextPlugins})
	if err != nil {
		return TaskGrant{}, fmt.Errorf("update task allowed plugins: %w", err)
	}
	grant := buildTaskGrant(updatedTask)
	grant.PluginAllowedTasks = restrictedPluginsCoveringTask(updatedTask, s)
	return grant, nil
}

// ListPluginTaskGrants returns tasks that either list plugins or are covered by
// an active plugin-side lockfile allowedTasks restriction.
func ListPluginTaskGrants(ctx context.Context, ps *platform.Store, s *Store) ([]TaskGrant, error) {
	if ps == nil || s == nil {
		return nil, fmt.Errorf("platform store and plugin store are required")
	}
	tasks, err := ps.ListTasks(ctx, platform.TaskFilter{Limit: 500})
	if err != nil {
		return nil, err
	}
	lock, err := s.LoadLock()
	if err != nil {
		return nil, err
	}
	out := make([]TaskGrant, 0, len(tasks))
	for _, task := range tasks {
		grant := buildTaskGrant(task)
		for _, entry := range lock.Plugins {
			if entry.TaskRestricted && taskRefAllowed(entry.AllowedTasks, task.ID, task.IssueKey) {
				grant.PluginAllowedTasks = append(grant.PluginAllowedTasks, entry.ID)
			}
		}
		sort.Strings(grant.PluginAllowedTasks)
		if len(grant.AllowedPlugins) > 0 || len(grant.PluginAllowedTasks) > 0 {
			out = append(out, grant)
		}
	}
	return out, nil
}

// restrictedPluginsCoveringTask lists plugins whose active plugin-side
// allowedTasks restriction covers task.
func restrictedPluginsCoveringTask(task platform.Task, s *Store) []string {
	lock, err := s.LoadLock()
	if err != nil {
		return nil
	}
	var out []string
	for _, entry := range lock.Plugins {
		if entry.TaskRestricted && taskRefAllowed(entry.AllowedTasks, task.ID, task.IssueKey) {
			out = append(out, entry.ID)
		}
	}
	sort.Strings(out)
	return out
}

func buildTaskGrant(task platform.Task) TaskGrant {
	return TaskGrant{
		TaskID:         task.ID,
		IssueKey:       task.IssueKey,
		TaskName:       task.Name,
		AllowedPlugins: NormalizeIDList(task.AllowedPlugins),
	}
}
