package plugin

import (
	"context"
	"fmt"
	"strings"

	"github.com/expiol/pwnterm/internal/platform"
)

// TaskGrant is the operator-owned plugin authorization state for one task.
type TaskGrant struct {
	TaskID             string   `json:"taskId"`
	IssueKey           string   `json:"issueKey,omitempty"`
	TaskName           string   `json:"taskName,omitempty"`
	AllowedPlugins     []string `json:"allowedPlugins,omitempty"`
	PluginAllowedTasks []string `json:"pluginAllowedTasks,omitempty"` // lockfile-side plugin restrictions covering this task
}

// GrantPluginForTask is the operator grant used by `pwnterm plugin task allow`
// and `/plugin task allow`. It is additive and two-sided:
//
//   - adds the plugin id to tasks.allowed_plugins_json for taskRef;
//   - adds the task (canonical task id) to the plugin's lockfile allowedTasks.
//
// There is no model-reachable path to this function: configure_engagement's
// allowed_plugins requires live interactive confirmation and only updates the
// task side; the model cannot grant itself plugins.
func GrantPluginForTask(ctx context.Context, ps *platform.Store, s *Store, pluginID, taskRef string) (TaskGrant, error) {
	if ps == nil || s == nil {
		return TaskGrant{}, fmt.Errorf("platform store and plugin store are required")
	}
	id := NormalizePluginID(pluginID)
	entry, err := s.Get(id)
	if err != nil {
		return TaskGrant{}, err
	}
	task, err := ps.GetTask(ctx, taskRef)
	if err != nil {
		return TaskGrant{}, fmt.Errorf("load task %s: %w", taskRef, err)
	}
	prevPlugins := append([]string(nil), task.AllowedPlugins...)
	nextPlugins := NormalizeIDList(append(prevPlugins, id))
	updatedTask, err := ps.UpdateTask(ctx, task.ID, platform.UpdateTaskInput{AllowedPlugins: &nextPlugins})
	if err != nil {
		return TaskGrant{}, fmt.Errorf("update task allowed plugins: %w", err)
	}
	prevTasks := append([]string(nil), entry.AllowedTasks...)
	nextTasks := NormalizeTaskRefList(append(prevTasks, task.ID))
	if _, err := s.SetAllowedTasks(id, nextTasks); err != nil {
		// Roll back the task-side grant so the two sides never drift silently.
		_, _ = ps.UpdateTask(ctx, task.ID, platform.UpdateTaskInput{AllowedPlugins: &prevPlugins})
		return TaskGrant{}, fmt.Errorf("update plugin allowed tasks: %w", err)
	}
	return buildTaskGrant(updatedTask), nil
}

// RevokePluginForTask removes the plugin from both task.AllowedPlugins and the
// plugin-side lockfile allowedTasks for taskRef.
func RevokePluginForTask(ctx context.Context, ps *platform.Store, s *Store, pluginID, taskRef string) (TaskGrant, error) {
	if ps == nil || s == nil {
		return TaskGrant{}, fmt.Errorf("platform store and plugin store are required")
	}
	id := NormalizePluginID(pluginID)
	entry, err := s.Get(id)
	if err != nil {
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
	prevTasks := append([]string(nil), entry.AllowedTasks...)
	nextTasks := make([]string, 0, len(prevTasks))
	for _, ref := range prevTasks {
		if strings.EqualFold(strings.TrimSpace(ref), task.ID) || (task.IssueKey != "" && strings.EqualFold(strings.TrimSpace(ref), task.IssueKey)) {
			continue
		}
		nextTasks = append(nextTasks, ref)
	}
	nextTasks = NormalizeTaskRefList(nextTasks)
	if _, err := s.SetAllowedTasks(id, nextTasks); err != nil {
		_, _ = ps.UpdateTask(ctx, task.ID, platform.UpdateTaskInput{AllowedPlugins: &prevPlugins})
		return TaskGrant{}, fmt.Errorf("update plugin allowed tasks: %w", err)
	}
	return buildTaskGrant(updatedTask), nil
}

// ListPluginTaskGrants returns tasks that either list plugins or are covered by
// a plugin-side lockfile allowedTasks restriction.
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
		grant.PluginAllowedTasks = nil
		for _, entry := range lock.Plugins {
			if len(entry.AllowedTasks) > 0 && taskRefAllowed(entry.AllowedTasks, task.ID, task.IssueKey) {
				grant.PluginAllowedTasks = append(grant.PluginAllowedTasks, entry.ID)
			}
		}
		if len(grant.AllowedPlugins) > 0 || len(grant.PluginAllowedTasks) > 0 {
			out = append(out, grant)
		}
	}
	return out, nil
}

func buildTaskGrant(task platform.Task) TaskGrant {
	return TaskGrant{
		TaskID:         task.ID,
		IssueKey:       task.IssueKey,
		TaskName:       task.Name,
		AllowedPlugins: NormalizeIDList(task.AllowedPlugins),
	}
}
