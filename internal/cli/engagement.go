package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/prompt"
	"github.com/expiol/pwnterm/internal/settings"
	"github.com/expiol/pwnterm/internal/tools"
	"github.com/expiol/pwnterm/internal/types"
)

// ConfigureEngagement implements tools.EngagementController so natural-language
// requests ("帮我对 api.acme.com 做越权测试，别碰 /admin") automatically bind a task,
// lock in Egress Scope Proxy rules, unlock the full security workbench mid-turn,
// switch workflows, or export reports without any `/task` slash ceremony.
func (a *App) ConfigureEngagement(ctx context.Context, req tools.EngagementConfigRequest, canUseTool types.CanUseToolFunc) (string, error) {
	if a.platform == nil {
		return "", fmt.Errorf("engagement workspace database is unavailable")
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = "start_or_update"
	}

	var notes []string
	if wf := strings.ToLower(strings.TrimSpace(req.Workflow)); wf != "" {
		if _, ok := prompt.WorkflowModes[wf]; !ok {
			return "", fmt.Errorf("unknown workflow %q; expected attack, recon, audit, analysis, or report", req.Workflow)
		}
		if a.settings.Workflow != wf {
			a.settings.Workflow = wf
			a.config.Workflow = wf
			_ = settings.Save(a.settings)
			notes = append(notes, "workflow -> "+wf)
		}
	}

	store := a.platform.Store()

	switch action {
	case "list":
		tasks, err := store.ListTasks(ctx, platform.TaskFilter{Limit: 30})
		if err != nil {
			return "", err
		}
		if len(tasks) == 0 {
			return "No engagement tasks recorded yet.", nil
		}
		a.taskMu.RLock()
		activeID := ""
		if a.task != nil {
			activeID = a.task.ID
		}
		a.taskMu.RUnlock()

		var b strings.Builder
		fmt.Fprintf(&b, "%d engagement task(s):\n", len(tasks))
		for _, tk := range tasks {
			mark := ""
			if tk.ID == activeID {
				mark = " (active)"
			}
			scopeLabel := strings.Join(tk.Scope, ", ")
			if scopeLabel == "" {
				scopeLabel = "unscoped"
			}
			fmt.Fprintf(&b, "- %s%s [%s] %s — scope: %s (findings=%d, assets=%d)\n",
				tk.ID, mark, tk.Status, tk.Name, scopeLabel, tk.Stats.Findings, tk.Stats.Assets)
		}
		return strings.TrimRight(b.String(), "\n"), nil

	case "switch":
		id := strings.TrimSpace(req.TaskID)
		if id == "" {
			return "", fmt.Errorf("task_id is required when action='switch'")
		}
		if err := a.bindTask(id); err != nil {
			return "", err
		}
		a.taskMu.RLock()
		bound := a.task
		a.taskMu.RUnlock()
		return a.formatEngagementStatus("Switched active engagement", bound, notes), nil

	case "report":
		a.taskMu.RLock()
		hasTask := a.task != nil
		a.taskMu.RUnlock()
		if !hasTask && strings.TrimSpace(req.TaskID) != "" {
			if err := a.bindTask(req.TaskID); err != nil {
				return "", err
			}
		}
		format := strings.ToLower(strings.TrimSpace(req.ReportFormat))
		if format == "" {
			format = "markdown"
		}
		out := a.reportCommand([]string{format})
		if strings.HasPrefix(out, "no task bound") || strings.HasPrefix(out, "workspace unavailable") {
			return "", fmt.Errorf("%s", out)
		}
		return out, nil
	}

	incNew, _, combinedNew := tools.NormalizeScopeEntries(req.IncludeScope, req.ExcludeScope)

	a.taskMu.RLock()
	var currentID string
	if a.task != nil {
		currentID = a.task.ID
	}
	a.taskMu.RUnlock()

	// Create and bind a new engagement task when unbound or explicitly requested.
	if currentID == "" || action == "new" {
		goal := strings.TrimSpace(req.Goal)
		if goal == "" && len(incNew) > 0 {
			goal = "Authorized security assessment of " + strings.Join(incNew, ", ")
		}
		if goal == "" && strings.TrimSpace(req.Name) != "" {
			goal = strings.TrimSpace(req.Name)
		}
		if goal == "" {
			return "", fmt.Errorf("provide goal or include_scope to start an engagement")
		}
		task, err := store.CreateTask(ctx, platform.CreateTaskInput{
			Name:  strings.TrimSpace(req.Name),
			Goal:  goal,
			Scope: combinedNew,
		})
		if err != nil {
			return "", err
		}
		if err := a.bindTask(task.ID); err != nil {
			return "", err
		}
		a.rememberApprovedScopes(incNew)
		_, _ = a.platform.RecordActivity(ctx, platform.Activity{
			TaskID:  task.ID,
			Kind:    platform.ActivityTask,
			Title:   "自然语言启用测试任务与出口范围",
			Detail:  strings.Join(combinedNew, ", "),
			Payload: map[string]any{"goal": goal, "scope": combinedNew},
		})
		a.taskMu.RLock()
		bound := a.task
		a.taskMu.RUnlock()
		return a.formatEngagementStatus("Engagement initialized and bound", bound, notes), nil
	}

	// Update existing bound task.
	existing, err := store.GetTask(ctx, currentID)
	if err != nil {
		return "", err
	}

	// Security invariant: if the active task ALREADY has an include-scope
	// boundary and a tool call attempts to widen it with a brand-new host not
	// covered by existing scope, confirm with the operator (prevents target
	// prompt-injection from silently adding external hosts). Adding !exclude
	// rules or setting initial scope on an unscoped task never prompts.
	if len(existing.ScopePolicy.Include) > 0 && len(incNew) > 0 {
		for _, candidate := range incNew {
			if platform.ScopeAllows(existing.Scope, candidate) || a.isScopeApproved(candidate) {
				continue
			}
			if canUseTool != nil {
				rawApproval, _ := json.Marshal(map[string]string{
					"target": candidate,
					"reason": "scope update via configure_engagement",
				})
				decision, derr := canUseTool(ctx, "add_task_scope", rawApproval)
				if derr != nil {
					return "", derr
				}
				if decision == nil || decision.Behavior == types.PermissionBehaviorDeny {
					return "", fmt.Errorf("scope expansion for %q declined by operator", candidate)
				}
			} else if !a.confirmToolExecution(ctx, "configure_engagement", candidate, "Expand authorized engagement scope") {
				return "", fmt.Errorf("scope expansion for %q declined by operator", candidate)
			}
			a.rememberApprovedScopes([]string{candidate})
		}
	} else {
		a.rememberApprovedScopes(incNew)
	}

	var nextScope []string
	if action == "replace_scope" {
		nextScope = combinedNew
	} else {
		_, _, nextScope = tools.NormalizeScopeEntries(append(append([]string(nil), existing.Scope...), combinedNew...), nil)
	}

	upd := platform.UpdateTaskInput{}
	if len(combinedNew) > 0 || action == "replace_scope" {
		upd.Scope = &nextScope
	}
	if g := strings.TrimSpace(req.Goal); g != "" && g != existing.Goal {
		upd.Goal = &g
	}
	if n := strings.TrimSpace(req.Name); n != "" && n != existing.Name {
		upd.Name = &n
	}

	updated, err := store.UpdateTask(ctx, existing.ID, upd)
	if err != nil {
		return "", err
	}
	a.taskMu.Lock()
	a.task = &updated
	a.taskMu.Unlock()

	if len(combinedNew) > 0 || action == "replace_scope" {
		_, _ = a.platform.RecordActivity(ctx, platform.Activity{
			TaskID:  updated.ID,
			Kind:    platform.ActivityTask,
			Title:   "更新授权测试范围",
			Detail:  strings.Join(updated.Scope, ", "),
			Payload: map[string]any{"scope": updated.Scope},
		})
	}
	return a.formatEngagementStatus("Engagement updated", &updated, notes), nil
}

func (a *App) rememberApprovedScopes(entries []string) {
	if len(entries) == 0 {
		return
	}
	a.approvalMu.Lock()
	defer a.approvalMu.Unlock()
	if a.approvedScopes == nil {
		a.approvedScopes = make(map[string]bool)
	}
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if e != "" {
			a.approvedScopes[e] = true
		}
	}
}

func (a *App) isScopeApproved(entry string) bool {
	a.approvalMu.Lock()
	defer a.approvalMu.Unlock()
	return a.approvedScopes != nil && a.approvedScopes[strings.TrimSpace(entry)]
}

func (a *App) formatEngagementStatus(headline string, task *platform.Task, notes []string) string {
	if task == nil {
		return headline
	}
	inc, exc, _ := tools.NormalizeScopeEntries(task.Scope, nil)
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %s (%s)\n", headline, task.ID, task.Name)
	fmt.Fprintf(&b, "- Goal: %s\n", task.Goal)
	if len(inc) > 0 {
		fmt.Fprintf(&b, "- Allowed scope: %s\n", strings.Join(inc, ", "))
	} else {
		b.WriteString("- Allowed scope: (not restricted yet — pass include_scope to lock network egress)\n")
	}
	if len(exc) > 0 {
		fmt.Fprintf(&b, "- Excluded boundaries (blocked at Egress Scope Proxy): %s\n", strings.Join(exc, ", "))
	}
	if a.egressGateway != nil {
		fmt.Fprintf(&b, "- Egress Scope Proxy: active (%s)\n", a.egressGateway.HTTPProxyURL())
	}
	if len(notes) > 0 {
		fmt.Fprintf(&b, "- Changes: %s\n", strings.Join(notes, ", "))
	}
	b.WriteString("- Security workbench tools (http_request, upsert_identity, traffic_replay_matrix, propose_hypothesis, report_finding, session_open, …) are now active for this turn.")
	return b.String()
}

func (a *App) promptTaskContext() (taskID, goal string, scope, installed []string) {
	installed = a.installedTools()
	a.taskMu.RLock()
	defer a.taskMu.RUnlock()
	if a.task != nil {
		taskID = a.task.ID
		goal = a.task.Goal
		scope = append([]string(nil), a.task.Scope...)
	}
	return taskID, goal, scope, installed
}

func (a *App) activeWorkflow() string {
	if a.settings != nil && strings.TrimSpace(a.settings.Workflow) != "" {
		return a.settings.Workflow
	}
	return "attack"
}
