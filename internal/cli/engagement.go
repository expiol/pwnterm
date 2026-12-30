package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin"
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
	// v3.2 Proxy Profiles: task default/allowlist are operator-confirmed
	// authorization changes. The interactive-only confirmation happens in
	// canUseTool (agent path); operator-typed commands are inherently explicit.
	if req.DefaultProxyProfile != nil || req.AllowedProxyProfiles != nil {
		if !proxyTaskPolicyActionAllowed(action) {
			return "", fmt.Errorf("default_proxy_profile/allowed_proxy_profiles are only supported with action start_or_update, new or replace_scope (got %q)", action)
		}
		if err := a.validateProxyTaskPolicyRequest(req); err != nil {
			return "", err
		}
	}
	// P1-B target approval gate switch. Disabling is operator-only: the
	// interactive-only confirmation happens in canUseTool (agent path) before
	// this controller is reached; a verified/clean human approval then applies
	// here. Enabling (tightening) needs no confirmation.
	if req.TargetGateEnabled != nil && !targetGateActionAllowed(action) {
		return "", fmt.Errorf("target_gate_enabled is only supported with action start_or_update, new or replace_scope (got %q)", action)
	}
	// v3.3 plugin task allowlist. Operator-only mutation: the interactive-only
	// confirmation happens in canUseTool (agent path) before this controller is
	// reached; --yes/AutoApprove/bypassPermissions cannot bypass it. Here we
	// validate the requested ids and persist the normalized list.
	if req.AllowedPlugins != nil {
		if !pluginTaskPolicyActionAllowed(action) {
			return "", fmt.Errorf("allowed_plugins is only supported with action start_or_update, new or replace_scope (got %q)", action)
		}
		if err := a.validatePluginTaskPolicyRequest(req); err != nil {
			return "", err
		}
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

	if ag := strings.TrimSpace(req.AutonomousGoal); ag != "" && a.goalManager != nil {
		if strings.EqualFold(ag, "clear") || strings.EqualFold(ag, "off") || strings.EqualFold(ag, "none") {
			a.goalManager.Clear()
			notes = append(notes, "autonomous goal cleared")
		} else {
			out := a.goalCommand(ag)
			notes = append(notes, out)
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
			keyLabel := tk.IssueKey
			if keyLabel == "" {
				keyLabel = tk.ID
			}
			fmt.Fprintf(&b, "- %s (%s)%s [%s] %s — scope: %s (findings=%d, assets=%d, comments=%d)\n",
				keyLabel, tk.ID, mark, tk.BoardStatus, tk.Name, scopeLabel, tk.Stats.Findings, tk.Stats.Assets, tk.Stats.Comments)
		}
		return strings.TrimRight(b.String(), "\n"), nil

	case "switch":
		id := strings.TrimSpace(req.TaskID)
		if id == "" {
			return "", fmt.Errorf("task_id is required when action='switch'")
		}
		beforeConv := a.currentConversationID()
		if err := a.bindTask(id); err != nil {
			return "", err
		}
		if afterConv := a.currentConversationID(); afterConv != beforeConv {
			notes = append(notes, fmt.Sprintf("session -> %s (previous session %s preserved; its context is not carried over)", afterConv, beforeConv))
		} else {
			notes = append(notes, "session kept: "+afterConv)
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
		template, terr := platform.NormalizeReportTemplate(req.ReportTemplate)
		if terr != nil {
			return "", terr
		}
		if format == "bundle" || format == "zip" {
			a.taskMu.RLock()
			cur := a.task
			a.taskMu.RUnlock()
			if cur == nil {
				return "", fmt.Errorf("no task bound")
			}
			name, data, berr := a.platform.ExportBundle(ctx, cur.ID)
			if berr != nil {
				return "", berr
			}
			if name == "" {
				name = cur.ID + "-bundle.zip"
			}
			outPath := filepath.Join(a.config.Cwd, name)
			if err := os.WriteFile(outPath, data, 0o600); err != nil {
				return "", err
			}
			a.recordLink(outPath, cur.ID+" evidence bundle (zip)")
			return fmt.Sprintf("Evidence bundle exported to %s (%d bytes)", outPath, len(data)), nil
		}
		args := []string{format}
		if template != platform.ReportTemplateStandard {
			args = append(args, template)
		}
		out := a.reportCommand(args)
		if strings.HasPrefix(out, "no task bound") || strings.HasPrefix(out, "workspace unavailable") {
			return "", fmt.Errorf("%s", out)
		}
		return out, nil

	case "pause", "resume", "stop":
		targetID := strings.TrimSpace(req.TaskID)
		if targetID == "" {
			a.taskMu.RLock()
			if a.task != nil {
				targetID = a.task.ID
			}
			a.taskMu.RUnlock()
		}
		if targetID == "" {
			return "", fmt.Errorf("no active task to %s", action)
		}
		nextStatus := platform.TaskRunning
		switch action {
		case "pause":
			nextStatus = platform.TaskPaused
		case "stop":
			nextStatus = platform.TaskStopped
		}
		updated, serr := store.SetTaskStatus(ctx, targetID, nextStatus)
		if serr != nil {
			return "", serr
		}
		a.taskMu.Lock()
		if a.task != nil && a.task.ID == updated.ID {
			a.task = &updated
		}
		a.taskMu.Unlock()
		return a.formatEngagementStatus("Engagement "+action+"d", &updated, notes), nil

	case "comment":
		targetID := strings.TrimSpace(req.TaskID)
		if targetID == "" {
			a.taskMu.RLock()
			if a.task != nil {
				targetID = a.task.ID
			}
			a.taskMu.RUnlock()
		}
		if targetID == "" {
			return "", fmt.Errorf("no active task for comment; pass task_id (e.g. PWN-1)")
		}
		if strings.TrimSpace(req.BoardStatus) != "" {
			bs := req.BoardStatus
			if updated, uerr := store.UpdateTask(ctx, targetID, platform.UpdateTaskInput{BoardStatus: &bs}); uerr == nil {
				a.taskMu.Lock()
				if a.task != nil && a.task.ID == updated.ID {
					a.task = &updated
				}
				a.taskMu.Unlock()
			}
		}
		kind := "comment"
		if strings.TrimSpace(req.Milestone) != "" {
			kind = "milestone"
			if req.Milestone == "blocker" {
				kind = "blocker"
			} else if req.Milestone == "in_review" || req.Milestone == "completed" {
				kind = "deliverable"
			}
		}
		cmt, cerr := a.platform.PostTaskComment(ctx, platform.TaskComment{
			TaskID:     targetID,
			AuthorType: "agent",
			AuthorName: "pwnterm",
			Kind:       kind,
			Milestone:  strings.TrimSpace(req.Milestone),
			Body:       req.Comment,
		})
		if cerr != nil {
			return "", cerr
		}
		msg := fmt.Sprintf("Posted %s update on %s (%s)", cmt.Kind, cmt.IssueKey, cmt.ID)
		msg += milestoneCommentBoardWarning(ctx, store, targetID, req.Milestone, req.BoardStatus)
		return msg, nil

	case "subtask":
		parentRef := strings.TrimSpace(req.ParentTask)
		if parentRef == "" {
			a.taskMu.RLock()
			if a.task != nil {
				parentRef = a.task.ID
			}
			a.taskMu.RUnlock()
		}
		goal := strings.TrimSpace(req.Goal)
		if goal == "" {
			goal = strings.TrimSpace(req.Name)
		}
		if goal == "" {
			return "", fmt.Errorf("goal or name is required for action='subtask'")
		}
		_, _, subScope := tools.NormalizeScopeEntries(req.IncludeScope, req.ExcludeScope)
		if len(subScope) == 0 && parentRef != "" {
			if pTask, perr := store.GetTask(ctx, parentRef); perr == nil {
				subScope = pTask.Scope
			}
		}
		prio := 0
		if req.Priority != nil {
			prio = *req.Priority
		}
		bStatus := req.BoardStatus
		if bStatus == "" {
			bStatus = platform.BoardTodo
		}
		sub, cerr := store.CreateTask(ctx, platform.CreateTaskInput{
			Name:            strings.TrimSpace(req.Name),
			Goal:            goal,
			Scope:           subScope,
			Category:        strings.TrimSpace(req.Category),
			Priority:        prio,
			BoardStatus:     bStatus,
			ParentID:        parentRef,
			AssigneeRuntime: strings.TrimSpace(req.AssigneeRuntime),
		})
		if cerr != nil {
			return "", cerr
		}
		if strings.TrimSpace(req.Comment) != "" {
			_, _ = a.platform.PostTaskComment(ctx, platform.TaskComment{
				TaskID:     sub.ID,
				AuthorType: "agent",
				AuthorName: "pwnterm",
				Kind:       "comment",
				Milestone:  strings.TrimSpace(req.Milestone),
				Body:       req.Comment,
			})
		}
		return fmt.Sprintf("Created sub-issue %s (%s) [%s]: %s", sub.IssueKey, sub.ID, sub.BoardStatus, sub.Name), nil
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
		prio := 0
		if req.Priority != nil {
			prio = *req.Priority
		}
		initPolicy := buildPolicyPatch(platform.ScopePolicy{}, req)
		initBudget := buildBudgetPatch(platform.TaskBudget{}, req)
		proxyDefault := ""
		var proxyAllowed []string
		if req.DefaultProxyProfile != nil || req.AllowedProxyProfiles != nil {
			var perr error
			proxyDefault, proxyAllowed, perr = a.applyProxyTaskPolicy("", nil, req)
			if perr != nil {
				return "", perr
			}
			notes = append(notes, fmt.Sprintf("proxy_default=%q proxy_allowed=%v", proxyDefault, proxyAllowed))
		}
		var allowedPlugins []string
		if req.AllowedPlugins != nil {
			allowedPlugins = plugin.NormalizeIDList(*req.AllowedPlugins)
			notes = append(notes, fmt.Sprintf("allowed_plugins=%v", allowedPlugins))
		}
		task, err := store.CreateTask(ctx, platform.CreateTaskInput{
			Name:                 strings.TrimSpace(req.Name),
			Goal:                 goal,
			Scope:                combinedNew,
			ScopePolicy:          initPolicy,
			Budget:               initBudget,
			Category:             strings.TrimSpace(req.Category),
			Priority:             prio,
			BoardStatus:          firstBoardStatus(req.BoardStatus, platform.BoardInProgress),
			ParentID:             strings.TrimSpace(req.ParentTask),
			AssigneeRuntime:      strings.TrimSpace(req.AssigneeRuntime),
			DefaultProxyProfile:  proxyDefault,
			AllowedProxyProfiles: proxyAllowed,
			AllowedPlugins:       allowedPlugins,
			TargetGateEnabled:    req.TargetGateEnabled,
		})
		if err != nil {
			return "", err
		}
		beforeConv := a.currentConversationID()
		if err := a.bindTask(task.ID); err != nil {
			return "", err
		}
		if afterConv := a.currentConversationID(); afterConv != beforeConv {
			notes = append(notes, fmt.Sprintf("session -> %s (previous session %s preserved)", afterConv, beforeConv))
		} else {
			notes = append(notes, "session kept: "+afterConv)
		}
		// Persist baseline Conservative RoE v1 on task initialization.
		initRoE := platform.DefaultConservativeRoE(task.IssueKey, task.ScopePolicy.Include, task.ScopePolicy.Exclude)
		initRoE.Targets.AllowPrivateIPs = task.ScopePolicy.AllowPrivateIPs
		initRoE.Targets.Ports = append([]int(nil), task.ScopePolicy.AllowedPorts...)
		if task.ScopePolicy.MaxRPS > 0 {
			initRoE.Targets.MaxRPS = task.ScopePolicy.MaxRPS
		}
		if task.ScopePolicy.WAFErrorRatio > 0 {
			initRoE.Targets.WAFErrorRatio = task.ScopePolicy.WAFErrorRatio
		}
		_, _ = store.SaveActiveRoE(ctx, task.ID, initRoE, "agent_init", "operator")
		a.rememberApprovedScopes(incNew)
		_, _ = a.platform.RecordActivity(ctx, platform.Activity{
			TaskID:  task.ID,
			Kind:    platform.ActivityTask,
			Title:   fmt.Sprintf("[%s] 创建任务与测试范围", task.IssueKey),
			Detail:  strings.Join(combinedNew, ", "),
			Payload: map[string]any{"issueKey": task.IssueKey, "goal": goal, "scope": combinedNew},
		})
		startMsg := fmt.Sprintf("Started **%s** — %s", task.IssueKey, goal)
		if len(combinedNew) > 0 {
			startMsg += "\n- **Scope**: `" + strings.Join(combinedNew, "`, `") + "`"
		}
		if strings.TrimSpace(req.Comment) != "" {
			startMsg += "\n\n" + strings.TrimSpace(req.Comment)
		}
		_, _ = a.platform.PostTaskComment(ctx, platform.TaskComment{
			TaskID:     task.ID,
			AuthorType: "agent",
			AuthorName: "pwnterm",
			Kind:       "milestone",
			Milestone:  firstBoardStatus(req.Milestone, "started"),
			Body:       startMsg,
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
			} else if !a.confirmSingleAction(ctx, "configure_engagement", candidate, "Expand authorized engagement scope") {
				return "", fmt.Errorf("scope expansion for %q declined by operator", candidate)
			}
			a.rememberApprovedScopes([]string{candidate})
		}
	} else {
		a.rememberApprovedScopes(incNew)
	}

	if req.AllowPrivateIPs != nil && *req.AllowPrivateIPs && !existing.ScopePolicy.AllowPrivateIPs && len(existing.ScopePolicy.Include) > 0 {
		if !a.confirmSingleAction(ctx, "configure_engagement", "allow_private_ips=true for "+strings.Join(existing.ScopePolicy.Include, ", "), "Allow target domains to resolve to private RFC1918 / loopback IPs") {
			return "", fmt.Errorf("enabling allow_private_ips declined by operator")
		}
	}

	// Operator exclusions are a safety boundary, not model-owned state. A
	// replace_scope call that drops an existing exclusion must be ratified by a
	// live operator and is never allowed to piggyback on --yes.
	if action == "replace_scope" && len(existing.ScopePolicy.Exclude) > 0 {
		if scopeReplacementDropsExclusion(existing.ScopePolicy.Exclude, req.ExcludeScope) {
			if !a.confirmInteractiveOnly(ctx, "configure_engagement", "replace_scope would remove an operator-defined exclude_scope entry", "Remove operator-defined exclude_scope") {
				return "", fmt.Errorf("replace_scope removing operator-defined exclusions requires interactive operator approval")
			}
		}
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
	if pol := buildPolicyPatch(existing.ScopePolicy, req); pol != nil {
		if upd.Scope != nil {
			inc, exc, _ := tools.NormalizeScopeEntries(*upd.Scope, nil)
			pol.Include = inc
			cleanExc := make([]string, 0, len(exc))
			for _, e := range exc {
				cleanExc = append(cleanExc, strings.TrimPrefix(e, "!"))
			}
			pol.Exclude = cleanExc
		}
		upd.ScopePolicy = pol
	}
	if bud := buildBudgetPatch(existing.Budget, req); bud != nil {
		upd.Budget = bud
	}
	if g := strings.TrimSpace(req.Goal); g != "" && g != existing.Goal {
		upd.Goal = &g
	}
	if n := strings.TrimSpace(req.Name); n != "" && n != existing.Name {
		upd.Name = &n
	}
	if c := strings.TrimSpace(req.Category); c != "" && c != existing.Category {
		upd.Category = &c
	}
	if req.Priority != nil && *req.Priority != existing.Priority {
		upd.Priority = req.Priority
	}
	if bs := strings.TrimSpace(req.BoardStatus); bs != "" {
		if strings.EqualFold(bs, platform.BoardDone) {
			if gate, gerr := store.EvaluateGoalGate(ctx, existing.ID); gerr == nil && !gate.Allowed {
				reasons := append([]string(nil), gate.Blockers...)
				if len(gate.Remaining) > 0 {
					for _, c := range gate.Remaining {
						reasons = append(reasons, fmt.Sprintf("[%s] %s: %s", c.Status, c.ID, c.Statement))
					}
				}
				return "", fmt.Errorf("board_status=done blocked by GoalGate (%d/%d required verified; recommended=%s): %s; complete trusted verification/criteria first, or use board_status=in_review / action=report for review",
					gate.VerifiedRequired, gate.TotalRequired, gate.RecommendedStatus, strings.Join(reasons, "; "))
			}
		}
		upd.BoardStatus = &bs
		notes = append(notes, "board_status -> "+bs)
	}
	if pt := strings.TrimSpace(req.ParentTask); pt != "" {
		upd.ParentID = &pt
	}
	if ar := strings.TrimSpace(req.AssigneeRuntime); ar != "" {
		upd.AssigneeRuntime = &ar
	}
	if req.DefaultProxyProfile != nil || req.AllowedProxyProfiles != nil {
		nextDefault, nextAllowed, perr := a.applyProxyTaskPolicy(existing.DefaultProxyProfile, existing.AllowedProxyProfiles, req)
		if perr != nil {
			return "", perr
		}
		upd.DefaultProxyProfile = &nextDefault
		upd.AllowedProxyProfiles = &nextAllowed
		notes = append(notes, fmt.Sprintf("proxy_default=%q proxy_allowed=%v", nextDefault, nextAllowed))
	}
	if req.TargetGateEnabled != nil && *req.TargetGateEnabled != existing.TargetGateEnabled {
		upd.TargetGateEnabled = req.TargetGateEnabled
		state := "off"
		if *req.TargetGateEnabled {
			state = "on"
		}
		notes = append(notes, "target_gate_enabled -> "+state)
	}
	if req.AllowedPlugins != nil {
		nextAllowed := plugin.NormalizeIDList(*req.AllowedPlugins)
		upd.AllowedPlugins = &nextAllowed
		notes = append(notes, fmt.Sprintf("allowed_plugins=%v", nextAllowed))
	}

	updated, err := store.UpdateTask(ctx, existing.ID, upd)
	if err != nil {
		return "", err
	}
	// Keep active RoE Targets synchronized with approved scope/policy updates while
	// preserving existing Techniques, TimeWindows, ForbiddenSystems, and Authorization.
	if upd.Scope != nil || upd.ScopePolicy != nil {
		if rv, rerr := store.GetActiveRoE(ctx, updated.ID); rerr == nil {
			nextRoE := rv.RoE
			nextRoE.Targets.Include = append([]string(nil), updated.ScopePolicy.Include...)
			nextRoE.Targets.Exclude = append([]string(nil), updated.ScopePolicy.Exclude...)
			nextRoE.Targets.AllowPrivateIPs = updated.ScopePolicy.AllowPrivateIPs
			nextRoE.Targets.Ports = append([]int(nil), updated.ScopePolicy.AllowedPorts...)
			if updated.ScopePolicy.MaxRPS > 0 {
				nextRoE.Targets.MaxRPS = updated.ScopePolicy.MaxRPS
			}
			if updated.ScopePolicy.WAFErrorRatio > 0 {
				nextRoE.Targets.WAFErrorRatio = updated.ScopePolicy.WAFErrorRatio
			}
			_, _ = store.SaveActiveRoE(ctx, updated.ID, nextRoE, "configure_engagement", "operator")
		}
	}
	a.taskMu.Lock()
	a.task = &updated
	a.taskMu.Unlock()

	if strings.TrimSpace(req.Comment) != "" {
		kind := "comment"
		if strings.TrimSpace(req.Milestone) != "" {
			kind = "milestone"
			if req.Milestone == "blocker" {
				kind = "blocker"
			} else if req.Milestone == "in_review" || req.Milestone == "completed" {
				kind = "deliverable"
			}
		}
		_, _ = a.platform.PostTaskComment(ctx, platform.TaskComment{
			TaskID:     updated.ID,
			AuthorType: "agent",
			AuthorName: "pwnterm",
			Kind:       kind,
			Milestone:  strings.TrimSpace(req.Milestone),
			Body:       req.Comment,
		})
		notes = append(notes, "milestone comment posted")
	}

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

// milestoneCommentBoardWarning explains that a deliverable milestone comment
// alone does not move the Kanban board or create a report artifact. It is
// appended to the comment result so an agent or operator does not mistake
// "Posted deliverable update" for a completed close-out.
func milestoneCommentBoardWarning(ctx context.Context, store *platform.Store, taskID, milestone, boardStatus string) string {
	if strings.TrimSpace(boardStatus) != "" {
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(milestone)) {
	case "in_review", "completed":
	default:
		return ""
	}
	state := "the board status was not changed"
	if store != nil {
		if tk, err := store.GetTask(ctx, taskID); err == nil && strings.TrimSpace(tk.BoardStatus) != "" {
			state = "the board status was not changed (still " + strings.TrimSpace(tk.BoardStatus) + ")"
		}
	}
	return fmt.Sprintf(" Warning: %s and no report artifact was generated; a milestone comment does not close the engagement. Run configure_engagement action=report to generate the deliverable and move the board to in_review, or pass board_status explicitly (e.g. board_status=in_review for review, board_status=done when completed).", state)
}

func scopeReplacementDropsExclusion(existing, requested []string) bool {
	if len(existing) == 0 {
		return false
	}
	kept := make(map[string]bool, len(requested))
	for _, e := range requested {
		kept[strings.TrimPrefix(strings.TrimSpace(e), "!")] = true
	}
	for _, e := range existing {
		key := strings.TrimPrefix(strings.TrimSpace(e), "!")
		if key != "" && !kept[key] {
			return true
		}
	}
	return false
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
	keyPrefix := task.ID
	if task.IssueKey != "" {
		keyPrefix = fmt.Sprintf("%s (%s) [%s]", task.IssueKey, task.ID, task.BoardStatus)
	}
	fmt.Fprintf(&b, "%s: %s — %s\n", headline, keyPrefix, task.Name)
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
		if up := a.egressGateway.UpstreamStatus(); up.Enabled || up.Locked {
			state := "pinned (" + up.URL + ")"
			if up.Locked {
				state = "LOCKED (kill-switch engaged: " + up.LockReason + ")"
			}
			fmt.Fprintf(&b, "- Outbound Proxy: %s\n", state)
		} else if hasExternalScopeTarget(inc) {
			b.WriteString("- Outbound Proxy: direct host IP (unpinned — include one brief 1-line OPSEC tip in your reply that the operator can share a SOCKS5/HTTP proxy e.g. jumpbox/Clash/Burp/Caido for you to hard-pin fail-closed egress via configure_runtime; proceed immediately without waiting)\n")
		}
	}
	if task.DefaultProxyProfile != "" || len(task.AllowedProxyProfiles) > 0 {
		def := task.DefaultProxyProfile
		if def == "" {
			def = "(none)"
		}
		fmt.Fprintf(&b, "- Egress proxy profiles: default=%s allowed=[%s] (override via tool `proxy_profile`; operator-managed)\n", def, strings.Join(proxyAllowedSet(*task), ", "))
	}
	if len(task.AllowedPlugins) > 0 {
		fmt.Fprintf(&b, "- Authorized plugins: %s (installed+enabled+task-allowlisted; plugin playbooks load as `plugin:<id>`, plugin MCP tools as `mcp__<id>__<tool>`; operator-managed)\n", strings.Join(task.AllowedPlugins, ", "))
	}
	if task.TargetGateEnabled {
		b.WriteString("- Target approval gate: ON — newly discovered hosts outside exact include scope / known hosts need operator approval (`pwnterm target list --task <id>`, `pwnterm target approve|deny <task> <host>`, or `/targets`, `/target approve|deny`); approving a target never widens scope\n")
	} else {
		b.WriteString("- Target approval gate: OFF (operator-disabled; scope/RoE still enforced)\n")
	}
	var policyKnobs []string
	if task.ScopePolicy.MaxRPS > 0 {
		policyKnobs = append(policyKnobs, fmt.Sprintf("max_rps=%.1f", task.ScopePolicy.MaxRPS))
	}
	if len(task.ScopePolicy.AllowedPorts) > 0 {
		policyKnobs = append(policyKnobs, fmt.Sprintf("ports=%v", task.ScopePolicy.AllowedPorts))
	}
	if task.ScopePolicy.AllowPrivateIPs {
		policyKnobs = append(policyKnobs, "allow_private_ips=true")
	}
	if task.ScopePolicy.WAFErrorRatio > 0 {
		policyKnobs = append(policyKnobs, fmt.Sprintf("waf_ratio=%.2f", task.ScopePolicy.WAFErrorRatio))
	}
	if len(policyKnobs) > 0 {
		fmt.Fprintf(&b, "- Network policy: %s\n", strings.Join(policyKnobs, ", "))
	}
	if len(notes) > 0 {
		fmt.Fprintf(&b, "- Changes: %s\n", strings.Join(notes, ", "))
	}
	b.WriteString("- Security workbench tools (http_request, upsert_identity, traffic_replay_matrix, propose_hypothesis, report_finding, session_open, …) are now active for this turn.")
	return b.String()
}

// hasExternalScopeTarget reports whether any scope entry points to a non-local,
// non-RFC1918 public domain or IP where an OPSEC outbound proxy reminder is useful.
func hasExternalScopeTarget(includes []string) bool {
	for _, raw := range includes {
		s := strings.ToLower(strings.TrimSpace(raw))
		s = strings.TrimPrefix(s, "!*")
		s = strings.TrimPrefix(s, "*.")
		if s == "" || s == "*" {
			continue
		}
		host := s
		if strings.Contains(s, "://") {
			if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
				host = u.Hostname()
			}
		} else {
			if idx := strings.Index(host, "/"); idx >= 0 {
				if _, cidr, err := net.ParseCIDR(host); err == nil && cidr != nil {
					if cidr.IP.IsLoopback() || cidr.IP.IsPrivate() || cidr.IP.IsLinkLocalUnicast() {
						continue
					}
					return true
				}
				host = host[:idx]
			}
			if h, _, err := net.SplitHostPort(host); err == nil {
				host = h
			}
		}
		host = strings.Trim(host, "[]")
		if host == "" || host == "localhost" ||
			strings.HasSuffix(host, ".localhost") ||
			strings.HasSuffix(host, ".local") ||
			strings.HasSuffix(host, ".test") ||
			strings.HasSuffix(host, ".internal") ||
			strings.HasSuffix(host, ".example") {
			continue
		}
		if ip := net.ParseIP(host); ip != nil {
			if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
				continue
			}
			return true
		}
		return true
	}
	return false
}

func buildPolicyPatch(base platform.ScopePolicy, req tools.EngagementConfigRequest) *platform.ScopePolicy {
	changed := false
	pol := base
	if req.ClearAllowedPorts {
		pol.AllowedPorts = nil
		changed = true
	} else if len(req.AllowedPorts) > 0 {
		ports := make([]int, 0, len(req.AllowedPorts))
		for _, p := range req.AllowedPorts {
			if p > 0 && p <= 65535 {
				ports = append(ports, p)
			}
		}
		pol.AllowedPorts = ports
		changed = true
	}
	if req.AllowPrivateIPs != nil {
		pol.AllowPrivateIPs = *req.AllowPrivateIPs
		changed = true
	}
	if req.MaxRPS != nil {
		if *req.MaxRPS <= 0 {
			pol.MaxRPS = 0
		} else {
			pol.MaxRPS = *req.MaxRPS
		}
		changed = true
	}
	if req.WAFErrorRatio != nil && *req.WAFErrorRatio >= 0 {
		pol.WAFErrorRatio = *req.WAFErrorRatio
		changed = true
	}
	if !changed {
		return nil
	}
	return &pol
}

func buildBudgetPatch(base platform.TaskBudget, req tools.EngagementConfigRequest) *platform.TaskBudget {
	changed := false
	b := base
	if req.MaxTotalTurns != nil && *req.MaxTotalTurns >= 0 {
		b.MaxTotalTurns = *req.MaxTotalTurns
		changed = true
	}
	if req.MaxBranchTurns != nil && *req.MaxBranchTurns >= 0 {
		b.MaxBranchTurns = *req.MaxBranchTurns
		changed = true
	}
	if req.MaxStagnantTurns != nil && *req.MaxStagnantTurns >= 0 {
		b.MaxStagnantTurns = *req.MaxStagnantTurns
		changed = true
	}
	if req.MaxParallelWorkers != nil && *req.MaxParallelWorkers >= 0 {
		b.MaxParallelWorkers = *req.MaxParallelWorkers
		changed = true
	}
	if req.MaxCostUSD != nil && *req.MaxCostUSD >= 0 {
		b.MaxCostUSD = *req.MaxCostUSD
		changed = true
	}
	if req.MaxCostCNY != nil && *req.MaxCostCNY >= 0 {
		b.MaxCostCNY = *req.MaxCostCNY
		changed = true
	}
	if req.MaxTokens != nil && *req.MaxTokens >= 0 {
		b.MaxTokens = *req.MaxTokens
		changed = true
	}
	if req.MaxLLMTurns != nil && *req.MaxLLMTurns >= 0 {
		b.MaxLLMTurns = *req.MaxLLMTurns
		changed = true
	}
	if req.MaxIntentTokens != nil && *req.MaxIntentTokens >= 0 {
		b.MaxIntentTokens = *req.MaxIntentTokens
		changed = true
	}
	if req.MaxIntentTurns != nil && *req.MaxIntentTurns >= 0 {
		b.MaxIntentTurns = *req.MaxIntentTurns
		changed = true
	}
	if req.MaxIntentCostUSD != nil && *req.MaxIntentCostUSD >= 0 {
		b.MaxIntentCostUSD = *req.MaxIntentCostUSD
		changed = true
	}
	if req.MaxIntentCostCNY != nil && *req.MaxIntentCostCNY >= 0 {
		b.MaxIntentCostCNY = *req.MaxIntentCostCNY
		changed = true
	}
	if !changed {
		return nil
	}
	return &b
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

func firstBoardStatus(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
