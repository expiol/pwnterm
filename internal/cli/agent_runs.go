package cli

import (
	"context"
	"fmt"
	"os"
	goruntime "runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/daemon"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/prompt"
	"github.com/expiol/pwnterm/internal/query"
	"github.com/expiol/pwnterm/internal/settings"
	"github.com/expiol/pwnterm/internal/tools"
	"github.com/expiol/pwnterm/internal/types"
	"github.com/expiol/pwnterm/internal/utils"
)

// agentRunProxyScope builds the ProxyRunScope for one sub-agent run. It is
// always marked Delegated, carries the resolved run task (explicit
// EngagementTaskID first, else the active task) when there is one, and keeps
// the run-level inherited proxy profile / remote pin.
func agentRunProxyScope(req tools.AgentRunRequest, currentTask *platform.Task) tools.ProxyRunScope {
	scope := tools.ProxyRunScope{
		InheritedProfile: strings.TrimSpace(req.ProxyProfile),
		RemotePinned:     strings.TrimSpace(req.Node) != "" || strings.TrimSpace(req.Via) != "",
		Delegated:        true,
	}
	if currentTask != nil {
		scope.TaskID = currentTask.ID
	}
	return scope
}

// runSubAgent executes the single general-purpose sub-agent for one observable
// AgentRun. It uses a dedicated prompt and run-scoped session; workspace tools
// stay bound to the parent PWN-N issue through HostTools.TaskID.
func (a *App) runSubAgent(ctx context.Context, req tools.AgentRunRequest, agentPrompt string) (string, error) {
	a.taskMu.RLock()
	currentTask := a.task
	a.taskMu.RUnlock()
	if explicit := strings.TrimSpace(req.EngagementTaskID); explicit != "" {
		// An explicit delegated task is authoritative: load it fresh and FAIL
		// CLOSED when it cannot be loaded. Silently falling back to the
		// UI-active task would run the sub-agent (and its plugin calls) under
		// the wrong task's authorization.
		if a.platform == nil || a.platform.Store() == nil {
			return "", fmt.Errorf("engagement task %s requested for sub-agent run, but the workspace store is unavailable", explicit)
		}
		explicitTask, terr := a.platform.Store().GetTask(ctx, explicit)
		if terr != nil {
			return "", fmt.Errorf("load engagement task %s for sub-agent run: %w", explicit, terr)
		}
		currentTask = &explicitTask
	} else if currentTask != nil && a.platform != nil && a.platform.Store() != nil {
		// Reload the active task fresh so a grant/revoke applied after it was
		// bound is honored for this run's plugin visibility.
		if fresh, ferr := a.platform.Store().GetTask(ctx, currentTask.ID); ferr == nil {
			currentTask = &fresh
		} else {
			currentTask = nil
		}
	}
	// Worker traces follow the run's resolved task (explicit EngagementTaskID
	// first, otherwise the active task captured above), never the UI-active
	// task when the two differ.
	traceTaskID := ""
	if currentTask != nil {
		traceTaskID = currentTask.ID
	}

	runID := strings.TrimSpace(req.ID)
	if runID == "" {
		runID = utils.GeneratePrefixedID("arun_")
	}
	run := types.AgentRun{
		ID:           runID,
		RuntimeID:    agentRunRuntimeID(req),
		TaskID:       req.TaskID,
		ProxyProfile: strings.TrimSpace(req.ProxyProfile),
		Title:        strings.TrimSpace(req.Description),
		Status:       types.AgentRunRunning,
		Background:   req.Background,
		StartedAt:    time.Now(),
		ParentTaskID: "",
	}
	if currentTask != nil {
		run.ParentTaskID = currentTask.ID
		run.IssueKey = currentTask.IssueKey
	}
	if run.Title == "" {
		run.Title = "Sub-agent"
	}
	if a.agentRuns != nil {
		a.agentRuns.Upsert(run)
	}

	runSessionID := a.sessionID + ":agent:" + runID
	host := a.hostTools()
	host.SessionID = runSessionID
	host.PinnedNode = strings.TrimSpace(req.Node)
	host.PinnedVia = strings.TrimSpace(req.Via)
	if currentTask != nil {
		host.TaskID = currentTask.ID
		currentID := currentTask.ID
		host.ActiveTaskID = func() string { return currentID }
	}
	// C2 tools are exposed to the delegated run only when the RUN task
	// authorizes at least one enabled c2-adapter plugin (fresh state) —
	// exactly like plugin MCP tools below. SubAgentTools itself drops c2_* by
	// default; the broker re-resolves the same run task from
	// ProxyRunScope.TaskID on every call.
	c2Visible := a.c2ToolsAuthorizedForTask(currentTask)
	host.C2Visible = c2Visible
	// Run-level proxy context: child network tools inherit the Agent/
	// browser_agent proxy profile (and the pinned task) through ctx. A child
	// call may override with another profile only when the task allowlist
	// permits it; the host resolver enforces that and cannot be widened by the
	// child. Model API calls are not routed by run-level profiles.
	//
	// The scope is attached for EVERY sub-agent run with Delegated=true, even
	// when no task/profile is set, so operator-approval-only tools (e.g.
	// plugin_install) can fail closed on delegated runs by context alone.
	runCtx := tools.WithProxyRunScope(ctx, agentRunProxyScope(req, currentTask))

	workflow := ""
	if a.settings != nil {
		workflow = a.settings.Workflow
	}
	subTools := tools.FilterToolsForSessionWithC2(
		tools.SubAgentTools(host),
		workflow,
		currentTask != nil,
		c2Visible,
	)
	// v3.3 read-only plugin MCP tools for the DELEGATED run task only (the run
	// task is resolved above: explicit EngagementTaskID first, else the active
	// task; no task → none). Calls from the sub-agent carry
	// ProxyRunScope.TaskID, and canUseTool/CallPluginMCPTool use that same run
	// task, so a task grant for one task never leaks into another run. The
	// tool list is a snapshot taken at run start (mid-run plugin lifecycle
	// changes require a new run; main-session tool exposure refreshes per turn).
	if pluginTools := a.PluginMCPToolsForTask(runCtx, currentTask); len(pluginTools) > 0 {
		subTools = append(subTools, pluginTools...)
	}
	if a.isReadOnlySession() || len(a.disallowedTools()) > 0 {
		subTools = tools.FilterReadOnlyAndDisallowed(subTools, a.isReadOnlySession(), a.disallowedTools())
	}
	subLoader := tools.NewToolLoader(nil, func() []types.Tool { return subTools })
	subVisible := func() []types.Tool {
		vis := subLoader.Visible()
		if a.isReadOnlySession() || len(a.disallowedTools()) > 0 {
			vis = tools.FilterReadOnlyAndDisallowed(vis, a.isReadOnlySession(), a.disallowedTools())
		}
		return vis
	}
	toolNames := make([]string, 0, len(subTools)+1)
	for _, tool := range subTools {
		toolNames = append(toolNames, tool.Name())
	}
	if !tools.IsDisallowedToolName(tools.ToolSearchName, nil, a.disallowedTools()) {
		toolNames = append(toolNames, tools.ToolSearchName)
	}
	sort.Strings(toolNames)

	subOpts := prompt.SubAgentOptions{
		Cwd:        a.config.Cwd,
		Platform:   goruntime.GOOS,
		Tools:      toolNames,
		Background: req.Background,
		Model:      a.effective.Model,
		Workflow:   workflow,
	}
	if currentTask != nil {
		subOpts.TaskID = currentTask.ID
		subOpts.IssueKey = currentTask.IssueKey
		subOpts.TaskName = currentTask.Name
		subOpts.Goal = currentTask.Goal
		subOpts.Scope = append([]string(nil), currentTask.Scope...)
	}
	systemPrompt := prompt.BuildSubAgent(subOpts)
	taskGoal := ""
	if currentTask != nil {
		taskGoal = currentTask.Goal
	}

	subTargets := a.buildModelTargetsForRole(settings.RoleSubagent)
	subModel := a.effective.Model
	if len(subTargets) > 0 && strings.TrimSpace(subTargets[0].Model) != "" {
		subModel = subTargets[0].Model
	}

	launchActiveTaskID := a.activeTaskID()
	launchActiveRunID := a.currentRunID()
	parentRunID := a.parentRunIDForSubAgent(runCtx, traceTaskID)
	durableSubRunID := a.createSubAgentDurableRun(runCtx, run, traceTaskID, parentRunID, subModel)
	if durableSubRunID != "" {
		scope := tools.ProxyRunScopeFrom(runCtx)
		scope.RunID = durableSubRunID
		runCtx = tools.WithProxyRunScope(runCtx, scope)
	}
	run.DurableRunID = durableSubRunID
	run.ParentRunID = parentRunID
	if a.agentRuns != nil {
		a.agentRuns.Update(runID, func(r *types.AgentRun) {
			r.DurableRunID = durableSubRunID
			r.ParentRunID = parentRunID
		})
	}

	var childEngine *query.QueryEngine
	engine := query.NewQueryEngine(query.QueryEngineConfig{
		Cwd:                  a.config.Cwd,
		Tools:                subVisible(),
		ToolsFunc:            subVisible,
		MaxTurns:             a.maxTurnsForSubAgent(),
		ConcludeOnMaxTurns:   true,
		PerRunBudgetUSD:      a.PerAgentMaxCostUSD(),
		CostBudgetUSD:        a.costBudgetUSD,
		CostBudgetCNY:        a.costBudgetCNY,
		APIClient:            a.apiClient,
		APIProvider:          a.effective.Provider,
		APIBaseURL:           a.effective.BaseURL,
		HookRegistry:         a.hookRegistry,
		CanUseTool:           a.canUseTool,
		SessionID:            runSessionID,
		RunID:                durableSubRunID,
		ParentRunID:          parentRunID,
		AgentRole:            "subagent",
		Recorder:             a.activeRunRecorder(),
		TaskContext:          subPromptTaskContext(currentTask),
		PromptStyle:          string(a.style),
		WorkflowMode:         workflow,
		ContextWindowTokens:  a.effective.ContextWindow,
		ContextWindowSource:  a.effective.ContextWindowSource,
		ContextReserveTokens: a.effective.ContextReserveTokens,
		KeepRecentTokens:     a.effective.KeepRecentTokens,
		CustomSystemPrompt:   systemPrompt,
		// The sub-agent uses its own prompt template, so match trigger-only
		// playbooks against the delegated prompt plus the parent task goal and
		// append only a trigger-matched SKILL.md to the custom prompt. The
		// engine keeps that playbook sticky across the run's model turns.
		SkillSections:      subAgentSkillSections(agentPrompt, req.Description, taskGoal),
		UserSpecifiedModel: subModel,
		ModelTargets:       subTargets,
		RetryPolicy:        a.retryPolicy(),
		Streaming:          true,
		OnTrace:            a.recordTrace,
		OnStreamEvent: func(ev map[string]string) {
			a.handleAgentStreamEvent(runID, ev)
		},
		OnToolCall: func(ev query.ToolCallEvent) {
			a.recordSubAgentToolTrace(run, traceTaskID, ev)
			a.handleAgentToolResult(runID, ev)
		},
		OnUsage: func(u query.Usage) {
			if a.agentRuns == nil {
				return
			}
			var costUSD float64
			if childEngine != nil {
				costUSD = childEngine.CostSnapshot().TotalUSD
			}
			a.agentRuns.Update(runID, func(r *types.AgentRun) {
				r.TokenCount = u.ContextTokens()
				r.CacheReadTokens = u.CacheReadInputTokens
				r.CostUSD = costUSD
			})
		},
		GetAppState: func() *types.AppState {
			appState := &types.AppState{MainLoopModel: a.effective.Model}
			if a.permissionManager != nil {
				appState.ToolPermissionContext = a.permissionManager.GetContext()
			}
			return appState
		},
	})
	childEngine = engine

	result, resMsg, err := engine.RunToCompletionResult(runCtx, agentPrompt)
	if err == nil {
		result, err = tools.ValidateAgentOutput(result)
	}
	a.rollupAndFinalizeSubAgentRun(runID, durableSubRunID, parentRunID, traceTaskID, launchActiveTaskID, launchActiveRunID, subModel, engine, resMsg, result, err, ctx)
	a.finishAgentRun(runID, result, err, ctx)
	return result, err
}

func subPromptTaskContext(currentTask *platform.Task) query.PromptTaskContext {
	if currentTask == nil {
		return query.PromptTaskContext{}
	}
	return query.PromptTaskContext{
		TaskID: currentTask.ID,
		Goal:   currentTask.Goal,
		Scope:  append([]string(nil), currentTask.Scope...),
	}
}

func (a *App) parentRunIDForSubAgent(ctx context.Context, traceTaskID string) string {
	if a == nil {
		return ""
	}
	cur := a.currentRunID()
	if a.platform == nil || a.platform.Store() == nil {
		if traceTaskID == a.activeTaskID() {
			return cur
		}
		return ""
	}
	store := a.platform.Store()
	if cur != "" {
		if run, err := store.GetRun(ctx, cur); err == nil {
			if traceTaskID == "" && run.TaskID == "" && a.activeTaskID() == "" {
				return cur
			}
			if traceTaskID != "" && run.TaskID == traceTaskID {
				return cur
			}
		}
	}
	if traceTaskID != "" {
		if latest, err := store.LatestRun(ctx, traceTaskID); err == nil && latest.Kind == platform.RunKindMain {
			return latest.ID
		}
	}
	return ""
}

func (a *App) createSubAgentDurableRun(ctx context.Context, agentRun types.AgentRun, taskID, parentRunID, defaultModel string) string {
	if a == nil || a.platform == nil || a.platform.Store() == nil {
		return ""
	}
	store := a.platform.Store()
	roeHash := ""
	if strings.TrimSpace(taskID) != "" {
		if rv, err := store.GetActiveRoE(ctx, taskID); err == nil {
			roeHash = rv.Hash
		}
	}
	prof := prompt.ResolveProfile(a.effectivePromptProfile(), a.effective.ProviderID, a.effective.BaseURL, defaultModel)
	// Sub-agent runs belong to the same durable conversation as their parent
	// (or the active conversation when there is no parent run).
	sessionID := ""
	if strings.TrimSpace(parentRunID) != "" {
		if parentRun, perr := store.GetRun(ctx, parentRunID); perr == nil {
			sessionID = strings.TrimSpace(parentRun.SessionID)
		}
	}
	if sessionID == "" {
		if conv, cerr := a.ensureConversation(ctx); cerr == nil {
			sessionID = conv.ID
		}
	}
	runtimeID := a.localRuntimeID()
	created, err := store.CreateRun(ctx, platform.Run{
		TaskID:        taskID,
		SessionID:     sessionID,
		RuntimeID:     runtimeID,
		ParentRunID:   parentRunID,
		Kind:          platform.RunKindSubagent,
		Status:        platform.RunStatusRunning,
		ModelID:       defaultModel,
		PromptProfile: string(prof.ID),
		RoEHash:       roeHash,
	})
	if err != nil {
		return ""
	}
	startData := mustJSONString(map[string]any{
		"agent_role":    "subagent",
		"agent_run_id":  agentRun.ID,
		"title":         agentRun.Title,
		"background":    agentRun.Background,
		"model":         defaultModel,
		"profile":       string(prof.ID),
		"task_id":       taskID,
		"session_id":    sessionID,
		"runtime_id":    runtimeID,
		"parent_run_id": parentRunID,
	})
	_, _ = store.AppendRunEvent(ctx, platform.RunEvent{
		RunID:           created.ID,
		Type:            platform.RunEventStarted,
		Trust:           platform.TrustSystem,
		SurfaceOp:       platform.SurfaceOpMetaOnly,
		DecisionContext: startData,
		Data:            startData,
	})
	return created.ID
}

func (a *App) rollupAndFinalizeSubAgentRun(
	agentRunID, durableRunID, parentRunID, taskID, launchActiveTaskID, launchActiveRunID, subModel string,
	childEngine *query.QueryEngine,
	resMsg query.ResultMessage,
	_ string,
	runErr error,
	parentCtx context.Context,
) {
	if childEngine == nil {
		return
	}
	subUsage := childEngine.UsageSnapshot()
	subCost := childEngine.CostSnapshot()
	apiDur := childEngine.APIDurationMsSnapshot()
	if resMsg.DurationApiMs > apiDur {
		apiDur = resMsg.DurationApiMs
	}
	if resMsg.TotalCostUsd > subCost.TotalUSD {
		subCost.TotalUSD = resMsg.TotalCostUsd
		subCost.Tracked = true
	}
	if resMsg.TotalCostCny > subCost.TotalCNY {
		subCost.TotalCNY = resMsg.TotalCostCny
		subCost.Tracked = true
	}

	if a.agentRuns != nil {
		a.agentRuns.Update(agentRunID, func(r *types.AgentRun) {
			r.TokenCount = subUsage.ContextTokens()
			r.CacheReadTokens = subUsage.CacheReadInputTokens
			r.CostUSD = subCost.TotalUSD
		})
	}

	// Roll child usage and cost into the parent session engine when the sub-agent
	// executed for the active session/task (never fold an explicit cross-task
	// sub-agent run into an unrelated active task's run totals).
	// Fold child usage and cost into the session engine ONLY when the sub-agent
	// ran for the same session task that is still active and under the same main
	// run (never fold a cross-task or pre-switch background sub-agent into an
	// unrelated active task's engine).
	if taskID == launchActiveTaskID && a.activeTaskID() == launchActiveTaskID &&
		(launchActiveRunID == "" || a.currentRunID() == launchActiveRunID) {
		a.recordChildUsageOnActiveEngine(subUsage, subCost, apiDur)
	}

	if a.platform == nil || a.platform.Store() == nil || strings.TrimSpace(durableRunID) == "" {
		return
	}
	store := a.platform.Store()
	status := platform.RunStatusCompleted
	subtype := resMsg.Subtype
	if subtype == "" {
		subtype = "success"
	}
	errText := ""
	if runErr != nil {
		errText = runErr.Error()
		switch {
		case (parentCtx != nil && parentCtx.Err() != nil) || resMsg.Subtype == "interrupted":
			status = platform.RunStatusInterrupted
			if subtype == "success" {
				subtype = "interrupted"
			}
		case resMsg.Subtype == platform.ResultSubtypeRefused:
			status = platform.RunStatusRefused
		case resMsg.Subtype == platform.ResultSubtypeBlocked:
			status = platform.RunStatusBlocked
		case resMsg.Subtype == platform.ResultSubtypeNeedsOperator:
			status = platform.RunStatusNeedsOperator
		default:
			status = platform.RunStatusFailed
		}
	}

	numTurns := childEngine.NumTurnsSnapshot()
	if resMsg.NumTurns > numTurns {
		numTurns = resMsg.NumTurns
	}
	activeSkills, stickySkill := childEngine.ActiveSkillsSnapshot()
	summaryPayload := map[string]any{
		"agent_role":       "subagent",
		"agent_run_id":     agentRunID,
		"parent_run_id":    parentRunID,
		"task_id":          taskID,
		"model":            subModel,
		"status":           status,
		"subtype":          subtype,
		"num_turns":        numTurns,
		"duration_ms":      resMsg.DurationMs,
		"duration_api_ms":  apiDur,
		"total_cost_usd":   subCost.TotalUSD,
		"total_cost_cny":   subCost.TotalCNY,
		"compaction_count": childEngine.CompactionCountSnapshot(),
		"usage":            subUsage,
	}
	if len(activeSkills) > 0 {
		summaryPayload["active_skills"] = activeSkills
		if stickySkill {
			summaryPayload["sticky_skill"] = true
		}
	}
	if errText != "" {
		summaryPayload["error"] = errText
	}
	summaryJSON := mustJSONString(summaryPayload)
	_, _ = store.AppendRunEvent(context.Background(), platform.RunEvent{
		RunID:           durableRunID,
		Type:            platform.RunEventFinished,
		Trust:           platform.TrustSystem,
		StopReason:      subtype,
		SurfaceOp:       platform.SurfaceOpMetaOnly,
		DecisionContext: summaryJSON,
		Data:            summaryJSON,
	})
	_ = store.UpdateRunStatus(context.Background(), durableRunID, status, subtype, errText, summaryJSON, nil)
}

// recordSubAgentToolTrace persists a best-effort, redacted summary of one
// sub-agent tool call. traceTaskID is the run's resolved task: an explicit
// req.EngagementTaskID can differ from the UI-active task, and the trace must
// follow the delegated run, not the active task. Errors are swallowed (with a
// short write timeout) so a DB failure can never stall the sub-agent, and the
// trace search tool itself is skipped to avoid recursive trace noise.
func (a *App) recordSubAgentToolTrace(run types.AgentRun, taskID string, ev query.ToolCallEvent) {
	if a == nil || a.platform == nil {
		return
	}
	store := a.platform.Store()
	if store == nil || strings.TrimSpace(taskID) == "" || ev.ToolName == platform.WorkerTraceSearchToolName {
		return
	}
	traceCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _ = store.AddWorkerTrace(traceCtx, platform.WorkerTraceInput{
		TaskID:      taskID,
		WorkerKind:  platform.WorkerKindSubagent,
		WorkerRef:   run.ID,
		WorkerLabel: run.Title,
		AgentRunID:  run.ID,
		ToolUseID:   ev.ToolUseID,
		ToolName:    ev.ToolName,
		ToolInput:   ev.ToolInput,
		ToolOutput:  ev.Output,
		Decision:    ev.Decision,
		Error:       ev.Error,
		IsError:     ev.IsError,
		DurationMs:  ev.DurationMs,
	})
}

// subAgentSkillSections returns the SkillSections callback for one delegated
// run. Intent is matched in decreasing specificity: the delegated prompt first,
// then the run description, then the parent task goal as a fallback. The first
// tier with a trigger wins, so a child explicitly tasked with SSRF or
// auth-boundary gets its own playbook even when the parent goal carries a
// broader, higher-priority keyword such as BOLA. Only the auto-loaded SKILL.md
// section is returned — the sub-agent already gets the Skill catalog through
// the resident Skill tool description. Nothing is injected when no tier
// triggers.
func subAgentSkillSections(agentPrompt, description, taskGoal string) func(string) []string {
	tiers := []string{strings.TrimSpace(agentPrompt), strings.TrimSpace(description), strings.TrimSpace(taskGoal)}
	return func(userText string) []string {
		return tools.SkillAutoLoadedSectionsForTiers(tiers, userText)
	}
}

// agentRunRuntimeID attributes a delegated run to its canonical target
// runtime. AgentTool resolves node aliases before constructing the request;
// falling back to Node also covers callers that construct AgentRunRequest
// directly. Local runs remain empty so Snapshot can attach their owning
// runtime at serialization time.
func agentRunRuntimeID(req tools.AgentRunRequest) string {
	if runtimeID := strings.TrimSpace(req.RuntimeID); runtimeID != "" {
		return runtimeID
	}
	return strings.TrimSpace(req.Node)
}

// maxTurnsForSubAgent resolves delegated-run turns. 0 means unlimited, matching
// the main loop default. The operator can still cap it explicitly with a
// positive global MaxTurns or PWNTERM_SUBAGENT_MAX_TURNS.
func (a *App) maxTurnsForSubAgent() int {
	if raw := strings.TrimSpace(os.Getenv("PWNTERM_SUBAGENT_MAX_TURNS")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			return n
		}
	}
	if a.settings != nil && a.settings.MaxTurns > 0 {
		return a.settings.MaxTurns
	}
	return constants.DefaultSubAgentMaxTurns
}

func (a *App) finishAgentRun(runID, result string, runErr error, ctx context.Context) {
	if a.agentRuns == nil {
		return
	}
	status := types.AgentRunCompleted
	errText := ""
	if runErr != nil {
		errText = runErr.Error()
		if ctx != nil && ctx.Err() != nil {
			status = types.AgentRunCancelled
		} else {
			status = types.AgentRunFailed
		}
	}
	summary := truncateAgentText(strings.TrimSpace(result), 600)
	a.agentRuns.Update(runID, func(r *types.AgentRun) {
		r.Status = status
		r.Error = truncateAgentText(errText, 400)
		r.ResultSummary = summary
		r.CurrentInput = ""
		now := time.Now()
		r.EndedAt = &now
	})
}

func (a *App) handleAgentStreamEvent(runID string, ev map[string]string) {
	if a.agentRuns == nil {
		return
	}
	switch strings.TrimSpace(ev["subtype"]) {
	case "tool_start":
		name := strings.TrimSpace(ev["name"])
		input := truncateAgentText(ev["input"], 300)
		run, _ := a.agentRuns.Update(runID, func(r *types.AgentRun) {
			r.CurrentTool = name
			r.CurrentInput = input
		})
		if run.ID == "" {
			return
		}
		entryID := "agentstep_" + runID + "_" + strings.TrimSpace(ev["tool_use_id"])
		if strings.TrimSpace(ev["tool_use_id"]) == "" {
			entryID = fmt.Sprintf("agentstep_%s_%d", runID, time.Now().UnixNano())
		}
		a.publishAgentEntry(run, daemon.LiveTurnEntry{
			ID:        entryID,
			Kind:      "tool",
			ToolName:  name,
			ToolInput: input,
		})
	case "tool_running":
		name := strings.TrimSpace(ev["name"])
		input := truncateAgentText(ev["input"], 300)
		a.agentRuns.Update(runID, func(r *types.AgentRun) {
			if name != "" {
				r.CurrentTool = name
			}
			r.CurrentInput = input
		})
	}
}

func (a *App) handleAgentToolResult(runID string, ev query.ToolCallEvent) {
	if a.agentRuns == nil {
		return
	}
	run, ok := a.agentRuns.Update(runID, func(r *types.AgentRun) {
		r.ToolUseCount++
		if strings.TrimSpace(ev.ToolName) != "" {
			r.CurrentTool = ev.ToolName
		}
		r.CurrentInput = ""
	})
	if !ok {
		return
	}
	entryID := "agentstep_" + runID + "_" + strings.TrimSpace(ev.ToolUseID)
	if strings.TrimSpace(ev.ToolUseID) == "" {
		entryID = fmt.Sprintf("agentstep_%s_%d", runID, time.Now().UnixNano())
	}
	a.publishAgentEntry(run, daemon.LiveTurnEntry{
		ID:         entryID,
		Kind:       "tool",
		ToolName:   ev.ToolName,
		ToolInput:  truncateAgentText(ev.ToolInput, 1200),
		ToolOutput: truncateAgentText(ev.Output, 4000),
		DurationMs: ev.DurationMs,
		IsError:    ev.Error != "",
	})
}

func (a *App) publishAgentEntry(run types.AgentRun, entry daemon.LiveTurnEntry) {
	entry.AgentRunID = run.ID
	entry.AgentName = run.Title
	entry.Depth = 1
	entry.TaskID = run.ParentTaskID
	entry.IssueKey = run.IssueKey
	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now()
	}
	a.ensureLiveBuffer().UpsertEntry(entry)
}

func truncateAgentText(value string, maxRunes int) string {
	value = strings.TrimSpace(value)
	if maxRunes <= 0 {
		return value
	}
	runes := []rune(value)
	if len(runes) <= maxRunes {
		return value
	}
	return string(runes[:maxRunes]) + "…"
}
