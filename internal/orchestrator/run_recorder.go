package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/query"
)

const schedulerColdArtifactThreshold = 16 * 1024

// schedulerRunRecorder persists full 2.0 event-sourced trajectories, safe-point
// checkpoints, attempt ledgers, and cold raw-output artifacts for autonomous
// Planner, Challenger, Verifier, and Hypothesis Branch Worker runs.
type schedulerRunRecorder struct {
	store  *platform.Store
	taskID string

	mu       sync.Mutex
	attempts map[string]platform.AttemptRecord
}

func newSchedulerRunRecorder(store *platform.Store, taskID string) *schedulerRunRecorder {
	if store == nil {
		return nil
	}
	return &schedulerRunRecorder{
		store:    store,
		taskID:   strings.TrimSpace(taskID),
		attempts: make(map[string]platform.AttemptRecord),
	}
}

func (r *schedulerRunRecorder) AppendEvent(ctx context.Context, ev query.EventEnvelope) (query.EventEnvelope, error) {
	saved, err := r.store.AppendRunEvent(ctx, platform.RunEvent{
		RunID:           ev.RunID,
		Type:            ev.Type,
		Time:            ev.Time,
		Trust:           ev.Trust,
		Tool:            ev.Tool,
		Technique:       ev.Technique,
		IdempotencyKey:  ev.IdempotencyKey,
		InputHash:       ev.InputHash,
		StopReason:      ev.StopReason,
		ResultRefs:      ev.ResultRefs,
		WorldRev:        ev.WorldRev,
		SurfaceOp:       ev.SurfaceOp,
		DecisionContext: ev.DecisionContext,
		Data:            ev.Data,
	})
	if err != nil {
		return ev, err
	}
	ev.Seq = saved.Seq
	ev.Time = saved.Time
	return ev, nil
}

func (r *schedulerRunRecorder) ListEvents(ctx context.Context, runID string, fromSeq int64) ([]query.EventEnvelope, error) {
	events, err := r.store.ListRunEvents(ctx, runID, fromSeq, 0)
	if err != nil {
		return nil, err
	}
	out := make([]query.EventEnvelope, 0, len(events))
	for _, ev := range events {
		out = append(out, query.EventEnvelope{
			RunID:           ev.RunID,
			Seq:             ev.Seq,
			Type:            ev.Type,
			Time:            ev.Time,
			Trust:           ev.Trust,
			Tool:            ev.Tool,
			Technique:       ev.Technique,
			IdempotencyKey:  ev.IdempotencyKey,
			InputHash:       ev.InputHash,
			StopReason:      ev.StopReason,
			ResultRefs:      ev.ResultRefs,
			WorldRev:        ev.WorldRev,
			SurfaceOp:       ev.SurfaceOp,
			DecisionContext: ev.DecisionContext,
			Data:            ev.Data,
		})
	}
	return out, nil
}

func (r *schedulerRunRecorder) SaveCheckpoint(ctx context.Context, cp query.CheckpointRecord) (query.CheckpointRecord, error) {
	pending := make([]platform.PendingToolIntent, 0, len(cp.PendingActions))
	for _, p := range cp.PendingActions {
		pending = append(pending, platform.PendingToolIntent{
			EventSeq:       p.EventSeq,
			ToolUseID:      p.ToolUseID,
			ToolName:       p.ToolName,
			SideEffectKind: p.SideEffectKind,
			IdempotencyKey: p.IdempotencyKey,
			InputHash:      p.InputHash,
		})
	}
	saved, err := r.store.SaveRunCheckpoint(ctx, platform.RunCheckpoint{
		ID:               cp.ID,
		RunID:            cp.RunID,
		Seq:              cp.Seq,
		SurfaceStartSeq:  cp.SurfaceStartSeq,
		SummaryJSON:      cp.SummaryJSON,
		WorldRev:         cp.WorldRev,
		PendingActions:   pending,
		BudgetUsageJSON:  cp.BudgetUsageJSON,
		PromptPrefixHash: cp.PromptPrefixHash,
	}, 5)
	if err != nil {
		return cp, err
	}
	cp.ID = saved.ID
	return cp, nil
}

func (r *schedulerRunRecorder) LatestCheckpoint(ctx context.Context, runID string) (*query.CheckpointRecord, bool, []string, error) {
	cp, fellBack, warnings, err := r.store.LatestValidCheckpoint(ctx, runID)
	if errors.Is(err, platform.ErrNotFound) {
		return nil, false, warnings, nil
	}
	if err != nil {
		return nil, fellBack, warnings, err
	}
	pending := make([]query.UnclosedToolIntent, 0, len(cp.PendingActions))
	for _, p := range cp.PendingActions {
		pending = append(pending, query.UnclosedToolIntent{
			EventSeq:       p.EventSeq,
			ToolUseID:      p.ToolUseID,
			ToolName:       p.ToolName,
			SideEffectKind: p.SideEffectKind,
			IdempotencyKey: p.IdempotencyKey,
			InputHash:      p.InputHash,
		})
	}
	return &query.CheckpointRecord{
		ID:               cp.ID,
		RunID:            cp.RunID,
		Seq:              cp.Seq,
		SurfaceStartSeq:  cp.SurfaceStartSeq,
		SummaryJSON:      cp.SummaryJSON,
		WorldRev:         cp.WorldRev,
		PendingActions:   pending,
		BudgetUsageJSON:  cp.BudgetUsageJSON,
		PromptPrefixHash: cp.PromptPrefixHash,
	}, fellBack, warnings, nil
}

func (r *schedulerRunRecorder) FindIdempotentResult(ctx context.Context, runID, idempotencyKey string) (string, bool, bool, error) {
	ev, found, err := r.store.FindCompletedIdempotentToolResult(ctx, runID, idempotencyKey)
	if err != nil || !found {
		return "", false, false, err
	}
	var payload struct {
		IsError bool            `json:"is_error"`
		Block   json.RawMessage `json:"block"`
	}
	if json.Unmarshal([]byte(ev.Data), &payload) == nil && len(payload.Block) > 0 {
		var block struct {
			Content string `json:"content"`
			IsError bool   `json:"is_error"`
		}
		if json.Unmarshal(payload.Block, &block) == nil {
			return block.Content, block.IsError || payload.IsError, true, nil
		}
	}
	return ev.Data, false, true, nil
}

func (r *schedulerRunRecorder) OnToolIntent(ctx context.Context, runID, _, toolName, _, _, inputHash string, rawInput json.RawMessage) (query.CapturedToolSideEffect, error) {
	var capOut query.CapturedToolSideEffect
	if r.taskID == "" {
		return capOut, nil
	}
	cls := platform.ClassifyToolAction(toolName, rawInput)
	targetAddr := ""
	if len(cls.Targets) > 0 {
		targetAddr = cls.Targets[0]
	}
	tech := cls.Technique
	if tech == "" {
		tech = platform.TechniqueNonTarget
	}
	if priorCount, priorStatus, perr := r.store.PriorFailedAttempts(ctx, r.taskID, targetAddr, tech, inputHash); perr == nil && priorCount > 0 {
		capOut.PriorFailCount = priorCount
		capOut.PriorFailStatus = priorStatus
	}
	noise := cls.NoiseLevel
	if noise == "" {
		noise = "low"
	}
	att, err := r.store.RecordAttempt(ctx, platform.AttemptRecord{
		TaskID:     r.taskID,
		RunID:      runID,
		TargetAddr: targetAddr,
		Technique:  tech,
		Tool:       toolName,
		InputHash:  inputHash,
		Result:     "pending",
		NoiseLevel: noise,
	})
	if err != nil {
		return capOut, nil
	}
	r.mu.Lock()
	r.attempts[att.ID] = att
	r.mu.Unlock()
	capOut.AttemptID = att.ID
	return capOut, nil
}

func (r *schedulerRunRecorder) OnToolCompleted(ctx context.Context, _, attemptID, toolName, rawOutput string, isError bool) (query.CapturedToolSideEffect, error) {
	var capOut query.CapturedToolSideEffect
	capOut.AttemptID = attemptID

	if r.taskID != "" && len(rawOutput) > schedulerColdArtifactThreshold {
		if art, aerr := r.store.SaveArtifact(ctx, platform.Artifact{
			TaskID:           r.taskID,
			ToolName:         toolName,
			Kind:             "raw_output",
			DistilledSummary: truncateSchedulerSummary(rawOutput, 200),
		}, []byte(rawOutput)); aerr == nil {
			capOut.ArtifactID = art.ID
			capOut.ArtifactSHA256 = art.SHA256
		}
	}

	if attemptID != "" {
		r.mu.Lock()
		att, ok := r.attempts[attemptID]
		delete(r.attempts, attemptID)
		r.mu.Unlock()
		if ok {
			att.EndedAt = time.Now().UTC()
			if capOut.ArtifactID != "" {
				att.ArtifactID = capOut.ArtifactID
			}
			if isError {
				lower := strings.ToLower(rawOutput)
				if strings.Contains(lower, "roe") || strings.Contains(lower, "scope denied") {
					att.Result = "blocked"
				} else {
					att.Result = "failed"
				}
			} else {
				att.Result = "succeeded"
			}
			_, _ = r.store.RecordAttempt(ctx, att)
		}
	}
	return capOut, nil
}

func truncateSchedulerSummary(s string, max int) string {
	s = strings.TrimSpace(s)
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max]) + "…"
}

func schedulerJSONString(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func primaryTargetModel(targets []query.ModelTarget) string {
	for _, t := range targets {
		if m := strings.TrimSpace(t.Model); m != "" {
			return m
		}
	}
	return ""
}

func (s *Scheduler) emitTraceEvent(ev query.TraceEvent) {
	if s != nil && s.cfg.OnTrace != nil {
		s.cfg.OnTrace(ev)
		return
	}
	if tracePath := strings.TrimSpace(os.Getenv("PWNTERM_TRACE_FILE")); tracePath != "" {
		_ = query.WriteTraceEventFile(tracePath, ev)
	}
}

func (s *Scheduler) resolveParentRunID(ctx context.Context, rt *runningTask, taskID string) string {
	if rt != nil {
		if root := rt.getRootRunID(); root != "" {
			return root
		}
	}
	if s == nil || s.cfg.Platform == nil || s.cfg.Platform.Store() == nil || strings.TrimSpace(taskID) == "" {
		return ""
	}
	if latest, err := s.cfg.Platform.Store().LatestRun(ctx, taskID); err == nil && latest.Kind == platform.RunKindMain {
		return latest.ID
	}
	return ""
}

func (s *Scheduler) startChildRun(ctx context.Context, rt *runningTask, taskID, kind, role, modelID, sessionID, hypothesisID string) (string, string, query.RunRecorder) {
	if s == nil || s.cfg.Platform == nil || s.cfg.Platform.Store() == nil {
		return "", "", nil
	}
	store := s.cfg.Platform.Store()
	parentRunID := s.resolveParentRunID(ctx, rt, taskID)
	roeHash := ""
	if strings.TrimSpace(taskID) != "" {
		if rv, err := store.GetActiveRoE(ctx, taskID); err == nil {
			roeHash = rv.Hash
		}
	}
	run, err := store.CreateRun(ctx, platform.Run{
		TaskID:      taskID,
		ParentRunID: parentRunID,
		Kind:        kind,
		Status:      platform.RunStatusRunning,
		ModelID:     modelID,
		RoEHash:     roeHash,
	})
	if err != nil {
		return "", parentRunID, nil
	}
	if rt != nil && kind == platform.RunKindPlanner && rt.getRootRunID() == "" {
		if parentRunID != "" {
			rt.setRootRunID(parentRunID)
		} else {
			rt.setRootRunID(run.ID)
		}
	}
	startPayload := map[string]any{
		"model":      modelID,
		"agent_role": role,
		"kind":       kind,
		"task_id":    taskID,
		"session_id": sessionID,
	}
	if parentRunID != "" {
		startPayload["parent_run_id"] = parentRunID
	}
	if hypothesisID != "" {
		startPayload["hypothesis_id"] = hypothesisID
	}
	metaJSON := schedulerJSONString(startPayload)
	_, _ = store.AppendRunEvent(ctx, platform.RunEvent{
		RunID:           run.ID,
		Type:            platform.RunEventStarted,
		Trust:           platform.TrustSystem,
		SurfaceOp:       platform.SurfaceOpMetaOnly,
		DecisionContext: metaJSON,
		Data:            metaJSON,
	})
	return run.ID, parentRunID, newSchedulerRunRecorder(store, taskID)
}

func (s *Scheduler) finalizeChildRun(runID, role, hypothesisID, overrideStatus, overrideSubtype string, engine *query.QueryEngine, res query.ResultMessage, runErr error) {
	if s == nil || s.cfg.Platform == nil || s.cfg.Platform.Store() == nil || strings.TrimSpace(runID) == "" {
		return
	}
	store := s.cfg.Platform.Store()
	status := platform.RunStatusCompleted
	subtype := res.Subtype
	if subtype == "" {
		subtype = "success"
	}
	errText := ""
	if runErr != nil {
		errText = runErr.Error()
	}
	if overrideStatus != "" {
		status = overrideStatus
		if overrideSubtype != "" {
			subtype = overrideSubtype
		}
	} else if res.IsError || runErr != nil {
		switch res.Subtype {
		case "interrupted":
			status = platform.RunStatusInterrupted
		case platform.ResultSubtypeRefused:
			status = platform.RunStatusRefused
		case platform.ResultSubtypeBlocked:
			status = platform.RunStatusBlocked
		case platform.ResultSubtypeNeedsOperator:
			status = platform.RunStatusNeedsOperator
		default:
			status = platform.RunStatusFailed
		}
		if errText == "" && strings.TrimSpace(res.Result) != "" {
			errText = strings.TrimSpace(res.Result)
		}
	}

	var usage query.Usage
	var cost query.CostState
	var apiDur int64
	var numTurns, compactions int
	var activeSkills []string
	var stickySkill bool
	if engine != nil {
		usage = engine.UsageSnapshot()
		cost = engine.CostSnapshot()
		apiDur = engine.APIDurationMsSnapshot()
		numTurns = engine.NumTurnsSnapshot()
		compactions = engine.CompactionCountSnapshot()
		activeSkills, stickySkill = engine.ActiveSkillsSnapshot()
	}
	if res.NumTurns > numTurns {
		numTurns = res.NumTurns
	}
	if res.TotalCostUsd > cost.TotalUSD {
		cost.TotalUSD = res.TotalCostUsd
	}
	if res.TotalCostCny > cost.TotalCNY {
		cost.TotalCNY = res.TotalCostCny
	}

	usageSummary := map[string]any{
		"agent_role":       role,
		"status":           status,
		"subtype":          subtype,
		"num_turns":        numTurns,
		"duration_ms":      res.DurationMs,
		"duration_api_ms":  apiDur,
		"total_cost_usd":   cost.TotalUSD,
		"total_cost_cny":   cost.TotalCNY,
		"compaction_count": compactions,
		"usage":            usage,
	}
	if hypothesisID != "" {
		usageSummary["hypothesis_id"] = hypothesisID
	}
	if len(activeSkills) > 0 {
		usageSummary["active_skills"] = activeSkills
		if stickySkill {
			usageSummary["sticky_skill"] = true
		}
	}
	if errText != "" {
		usageSummary["error"] = errText
	}
	summaryJSON := schedulerJSONString(usageSummary)
	_, _ = store.AppendRunEvent(context.Background(), platform.RunEvent{
		RunID:           runID,
		Type:            platform.RunEventFinished,
		Trust:           platform.TrustSystem,
		StopReason:      subtype,
		SurfaceOp:       platform.SurfaceOpMetaOnly,
		DecisionContext: summaryJSON,
		Data:            summaryJSON,
	})
	_ = store.UpdateRunStatus(context.Background(), runID, status, subtype, errText, summaryJSON, nil)
}
