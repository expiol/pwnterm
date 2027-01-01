package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/prompt"
	"github.com/expiol/pwnterm/internal/query"
	rtpkg "github.com/expiol/pwnterm/internal/runtime"
	"github.com/expiol/pwnterm/internal/sanitize"
	"github.com/expiol/pwnterm/internal/storage"
	"github.com/expiol/pwnterm/internal/tools"
)

const (
	defaultRunLeaseTTL       = 45 * time.Second
	defaultRunLeaseHeartbeat = 15 * time.Second
	coldArtifactThreshold    = 16 * 1024
)

// =============================================================================
// 1. SessionManager <-> platform.Store Persistence Bridge (SESS-04 / SESS-06)
// =============================================================================

type storeRuntimePersistence struct {
	store *platform.Store
}

func newStoreRuntimePersistence(store *platform.Store) rtpkg.Persistence {
	if store == nil {
		return nil
	}
	return &storeRuntimePersistence{store: store}
}

func (p *storeRuntimePersistence) PutBlob(ctx context.Context, raw []byte) (string, string, error) {
	return p.store.PutBlob(ctx, raw)
}

func (p *storeRuntimePersistence) UpsertSessionRecord(ctx context.Context, rec rtpkg.SessionRecord) error {
	return p.store.UpsertStoredSession(ctx, platform.StoredSession{
		ID:          rec.ID,
		TaskID:      rec.TaskID,
		OwnerRunID:  rec.OwnerRunID,
		Backend:     rec.Backend,
		TargetScope: rec.TargetScope,
		Name:        rec.Name,
		Purpose:     rec.Purpose,
		Command:     rec.Command,
		TmuxSession: rec.TmuxSession,
		PID:         rec.PID,
		PGID:        rec.PGID,
		Rows:        rec.Rows,
		Cols:        rec.Cols,
		Status:      rec.Status,
		ExitCode:    rec.ExitCode,
		LastSeq:     rec.LastSeq,
		LastSeen:    rec.LastSeen,
		ExpiresAt:   rec.ExpiresAt,
		CreatedAt:   rec.CreatedAt,
	})
}

func (p *storeRuntimePersistence) ListSessionRecords(ctx context.Context, taskID string) ([]rtpkg.SessionRecord, error) {
	stored, err := p.store.ListStoredSessions(ctx, taskID)
	if err != nil {
		return nil, err
	}
	out := make([]rtpkg.SessionRecord, 0, len(stored))
	for _, s := range stored {
		out = append(out, rtpkg.SessionRecord{
			ID:          s.ID,
			TaskID:      s.TaskID,
			OwnerRunID:  s.OwnerRunID,
			Backend:     s.Backend,
			TargetScope: s.TargetScope,
			Name:        s.Name,
			Purpose:     s.Purpose,
			Command:     s.Command,
			TmuxSession: s.TmuxSession,
			PID:         s.PID,
			PGID:        s.PGID,
			Rows:        s.Rows,
			Cols:        s.Cols,
			Status:      s.Status,
			ExitCode:    s.ExitCode,
			LastSeq:     s.LastSeq,
			LastSeen:    s.LastSeen,
			ExpiresAt:   s.ExpiresAt,
			CreatedAt:   s.CreatedAt,
		})
	}
	return out, nil
}

func (*storeRuntimePersistence) InlineSessionChunks() bool { return true }

func (p *storeRuntimePersistence) AppendSessionChunkRecord(ctx context.Context, chunk rtpkg.ChunkRecord) (int64, error) {
	return p.store.AppendStoredSessionChunk(ctx, platform.StoredSessionChunk{
		SessionID:    chunk.SessionID,
		Seq:          chunk.Seq,
		StartOffset:  chunk.StartOffset,
		EndOffset:    chunk.EndOffset,
		RawBlobRef:   chunk.RawBlobRef,
		RawText:      chunk.RawText,
		SHA256:       chunk.SHA256,
		StrippedText: chunk.StrippedText,
		EventsJSON:   chunk.EventsJSON,
		CreatedAt:    chunk.CreatedAt,
	})
}

func (p *storeRuntimePersistence) ReadSessionChunkRecords(ctx context.Context, sessionID string, afterSeq int64, limit int) ([]rtpkg.ChunkRecord, error) {
	chunks, err := p.store.ReadStoredSessionChunks(ctx, sessionID, afterSeq, limit)
	if err != nil {
		return nil, err
	}
	out := make([]rtpkg.ChunkRecord, 0, len(chunks))
	for _, c := range chunks {
		out = append(out, rtpkg.ChunkRecord{
			SessionID:    c.SessionID,
			Seq:          c.Seq,
			StartOffset:  c.StartOffset,
			EndOffset:    c.EndOffset,
			RawBlobRef:   c.RawBlobRef,
			RawText:      c.RawText,
			SHA256:       c.SHA256,
			StrippedText: c.StrippedText,
			EventsJSON:   c.EventsJSON,
			CreatedAt:    c.CreatedAt,
		})
	}
	return out, nil
}

func (p *storeRuntimePersistence) UpsertListenerRecord(ctx context.Context, rec rtpkg.ListenerRecord) error {
	return p.store.UpsertStoredListener(ctx, platform.StoredListener{
		ID:         rec.ID,
		TaskID:     rec.TaskID,
		RunID:      rec.RunID,
		SessionID:  rec.SessionID,
		Protocol:   rec.Protocol,
		BindAddr:   rec.BindAddr,
		Port:       rec.Port,
		PID:        rec.PID,
		Status:     rec.Status,
		EventsJSON: rec.EventsJSON,
		CreatedAt:  rec.CreatedAt,
		ClosedAt:   rec.ClosedAt,
	})
}

func (p *storeRuntimePersistence) ListListenerRecords(ctx context.Context, taskID string) ([]rtpkg.ListenerRecord, error) {
	stored, err := p.store.ListStoredListeners(ctx, taskID)
	if err != nil {
		return nil, err
	}
	out := make([]rtpkg.ListenerRecord, 0, len(stored))
	for _, l := range stored {
		out = append(out, rtpkg.ListenerRecord{
			ID:         l.ID,
			TaskID:     l.TaskID,
			RunID:      l.RunID,
			SessionID:  l.SessionID,
			Protocol:   l.Protocol,
			BindAddr:   l.BindAddr,
			Port:       l.Port,
			PID:        l.PID,
			Status:     l.Status,
			EventsJSON: l.EventsJSON,
			CreatedAt:  l.CreatedAt,
			ClosedAt:   l.ClosedAt,
		})
	}
	return out, nil
}

// =============================================================================
// 2. Durable RunRecorder + Lease Heartbeat + Host Auto-Capture (RUN-01..05, WLD-01)
// =============================================================================

type storeRunRecorder struct {
	app   *App
	store *platform.Store

	mu       sync.Mutex
	attempts map[string]platform.AttemptRecord
}

func newStoreRunRecorder(app *App, store *platform.Store) *storeRunRecorder {
	if store == nil {
		return nil
	}
	return &storeRunRecorder{
		app:      app,
		store:    store,
		attempts: make(map[string]platform.AttemptRecord),
	}
}

func (r *storeRunRecorder) AppendEvent(ctx context.Context, ev query.EventEnvelope) (query.EventEnvelope, error) {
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

func (r *storeRunRecorder) ListEvents(ctx context.Context, runID string, fromSeq int64) ([]query.EventEnvelope, error) {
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

func (r *storeRunRecorder) SaveCheckpoint(ctx context.Context, cp query.CheckpointRecord) (query.CheckpointRecord, error) {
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

func (r *storeRunRecorder) LatestCheckpoint(ctx context.Context, runID string) (*query.CheckpointRecord, bool, []string, error) {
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

func (r *storeRunRecorder) FindIdempotentResult(ctx context.Context, runID, idempotencyKey string) (string, bool, bool, error) {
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

func (r *storeRunRecorder) taskIDForRun(ctx context.Context, runID string) string {
	scope := tools.ProxyRunScopeFrom(ctx)
	if scope.Delegated {
		if scoped := strings.TrimSpace(scope.TaskID); scoped != "" {
			return scoped
		}
		if r != nil && r.store != nil && strings.TrimSpace(runID) != "" {
			if run, err := r.store.GetRun(ctx, runID); err == nil {
				return strings.TrimSpace(run.TaskID)
			}
		}
		// Never fall back to r.app.activeTaskID() for an unbound delegated sub-agent!
		return ""
	}
	if r != nil && r.store != nil && strings.TrimSpace(runID) != "" {
		if run, err := r.store.GetRun(ctx, runID); err == nil && strings.TrimSpace(run.TaskID) != "" {
			return strings.TrimSpace(run.TaskID)
		}
	}
	if r != nil && r.app != nil {
		return r.app.activeTaskID()
	}
	return ""
}

func (r *storeRunRecorder) OnToolIntent(ctx context.Context, runID, toolUseID, toolName, sideEffectKind, idempotencyKey, inputHash string, rawInput json.RawMessage) (query.CapturedToolSideEffect, error) {
	var capOut query.CapturedToolSideEffect
	taskID := r.taskIDForRun(ctx, runID)
	if taskID == "" {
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
	if priorCount, priorStatus, perr := r.store.PriorFailedAttempts(ctx, taskID, targetAddr, tech, inputHash); perr == nil && priorCount > 0 {
		capOut.PriorFailCount = priorCount
		capOut.PriorFailStatus = priorStatus
	}
	noise := cls.NoiseLevel
	if noise == "" {
		noise = "low"
	}
	att, err := r.store.RecordAttempt(ctx, platform.AttemptRecord{
		TaskID:     taskID,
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

func (r *storeRunRecorder) OnToolCompleted(ctx context.Context, runID, attemptID, toolName, rawOutput string, isError bool) (query.CapturedToolSideEffect, error) {
	var capOut query.CapturedToolSideEffect
	capOut.AttemptID = attemptID

	taskID := r.taskIDForRun(ctx, runID)

	// Track untrusted target data taint & scan for prompt-injection payloads (TRUST-03 / TRUST-04),
	// attributing detection signals and policy decisions strictly to (runID, taskID).
	if r.app != nil {
		r.app.observeToolOutputForTaintScoped(ctx, runID, taskID, toolName, rawOutput)
	}

	if taskID != "" && len(rawOutput) > coldArtifactThreshold {
		if art, aerr := r.store.SaveArtifact(ctx, platform.Artifact{
			TaskID:           taskID,
			ToolName:         toolName,
			Kind:             "raw_output",
			DistilledSummary: truncateForSummary(rawOutput, 200),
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
				if strings.Contains(strings.ToLower(rawOutput), "roe") || strings.Contains(strings.ToLower(rawOutput), "scope denied") {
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

func truncateForSummary(s string, max int) string {
	s = strings.TrimSpace(s)
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max]) + "…"
}

// ensureActiveRun creates or re-activates a durable Run row in SQLite and starts
// its TTL lease heartbeat so `pwnterm resume` can deterministically recover from
// any process crash or SIGKILL.
func (a *App) ensureActiveRun(ctx context.Context) (string, error) {
	if a.platform == nil {
		return "", nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	a.runMu.Lock()
	if a.activeRunID != "" {
		id := a.activeRunID
		a.runMu.Unlock()
		return id, nil
	}
	a.runMu.Unlock()
	// A run always belongs to a durable conversation. Ensure it exists before
	// creating the run so runs.session_id is never empty for new runs.
	conv, err := a.ensureConversation(ctx)
	if err != nil {
		return "", err
	}
	a.runMu.Lock()
	defer a.runMu.Unlock()

	if a.activeRunID != "" {
		return a.activeRunID, nil
	}
	store := a.platform.Store()
	taskID := a.activeTaskID()
	if taskID == "" {
		taskID = strings.TrimSpace(conv.TaskID)
	}
	roeHash := ""
	if taskID != "" {
		if rv, err := store.GetActiveRoE(ctx, taskID); err == nil {
			roeHash = rv.Hash
		}
	}
	prof := prompt.ResolveProfile(a.effectivePromptProfile(), a.effective.ProviderID, a.effective.BaseURL, a.effective.Model)
	run, err := store.CreateRun(ctx, platform.Run{
		TaskID:        taskID,
		SessionID:     conv.ID,
		RuntimeID:     a.localRuntimeID(),
		Kind:          platform.RunKindMain,
		Status:        platform.RunStatusRunning,
		ModelID:       a.effective.Model,
		PromptProfile: string(prof.ID),
		RoEHash:       roeHash,
	})
	if err != nil {
		return "", err
	}
	a.activeRunID = run.ID
	a.startRunLeaseLocked(run.ID)
	_, _ = store.AppendRunEvent(ctx, platform.RunEvent{
		RunID:     run.ID,
		Type:      platform.RunEventStarted,
		Trust:     platform.TrustSystem,
		SurfaceOp: platform.SurfaceOpMetaOnly,
		Data:      mustJSONString(map[string]any{"model": run.ModelID, "profile": run.PromptProfile, "task_id": taskID, "session_id": run.SessionID, "runtime_id": run.RuntimeID}),
	})
	return run.ID, nil
}

func (a *App) startRunLeaseLocked(runID string) {
	if a.platform == nil || strings.TrimSpace(runID) == "" {
		return
	}
	if a.leaseCancel != nil {
		a.leaseCancel()
		a.leaseCancel = nil
	}
	owner := fmt.Sprintf("pid:%d:session:%s", os.Getpid(), a.sessionID)
	resource := "run:" + runID
	_, _ = a.platform.Store().AcquireLease(context.Background(), resource, owner, runID, defaultRunLeaseTTL, time.Now().UTC())
	hbCtx, cancel := context.WithCancel(a.ctx)
	a.leaseCancel = cancel
	a.leaseOwner = owner
	go func() {
		ticker := time.NewTicker(defaultRunLeaseHeartbeat)
		defer ticker.Stop()
		for {
			select {
			case <-hbCtx.Done():
				return
			case <-ticker.C:
				_, _ = a.platform.Store().RenewLease(context.Background(), resource, owner, defaultRunLeaseTTL, time.Now().UTC())
			}
		}
	}()
}

func (a *App) finalizeRunResult(res *query.ResultMessage) {
	if a == nil || a.platform == nil {
		return
	}
	a.runMu.Lock()
	runID := a.activeRunID
	a.runMu.Unlock()
	if runID == "" {
		return
	}
	store := a.platform.Store()
	status := platform.RunStatusCompleted
	subtype := platform.ResultSubtypeVerified
	errText := ""
	if res != nil {
		if res.Subtype != "" && res.Subtype != "success" {
			subtype = res.Subtype
		}
		if res.IsError {
			errText = resultErrorText(*res)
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
		} else if terminalStatus := terminalRunStatusForSubtype(res.Subtype); terminalStatus != "" {
			// Terminal model outcomes (provider content-filter refusals, blocked
			// prompts, operator hand-offs) must survive the goal gate. Otherwise
			// a refused run with unverified criteria is persisted as plain
			// "partial" and run history/analytics loses why it stopped.
			status = terminalStatus
		} else if tid := a.activeTaskID(); tid != "" {
			// The gate is authoritative even when no acceptance criteria exist:
			// a task with zero criteria still needs trusted-verified evidence
			// before its run may be recorded as verified.
			if gate, gerr := store.EvaluateGoalGate(context.Background(), tid); gerr == nil && !gate.Allowed {
				status = platform.RunStatusPartial
				subtype = gate.RecommendedStatus
			}
		}
	}
	var usage query.Usage
	var ownUsage query.Usage
	var childUsage query.Usage
	var cost query.CostState
	var childCost query.CostState
	var childRuns, compactions, numTurns int
	var apiDur int64
	var activeSkills []string
	var stickySkill bool
	a.engineMu.RLock()
	eng := a.queryEngine
	a.engineMu.RUnlock()
	if eng != nil {
		usage = eng.UsageSnapshot()
		ownUsage = eng.OwnUsageSnapshot()
		childUsage, childCost, childRuns, _ = eng.ChildrenUsageSnapshot()
		cost = eng.CostSnapshot()
		apiDur = eng.APIDurationMsSnapshot()
		numTurns = eng.NumTurnsSnapshot()
		compactions = eng.CompactionCountSnapshot()
		activeSkills, stickySkill = eng.ActiveSkillsSnapshot()
	}
	var durationMs int64
	if res != nil {
		durationMs = res.DurationMs
		if res.DurationApiMs > apiDur {
			apiDur = res.DurationApiMs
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
	}
	usagePayload := map[string]any{
		"agent_role":       "main",
		"status":           status,
		"subtype":          subtype,
		"num_turns":        numTurns,
		"duration_ms":      durationMs,
		"duration_api_ms":  apiDur,
		"total_cost_usd":   cost.TotalUSD,
		"total_cost_cny":   cost.TotalCNY,
		"compaction_count": compactions,
		"usage":            usage,
	}
	if childRuns > 0 {
		usagePayload["child_runs"] = childRuns
		usagePayload["own_usage"] = ownUsage
		usagePayload["children_usage"] = childUsage
		usagePayload["children_cost_usd"] = childCost.TotalUSD
		if childCost.TotalCNY > 0 {
			usagePayload["children_cost_cny"] = childCost.TotalCNY
		}
	}
	if len(activeSkills) > 0 {
		usagePayload["active_skills"] = activeSkills
		if stickySkill {
			usagePayload["sticky_skill"] = true
		}
	}
	if errText != "" {
		usagePayload["error"] = errText
	}
	usageJSON := mustJSONString(usagePayload)
	_, _ = store.AppendRunEvent(context.Background(), platform.RunEvent{
		RunID:           runID,
		Type:            platform.RunEventFinished,
		Trust:           platform.TrustSystem,
		StopReason:      subtype,
		SurfaceOp:       platform.SurfaceOpMetaOnly,
		DecisionContext: usageJSON,
		Data:            usageJSON,
	})
	_ = store.UpdateRunStatus(context.Background(), runID, status, subtype, errText, usageJSON, nil)
	if a.config != nil && a.config.PrintMode {
		a.releaseRunLease()
	}
}

// terminalRunStatusForSubtype maps non-error terminal result subtypes to the
// run lifecycle status that explains why the run stopped. Success/partial and
// non-terminal subtypes return "" so the goal gate still decides.
func terminalRunStatusForSubtype(subtype string) string {
	switch strings.TrimSpace(subtype) {
	case platform.ResultSubtypeRefused:
		return platform.RunStatusRefused
	case platform.ResultSubtypeBlocked:
		return platform.RunStatusBlocked
	case platform.ResultSubtypeNeedsOperator:
		return platform.RunStatusNeedsOperator
	case "interrupted":
		return platform.RunStatusInterrupted
	default:
		return ""
	}
}

func (a *App) closeActiveRunOnTaskChange(reason string) {
	if a == nil {
		return
	}
	a.runMu.Lock()
	oldRunID := a.activeRunID
	owner := a.leaseOwner
	if a.leaseCancel != nil {
		a.leaseCancel()
		a.leaseCancel = nil
	}
	a.activeRunID = ""
	a.leaseOwner = ""
	a.runMu.Unlock()

	a.setQueryEngineRunID("")

	if a.platform == nil || a.platform.Store() == nil || oldRunID == "" {
		return
	}
	store := a.platform.Store()
	if owner != "" {
		_ = store.ReleaseLease(context.Background(), "run:"+oldRunID, owner)
	}
	var usage query.Usage
	var cost query.CostState
	if eng := a.QueryEngine(); eng != nil {
		usage = eng.UsageSnapshot()
		cost = eng.CostSnapshot()
	}
	summary := mustJSONString(map[string]any{
		"agent_role":     "main",
		"status":         platform.RunStatusCompleted,
		"subtype":        reason,
		"total_cost_usd": cost.TotalUSD,
		"total_cost_cny": cost.TotalCNY,
		"usage":          usage,
	})
	_, _ = store.AppendRunEvent(context.Background(), platform.RunEvent{
		RunID:           oldRunID,
		Type:            platform.RunEventFinished,
		Trust:           platform.TrustSystem,
		StopReason:      reason,
		SurfaceOp:       platform.SurfaceOpMetaOnly,
		DecisionContext: summary,
		Data:            summary,
	})
	_ = store.UpdateRunStatus(context.Background(), oldRunID, platform.RunStatusCompleted, reason, "", summary, nil)
}

func (a *App) releaseRunLease() {
	if a == nil || a.platform == nil {
		return
	}
	a.runMu.Lock()
	runID := a.activeRunID
	owner := a.leaseOwner
	if a.leaseCancel != nil {
		a.leaseCancel()
		a.leaseCancel = nil
	}
	a.runMu.Unlock()
	if runID != "" && owner != "" {
		_ = a.platform.Store().ReleaseLease(context.Background(), "run:"+runID, owner)
	}
}

func mustJSONString(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}

// =============================================================================
// 3. RoE File Loader (--roe), L1 Prompt Summary, and Interactive Ratification
// =============================================================================

func (a *App) activeTaskID() string {
	if a == nil {
		return ""
	}
	a.taskMu.RLock()
	defer a.taskMu.RUnlock()
	if a.task == nil {
		return ""
	}
	return a.task.ID
}

func (a *App) effectivePromptProfile() string {
	if a != nil && a.config != nil && strings.TrimSpace(a.config.PromptProfile) != "" {
		return strings.TrimSpace(a.config.PromptProfile)
	}
	return string(prompt.ProfileAuto)
}

// activeRoEPromptSummary provides L1 authorization metadata to the query engine
// whenever an engagement task with an active RoE is bound.
func (a *App) activeRoEPromptSummary() (bool, prompt.RoEPromptSummary) {
	if a == nil || a.platform == nil {
		return false, prompt.RoEPromptSummary{}
	}
	taskID := a.activeTaskID()
	if taskID == "" {
		return false, prompt.RoEPromptSummary{}
	}
	rv, err := a.platform.Store().GetActiveRoE(context.Background(), taskID)
	if err != nil {
		return false, prompt.RoEPromptSummary{}
	}
	var winParts []string
	for _, w := range rv.RoE.TimeWindows {
		days := strings.Join(w.Days, ",")
		if days == "" {
			days = "Daily"
		}
		tz := w.TZ
		if tz == "" {
			tz = "UTC"
		}
		winParts = append(winParts, fmt.Sprintf("%s %s-%s (%s)", days, w.Start, w.End, tz))
	}
	return true, prompt.RoEPromptSummary{
		EngagementID:     rv.RoE.Authorization.EngagementID,
		Version:          rv.Version,
		Hash:             rv.Hash,
		AuthorizedBy:     rv.RoE.Authorization.AuthorizedBy,
		ExpiresAt:        rv.RoE.Authorization.ExpiresAt,
		IncludeTargets:   rv.RoE.Targets.Include,
		ExcludeTargets:   rv.RoE.Targets.Exclude,
		ForbiddenSystems: rv.RoE.Targets.ForbiddenSystems,
		AllowedPorts:     rv.RoE.Targets.Ports,
		AllowTechniques:  rv.RoE.Techniques.Allow,
		DenyTechniques:   rv.RoE.Techniques.Deny,
		TimeWindowNote:   strings.Join(winParts, "; "),
		ExfilLimit:       rv.RoE.DataHandling.ExfilLimit,
	}
}

// confirmRoEProposal implements the hard 2.0 invariant that model-proposed RoE
// changes ALWAYS require explicit interactive operator confirmation (never
// bypassed by --yes / AutoApprove).
func (a *App) confirmRoEProposal(ctx context.Context, draft platform.RoEVersion) (bool, error) {
	if a.platform == nil {
		return false, fmt.Errorf("workspace store unavailable")
	}
	detail := fmt.Sprintf("task=%s draft_v=%d hash=%s\ninclude=%s\nexclude=%s\nforbidden=%s\nallow_techniques=%s\ndeny_techniques=%s",
		draft.TaskID,
		draft.Version,
		shortHash(draft.Hash),
		strings.Join(draft.RoE.Targets.Include, ", "),
		strings.Join(draft.RoE.Targets.Exclude, ", "),
		strings.Join(draft.RoE.Targets.ForbiddenSystems, ", "),
		strings.Join(draft.RoE.Techniques.Allow, ", "),
		strings.Join(draft.RoE.Techniques.Deny, ", "),
	)
	if !a.confirmInteractiveOnly(ctx, "propose_roe", detail, "Ratify proposed Rules of Engagement (RoE) update") {
		return false, nil
	}
	_, err := a.platform.Store().ApproveRoEProposal(ctx, draft.ID, "operator")
	if err != nil {
		return false, err
	}
	return true, nil
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

// ParseRoEFile loads a JSON (or simple line-oriented YAML) RoE specification.
func ParseRoEFile(path string) (platform.RoE, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return platform.RoE{}, fmt.Errorf("read RoE file %s: %w", path, err)
	}
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return platform.RoE{}, fmt.Errorf("RoE file %s is empty", path)
	}
	if strings.HasPrefix(trimmed, "{") {
		var roe platform.RoE
		if err := json.Unmarshal([]byte(trimmed), &roe); err != nil {
			return platform.RoE{}, fmt.Errorf("parse JSON RoE file %s: %w", path, err)
		}
		return roe.Normalized(), nil
	}
	roe, err := parseSimpleYAMLRoE(trimmed)
	if err != nil {
		return platform.RoE{}, fmt.Errorf("parse YAML RoE file %s: %w", path, err)
	}
	return roe.Normalized(), nil
}

// parseSimpleYAMLRoE parses standard 2-level RoE YAML files without adding
// fragile external reflection dependencies.
func parseSimpleYAMLRoE(src string) (platform.RoE, error) {
	roe := platform.DefaultConservativeRoE("", nil, nil)
	var section, listKey string
	var explicitAllow, explicitDeny []string
	sawAllow, sawDeny := false, false

	parseInlineList := func(val string) []string {
		val = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(val), "["), "]"))
		if val == "" {
			return nil
		}
		parts := strings.Split(val, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			item := strings.Trim(strings.TrimSpace(p), `"'`)
			if item != "" {
				out = append(out, item)
			}
		}
		return out
	}

	scanner := bufio.NewScanner(strings.NewReader(src))
	for scanner.Scan() {
		rawLine := scanner.Text()
		if idx := strings.Index(rawLine, " #"); idx >= 0 {
			rawLine = rawLine[:idx]
		}
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || trimmed == "---" {
			continue
		}
		indent := len(rawLine) - len(strings.TrimLeft(rawLine, " \t"))
		if strings.HasPrefix(trimmed, "- ") {
			item := strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "- ")), `"'`)
			switch section + "." + listKey {
			case "targets.include":
				roe.Targets.Include = append(roe.Targets.Include, item)
			case "targets.exclude":
				roe.Targets.Exclude = append(roe.Targets.Exclude, item)
			case "targets.forbiddenSystems", "targets.forbidden_systems":
				roe.Targets.ForbiddenSystems = append(roe.Targets.ForbiddenSystems, item)
			case "targets.ports":
				if p, err := strconv.Atoi(item); err == nil {
					roe.Targets.Ports = append(roe.Targets.Ports, p)
				}
			case "techniques.allow":
				sawAllow = true
				explicitAllow = append(explicitAllow, item)
			case "techniques.deny":
				sawDeny = true
				explicitDeny = append(explicitDeny, item)
			case "dataHandling.redact", "data_handling.redact":
				roe.DataHandling.Redact = append(roe.DataHandling.Redact, item)
			}
			continue
		}
		k, v, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		val := strings.Trim(strings.TrimSpace(v), `"'`)
		if indent == 0 {
			listKey = ""
			if val == "" {
				section = key
				continue
			}
			section = ""
			if key == "version" {
				if n, err := strconv.Atoi(val); err == nil {
					roe.Version = n
				}
			}
			continue
		}
		if val == "" {
			listKey = key
			if section == "techniques" && key == "allow" {
				sawAllow = true
			}
			if section == "techniques" && key == "deny" {
				sawDeny = true
			}
			continue
		}
		listKey = ""
		switch section {
		case "authorization":
			switch key {
			case "engagementId", "engagement_id":
				roe.Authorization.EngagementID = val
			case "authorizedBy", "authorized_by":
				roe.Authorization.AuthorizedBy = val
			case "authorizedAt", "authorized_at":
				roe.Authorization.AuthorizedAt = val
			case "expiresAt", "expires_at":
				roe.Authorization.ExpiresAt = val
			case "emergencyStop", "emergency_stop":
				roe.Authorization.EmergencyStop = val
			case "contact":
				roe.Authorization.Contact = val
			case "killSwitch", "kill_switch":
				roe.Authorization.KillSwitch = strings.EqualFold(val, "true")
			}
		case "targets":
			switch key {
			case "include":
				roe.Targets.Include = parseInlineList(v)
			case "exclude":
				roe.Targets.Exclude = parseInlineList(v)
			case "forbiddenSystems", "forbidden_systems":
				roe.Targets.ForbiddenSystems = parseInlineList(v)
			case "ports":
				for _, pStr := range parseInlineList(v) {
					if p, err := strconv.Atoi(pStr); err == nil {
						roe.Targets.Ports = append(roe.Targets.Ports, p)
					}
				}
			case "allowPrivateIps", "allow_private_ips":
				roe.Targets.AllowPrivateIPs = strings.EqualFold(val, "true")
			case "maxRps", "max_rps":
				if f, err := strconv.ParseFloat(val, 64); err == nil {
					roe.Targets.MaxRPS = f
				}
			case "wafErrorRatio", "waf_error_ratio":
				if f, err := strconv.ParseFloat(val, 64); err == nil {
					roe.Targets.WAFErrorRatio = f
				}
			}
		case "techniques":
			switch key {
			case "allow":
				sawAllow = true
				explicitAllow = parseInlineList(v)
			case "deny":
				sawDeny = true
				explicitDeny = parseInlineList(v)
			}
		case "dataHandling", "data_handling":
			switch key {
			case "redact":
				roe.DataHandling.Redact = parseInlineList(v)
			case "exfilLimit", "exfil_limit":
				roe.DataHandling.ExfilLimit = val
			case "retentionDays", "retention_days":
				if d, err := strconv.Atoi(val); err == nil {
					roe.DataHandling.RetentionDays = d
				}
			}
		case "approvals":
			switch key {
			case "highRiskTechnique", "high_risk_technique":
				roe.Approvals.HighRiskTechnique = val
			case "roeMutation", "roe_mutation":
				roe.Approvals.RoEMutation = val
			case "unknownScope", "unknown_scope":
				roe.Approvals.UnknownScope = val
			}
		}
	}
	if sawAllow {
		roe.Techniques.Allow = explicitAllow
	}
	if sawDeny {
		roe.Techniques.Deny = explicitDeny
	}
	return roe, scanner.Err()
}

// applyCLIProvidedRoE loads --roe <file> onto the bound task (or creates a task
// automatically if --roe was provided without --task) so headless and interactive
// runs enforce the operator's RoE before Turn 1.
func (a *App) applyCLIProvidedRoE() error {
	if a == nil || a.config == nil || strings.TrimSpace(a.config.RoEFile) == "" {
		return nil
	}
	if a.platform == nil {
		return fmt.Errorf("--roe requires a writable engagement workspace database")
	}
	roe, err := ParseRoEFile(strings.TrimSpace(a.config.RoEFile))
	if err != nil {
		return err
	}
	store := a.platform.Store()
	taskID := a.activeTaskID()
	if taskID == "" {
		goal := "Authorized RoE assessment"
		if roe.Authorization.EngagementID != "" {
			goal = "Authorized assessment (" + roe.Authorization.EngagementID + ")"
		} else if len(roe.Targets.Include) > 0 {
			goal = "Authorized assessment of " + strings.Join(roe.Targets.Include, ", ")
		}
		var scope []string
		scope = append(scope, roe.Targets.Include...)
		for _, ex := range roe.Targets.Exclude {
			if strings.HasPrefix(ex, "!") {
				scope = append(scope, ex)
			} else {
				scope = append(scope, "!"+ex)
			}
		}
		tk, cerr := store.CreateTask(context.Background(), platform.CreateTaskInput{
			Name:  roe.Authorization.EngagementID,
			Goal:  goal,
			Scope: scope,
		})
		if cerr != nil {
			return fmt.Errorf("create task from --roe: %w", cerr)
		}
		if berr := a.bindTask(tk.ID); berr != nil {
			return berr
		}
		taskID = tk.ID
	}
	if _, serr := store.SaveActiveRoE(context.Background(), taskID, roe, "operator_cli", "operator_cli"); serr != nil {
		return fmt.Errorf("activate --roe on task %s: %w", taskID, serr)
	}
	if fresh, gerr := store.GetTask(context.Background(), taskID); gerr == nil {
		a.taskMu.Lock()
		a.task = &fresh
		a.taskMu.Unlock()
	}
	a.rememberApprovedScopes(roe.Targets.Include)
	return nil
}

// =============================================================================
// 4. Cross-Boundary Taint Guard & Prompt Injection Detection (TRUST-03 / TRUST-04)
// =============================================================================

func (a *App) observeToolOutputForTaint(ctx context.Context, toolName, rawOutput string) {
	taskID := ""
	if a != nil {
		taskID = a.activeTaskID()
	}
	a.observeToolOutputForTaintScoped(ctx, "", taskID, toolName, rawOutput)
}

func (a *App) observeToolOutputForTaintScoped(ctx context.Context, runID, taskID, toolName, rawOutput string) {
	if a == nil || strings.TrimSpace(rawOutput) == "" {
		return
	}
	isTargetSource := (tools.IsTargetFacingToolName(toolName) && toolName != constants.ToolBash) ||
		strings.Contains(rawOutput, "<untrusted_target_data")
	if toolName == constants.ToolBash {
		// Any Bash output carrying network responses or untrusted fences also taints the session.
		lower := strings.ToLower(rawOutput)
		if strings.Contains(lower, "http/1.") || strings.Contains(lower, "http/2") || strings.Contains(lower, "<html") || strings.Contains(lower, "server:") {
			isTargetSource = true
		}
	}
	if !isTargetSource {
		return
	}
	a.taintMu.Lock()
	if !a.sessionTainted {
		a.sessionTainted = true
		a.taintSource = toolName
	}
	a.taintMu.Unlock()

	signals := sanitize.DetectInjectionSignals(rawOutput)
	if len(signals) > 0 {
		cats := make([]string, 0, len(signals))
		seenCat := map[string]bool{}
		for _, sig := range signals {
			if sig.Category != "" && !seenCat[sig.Category] {
				seenCat[sig.Category] = true
				cats = append(cats, sig.Category)
			}
		}
		catJoined := strings.Join(cats, ",")
		a.taintMu.Lock()
		a.injectionDetected = true
		a.taintSource = fmt.Sprintf("%s (%s)", toolName, catJoined)
		a.taintMu.Unlock()

		resolvedTaskID := strings.TrimSpace(taskID)
		scope := tools.ProxyRunScopeFrom(ctx)
		if resolvedTaskID == "" && !scope.Delegated {
			resolvedTaskID = a.activeTaskID()
		}
		if a.platform != nil && resolvedTaskID != "" {
			_, _ = a.platform.Store().RecordDetectionSignal(ctx, platform.DetectionSignal{
				TaskID:     resolvedTaskID,
				Source:     "injection_guard",
				Signal:     "prompt_injection_pattern:" + catJoined,
				Target:     toolName,
				Confidence: 0.9,
				NoiseLevel: "high",
			})
		}
		reason := fmt.Sprintf("detected prompt-injection signal (%s) in %s output; cross-boundary host taint guard elevated", catJoined, toolName)
		if trimmedRun := strings.TrimSpace(runID); trimmedRun != "" && a.platform != nil && a.platform.Store() != nil {
			if _, gerr := a.platform.Store().GetRun(ctx, trimmedRun); gerr == nil {
				a.appendPolicyDecisionAuditToRun(trimmedRun, resolvedTaskID, "allow_fenced", "trust.injection_signal_detected", reason, toolName, "")
				return
			}
		}
		if scope.Delegated {
			if resolvedTaskID != "" {
				a.appendPolicyDecisionAuditForTask(ctx, resolvedTaskID, "allow_fenced", "trust.injection_signal_detected", reason, toolName, "")
			}
			return
		}
		a.appendPolicyDecisionAudit("allow_fenced", "trust.injection_signal_detected", reason, toolName, "")
	}
}

func (a *App) isSessionTainted() (tainted bool, injectionAlert bool, source string) {
	if a == nil {
		return false, false, ""
	}
	a.taintMu.RLock()
	defer a.taintMu.RUnlock()
	return a.sessionTainted, a.injectionDetected, a.taintSource
}

var sensitiveHostTokens = []string{
	"/.ssh",
	".ssh/",
	"id_rsa",
	"id_ed25519",
	"authorized_keys",
	"/.aws",
	".aws/credentials",
	"/.kube",
	".kube/config",
	"/.gnupg",
	"/.config/gcloud",
	"/.pwnterm/config.json",
	".pwnterm/config.json",
	// v3.2: the whole PwnTerm home directory holds operator proxy-profile
	// definitions (${ENV} refs) and other credentials; never only config.json.
	"/.pwnterm/",
	".pwnterm/",
	"/.pi/agent/auth.json",
	"/etc/shadow",
	"/etc/sudoers",
	"/.netrc",
	"/.npmrc",
	"/.docker/config.json",
}

func touchesSensitiveHostResource(toolName string, input json.RawMessage) (bool, string) {
	rawLower := strings.ToLower(string(input))
	home := storage.UserHomeDir()
	checkPath := func(candidate string) (bool, string) {
		c := strings.TrimSpace(candidate)
		if c == "" {
			return false, ""
		}
		if strings.HasPrefix(c, "~/") && home != "" {
			c = filepath.Join(home, c[2:])
		}
		lower := strings.ToLower(filepath.ToSlash(c))
		for _, tok := range sensitiveHostTokens {
			if strings.Contains(lower, tok) {
				return true, tok
			}
		}
		return false, ""
	}

	switch toolName {
	case constants.ToolFileRead, constants.ToolFileWrite, constants.ToolFileEdit, "MultiEdit", constants.ToolGlob, constants.ToolGrep:
		var fields map[string]any
		if json.Unmarshal(input, &fields) == nil {
			for _, k := range []string{"file_path", "path", "target_directory", "pattern"} {
				if v, ok := fields[k].(string); ok {
					if hit, tok := checkPath(v); hit {
						return true, fmt.Sprintf("%s targets sensitive host path (%s)", toolName, tok)
					}
				}
			}
		}
	case constants.ToolBash, "session_open", "session_send":
		for _, tok := range sensitiveHostTokens {
			if strings.Contains(rawLower, tok) {
				return true, fmt.Sprintf("%s command references sensitive host credential path (%s)", toolName, tok)
			}
		}
		if strings.Contains(rawLower, "$home/.ssh") || strings.Contains(rawLower, "~/.ssh") ||
			strings.Contains(rawLower, "$home/.aws") || strings.Contains(rawLower, "~/.aws") ||
			strings.Contains(rawLower, "$home/.pwnterm") || strings.Contains(rawLower, "~/.pwnterm/config") {
			return true, fmt.Sprintf("%s command references home credential directory", toolName)
		}
	case "plugin_install":
		// v3.5.1: a bundle install/enable/task-allow is a host-boundary
		// mutation. It also takes a c2-sliver config path: flag sensitive
		// credential locations explicitly (the precheck mirrors this warning
		// into the approval card because its Allow short-circuits the generic
		// taint block).
		var in struct {
			Config string `json:"config"`
		}
		if json.Unmarshal(input, &in) == nil && strings.TrimSpace(in.Config) != "" {
			if hit, tok := checkPath(in.Config); hit {
				return true, fmt.Sprintf("%s config path targets sensitive host path (%s)", toolName, tok)
			}
		}
		return true, "plugin_install installs/enables a host plugin and grants it task access"
	case "tool_install":
		return true, "tool_install installs an embedded catalog adapter skill and/or host security tool package"
	case "configure_runtime":
		var req tools.RuntimeConfigRequest
		if json.Unmarshal(input, &req) == nil && runtimeRequestMutates(req) {
			return true, "configure_runtime mutates host proxy/remote/runtime configuration"
		}
	case "propose_roe":
		return true, "propose_roe mutates authorized Rules of Engagement"
	}
	return false, ""
}

// runIDForTask returns a durable Run ID that belongs to taskID so audit/evidence
// rows are attributed to the task the call executed for. It NEVER returns a run
// owned by another task: it prefers the active run when it belongs to taskID,
// then taskID's latest run, then (when allowCreate and taskID is the UI-active
// task) ensures the active run exists. Empty means "no run to attribute to".
func (a *App) runIDForTask(ctx context.Context, taskID string, allowCreate bool) string {
	if a == nil || a.platform == nil || a.platform.Store() == nil {
		return ""
	}
	store := a.platform.Store()
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return ""
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if scopeRunID := strings.TrimSpace(tools.ProxyRunScopeFrom(ctx).RunID); scopeRunID != "" {
		if run, gerr := store.GetRun(ctx, scopeRunID); gerr == nil && run.TaskID == taskID {
			return scopeRunID
		}
	}
	if id := a.currentRunID(); id != "" {
		if run, gerr := store.GetRun(ctx, id); gerr == nil && run.TaskID == taskID {
			return id
		}
	}
	if run, lerr := store.LatestRun(ctx, taskID); lerr == nil && run.ID != "" && run.TaskID == taskID {
		return run.ID
	}
	if !allowCreate || taskID != a.activeTaskID() {
		return ""
	}
	id, cerr := a.ensureActiveRun(ctx)
	if cerr != nil || id == "" {
		return ""
	}
	if run, gerr := store.GetRun(ctx, id); gerr == nil && run.TaskID == taskID {
		return run.ID
	}
	return ""
}

// appendPolicyDecisionAudit writes a meta-only policy decision event for the
// UI-active run (legacy callers without an execution context). Run-scoped
// callers (plugin precheck / RoE / C2) use appendPolicyDecisionAuditForTask so
// a delegated task's decision is never written into the active task's run.
func (a *App) appendPolicyDecisionAudit(outcome, ruleID, reason, toolName, technique string) {
	if a == nil || a.platform == nil {
		return
	}
	a.runMu.Lock()
	runID := a.activeRunID
	a.runMu.Unlock()
	if runID == "" {
		return
	}
	a.appendPolicyDecisionAuditToRun(runID, "", outcome, ruleID, reason, toolName, technique)
}

// appendPolicyDecisionAuditForTask writes a meta-only policy decision event for
// the task the call is executing for (run scope first, else active task). It
// uses a run owned by taskID only; when no such run exists the event is skipped
// instead of misattributing it to another task's run.
func (a *App) appendPolicyDecisionAuditForTask(ctx context.Context, taskID, outcome, ruleID, reason, toolName, technique string) {
	if a == nil || a.platform == nil {
		return
	}
	taskID = strings.TrimSpace(taskID)
	runID := a.runIDForTask(ctx, taskID, false)
	if runID == "" {
		return
	}
	a.appendPolicyDecisionAuditToRun(runID, taskID, outcome, ruleID, reason, toolName, technique)
}

// appendExecutionPolicyDecisionAudit attributes a policy decision to the task
// resolved from the execution context (delegated run task via ProxyRunScope
// first, else the UI-active task), using a run owned by that task.
func (a *App) appendExecutionPolicyDecisionAudit(ctx context.Context, outcome, ruleID, reason, toolName, technique string) {
	taskID := ""
	if task, err := a.currentTaskForPluginGateContext(ctx); err == nil && task != nil {
		taskID = task.ID
	}
	a.appendPolicyDecisionAuditForTask(ctx, taskID, outcome, ruleID, reason, toolName, technique)
}

func (a *App) appendPolicyDecisionAuditToRun(runID, taskID, outcome, ruleID, reason, toolName, technique string) {
	payload := map[string]any{
		"outcome":   outcome,
		"rule_id":   ruleID,
		"reason":    reason,
		"tool":      toolName,
		"technique": technique,
	}
	if taskID != "" {
		payload["taskId"] = taskID
	}
	data := mustJSONString(payload)
	_, _ = a.platform.Store().AppendRunEvent(context.Background(), platform.RunEvent{
		RunID:           runID,
		Type:            platform.RunEventPolicyDecision,
		Trust:           platform.TrustSystem,
		Tool:            toolName,
		Technique:       technique,
		SurfaceOp:       platform.SurfaceOpMetaOnly,
		DecisionContext: data,
		Data:            data,
	})
}

// =============================================================================
// 5. Crash Recovery & Run Resume (`pwnterm --resume` / `pwnterm resume`)
// =============================================================================

func (a *App) resolveResumeRun(ctx context.Context, spec string) (platform.Run, error) {
	if a.platform == nil {
		return platform.Run{}, fmt.Errorf("workspace database is unavailable")
	}
	store := a.platform.Store()
	spec = strings.TrimSpace(spec)
	if spec == "" || strings.EqualFold(spec, "last") || strings.EqualFold(spec, "latest") {
		// Prefer the active conversation's most recent main run so /resume stays
		// scoped to the chat the operator is looking at.
		if cid := a.currentConversationID(); cid != "" {
			if runs, lerr := store.ListRunsForConversation(ctx, cid, 10); lerr == nil {
				for _, r := range runs {
					if r.Kind == "" || r.Kind == platform.RunKindMain {
						return r, nil
					}
				}
			}
		}
		run, err := store.LatestRun(ctx, a.activeTaskID())
		if err != nil {
			return platform.Run{}, fmt.Errorf("no previous durable run found to resume")
		}
		return run, nil
	}
	run, err := store.GetRun(ctx, spec)
	if err != nil {
		return platform.Run{}, fmt.Errorf("load run %s: %w", spec, err)
	}
	return run, nil
}

func (a *App) prepareResumeRun(ctx context.Context, spec string) (platform.Run, error) {
	run, err := a.resolveResumeRun(ctx, spec)
	if err != nil {
		return platform.Run{}, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	// Adopt the run's engagement and conversation before activating it so the
	// resumed run continues inside its own durable chat session.
	if run.TaskID != "" {
		if cur := a.Task(); cur == nil || cur.ID != run.TaskID {
			if berr := a.bindTask(run.TaskID); berr != nil {
				return platform.Run{}, berr
			}
		}
	}
	if run.SessionID != "" && a.currentConversationID() != run.SessionID {
		if oerr := a.OpenConversation(ctx, run.SessionID); oerr != nil {
			return platform.Run{}, oerr
		}
	} else if run.SessionID != "" {
		if conv, gerr := a.platform.Store().GetConversation(ctx, run.SessionID); gerr == nil {
			_ = a.activateConversation(conv, false)
			if conv.TaskID != "" {
				if cur := a.Task(); cur == nil || cur.ID != conv.TaskID {
					if berr := a.bindTask(conv.TaskID); berr != nil {
						return platform.Run{}, berr
					}
				}
			}
		}
	}
	owner := fmt.Sprintf("pid:%d:session:%s", os.Getpid(), a.sessionID)
	if _, lerr := a.platform.Store().AcquireLease(ctx, "run:"+run.ID, owner, run.ID, defaultRunLeaseTTL, time.Now().UTC()); lerr != nil {
		return platform.Run{}, fmt.Errorf("cannot resume run %s: %w", run.ID, lerr)
	}
	a.runMu.Lock()
	a.activeRunID = run.ID
	a.startRunLeaseLocked(run.ID)
	a.runMu.Unlock()

	_ = a.platform.Store().UpdateRunStatus(ctx, run.ID, platform.RunStatusRunning, "", "", "", nil)
	if err := a.rebuildEngine(); err != nil {
		return platform.Run{}, err
	}
	a.setQueryEngineRunID(run.ID)
	// Interactive /resume must continue the exact model-visible history, so
	// fold the durable RunEvent log into the engine (Continue does the same for
	// `pwnterm resume`, but a plain next prompt previously skipped this).
	if err := a.foldRunEventsIntoEngine(ctx, run.ID); err != nil {
		return platform.Run{}, err
	}
	return run, nil
}

func (a *App) runResumePrintMode(spec string) error {
	if a.NeedsSetup() {
		return fmt.Errorf("no model configured: configure a model via /model, flags, or API key environment variable")
	}
	if _, err := a.prepareResumeRun(a.ctx, spec); err != nil {
		return err
	}
	output, err := a.queryEngine.Continue(a.ctx)
	if err != nil {
		return fmt.Errorf("resume run: %w", err)
	}
	return a.consumePrintStream(output)
}
