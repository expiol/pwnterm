package query

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/expiol/pwnterm/internal/api"
	"github.com/expiol/pwnterm/internal/types"
)

// ToolSideEffectKind classifies how crash recovery treats an interrupted tool_call.
const (
	SideEffectReadOnly   = "read_only"
	SideEffectIdempotent = "idempotent"
	SideEffectMutating   = "side_effect"
)

// EventEnvelope is the query-layer durable event record (mirrors platform.RunEvent).
type EventEnvelope struct {
	RunID           string
	Seq             int64
	Type            string
	Time            time.Time
	Trust           string
	Tool            string
	Technique       string
	IdempotencyKey  string
	InputHash       string
	StopReason      string
	ResultRefs      []string
	WorldRev        int64
	SurfaceOp       string // append | meta_only | compact_replace | strip_turn
	DecisionContext string
	Data            string
}

// UnclosedToolIntent describes a tool_call logged before a crash with no matching tool_result.
type UnclosedToolIntent struct {
	EventSeq       int64  `json:"eventSeq"`
	ToolUseID      string `json:"toolUseId"`
	ToolName       string `json:"toolName"`
	SideEffectKind string `json:"sideEffectKind"`
	IdempotencyKey string `json:"idempotencyKey,omitempty"`
	InputHash      string `json:"inputHash,omitempty"`
	RawInput       string `json:"rawInput,omitempty"`
}

// CheckpointRecord is the slim safe-point state persisted by RunRecorder.
type CheckpointRecord struct {
	ID               string
	RunID            string
	Seq              int64
	SurfaceStartSeq  int64
	SummaryJSON      string
	WorldRev         int64
	PendingActions   []UnclosedToolIntent
	BudgetUsageJSON  string
	PromptPrefixHash string
}

// CapturedToolSideEffect holds host-captured provenance IDs injected into tool results.
type CapturedToolSideEffect struct {
	AttemptID       string
	ArtifactID      string
	ArtifactSHA256  string
	PriorFailCount  int
	PriorFailStatus string
}

// RunRecorder is the structural persistence port for durable runs, event-sourced
// surface reconstruction, checkpoints, and automatic attempt/artifact capture.
type RunRecorder interface {
	AppendEvent(ctx context.Context, ev EventEnvelope) (EventEnvelope, error)
	ListEvents(ctx context.Context, runID string, fromSeq int64) ([]EventEnvelope, error)
	SaveCheckpoint(ctx context.Context, cp CheckpointRecord) (CheckpointRecord, error)
	LatestCheckpoint(ctx context.Context, runID string) (*CheckpointRecord, bool, []string, error)
	FindIdempotentResult(ctx context.Context, runID, idempotencyKey string) (content string, isError bool, found bool, err error)
	OnToolIntent(ctx context.Context, runID, toolUseID, toolName, sideEffectKind, idempotencyKey, inputHash string, rawInput json.RawMessage) (CapturedToolSideEffect, error)
	OnToolCompleted(ctx context.Context, runID, attemptID, toolName, rawOutput string, isError bool) (CapturedToolSideEffect, error)
}

// ClassifyToolSideEffect determines whether an interrupted tool call can be
// safely replayed (`read_only` / `idempotent`) or must be marked `unknown`
// without automatic replay (`side_effect`).
func ClassifyToolSideEffect(tool types.Tool, input json.RawMessage) string {
	if tool == nil {
		return SideEffectMutating
	}
	if tool.IsReadOnly(input) {
		return SideEffectReadOnly
	}
	switch tool.Name() {
	case "ToolSearch", "Skill", "EnterPlanMode", "ExitPlanMode",
		"insert_assets", "sync_recon", "record_graph_edge", "manage_criteria":
		return SideEffectIdempotent
	default:
		return SideEffectMutating
	}
}

// ComputeToolIdempotencyKey hashes (runID, toolUseID, toolName, canonicalInput).
func ComputeToolIdempotencyKey(runID, toolUseID, toolName string, input json.RawMessage) (idempKey string, inputHash string) {
	inSum := sha256.Sum256(input)
	inputHash = hex.EncodeToString(inSum[:])
	keySum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%s", runID, toolUseID, toolName, inputHash)))
	idempKey = hex.EncodeToString(keySum[:32])
	return idempKey, inputHash
}

type loggedMessagePayload struct {
	Message types.Message `json:"message"`
}

type loggedToolIntentPayload struct {
	ToolUseID      string `json:"tool_use_id"`
	ToolName       string `json:"tool_name"`
	SideEffectKind string `json:"side_effect_kind"`
	RawInput       string `json:"raw_input,omitempty"`
}

type loggedToolResultPayload struct {
	ToolUseID string          `json:"tool_use_id"`
	ToolName  string          `json:"tool_name"`
	IsError   bool            `json:"is_error,omitempty"`
	Block     json.RawMessage `json:"block"`
}

type loggedCompactionPayload struct {
	ReplacementMessages []types.Message `json:"replacement_messages"`
}

// FoldSurface deterministically reconstructs the model-visible message sequence
// and any unclosed write-ahead tool_call intents from an append-only event log.
//
// Invariants guaranteed by FoldSurface:
//  1. An incomplete compaction (compaction_start without compaction_end) is ignored
//     so a mid-compaction kill -9 never corrupts or truncates the conversation.
//  2. surface_op="strip_turn" removes the immediately preceding assistant turn
//     (used by M4 refusal recovery to break sticky refusal cascades while preserving
//     the raw refusal event in run_events for audit).
//  3. Multiple tool_result events answering a parallel assistant tool_use turn are
//     coalesced into ONE role="user" message in original tool_use order (Anthropic H5).
//  4. Any unclosed side_effect tool_call intent receives a synthetic status=unknown
//     tool_result block so message pairing stays 100% legal without replaying mutations!
func FoldSurface(events []EventEnvelope) ([]types.Message, []UnclosedToolIntent) {
	// Pre-scan for the last committed compaction transaction (must have a matching compaction_end).
	var activeCompactSeq int64
	var activeCompactMsgs []types.Message
	var pendingCompactMsgs []types.Message
	inCompaction := false

	for _, ev := range events {
		switch ev.Type {
		case "compaction_start":
			inCompaction = true
			pendingCompactMsgs = nil
		case "compaction_summary":
			if inCompaction {
				var p loggedCompactionPayload
				if json.Unmarshal([]byte(ev.Data), &p) == nil {
					pendingCompactMsgs = p.ReplacementMessages
				}
			}
		case "compaction_end":
			if inCompaction && pendingCompactMsgs != nil {
				activeCompactSeq = ev.Seq
				activeCompactMsgs = append([]types.Message(nil), pendingCompactMsgs...)
			}
			inCompaction = false
			pendingCompactMsgs = nil
		}
	}

	var surface []types.Message
	if activeCompactSeq > 0 {
		surface = append(surface, activeCompactMsgs...)
	}

	openIntents := map[string]UnclosedToolIntent{}
	var openIntentOrder []string
	var pendingToolResultBlocks []json.RawMessage

	flushToolResults := func() {
		if len(pendingToolResultBlocks) == 0 {
			return
		}
		joined := "[" + strings.Join(rawMessagesToStrings(pendingToolResultBlocks), ",") + "]"
		surface = append(surface, types.Message{
			Role:    "user",
			Content: json.RawMessage(joined),
		})
		pendingToolResultBlocks = nil
	}

	for _, ev := range events {
		if activeCompactSeq > 0 && ev.Seq <= activeCompactSeq {
			continue
		}
		if ev.SurfaceOp == "strip_turn" {
			flushToolResults()
			if n := len(surface); n > 0 && surface[n-1].Role == "assistant" {
				surface = surface[:n-1]
			}
			continue
		}
		if ev.SurfaceOp == "meta_only" {
			continue
		}

		switch ev.Type {
		case "user_message":
			flushToolResults()
			var p loggedMessagePayload
			if json.Unmarshal([]byte(ev.Data), &p) == nil && p.Message.Role != "" {
				surface = append(surface, p.Message)
			}

		case "assistant_message":
			flushToolResults()
			var p loggedMessagePayload
			if json.Unmarshal([]byte(ev.Data), &p) == nil && p.Message.Role != "" {
				surface = append(surface, p.Message)
			}

		case "tool_call":
			var p loggedToolIntentPayload
			if json.Unmarshal([]byte(ev.Data), &p) == nil && p.ToolUseID != "" {
				if _, exists := openIntents[p.ToolUseID]; !exists {
					openIntentOrder = append(openIntentOrder, p.ToolUseID)
				}
				openIntents[p.ToolUseID] = UnclosedToolIntent{
					EventSeq:       ev.Seq,
					ToolUseID:      p.ToolUseID,
					ToolName:       p.ToolName,
					SideEffectKind: p.SideEffectKind,
					IdempotencyKey: ev.IdempotencyKey,
					InputHash:      ev.InputHash,
					RawInput:       p.RawInput,
				}
			}

		case "tool_result":
			var p loggedToolResultPayload
			if json.Unmarshal([]byte(ev.Data), &p) == nil && len(p.Block) > 0 {
				delete(openIntents, p.ToolUseID)
				pendingToolResultBlocks = append(pendingToolResultBlocks, p.Block)
			}
		}
	}
	flushToolResults()

	// Also inspect the final assistant message on surface for any tool_use block
	// that crashed even before a tool_call intent or tool_result was written.
	var unclosed []UnclosedToolIntent
	if n := len(surface); n > 0 && surface[n-1].Role == "assistant" {
		var blocks []api.ContentBlock
		if json.Unmarshal(surface[n-1].Content, &blocks) == nil {
			var synthBlocks []map[string]any
			for _, b := range blocks {
				if b.Type != "tool_use" || b.ID == "" {
					continue
				}
				intent, tracked := openIntents[b.ID]
				if !tracked {
					intent = UnclosedToolIntent{
						ToolUseID:      b.ID,
						ToolName:       b.Name,
						SideEffectKind: SideEffectMutating,
						RawInput:       string(b.Input),
					}
				}
				unclosed = append(unclosed, intent)
				var msg string
				if intent.SideEffectKind == SideEffectReadOnly || intent.SideEffectKind == SideEffectIdempotent {
					msg = fmt.Sprintf("[RECOVERY NOTICE] Read-only/idempotent tool %s (%s) was interrupted by process termination before returning output; safe to re-run if still needed.", b.Name, b.ID)
				} else {
					msg = fmt.Sprintf("[RECOVERY NOTICE · status=unknown] Mutating tool %s (%s) had a write-ahead intent recorded before crash, so its side-effect outcome is UNKNOWN. Do NOT blindly replay this mutation; inspect target/workspace state with a read-only check first.", b.Name, b.ID)
				}
				synthBlocks = append(synthBlocks, map[string]any{
					"type":        "tool_result",
					"tool_use_id": b.ID,
					"content":     msg,
					"is_error":    true,
				})
				delete(openIntents, b.ID)
			}
			if len(synthBlocks) > 0 {
				surface = append(surface, types.Message{
					Role:    "user",
					Content: mustMarshalJSON(synthBlocks),
				})
			}
		}
	}
	for _, id := range openIntentOrder {
		if intent, ok := openIntents[id]; ok {
			unclosed = append(unclosed, intent)
		}
	}
	return surface, unclosed
}

func rawMessagesToStrings(in []json.RawMessage) []string {
	out := make([]string, len(in))
	for i, b := range in {
		out[i] = string(b)
	}
	return out
}

// MemoryRunRecorder is a thread-safe in-memory RunRecorder used by unit and
// fault-injection tests without requiring a full CLI instance.
type MemoryRunRecorder struct {
	mu          sync.Mutex
	events      map[string][]EventEnvelope
	checkpoints map[string][]CheckpointRecord
	results     map[string]struct {
		content string
		isErr   bool
	}
	nextAttempt int
}

func NewMemoryRunRecorder() *MemoryRunRecorder {
	return &MemoryRunRecorder{
		events:      map[string][]EventEnvelope{},
		checkpoints: map[string][]CheckpointRecord{},
		results: map[string]struct {
			content string
			isErr   bool
		}{},
	}
}

func (m *MemoryRunRecorder) AppendEvent(_ context.Context, ev EventEnvelope) (EventEnvelope, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := m.events[ev.RunID]
	ev.Seq = int64(len(list) + 1)
	if ev.Time.IsZero() {
		ev.Time = time.Now().UTC()
	}
	if ev.SurfaceOp == "" {
		ev.SurfaceOp = "append"
	}
	m.events[ev.RunID] = append(list, ev)
	return ev, nil
}

func (m *MemoryRunRecorder) ListEvents(_ context.Context, runID string, fromSeq int64) ([]EventEnvelope, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []EventEnvelope
	for _, ev := range m.events[runID] {
		if ev.Seq >= fromSeq {
			out = append(out, ev)
		}
	}
	return out, nil
}

func (m *MemoryRunRecorder) SaveCheckpoint(_ context.Context, cp CheckpointRecord) (CheckpointRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if cp.ID == "" {
		cp.ID = fmt.Sprintf("chk_%d", len(m.checkpoints[cp.RunID])+1)
	}
	m.checkpoints[cp.RunID] = append(m.checkpoints[cp.RunID], cp)
	return cp, nil
}

func (m *MemoryRunRecorder) LatestCheckpoint(_ context.Context, runID string) (*CheckpointRecord, bool, []string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := m.checkpoints[runID]
	if len(list) == 0 {
		return nil, false, nil, nil
	}
	cp := list[len(list)-1]
	return &cp, false, nil, nil
}

func (m *MemoryRunRecorder) FindIdempotentResult(_ context.Context, runID, idempotencyKey string) (string, bool, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.results[runID+"|"+idempotencyKey]
	return r.content, r.isErr, ok, nil
}

func (m *MemoryRunRecorder) OnToolIntent(_ context.Context, _, _, _, _, _, _ string, _ json.RawMessage) (CapturedToolSideEffect, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextAttempt++
	return CapturedToolSideEffect{AttemptID: fmt.Sprintf("att_%d", m.nextAttempt)}, nil
}

func (m *MemoryRunRecorder) OnToolCompleted(_ context.Context, runID, attemptID, _, rawOutput string, isError bool) (CapturedToolSideEffect, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sum := sha256.Sum256([]byte(rawOutput))
	sha := hex.EncodeToString(sum[:16])
	_ = runID
	_ = isError
	return CapturedToolSideEffect{AttemptID: attemptID, ArtifactID: "art_" + sha[:8], ArtifactSHA256: sha}, nil
}

func (m *MemoryRunRecorder) CacheIdempotentResult(runID, idempKey, content string, isErr bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.results[runID+"|"+idempKey] = struct {
		content string
		isErr   bool
	}{content: content, isErr: isErr}
}
