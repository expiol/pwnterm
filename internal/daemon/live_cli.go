package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
)

// ErrApprovalPromptNotPending indicates no matching active approval prompt is
// waiting on the target CLI runtime.
var ErrApprovalPromptNotPending = errors.New("approval prompt is not pending")

// LiveTurnEntry records one visible item in the interactive CLI session stream
// (user message, thinking block, assistant markdown, tool call, or system alert)
// so browser/mobile viewers see the exact live progress of the terminal session.
type LiveTurnEntry struct {
	ID         string    `json:"id"`
	RunID      string    `json:"runId,omitempty"`
	Seq        int64     `json:"seq,omitempty"`
	Kind       string    `json:"kind"` // user | thinking | assistant | tool | system
	Title      string    `json:"title,omitempty"`
	Text       string    `json:"text,omitempty"`
	ToolName   string    `json:"toolName,omitempty"`
	ToolInput  string    `json:"toolInput,omitempty"`
	ToolOutput string    `json:"toolOutput,omitempty"`
	DurationMs int64     `json:"durationMs,omitempty"`
	IsError    bool      `json:"isError,omitempty"`
	Streaming  bool      `json:"streaming,omitempty"`
	AgentRunID string    `json:"agentRunId,omitempty"`
	AgentName  string    `json:"agentName,omitempty"`
	Depth      int       `json:"depth,omitempty"`
	TaskID     string    `json:"taskId,omitempty"`
	IssueKey   string    `json:"issueKey,omitempty"`
	Timestamp  time.Time `json:"timestamp"`
}

// PendingApprovalPrompt represents an active CLI [y/N] or [y/N/a] tool approval
// prompt mirrored onto the Web / Hub UI so the operator can approve or deny
// from phone or browser in real time.
type PendingApprovalPrompt struct {
	ID               string    `json:"id"`
	ToolName         string    `json:"toolName"`
	ToolInput        string    `json:"toolInput,omitempty"`
	Detail           string    `json:"detail"`
	Reason           string    `json:"reason"`
	AllowSessionTool bool      `json:"allowSessionTool"`
	TaskID           string    `json:"taskId,omitempty"`
	IssueKey         string    `json:"issueKey,omitempty"`
	CreatedAt        time.Time `json:"createdAt"`
}

// CLISnapshot summarizes one interactive CLI runtime's live state and recent transcript.
type CLISnapshot struct {
	RuntimeID         string                 `json:"runtimeId"`
	RunID             string                 `json:"runId,omitempty"`
	ConversationID    string                 `json:"conversationId,omitempty"`
	ConversationTitle string                 `json:"conversationTitle,omitempty"`
	RuntimeName       string                 `json:"runtimeName"`
	Hostname          string                 `json:"hostname"`
	OSArch            string                 `json:"osArch"`
	Version           string                 `json:"version"`
	Cwd               string                 `json:"cwd"`
	Model             string                 `json:"model"`
	Workflow          string                 `json:"workflow,omitempty"`
	Busy              bool                   `json:"busy"`
	QueuedCount       int                    `json:"queuedCount,omitempty"`
	ActiveTaskID      string                 `json:"activeTaskId,omitempty"`
	ActiveIssueKey    string                 `json:"activeIssueKey,omitempty"`
	ProxyStatus       string                 `json:"proxyStatus,omitempty"`
	PendingPrompt     *PendingApprovalPrompt `json:"pendingPrompt,omitempty"`
	AgentRuns         []types.AgentRun       `json:"agentRuns,omitempty"`
	Transcript        []LiveTurnEntry        `json:"transcript,omitempty"`
	UpdatedAt         time.Time              `json:"updatedAt"`
}

// LiveCLIEvent streams incremental terminal deltas over WebSocket to Web & Cloud Hub viewers.
type LiveCLIEvent struct {
	Kind        string                 `json:"kind"` // cli_snapshot | cli_entry_upsert | cli_delta | cli_approval_prompt | cli_approval_resolved | cli_status
	RuntimeID   string                 `json:"runtimeId"`
	Entry       *LiveTurnEntry         `json:"entry,omitempty"`
	EntryID     string                 `json:"entryId,omitempty"`
	Field       string                 `json:"field,omitempty"` // text | thinking
	Delta       string                 `json:"delta,omitempty"`
	TaskID      string                 `json:"taskId,omitempty"`
	IssueKey    string                 `json:"issueKey,omitempty"`
	Busy        *bool                  `json:"busy,omitempty"`
	QueuedCount int                    `json:"queuedCount,omitempty"`
	Approval    *PendingApprovalPrompt `json:"approval,omitempty"`
	AgentRun    *types.AgentRun        `json:"agentRun,omitempty"`
	Snapshot    *CLISnapshot           `json:"snapshot,omitempty"`
	Timestamp   time.Time              `json:"timestamp"`
}

// LiveCLIController lets local `/remote` or a remote `pwnterm hub` drive and observe
// the running interactive CLI session bidirectionally (just like T3 Code & Multica).
type LiveCLIController interface {
	Snapshot() CLISnapshot
	SubmitPrompt(ctx context.Context, taskRef, prompt string) (queued bool, err error)
	Interrupt() bool
	ResolveApprovalPrompt(promptID, choice string) bool
	SubscribeLive(fn func(LiveCLIEvent)) (unsubscribe func())
}

// ConversationController is an optional extension implemented by
// LiveCLIController runtimes that understand durable conversations. The daemon
// uses it to expose the active conversation in live snapshots and to switch
// conversations before submitting a prompt or from the conversation endpoint.
type ConversationController interface {
	CurrentConversationID() string
	OpenConversation(ctx context.Context, conversationID string) error
	NewConversation(ctx context.Context, taskRef, title string) (platform.Conversation, error)
}

// ApprovalInputModifier is an optional extension implemented by
// LiveCLIController runtimes that support operator Edit & Allow
// (modifiedInput) from /remote and Cloud Hub.
type ApprovalInputModifier interface {
	ResolveApprovalPromptWithInput(promptID, choice, modifiedInput string) error
}

// ToolInputPrechecker is an optional extension allowing the daemon to
// pre-validate operator-edited tool inputs on frozen approvals before resuming
// the branch.
type ToolInputPrechecker interface {
	ValidateModifiedToolInput(ctx context.Context, toolName string, raw json.RawMessage) error
}

// ParseStrictJSONObject validates that raw is a single JSON object ({...})
// with no trailing garbage, returning the parsed map and canonical compact JSON.
func ParseStrictJSONObject(raw string) (map[string]any, string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, "", fmt.Errorf("modifiedInput must be a non-empty JSON object")
	}
	if trimmed[0] != '{' {
		return nil, "", fmt.Errorf("modifiedInput must be a JSON object ({...})")
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, "", fmt.Errorf("invalid modifiedInput JSON: %w", err)
	}
	if obj == nil {
		return nil, "", fmt.Errorf("modifiedInput must be a JSON object")
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, "", fmt.Errorf("modifiedInput contains trailing data after JSON object")
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, []byte(trimmed)); err != nil {
		encoded, merr := json.Marshal(obj)
		if merr != nil {
			return nil, "", merr
		}
		return obj, string(encoded), nil
	}
	return obj, compact.String(), nil
}

// LiveTranscriptBuffer maintains a thread-safe bounded transcript and event bus
// that cli.App embeds to mirror terminal activity to `/remote` and `pwnterm hub`.
type LiveTranscriptBuffer struct {
	mu          sync.RWMutex
	runtimeID   string
	maxEntries  int
	entries     []LiveTurnEntry
	pending     *PendingApprovalPrompt
	busy        bool
	queuedCount int
	subs        map[int]func(LiveCLIEvent)
	nextSubID   int
}

// NewLiveTranscriptBuffer constructs a bounded live CLI mirror buffer.
func NewLiveTranscriptBuffer(runtimeID string, maxEntries int) *LiveTranscriptBuffer {
	if maxEntries <= 0 {
		maxEntries = 160
	}
	return &LiveTranscriptBuffer{
		runtimeID:  runtimeID,
		maxEntries: maxEntries,
		subs:       make(map[int]func(LiveCLIEvent)),
	}
}

func (b *LiveTranscriptBuffer) RuntimeID() string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.runtimeID
}

func (b *LiveTranscriptBuffer) SetRuntimeID(id string) {
	b.mu.Lock()
	b.runtimeID = id
	b.mu.Unlock()
}

// Restore replaces the buffer with persisted transcript entries (for example
// when the daemon restarts and rebuilds the live view from RunEvent history).
// It is intentionally silent: subscribers receive the next snapshot or delta.
func (b *LiveTranscriptBuffer) Restore(entries []LiveTurnEntry) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(entries) > b.maxEntries {
		entries = entries[len(entries)-b.maxEntries:]
	}
	b.entries = append([]LiveTurnEntry(nil), entries...)
}

func (b *LiveTranscriptBuffer) Subscribe(fn func(LiveCLIEvent)) func() {
	b.mu.Lock()
	b.nextSubID++
	id := b.nextSubID
	b.subs[id] = fn
	b.mu.Unlock()
	return func() {
		b.mu.Lock()
		delete(b.subs, id)
		b.mu.Unlock()
	}
}

func (b *LiveTranscriptBuffer) emit(ev LiveCLIEvent) {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now()
	}
	b.mu.RLock()
	if ev.RuntimeID == "" {
		ev.RuntimeID = b.runtimeID
	}
	listeners := make([]func(LiveCLIEvent), 0, len(b.subs))
	for _, fn := range b.subs {
		listeners = append(listeners, fn)
	}
	b.mu.RUnlock()
	for _, fn := range listeners {
		fn(ev)
	}
}

func (b *LiveTranscriptBuffer) SetBusy(busy bool, queued int) {
	b.mu.Lock()
	b.busy = busy
	b.queuedCount = queued
	rtID := b.runtimeID
	b.mu.Unlock()
	busyCopy := busy
	b.emit(LiveCLIEvent{Kind: "cli_status", RuntimeID: rtID, Busy: &busyCopy, QueuedCount: queued})
}

func (b *LiveTranscriptBuffer) UpsertEntry(entry LiveTurnEntry) {
	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now()
	}
	b.mu.Lock()
	found := false
	for i := len(b.entries) - 1; i >= 0; i-- {
		if b.entries[i].ID != "" && b.entries[i].ID == entry.ID {
			b.entries[i] = entry
			found = true
			break
		}
	}
	if !found {
		b.entries = append(b.entries, entry)
		if len(b.entries) > b.maxEntries {
			b.entries = append([]LiveTurnEntry(nil), b.entries[len(b.entries)-b.maxEntries:]...)
		}
	}
	cp := entry
	b.mu.Unlock()
	b.emit(LiveCLIEvent{Kind: "cli_entry_upsert", Entry: &cp})
}

func (b *LiveTranscriptBuffer) AppendDelta(entryID, kind, field, delta, taskID, issueKey string) {
	if delta == "" {
		return
	}
	now := time.Now()
	b.mu.Lock()
	idx := -1
	for i := len(b.entries) - 1; i >= 0; i-- {
		if b.entries[i].ID == entryID {
			idx = i
			break
		}
	}
	if idx < 0 {
		b.entries = append(b.entries, LiveTurnEntry{
			ID:        entryID,
			Kind:      kind,
			Streaming: true,
			TaskID:    taskID,
			IssueKey:  issueKey,
			Timestamp: now,
		})
		if len(b.entries) > b.maxEntries {
			b.entries = append([]LiveTurnEntry(nil), b.entries[len(b.entries)-b.maxEntries:]...)
		}
		idx = len(b.entries) - 1
	}
	b.entries[idx].Text += delta
	b.entries[idx].Streaming = true
	b.mu.Unlock()

	b.emit(LiveCLIEvent{
		Kind:      "cli_delta",
		EntryID:   entryID,
		Field:     field,
		Delta:     delta,
		TaskID:    taskID,
		IssueKey:  issueKey,
		Timestamp: now,
	})
}

func (b *LiveTranscriptBuffer) FinishStreaming(entryID string) {
	b.mu.Lock()
	var cp *LiveTurnEntry
	for i := len(b.entries) - 1; i >= 0; i-- {
		if b.entries[i].ID == entryID {
			b.entries[i].Streaming = false
			item := b.entries[i]
			cp = &item
			break
		}
	}
	b.mu.Unlock()
	if cp != nil {
		b.emit(LiveCLIEvent{Kind: "cli_entry_upsert", Entry: cp})
	}
}

func (b *LiveTranscriptBuffer) SetPendingApproval(p *PendingApprovalPrompt) {
	b.mu.Lock()
	b.pending = p
	b.mu.Unlock()
	if p != nil {
		cp := *p
		b.emit(LiveCLIEvent{Kind: "cli_approval_prompt", Approval: &cp})
	} else {
		b.emit(LiveCLIEvent{Kind: "cli_approval_resolved"})
	}
}

// PublishAgentRun mirrors a live sub-agent run update to local /remote and
// hub subscribers. The run's current list is included in Snapshot(), so the
// event itself only carries the changed run.
func (b *LiveTranscriptBuffer) PublishAgentRun(run types.AgentRun) {
	cp := run
	b.emit(LiveCLIEvent{Kind: "cli_agent_run", AgentRun: &cp})
}

func (b *LiveTranscriptBuffer) State() (entries []LiveTurnEntry, pending *PendingApprovalPrompt, busy bool, queued int) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	entries = make([]LiveTurnEntry, len(b.entries))
	copy(entries, b.entries)
	if b.pending != nil {
		cp := *b.pending
		pending = &cp
	}
	return entries, pending, b.busy, b.queuedCount
}
