package memory

import (
	"context"

	"autopentest-go/internal/api"
)

// Coordinator is the Agent-facing memory facade. Implementations are safe for
// concurrent use when their underlying stores are safe for concurrent use.
type Coordinator interface {
	BeginTurn(ctx context.Context, req BeginTurnRequest) (BeginTurnResult, error)
	AppendAssistantTurn(ctx context.Context, req AppendTurnRequest) error
	ExtractAsync(sessionID string, cwd string)
	ListMemories(ctx context.Context, sessionID string) ([]Entry, error)
}

// SessionStore owns chat/API transcript persistence. It does not retrieve or
// rank durable memory and should keep message ordering stable.
type SessionStore interface {
	StartSession(ctx context.Context) (ChatSession, error)
	EnsureSession(ctx context.Context, sessionID string, timestamp int64) error
	ListSessions(ctx context.Context) ([]ChatSessionSummary, error)
	LoadSession(ctx context.Context, sessionID string) (ChatSession, error)
	DeleteSession(ctx context.Context, sessionID string) error
	LoadAPIMessages(ctx context.Context, sessionID string) ([]api.Message, error)
	SetAPIMessages(ctx context.Context, sessionID string, messages []api.Message) error
	AppendAPIMessages(ctx context.Context, sessionID string, messages ...api.Message) error
	PersistDisplayEvent(ctx context.Context, sessionID string, message ChatMessage) (string, error)
	CurrentSessionID() string
	SetCurrentSessionID(sessionID string)
}

// MemoryStore owns durable memory CRUD for one local installation. Production
// retrieval must pass a session id and implementations must not return memories
// from other sessions for session-scoped calls.
type MemoryStore interface {
	UpsertMemory(ctx context.Context, entry Entry, batchID string) (Entry, error)
	ListMemories(ctx context.Context, sessionID string) ([]Entry, error)
	GetMemories(ctx context.Context, req RetrieveRequest, ids []string) ([]Entry, error)
	DeleteMemory(ctx context.Context, id string) error
	UndoMemoryBatch(ctx context.Context, batchID string) error
	UndoLatestMemoryBatch(ctx context.Context) (string, error)
}

// MemoryIndexer updates and queries secondary indexes such as FTS and vector
// stores. Indexing failures are reported as degraded retrieval, not turn-blocking
// errors.
type MemoryIndexer interface {
	IndexMemory(ctx context.Context, entry Entry) error
	DeleteMemoryIndex(ctx context.Context, memoryID string) error
	SearchLexical(ctx context.Context, sessionID string, query string, limit int, cwd string) ([]RankedMemory, error)
	SearchVector(ctx context.Context, sessionID string, query string, limit int, cwd string) ([]RankedMemory, error)
	Reindex(ctx context.Context, sessionID string) error
	Available() FeatureStatus
}

// MemoryRetriever retrieves and ranks memories for a single model turn. It must
// never cross session boundaries; all hits are constrained to req.SessionID.
type MemoryRetriever interface {
	Retrieve(ctx context.Context, req RetrieveRequest) ([]RankedMemory, error)
}

// ContextBuilder assembles memory context and recent transcript under a hard
// TokenBudget. It may drop low-priority memories and old transcript messages,
// but it must never truncate the current user request.
type ContextBuilder interface {
	Build(ctx context.Context, req BuildContextRequest, candidates []RankedMemory) (ContextBundle, []api.Message, error)
}

// TokenCounter estimates model input tokens. The default implementation wraps
// the existing rough estimator and can later be replaced by provider-native
// counters without changing retrieval or storage.
type TokenCounter interface {
	CountText(text string) int
	CountMessage(message api.Message) int
}

// RuleStore loads human-authored guidance such as global rules, AGENTS.md, and
// repo-local rule files into a compact deterministic bundle.
type RuleStore interface {
	LoadRules(ctx context.Context, req RuleLoadRequest) (RuleBundle, error)
}

// TaskRunMemoryManager keeps short-lived working state for one long-running
// user request. It is distinct from durable auto memory.
type TaskRunMemoryManager interface {
	StartRun(ctx context.Context, req StartRunRequest) (TaskRun, error)
	AddObservation(ctx context.Context, runID string, obs RunObservation) error
	BuildDigest(ctx context.Context, runID string) (TaskRunDigest, error)
	CompleteRun(ctx context.Context, runID string, finalAnswer string) error
}

// MemoryWriteAgent proposes durable memory writes from a compact run digest.
// Implementations must not persist directly; local policy validates proposals.
type MemoryWriteAgent interface {
	Propose(ctx context.Context, req MemoryExtractionRequest) (MemoryExtractionResult, error)
}

// EvidenceWriteAgent proposes short user-visible evidence records from a
// compact run digest. Implementations must not persist directly.
type EvidenceWriteAgent interface {
	ProposeEvidence(ctx context.Context, req EvidenceExtractionRequest) (EvidenceExtractionResult, error)
}

// ContextPreparer builds the model-ready request context for every model call,
// combining rules, retrieved memories, run digest, and recent transcript.
type ContextPreparer interface {
	Prepare(ctx context.Context, req PrepareContextRequest) (PreparedContext, error)
}
