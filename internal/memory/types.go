package memory

import "autopentest-go/internal/api"

// ChatMessage is a frontend-friendly conversation event.
type ChatMessage struct {
	Type                 string      `json:"type"`
	ID                   string      `json:"id,omitempty"`
	SessionID            string      `json:"sessionId,omitempty"`
	TurnID               string      `json:"turnId,omitempty"`
	Role                 string      `json:"role,omitempty"`
	Content              string      `json:"content"`
	ToolName             string      `json:"toolName,omitempty"`
	ToolUseID            string      `json:"toolUseId,omitempty"`
	ToolInput            string      `json:"toolInput,omitempty"`
	ArtifactID           string      `json:"artifactId,omitempty"`
	ArtifactKind         string      `json:"artifactKind,omitempty"`
	ArtifactChars        int         `json:"artifactChars,omitempty"`
	ArtifactBytes        int         `json:"artifactBytes,omitempty"`
	ArtifactPreviewChars int         `json:"artifactPreviewChars,omitempty"`
	ContentTruncated     bool        `json:"contentTruncated,omitempty"`
	IsError              bool        `json:"isError,omitempty"`
	Phase                string      `json:"phase,omitempty"`
	Mode                 string      `json:"mode,omitempty"`
	Duration             int64       `json:"duration,omitempty"`
	Timestamp            int64       `json:"timestamp"`
	Usage                *TokenUsage `json:"usage,omitempty"`
}

// MessageArtifact stores the complete payload for a large persisted message
// while the messages table keeps only a small preview.
type MessageArtifact struct {
	ID            string `json:"id"`
	SessionID     string `json:"sessionId"`
	MessageRowID  int64  `json:"messageRowId"`
	MessageID     string `json:"messageId,omitempty"`
	Kind          string `json:"kind"`
	ToolName      string `json:"toolName,omitempty"`
	ToolUseID     string `json:"toolUseId,omitempty"`
	BlockIndex    int    `json:"blockIndex,omitempty"`
	Content       string `json:"content,omitempty"`
	ContentJSON   string `json:"contentJson,omitempty"`
	MimeType      string `json:"mimeType,omitempty"`
	OriginalChars int    `json:"originalChars"`
	OriginalBytes int    `json:"originalBytes"`
	PreviewChars  int    `json:"previewChars"`
	SHA256        string `json:"sha256,omitempty"`
	CreatedAt     int64  `json:"createdAt"`
}

// ChatSessionSummary is shown in the desktop history list.
type ChatSessionSummary struct {
	ID        string     `json:"id"`
	Title     string     `json:"title"`
	UpdatedAt int64      `json:"updatedAt"`
	Count     int        `json:"count"`
	Usage     TokenUsage `json:"usage,omitempty"`
}

// ChatSession is the persisted frontend/backend conversation state.
type ChatSession struct {
	ID          string            `json:"id"`
	Title       string            `json:"title"`
	CreatedAt   int64             `json:"createdAt"`
	UpdatedAt   int64             `json:"updatedAt"`
	Messages    []ChatMessage     `json:"messages"`
	APIMessages []api.Message     `json:"apiMessages"`
	Usage       TokenUsage        `json:"usage,omitempty"`
	TokenEvents []TokenUsageEvent `json:"tokenEvents,omitempty"`
}

// Settings controls the semantic memory system. It is intentionally UI/API
// friendly so desktop settings can embed it directly.
type Settings struct {
	Enabled                               bool   `json:"enabled"`
	UseMemories                           bool   `json:"useMemories"`
	AutoGenerate                          bool   `json:"autoGenerate"`
	UseHumanRules                         bool   `json:"useHumanRules"`
	HumanRules                            string `json:"humanRules"`
	VectorBackend                         string `json:"vectorBackend"`
	QdrantURL                             string `json:"qdrantURL,omitempty"`
	QdrantAPIKey                          string `json:"qdrantAPIKey,omitempty"`
	EmbeddingProvider                     string `json:"embeddingProvider"`
	EmbeddingBaseURL                      string `json:"embeddingBaseURL,omitempty"`
	EmbeddingAPIKey                       string `json:"embeddingAPIKey,omitempty"`
	EmbeddingModel                        string `json:"embeddingModel,omitempty"`
	EmbeddingDimensions                   int    `json:"embeddingDimensions"`
	RerankEnabled                         bool   `json:"rerankEnabled"`
	RerankProvider                        string `json:"rerankProvider,omitempty"`
	RerankBaseURL                         string `json:"rerankBaseURL,omitempty"`
	RerankAPIKey                          string `json:"rerankAPIKey,omitempty"`
	RerankModel                           string `json:"rerankModel,omitempty"`
	SummarizerProvider                    string `json:"summarizerProvider"`
	SummarizerModel                       string `json:"summarizerModel,omitempty"`
	MaxInjectedTokens                     int    `json:"maxInjectedTokens"`
	DisableDurableMemoryOnExternalContext bool   `json:"disableDurableMemoryOnExternalContext"`
	MainProvider                          string `json:"-"`
	MainBaseURL                           string `json:"-"`
	MainAPIKey                            string `json:"-"`
	MainModel                             string `json:"-"`
}

const (
	VectorBackendSQLite = "sqlite"
	VectorBackendQdrant = "qdrant"

	EmbeddingProviderBuiltin          = "builtin"
	EmbeddingProviderOllama           = "ollama"
	EmbeddingProviderOpenAICompatible = "openai_compatible"
	EmbeddingProviderMain             = "main_provider"

	DefaultEmbeddingDimensions = 384
	DefaultMaxInjectedTokens   = 4000
)

// DefaultSettings returns the built-in local memory configuration.
func DefaultSettings() Settings {
	return Settings{
		Enabled:                               true,
		UseMemories:                           true,
		AutoGenerate:                          true,
		UseHumanRules:                         true,
		HumanRules:                            "",
		VectorBackend:                         VectorBackendSQLite,
		EmbeddingProvider:                     EmbeddingProviderBuiltin,
		EmbeddingDimensions:                   DefaultEmbeddingDimensions,
		RerankEnabled:                         false,
		SummarizerProvider:                    EmbeddingProviderMain,
		MaxInjectedTokens:                     DefaultMaxInjectedTokens,
		DisableDurableMemoryOnExternalContext: true,
	}
}

// NormalizeSettings fills defaults and clamps values.
func NormalizeSettings(settings Settings) Settings {
	defaults := DefaultSettings()
	if !settings.Enabled && !settings.UseMemories && !settings.AutoGenerate &&
		settings.VectorBackend == "" && settings.EmbeddingProvider == "" &&
		settings.SummarizerProvider == "" && settings.MaxInjectedTokens == 0 &&
		settings.HumanRules == "" {
		return defaults
	}
	if settings.VectorBackend == "" {
		settings.VectorBackend = defaults.VectorBackend
	}
	switch settings.VectorBackend {
	case VectorBackendSQLite, VectorBackendQdrant:
	default:
		settings.VectorBackend = defaults.VectorBackend
	}
	if settings.EmbeddingProvider == "" {
		settings.EmbeddingProvider = defaults.EmbeddingProvider
	}
	switch settings.EmbeddingProvider {
	case EmbeddingProviderBuiltin, EmbeddingProviderOllama, EmbeddingProviderOpenAICompatible, EmbeddingProviderMain:
	default:
		settings.EmbeddingProvider = defaults.EmbeddingProvider
	}
	if settings.EmbeddingDimensions <= 0 {
		settings.EmbeddingDimensions = defaults.EmbeddingDimensions
	}
	if settings.EmbeddingDimensions < 32 {
		settings.EmbeddingDimensions = 32
	}
	if settings.EmbeddingDimensions > 4096 {
		settings.EmbeddingDimensions = 4096
	}
	if settings.SummarizerProvider == "" {
		settings.SummarizerProvider = defaults.SummarizerProvider
	}
	switch settings.SummarizerProvider {
	case EmbeddingProviderOllama, EmbeddingProviderOpenAICompatible, EmbeddingProviderMain:
	default:
		settings.SummarizerProvider = defaults.SummarizerProvider
	}
	if settings.RerankProvider != "" {
		switch settings.RerankProvider {
		case EmbeddingProviderOllama, EmbeddingProviderOpenAICompatible, EmbeddingProviderMain:
		default:
			settings.RerankProvider = ""
		}
	}
	if settings.MaxInjectedTokens <= 0 {
		settings.MaxInjectedTokens = defaults.MaxInjectedTokens
	}
	if settings.MaxInjectedTokens < 500 {
		settings.MaxInjectedTokens = 500
	}
	if settings.MaxInjectedTokens > 20000 {
		settings.MaxInjectedTokens = 20000
	}
	return settings
}

// Entry is a durable memory item.
type Entry struct {
	ID              string   `json:"id"`
	Scope           string   `json:"scope"`
	Category        string   `json:"category"`
	Text            string   `json:"text"`
	Summary         string   `json:"summary,omitempty"`
	Evidence        string   `json:"evidence,omitempty"`
	Confidence      float64  `json:"confidence"`
	SourceSessionID string   `json:"sourceSessionId,omitempty"`
	SourceTurnID    string   `json:"sourceTurnId,omitempty"`
	RepoID          string   `json:"repoId,omitempty"`
	Cwd             string   `json:"cwd,omitempty"`
	Tags            []string `json:"tags,omitempty"`
	ExpiresAt       int64    `json:"expiresAt,omitempty"`
	SupersedesID    string   `json:"supersedesId,omitempty"`
	RedactionStatus string   `json:"redactionStatus,omitempty"`
	CreatedAt       int64    `json:"createdAt"`
	UpdatedAt       int64    `json:"updatedAt"`
	DeletedAt       int64    `json:"deletedAt,omitempty"`
}

// EvidenceEntry is a short, user-visible security finding or validation fact
// generated from concrete agent/tool output in one session.
type EvidenceEntry struct {
	ID         string  `json:"id"`
	SessionID  string  `json:"sessionId"`
	TurnID     string  `json:"turnId,omitempty"`
	Source     string  `json:"source,omitempty"`
	ToolName   string  `json:"toolName,omitempty"`
	Title      string  `json:"title"`
	Evidence   string  `json:"evidence"`
	Severity   string  `json:"severity,omitempty"`
	Target     string  `json:"target,omitempty"`
	Path       string  `json:"path,omitempty"`
	Timestamp  int64   `json:"timestamp"`
	Confidence float64 `json:"confidence"`
}

type EvidenceExtractionRequest struct {
	SessionID string
	Cwd       string
	Digest    TaskRunDigest
	Rules     RuleBundle
	MaxItems  int
}

type EvidenceProposal struct {
	Title      string  `json:"title,omitempty"`
	Evidence   string  `json:"evidence,omitempty"`
	Severity   string  `json:"severity,omitempty"`
	Target     string  `json:"target,omitempty"`
	Path       string  `json:"path,omitempty"`
	ToolName   string  `json:"toolName,omitempty"`
	Source     string  `json:"source,omitempty"`
	Confidence float64 `json:"confidence,omitempty"`
	Reason     string  `json:"reason,omitempty"`
}

type EvidenceExtractionResult struct {
	Items          []EvidenceProposal `json:"items,omitempty"`
	Accepted       []EvidenceEntry    `json:"accepted,omitempty"`
	Rejected       []EvidenceProposal `json:"rejected,omitempty"`
	Degraded       bool               `json:"degraded,omitempty"`
	DegradedReason string             `json:"degradedReason,omitempty"`
}

// ContextBundle is the memory context selected for one model request.
type ContextBundle struct {
	SessionID      string  `json:"sessionId,omitempty"`
	Text           string  `json:"text"`
	Memories       []Entry `json:"memories,omitempty"`
	TokenEstimate  int     `json:"tokenEstimate,omitempty"`
	MessageTokens  int     `json:"messageTokens,omitempty"`
	TotalTokens    int     `json:"totalTokens,omitempty"`
	Degraded       bool    `json:"degraded,omitempty"`
	DegradedReason string  `json:"degradedReason,omitempty"`
}

// BuildContextRequest describes the current model turn for retrieval.
type BuildContextRequest struct {
	SessionID string
	Query     string
	Cwd       string
	Mode      string
	Goal      string
	Paths     []string
	Tools     []string
	Messages  []api.Message
	Budget    TokenBudget
}

// TokenBudget defines the hard input budget for a model turn. ContextBuilder
// treats the current user request as mandatory, then fits memory context and
// recent history within the remaining budget.
type TokenBudget struct {
	MaxContextTokens     int
	ReservedOutputTokens int
	ReservedSystemTokens int
	MemoryBudgetTokens   int
	RecentWindowTokens   int
}

// EffectiveMemoryBudget returns a clamped per-turn memory budget.
func (b TokenBudget) EffectiveMemoryBudget(settings Settings) int {
	budget := b.MemoryBudgetTokens
	if budget <= 0 {
		budget = settings.MaxInjectedTokens
	}
	if budget <= 0 {
		budget = DefaultMaxInjectedTokens
	}
	if b.MaxContextTokens > 0 {
		available := b.MaxContextTokens - maxInt(b.ReservedOutputTokens, 0) - maxInt(b.ReservedSystemTokens, 0)
		if available > 0 && budget > available {
			budget = available
		}
	}
	if budget < 0 {
		return 0
	}
	return budget
}

// EffectiveRecentWindow returns the token cap for prior conversation messages.
func (b TokenBudget) EffectiveRecentWindow() int {
	if b.RecentWindowTokens > 0 {
		return b.RecentWindowTokens
	}
	if b.MaxContextTokens > 0 {
		available := b.MaxContextTokens - maxInt(b.ReservedOutputTokens, 0) - maxInt(b.ReservedSystemTokens, 0)
		if available > 0 {
			return available
		}
	}
	return 0
}

// MaxInputTokens returns the total allowed input side tokens after reserves.
func (b TokenBudget) MaxInputTokens() int {
	if b.MaxContextTokens <= 0 {
		return 0
	}
	available := b.MaxContextTokens - maxInt(b.ReservedOutputTokens, 0) - maxInt(b.ReservedSystemTokens, 0)
	if available < 0 {
		return 0
	}
	return available
}

// BeginTurnRequest is the high-level Agent-facing request used by Coordinator.
// Messages should contain the prior transcript only; CurrentMessage is always
// appended and is never truncated by the memory layer.
type BeginTurnRequest struct {
	SessionID       string
	UserText        string
	Cwd             string
	Mode            string
	Goal            string
	Paths           []string
	Tools           []string
	Messages        []api.Message
	HistoryMessage  api.Message
	CurrentMessage  api.Message
	Budget          TokenBudget
	PersistUserTurn bool
}

// AppendTurnRequest appends assistant/tool messages to the active transcript.
type AppendTurnRequest struct {
	SessionID string
	Messages  []api.Message
}

// RetrieveRequest contains the normalized fields used by MemoryRetriever.
type RetrieveRequest struct {
	SessionID string
	Query     string
	Cwd       string
	Mode      string
	Goal      string
	Paths     []string
	Tools     []string
	Limit     int
}

// RankedMemory carries retrieval evidence used by ContextBuilder and tests.
type RankedMemory struct {
	Entry            Entry
	SemanticScore    float64
	LexicalScore     float64
	ConfidenceScore  float64
	RecencyScore     float64
	CategoryPriority float64
	Score            float64
	Source           string
}

const (
	MemoryUserPreference  = "user_preference"
	MemoryTaskDecision    = "task_decision"
	MemorySecurityFinding = "security_finding"
	MemoryWorkflowState   = "workflow_state"
	MemoryEnvironmentFact = "environment_fact"
)

const (
	MemoryScopeSession = "session"
	MemoryScopeProject = "project"
	MemoryScopeGlobal  = "global"
)

const (
	RuleSourceGlobal   = "global"
	RuleSourceSettings = "settings"
	RuleSourceProject  = "project"
	RuleSourcePath     = "path"
)

type RuleLoadRequest struct {
	Cwd          string
	TokenBudget  int
	IncludeHome  bool
	IncludeRepo  bool
	ExplicitPath []string
	InlineRules  string
}

type RuleFile struct {
	Path          string `json:"path"`
	Source        string `json:"source"`
	Content       string `json:"content"`
	TokenEstimate int    `json:"tokenEstimate"`
	Truncated     bool   `json:"truncated,omitempty"`
}

type RuleBundle struct {
	Files         []RuleFile `json:"files,omitempty"`
	Text          string     `json:"text,omitempty"`
	TokenEstimate int        `json:"tokenEstimate,omitempty"`
	Degraded      bool       `json:"degraded,omitempty"`
	Reason        string     `json:"reason,omitempty"`
}

type StartRunRequest struct {
	SessionID string
	TurnID    string
	Goal      string
	Cwd       string
	Mode      string
}

type TaskRun struct {
	ID        string `json:"id"`
	SessionID string `json:"sessionId"`
	TurnID    string `json:"turnId,omitempty"`
	Goal      string `json:"goal,omitempty"`
	Cwd       string `json:"cwd,omitempty"`
	Mode      string `json:"mode,omitempty"`
	StartedAt int64  `json:"startedAt"`
	UpdatedAt int64  `json:"updatedAt"`
	Completed bool   `json:"completed,omitempty"`
}

type RunObservation struct {
	Type      string `json:"type"`
	Role      string `json:"role,omitempty"`
	ToolName  string `json:"toolName,omitempty"`
	ToolInput string `json:"toolInput,omitempty"`
	Text      string `json:"text"`
	Target    string `json:"target,omitempty"`
	Severity  string `json:"severity,omitempty"`
	Timestamp int64  `json:"timestamp"`
}

type TaskRunDigest struct {
	RunID         string   `json:"runId"`
	SessionID     string   `json:"sessionId"`
	TurnID        string   `json:"turnId,omitempty"`
	Goal          string   `json:"goal,omitempty"`
	Plan          []string `json:"plan,omitempty"`
	Checked       []string `json:"checked,omitempty"`
	Findings      []string `json:"findings,omitempty"`
	Decisions     []string `json:"decisions,omitempty"`
	Blockers      []string `json:"blockers,omitempty"`
	NextSteps     []string `json:"nextSteps,omitempty"`
	FinalAnswer   string   `json:"finalAnswer,omitempty"`
	Text          string   `json:"text,omitempty"`
	TokenEstimate int      `json:"tokenEstimate,omitempty"`
	ObservationN  int      `json:"observationCount,omitempty"`
	UpdatedAt     int64    `json:"updatedAt"`
}

type MemoryExtractionRequest struct {
	SessionID        string
	Cwd              string
	Digest           TaskRunDigest
	Rules            RuleBundle
	ExistingMemories []Entry
	MaxActions       int
}

type MemoryWriteAction struct {
	Action       string   `json:"action"`
	ID           string   `json:"id,omitempty"`
	Scope        string   `json:"scope,omitempty"`
	Category     string   `json:"category,omitempty"`
	Text         string   `json:"text,omitempty"`
	Evidence     string   `json:"evidence,omitempty"`
	Confidence   float64  `json:"confidence,omitempty"`
	SupersedesID string   `json:"supersedesId,omitempty"`
	Tags         []string `json:"tags,omitempty"`
	Reason       string   `json:"reason,omitempty"`
}

type MemoryExtractionResult struct {
	Actions        []MemoryWriteAction `json:"actions,omitempty"`
	Accepted       []Entry             `json:"accepted,omitempty"`
	Rejected       []MemoryWriteAction `json:"rejected,omitempty"`
	Degraded       bool                `json:"degraded,omitempty"`
	DegradedReason string              `json:"degradedReason,omitempty"`
}

type MemoryAuditRecord struct {
	ID        int64  `json:"id"`
	BatchID   string `json:"batchId,omitempty"`
	MemoryID  string `json:"memoryId,omitempty"`
	Action    string `json:"action"`
	Detail    string `json:"detail,omitempty"`
	CreatedAt int64  `json:"createdAt"`
}

type PrepareContextRequest struct {
	SessionID string
	Query     string
	Cwd       string
	Mode      string
	Goal      string
	Messages  []api.Message
	Budget    TokenBudget
	Rules     RuleBundle
	RunDigest TaskRunDigest
}

type PreparedContext struct {
	Messages []api.Message
	Context  ContextBundle
	Rules    RuleBundle
	Digest   TaskRunDigest
}

// BeginTurnResult contains the API messages to send after memory injection.
type BeginTurnResult struct {
	SessionID string
	Messages  []api.Message
	Context   ContextBundle
}

// TokenUsage stores estimated token usage split by request and response side.
type TokenUsage struct {
	InputTokens  int   `json:"inputTokens"`
	OutputTokens int   `json:"outputTokens"`
	TotalTokens  int   `json:"totalTokens"`
	Estimated    bool  `json:"estimated"`
	UpdatedAt    int64 `json:"updatedAt,omitempty"`
}

// TokenUsageEvent records one model request's token estimate.
type TokenUsageEvent struct {
	Timestamp    int64  `json:"timestamp"`
	SessionID    string `json:"sessionId,omitempty"`
	TurnID       string `json:"turnId,omitempty"`
	Provider     string `json:"provider,omitempty"`
	Model        string `json:"model,omitempty"`
	InputTokens  int    `json:"inputTokens"`
	OutputTokens int    `json:"outputTokens"`
	TotalTokens  int    `json:"totalTokens"`
	Estimated    bool   `json:"estimated"`
}

// TokenUsageDay aggregates token usage for one local calendar day.
type TokenUsageDay struct {
	Date         string `json:"date"`
	InputTokens  int    `json:"inputTokens"`
	OutputTokens int    `json:"outputTokens"`
	TotalTokens  int    `json:"totalTokens"`
	Sessions     int    `json:"sessions"`
	Turns        int    `json:"turns"`
	Requests     int    `json:"requests"`
}

// TokenUsageSummary is displayed by the desktop usage settings page.
type TokenUsageSummary struct {
	Total     TokenUsage      `json:"total"`
	Today     TokenUsage      `json:"today"`
	Days      []TokenUsageDay `json:"days"`
	Sessions  int             `json:"sessions"`
	Turns     int             `json:"turns"`
	Requests  int             `json:"requests"`
	UpdatedAt int64           `json:"updatedAt,omitempty"`
}
