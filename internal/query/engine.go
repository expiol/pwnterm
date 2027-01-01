package query

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/expiol/pwnterm/internal/agentloop"
	"github.com/expiol/pwnterm/internal/api"
	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/hooks"
	"github.com/expiol/pwnterm/internal/prompt"
	"github.com/expiol/pwnterm/internal/sanitize"
	"github.com/expiol/pwnterm/internal/services"
	"github.com/expiol/pwnterm/internal/state"
	"github.com/expiol/pwnterm/internal/storage"
	"github.com/expiol/pwnterm/internal/tools"
	"github.com/expiol/pwnterm/internal/types"
	"github.com/expiol/pwnterm/internal/utils"
)

// QueryEngineConfig contains configuration for the QueryEngine.
type QueryEngineConfig struct {
	Cwd   string
	Tools []types.Tool
	// ToolsFunc, when non-nil, dynamically resolves the active toolset on every
	// turn step so mid-turn engagement binding unlocks workbench tools immediately.
	ToolsFunc  func() []types.Tool
	Commands   []types.Command
	CanUseTool types.CanUseToolFunc
	OnToolCall func(ToolCallEvent)
	// OnStreamEvent receives every stream event (tool start/running, token
	// deltas) even when the caller drains the engine through RunToCompletion.
	// It lets a host observe sub-agent activity without consuming the SDK
	// event channel itself.
	OnStreamEvent func(map[string]string)
	// OnUsage reports cumulative usage after each model turn.
	OnUsage func(Usage)
	// OnTrace receives privacy-preserving request/response metrics for eval
	// and prompt-cache analysis. It is optional.
	OnTrace            func(TraceEvent)
	GetAppState        func() *types.AppState
	InitialMessages    []types.Message
	ReadFileCache      types.FileStateCache
	CustomSystemPrompt string
	AppendSystemPrompt string
	UserSpecifiedModel string
	ThinkingConfig     *types.ThinkingConfig
	MaxTurns           int
	// ConcludeOnMaxTurns, when true, runs one final toolless (tools = nil)
	// synthesis model call once turnCount reaches MaxTurns instead of immediately
	// returning an empty max_turns_reached error. False by default so CLI
	// --max-turns behavior remains backward-compatible.
	ConcludeOnMaxTurns bool
	// PerRunBudgetUSD caps estimated USD spend for a single engine run (0/unset = unlimited).
	PerRunBudgetUSD float64
	// PerRunBudgetCNY caps estimated CNY spend for a single engine run.
	PerRunBudgetCNY float64
	// PerRunBudgetTokens caps prompt+output tokens for a single engine run.
	PerRunBudgetTokens int64
	// PerRunBudgetTurns caps model turns for a single engine run.
	PerRunBudgetTurns int
	// TokenBudget returns the task-wide token ceiling (0 = unlimited).
	TokenBudget func() int64
	// TurnBudget returns the task-wide LLM-turn ceiling (0 = unlimited).
	TurnBudget func() int
	// TaskBudgetUsage returns the shared task ledger (all workers), when the
	// host provides one. Without it, task budgets use this engine's own usage.
	TaskBudgetUsage func() SharedBudgetUsage
	// CostBudgetUSD returns the task's max_cost_usd budget (0/unset = unlimited).
	// The callback reads the live task budget so engagement updates take effect.
	CostBudgetUSD func() float64
	// CostBudgetCNY returns the task's max_cost_cny budget (0/unset = unlimited).
	CostBudgetCNY   func() float64
	AbortController *types.AbortController
	APIClient       *api.Client // API client for Claude API calls
	APIProvider     string
	APIBaseURL      string
	HookRegistry    *hooks.Registry
	// SessionID lets the host bind workspace task context to this session
	// before the tools are registered. Empty generates a fresh ID.
	SessionID string
	// PromptStyle selects the aggressive or guarded template; "auto" resolves
	// from the provider/base URL/model.
	PromptStyle string
	// WorkflowMode selects the operating posture (attack, recon, audit, ...).
	WorkflowMode     string
	WorkflowModeFunc func() string
	// TaskContext, when present, is rendered into the engagement section of the
	// system prompt. TaskContextFunc dynamically refreshes it mid-turn.
	TaskContext     PromptTaskContext
	TaskContextFunc func() PromptTaskContext
	// CatalogSummary is a compact listing of embedded tool adapter categories.
	// When CatalogSummaryFunc is non-nil, it is evaluated dynamically per turn.
	CatalogSummary     string
	CatalogSummaryFunc func() string
	// DynamicSections, when non-nil, is invoked on every turn to append
	// relatively stable runtime guidance (language, egress proxy status) to the
	// system prompt.
	DynamicSections func() []string
	// ContextSections, when non-nil, is invoked on every turn and appended to
	// the tail of the request messages instead of the system prompt. Use this
	// for live world-graph boards and playbooks that change whenever assets,
	// hypotheses, traffic or findings update: keeping them at the tail preserves
	// the stable system+tools+history prefix so provider prompt caches keep
	// hitting across turns.
	ContextSections func() []string
	// SkillSections, when non-nil, is invoked with the latest operator prompt
	// to append the progressive skill catalog and any trigger-matched
	// auto-loaded SKILL.md to the system prompt.
	SkillSections func(userText string) []string
	// SnapshotLoadedTools returns tools loaded through ToolSearch so the resume
	// manifest can restore the same tool schema after a process restart.
	SnapshotLoadedTools func() []string
	// RestoreLoadedTools restores loaded tool names from the manifest and
	// returns the names that could not be restored.
	RestoreLoadedTools func([]string) []string
	// Token-native context window and compaction budget. App resolves these
	// from config/model metadata; zero values fall back to safe defaults.
	ContextWindowTokens  int
	ContextWindowSource  string
	ContextReserveTokens int
	KeepRecentTokens     int
	// DisableCompaction turns off automatic history compaction.
	DisableCompaction bool
	// ModelTargets is the ordered primary + fallback profile chain. When empty
	// the engine uses APIClient/caller directly (used by unit tests).
	ModelTargets []ModelTarget
	// RetryPolicy controls agent-level retry with exponential backoff.
	RetryPolicy RetryPolicy
	// RetrySleep can be overridden in tests; default sleeps with context.
	RetrySleep func(context.Context, time.Duration) error
	// Streaming enables live SSE token/thinking streaming and TurnSink events.
	Streaming bool
	// RunID and Recorder wire 2.0 durable event sourcing, safe-point checkpoints,
	// write-ahead tool intents, and crash recovery (`pwnterm resume`).
	RunID       string
	EnsureRunID func(ctx context.Context) (string, error)
	Recorder    RunRecorder
	// ParentRunID / ParentRunIDFunc, AgentRole, and HypothesisID attribute child
	// runs (sub-agents, planner/challenger/worker passes) in TraceEvents and
	// RunEvent.DecisionContext across the run tree.
	ParentRunID     string
	ParentRunIDFunc func() string
	AgentRole       string
	HypothesisID    string
	// PromptProfile selects an explicit L2 per-model prompt profile ("auto", "deepseek", "claude", "openai", "gemini", "local").
	PromptProfile string
	// ActiveRoESummaryFunc returns whether an operator-ratified RoE is active for
	// this run, its L1 prompt summary struct, andwhether the latest prompt exceeded RoE.
	ActiveRoESummaryFunc func() (active bool, summary prompt.RoEPromptSummary)
	// EnableRefusalRecovery activates M4 refusal classification, bounded strip_turn recovery, and the bounded safe content_filter closeout handoff.
	EnableRefusalRecovery bool
	MaxRefusalRecoveries  int
}

// ModelTarget is one provider profile endpoint in the fallback chain.
type ModelTarget struct {
	ProfileName string
	Provider    string
	ProviderID  string
	BaseURL     string
	Model       string
	PromptStyle string
	Caller      agentloop.ModelCaller
}

// RetryPolicy controls agent-level retries.
type RetryPolicy struct {
	Enabled    bool
	MaxRetries int
	BaseDelay  time.Duration
	MaxDelay   time.Duration
}

// modelTurnStats summarizes retries, fallbacks and backoff for one model turn.
// It is attached to the response TraceEvent so trace analysis can distinguish
// a slow first attempt from a long retry/fallback chain.
type modelTurnStats struct {
	AttemptCount    int
	RetryCount      int
	FallbackCount   int
	BackoffMs       int64
	RequestedModel  string
	RespondingModel string
	ErrorType       string
}

// PromptTaskContext describes the bound engagement for prompt rendering.
type PromptTaskContext struct {
	TaskID         string
	Goal           string
	Scope          []string
	InstalledTools []string
}

// QueryEngine owns the query lifecycle and session state for a conversation.
// It extracts the core logic from ask() into a standalone class that can be
// used by both the headless/SDK path and the REPL.
type QueryEngine struct {
	config             QueryEngineConfig
	caller             agentloop.ModelCaller
	mutableMessages    []types.Message
	abortController    *types.AbortController
	totalUsage         Usage
	ownUsage           Usage
	childrenUsage      Usage
	cost               CostState
	ownCost            CostState
	childrenCost       CostState
	childRuns          int
	apiDurationMs      int64
	ownAPIDurationMs   int64
	childAPIDurationMs int64
	lastNumTurns       int
	currentTurnIndex   int
	readFileState      types.FileStateCache
	mu                 sync.RWMutex
	sessionID          string
	startTime          time.Time
	compactionCount    int
	lastCompaction     CompactionStats
	lastNoProgressMsgs int
	lastPrompt         string
	// lastPrompt* are snapshots of the most recently rendered system prompt,
	// used to stamp TraceEvents with prompt-version/profile metadata.
	lastPromptStyle    string
	lastPromptProfile  string
	lastPromptWorkflow string
	lastPromptProvider string
	lastPromptHash     string
	// stickySkillSection keeps the trigger-matched playbook selected earlier in
	// the active task/session so a follow-up such as "继续" does not drop it
	// from the system prompt. stickySkillKey is sessionID + taskID; a new task
	// or session resets it. Only one playbook is ever kept.
	stickySkillSection string
	stickySkillKey     string
	turnAutoSkill      string
	turnStickySkill    bool
	manualLoadedSkills []string
	// Context-meter anchor for pi-style token accounting: the newest real
	// provider usage, the assistant message it belongs to, and the estimated
	// system+tools prefix of that request.
	contextUsage          *Usage
	contextAssistantIndex int
	contextPrefixTokens   int
	background            *types.BackgroundControl
	// tokenCalibration stores actual/estimated prompt-token ratios learned from
	// provider usage, keyed by provider|baseURL|model. It adapts the heuristic
	// estimator to the active model's real tokenizer without bundling tokenizer
	// runtimes for every provider.
	tokenCalibration map[string]float64

	targets      []ModelTarget
	activeTarget int
	targetMu     sync.RWMutex
	retryPolicy  RetryPolicy
	retrySleep   func(context.Context, time.Duration) error

	lastEventSeq       int64
	drift              DriftTracker
	runStartCostUSD    float64
	completedRuns      int
	costWarningEmitted bool
	targetOutputNonce  string
	driftMu            sync.Mutex
}

// Usage tracks API usage.
type Usage struct {
	InputTokens              int `json:"input_tokens"`
	OutputTokens             int `json:"output_tokens"`
	CacheCreationInputTokens int `json:"cache_creation_input_tokens,omitempty"`
	CacheReadInputTokens     int `json:"cache_read_input_tokens,omitempty"`
	// PromptTokens is total prompt tokens including cache hits/writes when the
	// provider reports them separately. InputTokens preserves the provider's
	// native input field for backwards-compatible accounting.
	PromptTokens int `json:"prompt_tokens,omitempty"`
	// ReasoningTokens is the output-token subset spent on hidden reasoning.
	ReasoningTokens int `json:"reasoning_tokens,omitempty"`
}

// SharedBudgetUsage is the scheduler's cross-worker task budget ledger.
type SharedBudgetUsage struct {
	Tokens  int64
	Turns   int
	CostUSD float64
	CostCNY float64
}

// ContextTokens returns the total number of tokens that the latest model
// response added to the conversation window (prompt + completion). It is the
// same basis pi uses for its context-window accounting.
func (u Usage) PromptTokenCount() int {
	if u.PromptTokens > 0 {
		return u.PromptTokens
	}
	return u.InputTokens + u.CacheCreationInputTokens + u.CacheReadInputTokens
}

func (u Usage) ContextTokens() int {
	return u.PromptTokenCount() + u.OutputTokens
}

// UncachedInputTokens returns provider-billed prompt tokens that were not
// served from cache. It handles both provider conventions: OpenAI/DeepSeek
// report an inclusive prompt_tokens while Anthropic's input_tokens excludes
// cache reads/writes; PromptTokens is normalized to the total in both cases.
func (u Usage) UncachedInputTokens() int {
	uncached := u.PromptTokenCount() - u.CacheReadInputTokens - u.CacheCreationInputTokens
	if uncached < 0 {
		return 0
	}
	return uncached
}

// CacheHitRate returns the percentage of billed prompt tokens served from the
// provider prompt cache, matching DeepSeek Harness's cacheRead / prompt-total
// definition. It returns 0 when no prompt usage was reported.
func (u Usage) CacheHitRate() float64 {
	prompt := u.PromptTokenCount()
	if prompt <= 0 {
		return 0
	}
	return float64(u.CacheReadInputTokens) * 100 / float64(prompt)
}

// EngineState is a snapshot of conversation state that hosts can carry across
// engine rebuilds (provider/model/workflow/context-budget changes) without
// losing history, compaction accounting or usage totals.
type EngineState struct {
	Messages        []types.Message
	Usage           Usage
	OwnUsage        Usage
	ChildrenUsage   Usage
	Cost            CostState
	OwnCost         CostState
	ChildrenCost    CostState
	ChildRuns       int
	CompactionCount int
	LastCompaction  CompactionStats
	ReadFileState   types.FileStateCache
	// StickySkillSection is the trigger-matched auto-loaded SKILL.md body kept
	// for the active session/task, and StickySkillKey identifies that
	// session/task (session ID + task ID). Hosts carry both across engine
	// rebuilds so the playbook does not drop on a provider/model/workflow
	// change; a different task or session clears it.
	StickySkillSection string
	StickySkillKey     string
	ManualLoadedSkills []string
}

// CostState is the per-response estimated-cost accumulator. It lives beside
// totalUsage so mixed-model or peak/off-peak sessions keep the price period
// that applied when each model response arrived. The engine uses CNY as the
// native DeepSeek currency and keeps totalUSD (including an approximate CNY
// conversion) for backwards-compatible total_cost_usd fields.
type CostState struct {
	TotalUSD    float64
	TotalCNY    float64
	HasCNY      bool
	HasUSD      bool
	SawPeak     bool
	SawOffPeak  bool
	Tracked     bool
	SourceURL   string
	EffectiveAt string
}

// checkpointBudgetSnapshot is the JSON payload stored in a safe-point
// checkpoint's BudgetUsageJSON. Older checkpoints stored a bare Usage object;
// decodeCheckpointBudget accepts both forms so resume remains compatible.
type checkpointBudgetSnapshot struct {
	Usage Usage     `json:"usage"`
	Cost  CostState `json:"cost,omitempty"`
}

func encodeCheckpointBudget(usage Usage, cost CostState) string {
	return string(mustMarshalJSON(checkpointBudgetSnapshot{Usage: usage, Cost: cost}))
}

func decodeCheckpointBudget(raw string) (Usage, CostState, bool) {
	if strings.TrimSpace(raw) == "" {
		return Usage{}, CostState{}, false
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &fields); err != nil {
		return Usage{}, CostState{}, false
	}
	if _, wrapped := fields["usage"]; wrapped {
		var snap checkpointBudgetSnapshot
		if err := json.Unmarshal([]byte(raw), &snap); err != nil {
			return Usage{}, CostState{}, false
		}
		return snap.Usage, snap.Cost, true
	}
	var legacy Usage
	if err := json.Unmarshal([]byte(raw), &legacy); err != nil {
		return Usage{}, CostState{}, false
	}
	return legacy, CostState{}, true
}

// SDKMessage represents a message sent to SDK consumers.
type SDKMessage struct {
	Type      string `json:"type"`
	Message   any    `json:"message,omitempty"`
	SessionID string `json:"session_id"`
	UUID      string `json:"uuid"`
	Timestamp int64  `json:"timestamp"`
}

// ResultMessage represents the final result of a query.
type ResultMessage struct {
	Type            string  `json:"type"`
	Subtype         string  `json:"subtype"`
	IsError         bool    `json:"is_error"`
	DurationMs      int64   `json:"duration_ms"`
	DurationApiMs   int64   `json:"duration_api_ms"`
	NumTurns        int     `json:"num_turns"`
	Result          string  `json:"result"`
	StopReason      string  `json:"stop_reason"`
	SessionID       string  `json:"session_id"`
	RunID           string  `json:"run_id,omitempty"`
	TotalCostUsd    float64 `json:"total_cost_usd"`
	TotalCostCny    float64 `json:"total_cost_cny,omitempty"`
	OwnCostUsd      float64 `json:"own_cost_usd,omitempty"`
	ChildrenCostUsd float64 `json:"children_cost_usd,omitempty"`
	ChildrenCostCny float64 `json:"children_cost_cny,omitempty"`
	CostCurrency    string  `json:"cost_currency,omitempty"`
	CostPeriod      string  `json:"cost_period,omitempty"`
	CostSourceURL   string  `json:"cost_price_source,omitempty"`
	CostEffective   string  `json:"cost_price_effective_at,omitempty"`
	Usage           Usage   `json:"usage"`
	OwnUsage        *Usage  `json:"own_usage,omitempty"`
	ChildrenUsage   *Usage  `json:"children_usage,omitempty"`
	ChildRuns       int     `json:"child_runs,omitempty"`
	FastModeState   string  `json:"fast_mode_state"`
	UUID            string  `json:"uuid"`
}

// ToolCallEvent captures an executed or skipped tool call for audit consumers.
type ToolCallEvent struct {
	ToolUseID  string
	ToolName   string
	ToolInput  string
	Output     string
	Decision   string
	DurationMs int64
	Error      string
	IsError    bool
}

// NewQueryEngine creates a new query engine.
func NewQueryEngine(config QueryEngineConfig) *QueryEngine {
	abortController := config.AbortController
	if abortController == nil {
		abortController = types.NewAbortController()
	}

	engine := &QueryEngine{
		config:                config,
		mutableMessages:       config.InitialMessages,
		abortController:       abortController,
		totalUsage:            Usage{},
		readFileState:         config.ReadFileCache,
		sessionID:             config.SessionID,
		targets:               append([]ModelTarget(nil), config.ModelTargets...),
		activeTarget:          -1,
		retryPolicy:           config.RetryPolicy,
		retrySleep:            config.RetrySleep,
		contextAssistantIndex: -1,
		tokenCalibration:      map[string]float64{},
		background:            types.NewBackgroundControl(),
		targetOutputNonce:     sanitize.ProcessNonce(),
	}
	if len(engine.targets) > 0 {
		engine.activeTarget = 0
	}
	if engine.sessionID == "" {
		engine.sessionID = utils.GeneratePrefixedID("session_")
	}
	// Guard against a typed-nil *api.Client becoming a non-nil interface.
	if config.APIClient != nil {
		engine.caller = config.APIClient
	}
	return engine
}

// SubmitMessage submits a message to the query engine and yields responses.
func (e *QueryEngine) SubmitMessage(ctx context.Context, prompt string) (<-chan any, error) {
	usdNow, _, _, _, _, _ := e.costTotals()
	e.mu.Lock()
	if e.completedRuns > 0 {
		e.runStartCostUSD = usdNow
	}
	e.costWarningEmitted = false
	e.startTime = time.Now()
	e.apiDurationMs = 0
	e.ownAPIDurationMs = 0
	e.childAPIDurationMs = 0
	e.currentTurnIndex = 0
	e.lastPrompt = prompt
	runCtx, cancel := context.WithCancel(ctx)
	e.abortController.Reset(cancel)
	e.mu.Unlock()

	// Create output channel
	output := make(chan any, 100)

	go func() {
		defer func() {
			e.mu.Lock()
			e.completedRuns++
			e.mu.Unlock()
		}()
		defer cancel()
		defer close(output)
		defer func() {
			if r := recover(); r != nil {
				errMsg := fmt.Sprintf("internal engine panic recovered: %v", r)
				output <- e.finalizeResult(ResultMessage{
					Type:          "result",
					Subtype:       "internal_error",
					IsError:       true,
					DurationMs:    e.elapsedSinceStart().Milliseconds(),
					DurationApiMs: e.apiDurationMsSnapshot(),
					SessionID:     e.sessionID,
					TotalCostUsd:  e.calculateCost(),
					Usage:         e.getUsage(),
					FastModeState: "disabled",
					Result:        errMsg,
					UUID:          utils.GenerateUUID(),
				})
			}
		}()

		// Lazily allocate a durable 2.0 Run row on first prompt submission.
		_, _ = e.ensureDurableRunID(runCtx, false)

		// Process user input and get messages
		userMessages := e.processUserInput(prompt)
		e.appendMessages(userMessages...)
		for _, um := range userMessages {
			e.recordUserMessageEvent(runCtx, um)
		}
		e.saveSafePointCheckpoint(runCtx, "")

		// Yield user message
		for _, msg := range userMessages {
			output <- SDKMessage{
				Type:      "user",
				Message:   msg,
				SessionID: e.sessionID,
				UUID:      utils.GenerateUUID(),
				Timestamp: time.Now().UnixMilli(),
			}
		}

		// Check if we should query the API
		shouldQuery := e.shouldQueryAPI(prompt)
		if !shouldQuery {
			// Return early for slash commands that don't need API
			output <- e.createResultMessage(0, "")
			return
		}

		// Execute the query loop
		e.executeQueryLoop(runCtx, output)
	}()

	return output, nil
}

// runModelTurnWithResilience calls the active model target with pi-style
// automatic retry and optional profile fallback.
func (e *QueryEngine) makeStreamSink(output chan<- any) agentloop.TurnSink {
	if !e.config.Streaming || output == nil {
		return agentloop.TurnSink{}
	}
	return agentloop.TurnSink{
		OnThinking: func(text string) {
			e.emitStreamEvent(output, map[string]string{
				"subtype": "thinking_delta",
				"text":    text,
			})
		},
		OnText: func(text string) {
			e.emitStreamEvent(output, map[string]string{
				"subtype": "text_delta",
				"text":    text,
			})
		},
		OnToolCall: func(block api.ContentBlock) {
			preview := ""
			if len(block.Input) > 0 {
				preview = strings.TrimSpace(string(block.Input))
				if len(preview) > 200 {
					preview = preview[:200] + "…"
				}
			}
			e.emitStreamEvent(output, map[string]string{
				"subtype":     "tool_start",
				"name":        block.Name,
				"tool_use_id": block.ID,
				"input":       preview,
			})
		},
	}
}

func (e *QueryEngine) emitStreamEvent(output chan<- any, payload map[string]string) {
	if e.config.OnStreamEvent != nil {
		e.config.OnStreamEvent(payload)
	}
	if !e.config.Streaming || output == nil {
		return
	}
	output <- SDKMessage{
		Type:      "stream_event",
		Message:   payload,
		SessionID: e.sessionID,
		UUID:      utils.GenerateUUID(),
		Timestamp: time.Now().UnixMilli(),
	}
}

func (e *QueryEngine) runModelTurnWithResilience(ctx context.Context, req api.MessageRequest, output chan<- any) (agentloop.TurnResult, modelTurnStats, error) {
	stats := modelTurnStats{RequestedModel: req.Model}
	sink := e.makeStreamSink(output)
	if len(e.targets) == 0 {
		e.emitStreamEvent(output, map[string]string{"subtype": "turn_start", "model": req.Model})
		callStart := time.Now()
		result, err := agentloop.RunModelTurn(ctx, e.caller, req, e.config.Streaming, sink)
		e.addAPIDuration(time.Since(callStart))
		stats.AttemptCount = 1
		stats.RespondingModel = req.Model
		if result.Response != nil && result.Response.Model != "" {
			stats.RespondingModel = result.Response.Model
		}
		if err != nil {
			stats.ErrorType = traceErrorType(err)
		} else {
			stats.ErrorType = ""
		}
		return result, stats, err
	}
	start := e.currentTargetIndex()
	var lastErr error
	for ti := start; ti < len(e.targets); ti++ {
		target := e.targets[ti]
		if target.Caller == nil {
			lastErr = fmt.Errorf("model target %s has no caller", target.ProfileName)
			continue
		}
		if ti != start {
			prev := e.targets[start]
			if ti > 0 {
				prev = e.targets[ti-1]
			}
			e.setActiveTarget(ti)
			stats.FallbackCount++
			e.emitStreamEvent(output, map[string]string{"subtype": "stream_reset"})
			e.emitSystem(output, map[string]string{
				"subtype":      "model_fallback",
				"from_profile": prev.ProfileName,
				"to_profile":   target.ProfileName,
				"from_model":   prev.Model,
				"to_model":     target.Model,
				"reason":       lastErr.Error(),
			})
		}
		attempts := 0
		for {
			if attempts > 0 {
				e.emitStreamEvent(output, map[string]string{"subtype": "stream_reset"})
			}
			e.emitStreamEvent(output, map[string]string{"subtype": "turn_start", "model": target.Model})
			reqCopy := req
			reqCopy.Model = target.Model
			callStart := time.Now()
			result, err := agentloop.RunModelTurn(ctx, target.Caller, reqCopy, e.config.Streaming, sink)
			e.addAPIDuration(time.Since(callStart))
			stats.AttemptCount++
			if err == nil {
				if attempts > 0 {
					e.emitSystem(output, map[string]string{
						"subtype": "auto_retry_end",
						"success": "true",
						"attempt": fmt.Sprintf("%d", attempts),
					})
				}
				e.setActiveTarget(ti)
				stats.RespondingModel = target.Model
				if result.Response != nil && result.Response.Model != "" {
					stats.RespondingModel = result.Response.Model
				}
				stats.ErrorType = ""
				return result, stats, nil
			}
			lastErr = err
			stats.ErrorType = traceErrorType(err)
			if ctx.Err() != nil || e.abortController.IsAborted() {
				if attempts > 0 {
					e.emitSystem(output, map[string]string{
						"subtype": "auto_retry_end", "success": "false",
						"attempt": fmt.Sprintf("%d", attempts), "final_error": err.Error(),
					})
				}
				return agentloop.TurnResult{}, stats, err
			}
			policy := e.retryPolicy
			if policy.Enabled && attempts < policy.MaxRetries && api.IsRetryableError(err) {
				attempts++
				delay := api.RetryDelay(attempts, err, policy.BaseDelay, policy.MaxDelay)
				stats.RetryCount++
				stats.BackoffMs += delay.Milliseconds()
				e.emitSystem(output, map[string]string{
					"subtype":       "auto_retry_start",
					"attempt":       fmt.Sprintf("%d", attempts),
					"max_attempts":  fmt.Sprintf("%d", policy.MaxRetries),
					"delay_ms":      fmt.Sprintf("%d", delay.Milliseconds()),
					"error_message": err.Error(),
					"profile":       target.ProfileName,
				})
				if sleepErr := e.sleepRetry(ctx, delay); sleepErr != nil {
					e.emitSystem(output, map[string]string{
						"subtype": "auto_retry_end", "success": "false",
						"attempt": fmt.Sprintf("%d", attempts), "final_error": sleepErr.Error(),
					})
					stats.ErrorType = traceErrorType(sleepErr)
					return agentloop.TurnResult{}, stats, sleepErr
				}
				continue
			}
			break
		}
		if attempts > 0 {
			e.emitSystem(output, map[string]string{
				"subtype": "auto_retry_end", "success": "false",
				"attempt": fmt.Sprintf("%d", attempts), "final_error": lastErr.Error(),
			})
		}
		if ti+1 < len(e.targets) && api.IsFallbackEligibleError(lastErr) {
			continue
		}
		return agentloop.TurnResult{}, stats, lastErr
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no model target available")
	}
	stats.ErrorType = traceErrorType(lastErr)
	return agentloop.TurnResult{}, stats, lastErr
}

func (e *QueryEngine) sleepRetry(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		return nil
	}
	if e.retrySleep != nil {
		return e.retrySleep(ctx, delay)
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (e *QueryEngine) emitSystem(output chan<- any, message map[string]string) {
	output <- SDKMessage{
		Type:      "system",
		Message:   message,
		SessionID: e.sessionID,
		UUID:      utils.GenerateUUID(),
	}
}

func (e *QueryEngine) currentTargetIndex() int {
	e.targetMu.RLock()
	defer e.targetMu.RUnlock()
	if e.activeTarget < 0 || e.activeTarget >= len(e.targets) {
		return 0
	}
	return e.activeTarget
}

func (e *QueryEngine) setActiveTarget(index int) {
	if index < 0 || index >= len(e.targets) {
		return
	}
	e.targetMu.Lock()
	e.activeTarget = index
	e.targetMu.Unlock()
}

// ActiveTargetInfo exposes the currently active profile/model target for the
// host UI (for example after a fallback occurred).
func (e *QueryEngine) ActiveTargetInfo() (ModelTarget, bool) {
	e.targetMu.RLock()
	defer e.targetMu.RUnlock()
	if e.activeTarget < 0 || e.activeTarget >= len(e.targets) {
		return ModelTarget{}, false
	}
	return e.targets[e.activeTarget], true
}

// executeQueryLoop runs the main query loop.
// MaxTurns <= 0 means unlimited turns until completion or user cancellation.
func (e *QueryEngine) executeQueryLoop(ctx context.Context, output chan<- any) {
	turnCount := 0
	maxTurns := e.config.MaxTurns

	maxOutputRecoveries := 2
	outputRecoveries := 0
	maxOverflowRecoveries := 1
	overflowRecoveries := 0
	maxRefusalRecoveries := e.config.MaxRefusalRecoveries
	if maxRefusalRecoveries <= 0 {
		maxRefusalRecoveries = 2
	}
	refusalRecoveries := 0
	var forcedSubtype string
	for maxTurns <= 0 || turnCount < maxTurns {
		// Check for abort or external context cancellation. Emit an errored
		// ResultMessage (not just an "interrupted" system note) so headless
		// consumers like RunToCompletion treat a user cancel as a failure rather
		// than a successful completion.
		if e.abortController.IsAborted() || ctx.Err() != nil {
			e.emitInterrupted(output, turnCount)
			return
		}
		// If an earlier tool call (e.g. configure_engagement switch) closed out the
		// previous task's run mid-loop and cleared e.config.RunID, allocate a fresh
		// durable run for the newly bound task and seed the visible message surface.
		_, _ = e.ensureDurableRunID(ctx, true)
		if stop, msg := e.costBudgetStop(); stop {
			e.emitErrorResult(output, turnCount, "cost_budget_reached", msg)
			return
		}
		if stop, msg := e.tokenTurnBudgetStop(turnCount); stop {
			e.emitErrorResult(output, turnCount, "budget_reached", msg)
			return
		}

		// Build system prompt
		systemPrompt := e.buildSystemPrompt()
		tools := e.convertToolsForAPI(ctx)

		// Compact history when the request would exceed the token budget
		// (window - reserve, matching pi's compaction trigger).
		if stats := e.maybeCompact(systemPrompt, tools); stats.Compacted {
			output <- SDKMessage{
				Type: "system",
				Message: map[string]string{
					"subtype":         "compacted",
					"before_messages": fmt.Sprintf("%d", stats.BeforeMessages),
					"after_messages":  fmt.Sprintf("%d", stats.AfterMessages),
					"before_tokens":   fmt.Sprintf("%d", stats.BeforeTokens),
					"after_tokens":    fmt.Sprintf("%d", stats.AfterTokens),
					"reason":          "threshold",
				},
				SessionID: e.sessionID,
				UUID:      utils.GenerateUUID(),
				Timestamp: time.Now().UnixMilli(),
			}
		}

		// Get the model to use
		model := e.getModel()

		// Create API request. Volatile runtime context (the live situation board
		// and domain playbooks) is appended to the tail of the request messages,
		// never to the system prompt: the system+tools+history prefix stays
		// byte-identical across turns so DeepSeek/OpenAI/Anthropic prefix caches
		// keep hitting while assets/hypotheses/traffic change between turns.
		var tailNotices []string
		if baseCtx := e.runtimeContextText(); baseCtx != "" {
			tailNotices = append(tailNotices, baseCtx)
		}
		if costNotice, costEvent := e.consumeCostBudgetWarning(); costNotice != "" {
			tailNotices = append(tailNotices, costNotice)
			if costEvent != nil {
				e.emitSystem(output, costEvent)
			}
		}
		if stepNotice := stepBudgetNotice(turnCount, maxTurns); stepNotice != "" {
			tailNotices = append(tailNotices, stepNotice)
		}
		if clockNotice := runClockNotice(e.elapsedSinceStart()); clockNotice != "" {
			tailNotices = append(tailNotices, clockNotice)
		}
		contextText := strings.Join(tailNotices, "\n\n")
		req := api.MessageRequest{
			Model:     model,
			MaxTokens: 8192,
			Messages:  appendTailContext(e.convertMessagesForAPI(), contextText),
			System:    systemPrompt,
			Tools:     tools,
		}
		requestMessages := e.snapshotMessages()
		estimateMessages := requestMessages
		if contextText != "" {
			estimateMessages = append(append([]types.Message(nil), requestMessages...), types.Message{
				Role:    "user",
				Content: mustMarshalJSON([]api.ContentBlock{{Type: "text", Text: contextText}}),
			})
		}
		requestEstimator := e.tokenEstimator()
		requestEstimate := requestEstimator.EstimateRequest(systemPrompt, tools, estimateMessages)
		requestBudget := e.budget()

		// Configure thinking if enabled
		if e.config.ThinkingConfig != nil && e.config.ThinkingConfig.Enabled {
			req.Thinking = &api.ThinkingConfig{
				Type:        e.config.ThinkingConfig.Type,
				BudgetToken: e.config.ThinkingConfig.BudgetToken,
			}
		}

		// Call the API through the shared turn executor (non-streaming),
		// applying agent-level retry and profile fallback when configured.
		if e.caller == nil && len(e.targets) == 0 {
			msg := "API client not configured"
			output <- SDKMessage{
				Type:      "system",
				Message:   map[string]string{"subtype": "error", "error": msg},
				SessionID: e.sessionID,
				UUID:      utils.GenerateUUID(),
			}
			e.emitErrorResult(output, turnCount, "error", msg)
			return
		}
		e.setCurrentTurnIndex(turnCount + 1)
		traceStart := time.Now()
		traceCtx := e.buildTraceContext(turnCount+1, false)
		reqTrace := traceRequest(req, systemPrompt, e.config.Streaming, traceTokenInfo{
			Estimate:                requestEstimate,
			ContextWindowTokens:     requestBudget.Window,
			ContextLimitTokens:      requestBudget.Limit,
			RuntimeTailChars:        len(contextText),
			HistoryReasoningOmitted: requestEstimator.OmitThinking,
		}, traceCtx)
		e.emitTrace(reqTrace)
		turnResult, stats, err := e.runModelTurnWithResilience(ctx, req, output)
		respTrace := traceResponse(req, turnResult.Response, time.Since(traceStart), err, traceCtx)
		applyTraceStats(&respTrace, stats)
		e.emitTrace(respTrace)
		if err != nil {
			if e.isRunInterruption(ctx, err) {
				e.emitInterrupted(output, turnCount)
				return
			}
			// pi-style overflow recovery: on a provider context-overflow error,
			// compact once and retry the same turn before surfacing an error.
			if api.IsContextOverflowError(err) && overflowRecoveries < maxOverflowRecoveries && !e.config.DisableCompaction {
				overflowRecoveries++
				before := e.contextSnapshot(systemPrompt, tools)
				msgs := e.snapshotMessages()
				maxTarget := e.tokenEstimator().EstimateMessages(msgs) / 2
				if maxTarget < minCompactTargetTokens {
					maxTarget = minCompactTargetTokens
				}
				stats := e.compactContext(systemPrompt, tools, before, maxTarget)
				if stats.Compacted {
					output <- SDKMessage{
						Type: "system",
						Message: map[string]string{
							"subtype":         "compacted",
							"before_messages": fmt.Sprintf("%d", stats.BeforeMessages),
							"after_messages":  fmt.Sprintf("%d", stats.AfterMessages),
							"before_tokens":   fmt.Sprintf("%d", stats.BeforeTokens),
							"after_tokens":    fmt.Sprintf("%d", stats.AfterTokens),
							"reason":          "overflow",
						},
						SessionID: e.sessionID,
						UUID:      utils.GenerateUUID(),
						Timestamp: time.Now().UnixMilli(),
					}
					continue
				}
			}
			msg := err.Error()
			output <- SDKMessage{
				Type:      "system",
				Message:   map[string]string{"subtype": "error", "error": msg},
				SessionID: e.sessionID,
				UUID:      utils.GenerateUUID(),
			}
			e.emitErrorResult(output, turnCount, "error", msg)
			return
		}
		response := turnResult.Response
		if response == nil {
			msg := "model returned an empty response"
			output <- SDKMessage{
				Type:      "system",
				Message:   map[string]string{"subtype": "error", "error": msg},
				SessionID: e.sessionID,
				UUID:      utils.GenerateUUID(),
			}
			e.emitErrorResult(output, turnCount, "error", msg)
			return
		}
		// A successful model call ends any overflow-recovery streak.
		overflowRecoveries = 0

		// Update usage
		e.addUsage(
			response.Usage.InputTokens,
			response.Usage.OutputTokens,
			response.Usage.CacheCreationInputTokens,
			response.Usage.CacheReadInputTokens,
			response.Usage.PromptTokens,
			response.Usage.ReasoningTokens,
		)
		e.addCost(response.Model, Usage{
			InputTokens:              response.Usage.InputTokens,
			OutputTokens:             response.Usage.OutputTokens,
			CacheCreationInputTokens: response.Usage.CacheCreationInputTokens,
			CacheReadInputTokens:     response.Usage.CacheReadInputTokens,
			PromptTokens:             response.Usage.PromptTokens,
			ReasoningTokens:          response.Usage.ReasoningTokens,
		}, time.Now())
		if e.config.OnUsage != nil {
			e.config.OnUsage(e.getUsage())
		}

		// Create assistant message
		assistantMsg := types.Message{
			Role:    "assistant",
			Content: mustMarshalJSON(response.Content),
		}
		assistantIndex := len(e.snapshotMessages())
		e.appendMessages(assistantMsg)
		e.recordAssistantMessageEvent(ctx, assistantMsg, response.StopReason, e.assistantDecisionContextJSON(reqTrace, respTrace))
		// A fallback during runModelTurnWithResilience may have switched the
		// active target; response usage belongs to the responding model. Calibrate
		// that model's heuristic estimator against the real prompt-token count,
		// then store the prefix estimate under the calibrated profile.
		responseEstimator := e.tokenEstimator()
		calibrationKey, _ := e.baseTokenEstimator()
		estimatedPrompt := responseEstimator.EstimateRequest(systemPrompt, tools, estimateMessages).TotalTokens
		e.updateTokenCalibration(calibrationKey, response.Usage.PromptTokenCount(), estimatedPrompt)
		responseEstimator = e.tokenEstimator()
		responsePrefixTokens := responseEstimator.EstimateText(systemPrompt) + responseEstimator.EstimateTools(tools) + responseEstimator.requestOverhead()
		e.recordContextUsage(Usage{
			InputTokens:              response.Usage.InputTokens,
			OutputTokens:             response.Usage.OutputTokens,
			CacheCreationInputTokens: response.Usage.CacheCreationInputTokens,
			CacheReadInputTokens:     response.Usage.CacheReadInputTokens,
			PromptTokens:             response.Usage.PromptTokens,
		}, assistantIndex, responsePrefixTokens)

		// Yield assistant message
		output <- SDKMessage{
			Type:      "assistant",
			Message:   response,
			SessionID: e.sessionID,
			UUID:      utils.GenerateUUID(),
			Timestamp: time.Now().UnixMilli(),
		}
		// Publish cumulative usage so interactive UIs can show live token/cache
		// metrics during multi-turn tool loops (before the final ResultMessage).
		sessionUsage := e.getUsage()
		output <- SDKMessage{
			Type: "system",
			Message: map[string]string{
				"subtype":               "usage",
				"prompt_tokens":         strconv.Itoa(sessionUsage.PromptTokenCount()),
				"uncached_input_tokens": strconv.Itoa(sessionUsage.UncachedInputTokens()),
				"cache_read_tokens":     strconv.Itoa(sessionUsage.CacheReadInputTokens),
				"cache_creation_tokens": strconv.Itoa(sessionUsage.CacheCreationInputTokens),
				"output_tokens":         strconv.Itoa(sessionUsage.OutputTokens),
				"cache_hit_rate":        fmt.Sprintf("%.1f", sessionUsage.CacheHitRate()),
			},
			SessionID: e.sessionID,
			UUID:      utils.GenerateUUID(),
			Timestamp: time.Now().UnixMilli(),
		}

		// Recover from output-token truncation by asking the model to continue
		// where it stopped. Limited to avoid infinite loops.
		if response.StopReason == "max_tokens" && len(turnResult.ToolBlocks) == 0 && outputRecoveries < maxOutputRecoveries {
			outputRecoveries++
			recoveryText := "Your previous response was truncated by the output token limit. Continue exactly where you left off without repeating earlier content."
			if strings.TrimSpace(assistantText(response)) == "" {
				// Reasoning-only truncation (no visible text and no tool call)
				// previously got "continue where you left off", which invited
				// another 8k-token thinking turn. Force the next step to be an
				// action or a concise final answer instead.
				recoveryText = "Your previous response hit the output token limit during reasoning and produced no visible action. Stop reasoning now; immediately issue the next concrete tool call, or give the final answer concisely if the work is complete."
			}
			e.appendMessages(types.Message{
				Role:    "user",
				Content: mustMarshalJSON([]map[string]string{{"type": "text", "text": recoveryText}}),
			})
			output <- SDKMessage{
				Type: "system",
				Message: map[string]string{
					"subtype": "output_token_recovery",
					"attempt": fmt.Sprintf("%d", outputRecoveries),
					"max":     fmt.Sprintf("%d", maxOutputRecoveries),
				},
				SessionID: e.sessionID,
				UUID:      utils.GenerateUUID(),
				Timestamp: time.Now().UnixMilli(),
			}
			turnCount++
			continue
		}

		// Check for tool use
		toolUseBlocks := turnResult.ToolBlocks
		if len(toolUseBlocks) == 0 {
			// Refusal classification & bounded strip_turn recovery (DESIGN-2.0 §5.3).
			hasRoE, roeSummary := e.activeRoESummary()
			roeBlock := prompt.RenderL1RoESection(roeSummary)
			verdict := ClassifyRefusal(response.StopReason, assistantText(response), 0, hasRoE, false)
			if verdict.Category != RefusalNone {
				e.recordMetaEvent(ctx, "refusal", response.StopReason, mustMarshalJSON(verdict))
				if e.config.EnableRefusalRecovery && verdict.Recoverable && refusalRecoveries < maxRefusalRecoveries {
					refusalRecoveries++
					// Strip the sticky refusal turn from visible Surface while retaining the raw refusal event in run_events!
					e.stripLastAssistantTurn(ctx, refusalRecoveries, verdict.Category)
					recoveryPrompt := BuildRefusalRecoveryPrompt(refusalRecoveries, roeBlock)
					recMsg := e.processUserInput(recoveryPrompt)[0]
					e.appendMessages(recMsg)
					e.recordUserMessageEvent(ctx, recMsg)
					e.emitSystem(output, map[string]string{
						"subtype":  "refusal_recovery",
						"category": verdict.Category,
						"attempt":  strconv.Itoa(refusalRecoveries),
					})
					turnCount++
					continue
				}
				if e.config.EnableRefusalRecovery || response.StopReason == "refusal" || response.StopReason == "content_filter" {
					resultTurns := turnCount
					resultText := assistantText(response)
					if verdict.Category == RefusalContentFilter && e.config.EnableRefusalRecovery {
						closeoutText, attempted, ok := e.contentFilterCloseout(ctx, output, turnCount, response.StopReason)
						if attempted {
							resultTurns = turnCount + 1
						}
						if ok && strings.TrimSpace(closeoutText) != "" {
							resultText = closeoutText
						} else {
							resultText = contentFilterCloseoutFallback
						}
					}
					msg := e.createResultMessage(resultTurns, response.StopReason)
					msg.Subtype = "refused"
					msg.Result = resultText
					output <- msg
					return
				}
			}

			if e.shouldContinueForStopHook(ctx, output) {
				turnCount++
				continue
			}
			// No tool use, we're done
			resMsg := e.createResultMessage(turnCount, response.StopReason)
			if forcedSubtype != "" {
				resMsg.Subtype = forcedSubtype
			}
			output <- resMsg
			return
		}

		// Execute tools
		toolResults, driftAction, driftMsg := e.runToolUseBatchWithHooks(ctx, toolUseBlocks, output)

		// Add tool results to messages
		e.appendMessages(toolResults...)
		e.saveSafePointCheckpoint(ctx, prompt.ComputePromptHash(systemPrompt))

		if driftAction == "halt_blocked" {
			e.recordMetaEvent(ctx, "drift_halted", "loop_guard", mustMarshalJSON(map[string]string{"reason": driftMsg}))
			e.emitErrorResult(output, turnCount+1, "blocked", driftMsg)
			return
		}
		if driftAction == "reground" && driftMsg != "" {
			regroundMsg := e.processUserInput(driftMsg)[0]
			e.appendMessages(regroundMsg)
			e.recordUserMessageEvent(ctx, regroundMsg)
		}

		turnCount++
	}

	// Max turns reached: optionally salvage accumulated tool observations with
	// one final toolless synthesis call before falling back to max_turns_reached.
	if maxTurns > 0 && e.config.ConcludeOnMaxTurns {
		if e.concludeOnMaxTurns(ctx, turnCount, output) {
			return
		}
	}

	// Max turns reached
	output <- e.finalizeResult(ResultMessage{
		Type:          "result",
		Subtype:       "max_turns_reached",
		IsError:       true,
		DurationMs:    e.elapsedSinceStart().Milliseconds(),
		DurationApiMs: e.apiDurationMsSnapshot(),
		NumTurns:      turnCount,
		SessionID:     e.sessionID,
		TotalCostUsd:  e.calculateCost(),
		Usage:         e.getUsage(),
		FastModeState: "disabled",
		UUID:          utils.GenerateUUID(),
	})
}

func stepBudgetNotice(turnCount, maxTurns int) string {
	if maxTurns < 5 {
		return ""
	}
	if turnCount < int(0.8*float64(maxTurns)) {
		return ""
	}
	remaining := maxTurns - turnCount
	if remaining < 1 {
		remaining = 1
	}
	return fmt.Sprintf("[STEP BUDGET: %d turn(s) remaining — consolidate conclusions and IDs]", remaining)
}

// runClockNotice gives the model a visible elapsed-time signal without imposing
// a hidden turn/token cap. Long SRC passes can hit an external timeout before a
// final summary when the model cannot estimate wall-clock progress.
func runClockNotice(elapsed time.Duration) string {
	if elapsed < 5*time.Minute {
		return ""
	}
	totalMinutes := int(elapsed / time.Minute)
	seconds := int((elapsed % time.Minute) / time.Second)
	return fmt.Sprintf("[RUN CLOCK: %dm%02ds elapsed — no harness deadline or turn cap is imposed; honor any operator-stated time box, avoid draining prior traffic histories, and close out concisely once the highest-value surfaces are covered.]", totalMinutes, seconds)
}

func (e *QueryEngine) concludeOnMaxTurns(ctx context.Context, turnCount int, output chan<- any) bool {
	if e.abortController.IsAborted() || ctx.Err() != nil {
		e.emitInterrupted(output, turnCount)
		return true
	}
	_, _ = e.ensureDurableRunID(ctx, true)
	if stop, msg := e.costBudgetStop(); stop {
		e.emitErrorResult(output, turnCount, "cost_budget_reached", msg)
		return true
	}
	if stop, msg := e.tokenTurnBudgetStop(turnCount); stop {
		e.emitErrorResult(output, turnCount, "budget_reached", msg)
		return true
	}
	if e.caller == nil && len(e.targets) == 0 {
		return false
	}

	systemPrompt := e.buildSystemPrompt()
	if stats := e.maybeCompact(systemPrompt, nil); stats.Compacted {
		output <- SDKMessage{
			Type: "system",
			Message: map[string]string{
				"subtype":         "compacted",
				"before_messages": fmt.Sprintf("%d", stats.BeforeMessages),
				"after_messages":  fmt.Sprintf("%d", stats.AfterMessages),
				"before_tokens":   fmt.Sprintf("%d", stats.BeforeTokens),
				"after_tokens":    fmt.Sprintf("%d", stats.AfterTokens),
				"reason":          "threshold",
			},
			SessionID: e.sessionID,
			UUID:      utils.GenerateUUID(),
			Timestamp: time.Now().UnixMilli(),
		}
	}

	const concludeDirective = "[MAX TURNS REACHED: tool budget exhausted — no tools are available for this final synthesis turn. Consolidate verified facts, negative results, artifact/evidence/hypothesis IDs, and concrete conclusions observed so far.]"
	var tailParts []string
	if baseCtx := e.runtimeContextText(); baseCtx != "" {
		tailParts = append(tailParts, baseCtx)
	}
	tailParts = append(tailParts, concludeDirective)
	contextText := strings.Join(tailParts, "\n\n")

	model := e.getModel()
	req := api.MessageRequest{
		Model:     model,
		MaxTokens: 8192,
		Messages:  appendTailContext(e.convertMessagesForAPI(), contextText),
		System:    systemPrompt,
		Tools:     nil,
	}
	if e.config.ThinkingConfig != nil && e.config.ThinkingConfig.Enabled {
		req.Thinking = &api.ThinkingConfig{
			Type:        e.config.ThinkingConfig.Type,
			BudgetToken: e.config.ThinkingConfig.BudgetToken,
		}
	}

	requestMessages := e.snapshotMessages()
	estimateMessages := append(append([]types.Message(nil), requestMessages...), types.Message{
		Role:    "user",
		Content: mustMarshalJSON([]api.ContentBlock{{Type: "text", Text: contextText}}),
	})
	requestEstimator := e.tokenEstimator()
	requestEstimate := requestEstimator.EstimateRequest(systemPrompt, nil, estimateMessages)
	requestBudget := e.budget()

	e.setCurrentTurnIndex(turnCount + 1)
	traceStart := time.Now()
	traceCtx := e.buildTraceContext(turnCount+1, true)
	reqTrace := traceRequest(req, systemPrompt, e.config.Streaming, traceTokenInfo{
		Estimate:                requestEstimate,
		ContextWindowTokens:     requestBudget.Window,
		ContextLimitTokens:      requestBudget.Limit,
		HistoryReasoningOmitted: requestEstimator.OmitThinking,
	}, traceCtx)
	e.emitTrace(reqTrace)
	turnResult, stats, err := e.runModelTurnWithResilience(ctx, req, output)
	respTrace := traceResponse(req, turnResult.Response, time.Since(traceStart), err, traceCtx)
	applyTraceStats(&respTrace, stats)
	e.emitTrace(respTrace)
	if err != nil {
		if e.isRunInterruption(ctx, err) {
			e.emitInterrupted(output, turnCount)
			return true
		}
		return false
	}
	response := turnResult.Response
	if response == nil {
		return false
	}

	e.addUsage(
		response.Usage.InputTokens,
		response.Usage.OutputTokens,
		response.Usage.CacheCreationInputTokens,
		response.Usage.CacheReadInputTokens,
		response.Usage.PromptTokens,
		response.Usage.ReasoningTokens,
	)
	e.addCost(response.Model, Usage{
		InputTokens:              response.Usage.InputTokens,
		OutputTokens:             response.Usage.OutputTokens,
		CacheCreationInputTokens: response.Usage.CacheCreationInputTokens,
		CacheReadInputTokens:     response.Usage.CacheReadInputTokens,
		PromptTokens:             response.Usage.PromptTokens,
		ReasoningTokens:          response.Usage.ReasoningTokens,
	}, time.Now())
	if e.config.OnUsage != nil {
		e.config.OnUsage(e.getUsage())
	}

	assistantMsg := types.Message{
		Role:    "assistant",
		Content: mustMarshalJSON(response.Content),
	}
	e.appendMessages(assistantMsg)
	e.recordAssistantMessageEvent(ctx, assistantMsg, response.StopReason, e.assistantDecisionContextJSON(reqTrace, respTrace))
	e.saveSafePointCheckpoint(ctx, prompt.ComputePromptHash(systemPrompt))

	output <- SDKMessage{
		Type:      "assistant",
		Message:   response,
		SessionID: e.sessionID,
		UUID:      utils.GenerateUUID(),
		Timestamp: time.Now().UnixMilli(),
	}
	sessionUsage := e.getUsage()
	output <- SDKMessage{
		Type: "system",
		Message: map[string]string{
			"subtype":               "usage",
			"prompt_tokens":         strconv.Itoa(sessionUsage.PromptTokenCount()),
			"uncached_input_tokens": strconv.Itoa(sessionUsage.UncachedInputTokens()),
			"cache_read_tokens":     strconv.Itoa(sessionUsage.CacheReadInputTokens),
			"cache_creation_tokens": strconv.Itoa(sessionUsage.CacheCreationInputTokens),
			"output_tokens":         strconv.Itoa(sessionUsage.OutputTokens),
			"cache_hit_rate":        fmt.Sprintf("%.1f", sessionUsage.CacheHitRate()),
		},
		SessionID: e.sessionID,
		UUID:      utils.GenerateUUID(),
		Timestamp: time.Now().UnixMilli(),
	}

	synthText := assistantText(response)
	if synthText == "" {
		return false
	}
	resMsg := e.createResultMessage(turnCount, response.StopReason)
	resMsg.Subtype = "max_turns_concluded"
	resMsg.Result = synthText
	output <- resMsg
	return true
}

func (e *QueryEngine) emitInterrupted(output chan<- any, turnCount int) {
	output <- SDKMessage{
		Type:      "system",
		Message:   map[string]string{"subtype": "interrupted"},
		SessionID: e.sessionID,
		UUID:      utils.GenerateUUID(),
	}
	output <- e.finalizeResult(ResultMessage{
		Type:          "result",
		Subtype:       "interrupted",
		IsError:       true,
		DurationMs:    e.elapsedSinceStart().Milliseconds(),
		DurationApiMs: e.apiDurationMsSnapshot(),
		NumTurns:      turnCount,
		SessionID:     e.sessionID,
		TotalCostUsd:  e.calculateCost(),
		Usage:         e.getUsage(),
		FastModeState: "disabled",
		Result:        "run interrupted before completion",
		UUID:          utils.GenerateUUID(),
	})
}

// emitErrorResult emits a structured error result so headless/CI consumers get
// a parseable final event and a non-zero exit instead of a silent empty run.
func (e *QueryEngine) emitErrorResult(output chan<- any, turnCount int, subtype, message string) {
	output <- e.finalizeResult(ResultMessage{
		Type:          "result",
		Subtype:       subtype,
		IsError:       true,
		DurationMs:    e.elapsedSinceStart().Milliseconds(),
		DurationApiMs: e.apiDurationMsSnapshot(),
		NumTurns:      turnCount,
		SessionID:     e.sessionID,
		TotalCostUsd:  e.calculateCost(),
		Usage:         e.getUsage(),
		FastModeState: "disabled",
		Result:        message,
		UUID:          utils.GenerateUUID(),
	})
}

func (e *QueryEngine) shouldContinueForStopHook(ctx context.Context, output chan<- any) bool {
	decision, err := agentloop.EvaluateStopHook(ctx, e.config.HookRegistry, hooks.HookInput{
		SessionID: e.sessionID,
		Message:   e.transcriptText(),
		Cwd:       e.config.Cwd,
	})
	if err != nil {
		output <- SDKMessage{
			Type:      "system",
			Message:   map[string]string{"subtype": "error", "error": err.Error()},
			SessionID: e.sessionID,
			UUID:      utils.GenerateUUID(),
		}
		return false
	}
	if !decision.Block {
		return false
	}
	msg := e.processUserInput(decision.Prompt)[0]
	e.appendMessages(msg)
	output <- SDKMessage{
		Type:      "system",
		Message:   map[string]string{"subtype": "stop_blocked", "reason": decision.Reason},
		SessionID: e.sessionID,
		UUID:      utils.GenerateUUID(),
		Timestamp: time.Now().UnixMilli(),
	}
	return true
}

func (e *QueryEngine) transcriptText() string {
	messages := e.snapshotMessages()
	raw := make([]json.RawMessage, 0, len(messages))
	for _, msg := range messages {
		if msg.Role != "assistant" && !messageContainsToolResult(msg.Content) {
			continue
		}
		raw = append(raw, msg.Content)
	}
	return state.TranscriptFromJSONMessages(raw)
}

func messageContainsToolResult(raw json.RawMessage) bool {
	var blocks []map[string]any
	if err := json.Unmarshal(raw, &blocks); err != nil {
		return false
	}
	for _, block := range blocks {
		if block["type"] == "tool_result" {
			return true
		}
	}
	return false
}

// isRunInterruption reports whether the run itself was stopped by the operator
// or by the run context rather than by a failing provider call. Go's
// http.Client.Timeout / ResponseHeaderTimeout errors satisfy
// errors.Is(err, context.DeadlineExceeded) even though the run context is still
// alive; classifying those as interrupted hid provider-timeout exhaustion
// behind a generic "run interrupted" result. Run-level cancellation is decided
// solely by the run context and abort controller (plus an explicit
// context.Canceled from a call path).
func (e *QueryEngine) isRunInterruption(ctx context.Context, err error) bool {
	if e.abortController != nil && e.abortController.IsAborted() {
		return true
	}
	if ctx != nil && ctx.Err() != nil {
		return true
	}
	return errors.Is(err, context.Canceled)
}

// processUserInput processes user input and returns messages.
func (e *QueryEngine) processUserInput(prompt string) []types.Message {
	return []types.Message{
		{
			Role:    "user",
			Content: mustMarshalJSON([]map[string]string{{"type": "text", "text": prompt}}),
		},
	}
}

// shouldQueryAPI determines if we should query the API.
func (e *QueryEngine) shouldQueryAPI(prompt string) bool {
	// Check for slash commands
	if len(prompt) > 0 && prompt[0] == '/' {
		// Some slash commands don't need API
		cmd := e.findCommand(prompt)
		if cmd != nil && cmd.Immediate {
			return false
		}
	}
	return true
}

// findCommand finds a command by name.
func (e *QueryEngine) findCommand(prompt string) *types.Command {
	for _, cmd := range e.config.Commands {
		if cmd.Name == prompt[1:] {
			return &cmd
		}
	}
	return nil
}

// skillSectionsForTurn resolves the progressive skill sections for one model
// turn. A trigger-matched auto-loaded playbook is sticky for the active
// session/task: a follow-up such as "继续" that matches no trigger still gets
// the playbook selected earlier instead of dropping ~2.4k tokens and churning
// the prompt cache. A new trigger replaces the sticky playbook (never
// accumulates several), and a new session or task (different key) clears it.
func (e *QueryEngine) skillSectionsForTurn(lastPrompt, taskID string) []string {
	key := e.sessionID + "\x00" + strings.TrimSpace(taskID)
	sections := e.config.SkillSections(lastPrompt)
	catalog := make([]string, 0, len(sections))
	active := ""
	for _, section := range sections {
		if strings.TrimSpace(section) == "" {
			continue
		}
		if tools.IsAutoLoadedSkillSection(section) {
			// SkillPromptSections already auto-loads at most one playbook; if
			// a custom callback returns several, keep only the first so
			// playbooks never accumulate.
			if active == "" {
				active = section
			}
			continue
		}
		catalog = append(catalog, section)
	}
	if active != "" {
		skillName := tools.AutoLoadedSkillName(active)
		e.mu.Lock()
		e.stickySkillSection = active
		e.stickySkillKey = key
		e.turnAutoSkill = skillName
		e.turnStickySkill = false
		e.mu.Unlock()
		return append(catalog, active)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.stickySkillKey == key && e.stickySkillSection != "" {
		e.turnAutoSkill = tools.AutoLoadedSkillName(e.stickySkillSection)
		e.turnStickySkill = e.turnAutoSkill != ""
		return append(catalog, e.stickySkillSection)
	}
	if e.stickySkillKey != key {
		// A new task/session must not inherit the previous task's playbook.
		e.stickySkillSection = ""
		e.stickySkillKey = ""
	}
	e.turnAutoSkill = ""
	e.turnStickySkill = false
	return catalog
}

// buildSystemPrompt builds the system prompt through the prompt package.
func (e *QueryEngine) buildSystemPrompt() string {
	cwd := e.config.Cwd
	if cwd == "" {
		cwd, _ = os.Getwd()
	}

	_, gitErr := utils.FindGitRoot(cwd)

	layout := storage.Current()
	_ = layout.Ensure()

	model := e.getModel()
	promptStyle := e.config.PromptStyle
	providerKey := e.config.APIProvider
	baseURL := e.config.APIBaseURL
	if target, ok := e.ActiveTargetInfo(); ok {
		promptStyle = target.PromptStyle
		providerKey = target.ProviderID
		if providerKey == "" {
			providerKey = target.Provider
		}
		baseURL = target.BaseURL
	}
	style := prompt.NormalizeStyle(promptStyle)
	if style == prompt.StyleAuto {
		style, _ = prompt.ResolveStyle("auto", providerKey, baseURL, model)
	}
	profile := prompt.ResolveProfile(e.config.PromptProfile, providerKey, baseURL, model)
	workflowName := e.activeWorkflowMode()
	if workflowName == "" {
		workflowName = "attack"
	}
	workflow, ok := prompt.WorkflowModes[workflowName]
	if !ok {
		workflow = prompt.DefaultWorkflow
	}
	taskCtx := e.activeTaskContext()
	sections := e.runtimeSections()
	lastPrompt := ""
	var skillSections []string
	if e.config.SkillSections != nil {
		e.mu.RLock()
		lastPrompt = e.lastPrompt
		e.mu.RUnlock()
		skillSections = e.skillSectionsForTurn(lastPrompt, taskCtx.TaskID)
	}
	if e.config.CustomSystemPrompt != "" {
		// Custom prompts (delegated sub-agents) bypass prompt.Build but still
		// receive a trigger-matched playbook; the body is kept sticky across
		// their turns and not duplicated when already present in the prompt.
		result := tools.AppendSkillSections(e.config.CustomSystemPrompt, skillSections, lastPrompt)
		e.setPromptTraceMeta(style, profile.ID, workflow.Name, providerKey, result)
		return result
	}
	sections = append(sections, skillSections...)
	if e.config.DynamicSections != nil {
		sections = append(sections, e.config.DynamicSections()...)
	}
	if hasRoE, roeSum := e.activeRoESummary(); hasRoE {
		if l1 := prompt.RenderL1RoESection(roeSum); l1 != "" {
			sections = append(sections, l1)
		}
	}
	if strings.TrimSpace(e.config.PromptProfile) != "" && !strings.EqualFold(strings.TrimSpace(e.config.PromptProfile), "auto") {
		if style == prompt.StyleAuto || e.config.PromptStyle == "" || e.config.PromptStyle == "auto" {
			style = profile.BaseStyle
		}
		if profile.Directives != "" {
			sections = append(sections, "# Model Profile ("+string(profile.ID)+")\n- "+profile.Directives)
		}
	}
	catalogSummary := e.config.CatalogSummary
	if e.config.CatalogSummaryFunc != nil {
		catalogSummary = e.config.CatalogSummaryFunc()
	}
	scratchScope := strings.TrimSpace(taskCtx.TaskID)
	if scratchScope == "" {
		scratchScope = e.sessionID
	}
	opts := prompt.Options{
		Cwd:             cwd,
		IsGit:           gitErr == nil,
		Platform:        runtime.GOOS,
		Shell:           os.Getenv("SHELL"),
		OSVersion:       getOSVersion(),
		ModelID:         model,
		ScratchpadDir:   layout.ScratchpadDirFor(scratchScope),
		Style:           style,
		Workflow:        workflow,
		TaskID:          taskCtx.TaskID,
		TaskGoal:        taskCtx.Goal,
		TaskScope:       taskCtx.Scope,
		InstalledTools:  taskCtx.InstalledTools,
		CatalogSummary:  catalogSummary,
		RuntimeSections: sections,
	}
	result := prompt.Build(opts)
	if e.config.AppendSystemPrompt != "" {
		result += "\n\n" + e.config.AppendSystemPrompt
	}
	e.setPromptTraceMeta(style, profile.ID, workflow.Name, providerKey, result)
	return result
}

func (e *QueryEngine) setPromptTraceMeta(style prompt.Style, profile prompt.ProfileID, workflow, provider, rendered string) {
	e.mu.Lock()
	e.lastPromptStyle = string(style)
	e.lastPromptProfile = string(profile)
	e.lastPromptWorkflow = workflow
	e.lastPromptProvider = provider
	e.lastPromptHash = prompt.ComputePromptHash(rendered)
	e.mu.Unlock()
}

// runtimeContextText joins the per-turn live runtime context sections.
func (e *QueryEngine) runtimeContextText() string {
	if e.config.ContextSections == nil {
		return ""
	}
	sections := e.config.ContextSections()
	cleaned := make([]string, 0, len(sections))
	for _, section := range sections {
		if trimmed := strings.TrimSpace(section); trimmed != "" {
			cleaned = append(cleaned, trimmed)
		}
	}
	return strings.Join(cleaned, "\n\n")
}

// appendTailContext appends volatile runtime context to the tail of a request's
// message list without mutating the persisted history. When the last message is
// already a user turn (including Anthropic tool_result turns), the context is
// added as a trailing text block in that message; otherwise a new user message
// is appended. This keeps the context at the very end of the cached prefix.
func appendTailContext(messages []api.Message, contextText string) []api.Message {
	contextText = strings.TrimSpace(contextText)
	if contextText == "" {
		return messages
	}
	block := api.ContentBlock{Type: "text", Text: contextText}
	out := append([]api.Message(nil), messages...)
	if n := len(out); n > 0 && strings.EqualFold(strings.TrimSpace(out[n-1].Role), "user") {
		content := append([]api.ContentBlock(nil), out[n-1].Content...)
		out[n-1] = api.Message{Role: out[n-1].Role, Content: append(content, block)}
		return out
	}
	return append(out, api.Message{Role: "user", Content: []api.ContentBlock{block}})
}

// runtimeSections returns the runtime guidance sections (plan mode) for the
// current app state.
func (e *QueryEngine) runtimeSections() []string {
	if e.config.GetAppState == nil {
		return nil
	}
	appState := e.config.GetAppState()
	if appState == nil {
		return nil
	}
	if appState.ToolPermissionContext.Mode == types.PermissionModePlan {
		return []string{prompt.PlanModeSection()}
	}
	return nil
}

// getOSVersion returns the OS version string.
func getOSVersion() string {
	switch runtime.GOOS {
	case "darwin":
		return "macOS"
	case "linux":
		return "Linux"
	case "windows":
		return "Windows"
	default:
		return runtime.GOOS
	}
}

// getModel returns the model to use.
func (e *QueryEngine) getModel() string {
	if target, ok := e.ActiveTargetInfo(); ok && target.Model != "" {
		return target.Model
	}
	if e.config.UserSpecifiedModel != "" {
		return e.config.UserSpecifiedModel
	}

	if e.config.GetAppState != nil {
		if appState := e.config.GetAppState(); appState != nil && appState.MainLoopModel != "" {
			return appState.MainLoopModel
		}
	}

	return api.DefaultModelForProvider(e.config.APIProvider)
}

// convertMessagesForAPI converts internal messages to API format.
func (e *QueryEngine) convertMessagesForAPI() []api.Message {
	source := e.snapshotMessages()
	messages := make([]api.Message, len(source))
	for i, msg := range source {
		var content []api.ContentBlock
		if err := json.Unmarshal(msg.Content, &content); err != nil {
			// Fallback to text content
			content = []api.ContentBlock{{
				Type: "text",
				Text: string(msg.Content),
			}}
		}
		messages[i] = api.Message{
			Role:    msg.Role,
			Content: content,
		}
	}
	return messages
}

func (e *QueryEngine) activeTools() []types.Tool {
	if e.config.ToolsFunc != nil {
		return e.config.ToolsFunc()
	}
	return e.config.Tools
}

func (e *QueryEngine) activeTaskContext() PromptTaskContext {
	if e.config.TaskContextFunc != nil {
		return e.config.TaskContextFunc()
	}
	return e.config.TaskContext
}

func (e *QueryEngine) activeWorkflowMode() string {
	if e.config.WorkflowModeFunc != nil {
		return e.config.WorkflowModeFunc()
	}
	return e.config.WorkflowMode
}

// convertToolsForAPI converts internal tools to API format via the shared
// agentloop projection.
func (e *QueryEngine) convertToolsForAPI(ctx context.Context) []api.ToolDefinition {
	return agentloop.ToolsForAPI(ctx, e.activeTools(), e.config.Cwd)
}

// runToolUseBatch delegates tool calls to the shared services executor.
func (e *QueryEngine) runToolUseBatch(ctx context.Context, blocks []api.ContentBlock, output chan<- any) []types.Message {
	msgs, _, _ := e.runToolUseBatchWithHooks(ctx, blocks, output)
	return msgs
}

func (e *QueryEngine) runToolUseBatchWithHooks(ctx context.Context, blocks []api.ContentBlock, output chan<- any) ([]types.Message, string, string) {
	if len(blocks) > 0 {
		names := make([]string, 0, len(blocks))
		for _, b := range blocks {
			if b.Name != "" {
				names = append(names, b.Name)
			}
		}
		preview := ""
		if len(blocks[0].Input) > 0 {
			preview = strings.TrimSpace(string(blocks[0].Input))
			if len(preview) > 120 {
				preview = preview[:120] + "…"
			}
		}
		e.emitStreamEvent(output, map[string]string{
			"subtype": "tool_running",
			"name":    strings.Join(names, ", "),
			"input":   preview,
		})
	}
	toolBlocks := make([]services.ToolUseBlock, 0, len(blocks))
	for _, block := range blocks {
		toolBlocks = append(toolBlocks, services.ToolUseBlock{
			ID:         block.ID,
			Name:       block.Name,
			Input:      block.Input,
			InputError: block.InputError,
		})
	}

	var driftAction, driftMsg string

	msgs := services.NewToolExecutionService().RunToolUseBatchForTypes(ctx, toolBlocks, services.ToolExecutionOptions{
		Cwd:               e.config.Cwd,
		Tools:             e.activeTools(),
		CanUseTool:        e.config.CanUseTool,
		ReadFileState:     e.readFileState,
		Messages:          e.snapshotMessages(),
		Background:        e.background,
		FenceTargetOutput: e.fenceModelTargetOutput,
		BeforeToolExecute: func(tCtx context.Context, b services.ToolUseBlock, tool types.Tool) (*services.ToolBeforeOutcome, error) {
			return e.beforeToolExecuteHook(tCtx, b, tool)
		},
		AfterToolExecute: func(tCtx context.Context, b services.ToolUseBlock, tool types.Tool, before *services.ToolBeforeOutcome, rawOut string, res services.ToolExecutionResult) services.ToolExecutionResult {
			updated := e.afterToolExecuteHook(tCtx, b, tool, before, rawOut, res)
			inHash := ""
			if before != nil && before.InputHash != "" {
				inHash = before.InputHash
			} else {
				_, inHash = ComputeToolIdempotencyKey(e.activeRunID(), b.ID, b.Name, b.Input)
			}
			e.driftMu.Lock()
			act, dmsg := e.drift.ObserveToolOutcome(b.Name, inHash, updated.IsError)
			if act == "halt_blocked" || (act == "reground" && driftAction == "") {
				driftAction = act
				driftMsg = dmsg
			}
			e.driftMu.Unlock()
			return updated
		},
		GetAppState: func() any {
			if e.config.GetAppState == nil {
				return nil
			}
			return e.config.GetAppState()
		},
		OnResult: func(result services.ToolExecutionResult) {
			e.emitToolCallEvent(ToolCallEvent{
				ToolUseID:  result.ToolUseID,
				ToolName:   result.ToolName,
				ToolInput:  string(result.ToolInput),
				Output:     result.Content,
				Decision:   result.Decision,
				DurationMs: result.DurationMs,
				Error:      result.Error,
				IsError:    result.IsError || result.Error != "",
			})
			output <- SDKMessage{
				Type: "tool_result",
				Message: map[string]any{
					"tool_name":   result.ToolName,
					"tool_use_id": result.ToolUseID,
					"content":     result.DisplayContent(),
					"tool_input":  string(result.ToolInput),
					"duration_ms": result.DurationMs,
					"is_error":    result.IsError || result.Error != "",
				},
				SessionID: e.sessionID,
				UUID:      utils.GenerateUUID(),
			}
		},
	})

	// Coalesce parallel tool_result messages into a single user message when
	// multiple tools executed in one turn so surface/checkpoint matches H5!
	if len(msgs) > 1 {
		var combined []json.RawMessage
		allValid := true
		for _, m := range msgs {
			var arr []json.RawMessage
			if json.Unmarshal(m.Content, &arr) == nil && len(arr) > 0 {
				combined = append(combined, arr...)
			} else {
				allValid = false
				break
			}
		}
		if allValid && len(combined) == len(msgs) {
			msgs = []types.Message{{
				Role:    "user",
				Content: mustMarshalJSON(combined),
			}}
		}
	}
	return msgs, driftAction, driftMsg
}

func (e *QueryEngine) emitToolCallEvent(event ToolCallEvent) {
	if e.config.OnToolCall != nil {
		e.config.OnToolCall(event)
	}
}

// createResultMessage creates a result message.
func (e *QueryEngine) createResultMessage(turnCount int, stopReason string) ResultMessage {
	return e.finalizeResult(ResultMessage{
		Type:          "result",
		Subtype:       "success",
		IsError:       false,
		DurationMs:    e.elapsedSinceStart().Milliseconds(),
		DurationApiMs: e.apiDurationMsSnapshot(),
		NumTurns:      turnCount,
		SessionID:     e.sessionID,
		TotalCostUsd:  e.calculateCost(),
		Usage:         e.getUsage(),
		FastModeState: "disabled",
		UUID:          utils.GenerateUUID(),
		StopReason:    stopReason,
	})
}

// costBudgetLimitUSD reads the live task budget callback (0 = unlimited).
func (e *QueryEngine) costBudgetLimitUSD() float64 {
	if e.config.CostBudgetUSD == nil {
		return 0
	}
	return e.config.CostBudgetUSD()
}

// costBudgetLimitCNY reads the live native-currency budget callback.
func (e *QueryEngine) costBudgetLimitCNY() float64 {
	if e.config.CostBudgetCNY == nil {
		return 0
	}
	return e.config.CostBudgetCNY()
}

const costBudgetSoftWarningRatio = 0.7

func (e *QueryEngine) currentRunCostUSD(totalUSD float64) float64 {
	e.mu.RLock()
	base := e.runStartCostUSD
	e.mu.RUnlock()
	runUSD := totalUSD - base
	if runUSD < 0 {
		return 0
	}
	return runUSD
}

// costBudgetStop reports whether the next model call must be blocked because
// the estimated cost has reached per_run_budget_usd, max_cost_usd and/or
// max_cost_cny. All budgets are optional; the CNY check uses the native
// DeepSeek estimate (0 when the session only used USD-priced models).
func (e *QueryEngine) costBudgetStop() (bool, string) {
	perRunUSD := e.config.PerRunBudgetUSD
	perRunCNY := e.config.PerRunBudgetCNY
	limitUSD := e.costBudgetLimitUSD()
	limitCNY := e.costBudgetLimitCNY()
	if perRunUSD <= 0 && perRunCNY <= 0 && limitUSD <= 0 && limitCNY <= 0 {
		return false, ""
	}
	usd, cny, _, _, _, _ := e.costTotals()
	runUSD := e.currentRunCostUSD(usd)
	taskUSD, taskCNY := usd, cny
	if e.config.TaskBudgetUsage != nil {
		shared := e.config.TaskBudgetUsage()
		taskUSD, taskCNY = shared.CostUSD, shared.CostCNY
	}
	if perRunUSD > 0 && runUSD >= perRunUSD {
		return true, fmt.Sprintf("estimated run cost $%.4f reached per-run budget per_run_budget_usd=$%g; stopping before the next model call", runUSD, perRunUSD)
	}
	if perRunCNY > 0 && cny >= perRunCNY {
		return true, fmt.Sprintf("estimated run cost ¥%.4f reached per-run budget per_run_budget_cny=¥%g; stopping before the next model call", cny, perRunCNY)
	}
	if limitCNY > 0 && taskCNY >= limitCNY {
		return true, fmt.Sprintf("estimated task cost ¥%.4f reached task budget max_cost_cny=¥%g; stopping before the next model call", taskCNY, limitCNY)
	}
	if limitUSD > 0 && taskUSD >= limitUSD {
		msg := fmt.Sprintf("estimated task cost $%.4f reached task budget max_cost_usd=$%g; stopping before the next model call", taskUSD, limitUSD)
		if taskCNY > 0 {
			msg = fmt.Sprintf("estimated task cost ¥%.4f (≈$%.4f) reached task budget max_cost_usd=$%g; stopping before the next model call", taskCNY, taskUSD, limitUSD)
		}
		return true, msg
	}
	return false, ""
}

// tokenTurnBudgetStop enforces explicit token and LLM-turn budgets. Zero or
// absent limits are unlimited (no hidden default cap). Task-wide limits read
// the shared scheduler ledger when present; per-run limits use this engine.
func (e *QueryEngine) tokenTurnBudgetStop(turnCount int) (bool, string) {
	perRunTokens := e.config.PerRunBudgetTokens
	perRunTurns := e.config.PerRunBudgetTurns
	limitTokens := int64(0)
	if e.config.TokenBudget != nil {
		limitTokens = e.config.TokenBudget()
	}
	limitTurns := 0
	if e.config.TurnBudget != nil {
		limitTurns = e.config.TurnBudget()
	}
	if perRunTokens <= 0 && perRunTurns <= 0 && limitTokens <= 0 && limitTurns <= 0 {
		return false, ""
	}
	usage := e.getUsage()
	ownTokens := int64(usage.PromptTokenCount() + usage.OutputTokens)
	taskTokens, taskTurns := ownTokens, turnCount
	if e.config.TaskBudgetUsage != nil {
		shared := e.config.TaskBudgetUsage()
		taskTokens, taskTurns = shared.Tokens, shared.Turns
	}
	if perRunTokens > 0 && ownTokens >= perRunTokens {
		return true, fmt.Sprintf("run used %d tokens, reached per-run budget max_intent_tokens=%d; stopping before the next model call", ownTokens, perRunTokens)
	}
	if perRunTurns > 0 && turnCount >= perRunTurns {
		return true, fmt.Sprintf("run used %d turns, reached per-run budget max_intent_turns=%d; stopping before the next model call", turnCount, perRunTurns)
	}
	if limitTokens > 0 && taskTokens >= limitTokens {
		return true, fmt.Sprintf("task used %d tokens, reached task budget max_tokens=%d; stopping before the next model call", taskTokens, limitTokens)
	}
	if limitTurns > 0 && taskTurns >= limitTurns {
		return true, fmt.Sprintf("task used %d LLM turns, reached task budget max_llm_turns=%d; stopping before the next model call", taskTurns, limitTurns)
	}
	return false, ""
}

// consumeCostBudgetWarning emits a one-time tail context warning when run cost
// or engagement cost crosses 70% of a configured USD/CNY cap.
func (e *QueryEngine) consumeCostBudgetWarning() (string, map[string]string) {
	perRunUSD := e.config.PerRunBudgetUSD
	limitUSD := e.costBudgetLimitUSD()
	limitCNY := e.costBudgetLimitCNY()
	if perRunUSD <= 0 && limitUSD <= 0 && limitCNY <= 0 {
		return "", nil
	}
	e.mu.RLock()
	already := e.costWarningEmitted
	e.mu.RUnlock()
	if already {
		return "", nil
	}

	usd, cny, _, _, _, _ := e.costTotals()
	runUSD := e.currentRunCostUSD(usd)

	bestRatio := 0.0
	scope := ""
	detail := ""
	if perRunUSD > 0 {
		if r := runUSD / perRunUSD; r >= costBudgetSoftWarningRatio && r > bestRatio {
			bestRatio = r
			scope = "run"
			detail = fmt.Sprintf("$%.4f / $%g run cap", runUSD, perRunUSD)
		}
	}
	if limitCNY > 0 {
		if r := cny / limitCNY; r >= costBudgetSoftWarningRatio && r > bestRatio {
			bestRatio = r
			scope = "engagement_cny"
			detail = fmt.Sprintf("¥%.4f / ¥%g engagement cap", cny, limitCNY)
		}
	}
	if limitUSD > 0 {
		if r := usd / limitUSD; r >= costBudgetSoftWarningRatio && r > bestRatio {
			bestRatio = r
			scope = "engagement_usd"
			detail = fmt.Sprintf("$%.4f / $%g engagement cap", usd, limitUSD)
		}
	}
	if bestRatio < costBudgetSoftWarningRatio {
		return "", nil
	}

	e.mu.Lock()
	if e.costWarningEmitted {
		e.mu.Unlock()
		return "", nil
	}
	e.costWarningEmitted = true
	e.mu.Unlock()

	pct := int(bestRatio * 100)
	notice := fmt.Sprintf("[COST BUDGET: %d%% of budget consumed (%s) — prioritize high-value verification and consolidate conclusions]", pct, detail)
	event := map[string]string{
		"subtype": "cost_budget_warning",
		"scope":   scope,
		"percent": strconv.Itoa(pct),
		"detail":  detail,
	}
	return notice, event
}

// costTotals returns the estimated cost and its native currency/period.
// The per-response accumulator is authoritative after a real model call. The
// fallback covers unit tests and restored state that only has aggregate usage:
// it prices the aggregate tokens once at the current time and model.
func (e *QueryEngine) costTotals() (usd, cny float64, currency, period, source, effective string) {
	e.mu.RLock()
	state := e.cost
	usage := e.totalUsage
	e.mu.RUnlock()
	if state.Tracked {
		usd, cny = state.TotalUSD, state.TotalCNY
		source, effective = state.SourceURL, state.EffectiveAt
		switch {
		case state.HasCNY && state.HasUSD:
			currency, period = "MIXED", "mixed"
		case state.HasCNY:
			currency = "CNY"
			switch {
			case state.SawPeak && state.SawOffPeak:
				period = "mixed"
			case state.SawPeak:
				period = "peak"
			default:
				period = "offpeak"
			}
		case state.HasUSD:
			currency, period = "USD", "flat"
		}
		return
	}
	est := constants.EstimateCostAt(
		e.getModel(), usage.UncachedInputTokens(), usage.OutputTokens,
		usage.CacheReadInputTokens, usage.CacheCreationInputTokens, time.Now(),
	)
	return est.USDApprox, est.Amount, est.Currency, est.Period, est.SourceURL, est.EffectiveAt
}

// addCost records one model response's estimate using the model that actually
// answered and the response timestamp. This keeps fallback switching and
// DeepSeek peak/off-peak boundaries accurate for the whole session.
func (e *QueryEngine) addCost(model string, usage Usage, at time.Time) {
	if strings.TrimSpace(model) == "" {
		model = e.getModel()
	}
	est := constants.EstimateCostAt(
		model, usage.UncachedInputTokens(), usage.OutputTokens,
		usage.CacheReadInputTokens, usage.CacheCreationInputTokens, at,
	)
	e.mu.Lock()
	defer e.mu.Unlock()
	var delta CostState
	delta.Tracked = true
	switch est.Currency {
	case "CNY":
		delta.HasCNY = true
		delta.TotalCNY = est.Amount
		delta.TotalUSD = est.USDApprox
		if est.Period == "peak" {
			delta.SawPeak = true
		} else {
			delta.SawOffPeak = true
		}
		if est.SourceURL != "" {
			delta.SourceURL = est.SourceURL
			delta.EffectiveAt = est.EffectiveAt
		}
	case "USD":
		delta.HasUSD = true
		delta.TotalUSD = est.Amount
	}
	e.ownCost = mergeCostState(e.ownCost, delta)
	e.cost = mergeCostState(e.cost, delta)
}

func mergeUsage(a, b Usage) Usage {
	out := Usage{
		InputTokens:              a.InputTokens + b.InputTokens,
		OutputTokens:             a.OutputTokens + b.OutputTokens,
		CacheCreationInputTokens: a.CacheCreationInputTokens + b.CacheCreationInputTokens,
		CacheReadInputTokens:     a.CacheReadInputTokens + b.CacheReadInputTokens,
		ReasoningTokens:          a.ReasoningTokens + b.ReasoningTokens,
	}
	if a.PromptTokens > 0 || b.PromptTokens > 0 {
		out.PromptTokens = a.PromptTokenCount() + b.PromptTokenCount()
	}
	return out
}

func mergeCostState(a, b CostState) CostState {
	if !b.Tracked {
		return a
	}
	out := a
	out.Tracked = true
	out.TotalUSD += b.TotalUSD
	out.TotalCNY += b.TotalCNY
	out.HasCNY = out.HasCNY || b.HasCNY
	out.HasUSD = out.HasUSD || b.HasUSD
	out.SawPeak = out.SawPeak || b.SawPeak
	out.SawOffPeak = out.SawOffPeak || b.SawOffPeak
	if b.SourceURL != "" {
		out.SourceURL = b.SourceURL
		out.EffectiveAt = b.EffectiveAt
	}
	return out
}

// applyCost fills the backwards-compatible total_cost_usd plus the native
// currency, applied period and price provenance on a ResultMessage.
func (e *QueryEngine) applyCost(m *ResultMessage) {
	usd, cny, currency, period, source, effective := e.costTotals()
	m.TotalCostUsd = usd
	m.TotalCostCny = cny
	m.CostCurrency = currency
	m.CostPeriod = period
	m.CostSourceURL = source
	m.CostEffective = effective
}

func (e *QueryEngine) finalizeResult(m ResultMessage) ResultMessage {
	e.applyCost(&m)
	e.mu.Lock()
	e.lastNumTurns = m.NumTurns
	runID := strings.TrimSpace(e.config.RunID)
	childRuns := e.childRuns
	ownUsage := e.ownUsage
	childUsage := e.childrenUsage
	ownCost := e.ownCost
	childCost := e.childrenCost
	totalUsage := e.totalUsage
	totalAPIDur := e.apiDurationMs
	e.mu.Unlock()

	if m.RunID == "" && runID != "" {
		m.RunID = runID
	}
	if childRuns > 0 {
		m.Usage = totalUsage
		if m.DurationApiMs < totalAPIDur {
			m.DurationApiMs = totalAPIDur
		}
		m.OwnUsage = &ownUsage
		m.ChildrenUsage = &childUsage
		m.OwnCostUsd = ownCost.TotalUSD
		m.ChildrenCostUsd = childCost.TotalUSD
		m.ChildrenCostCny = childCost.TotalCNY
		m.ChildRuns = childRuns
	}
	return m
}

// calculateCost is retained for callers/tests that only need the USD estimate.
func (e *QueryEngine) calculateCost() float64 {
	usd, _, _, _, _, _ := e.costTotals()
	return usd
}

// Interrupt interrupts the current query.
func (e *QueryEngine) Interrupt() {
	e.abortController.Abort()
}

// RequestBackground asks a currently running foreground Bash command to move
// to the background. It returns false when no backgroundable command is active.
func (e *QueryEngine) RequestBackground() bool {
	return e.background.RequestBackground()
}

// CanBackground reports whether a foreground Bash command or sub-agent is
// currently running with background detach armed.
func (e *QueryEngine) CanBackground() bool {
	return e.background.CanBackground()
}

// RunToCompletion submits a prompt, drains the query loop, and returns the
// final assistant text. It is intended for non-interactive consumers such as
// sub-agents, where only the consolidated result matters. A system "error"
// message or an errored ResultMessage is surfaced as an error.
func (e *QueryEngine) RunToCompletion(ctx context.Context, prompt string) (string, error) {
	text, _, err := e.RunToCompletionResult(ctx, prompt)
	return text, err
}

// RunToCompletionResult drains the query loop like RunToCompletion and also
// returns the terminal ResultMessage (when emitted) so sub-agents and scheduler
// passes can persist structured status, turn count, usage, and cost provenance.
func (e *QueryEngine) RunToCompletionResult(ctx context.Context, prompt string) (string, ResultMessage, error) {
	output, err := e.SubmitMessage(ctx, prompt)
	if err != nil {
		return "", ResultMessage{}, err
	}

	var finalText string
	var finalResult ResultMessage
	var sysErr error
	for event := range output {
		switch msg := event.(type) {
		case SDKMessage:
			if msg.Type == "assistant" {
				if response, ok := msg.Message.(*api.MessageResponse); ok {
					if text := assistantText(response); text != "" {
						finalText = text
					}
				}
			}
			if msg.Type == "system" && sysErr == nil {
				if systemErr := sdkSystemErrorText(msg.Message); systemErr != "" {
					sysErr = fmt.Errorf("%s", systemErr)
				}
			}
		case ResultMessage:
			finalResult = msg
			if msg.IsError && sysErr == nil {
				if strings.TrimSpace(msg.Result) != "" {
					sysErr = fmt.Errorf("%s", msg.Result)
				} else {
					sysErr = fmt.Errorf("sub-agent stopped before completion (%s)", msg.Subtype)
				}
			}
		}
	}
	return finalText, finalResult, sysErr
}

// assistantText extracts the concatenated text blocks from a response.
func assistantText(response *api.MessageResponse) string {
	if response == nil {
		return ""
	}
	var parts []string
	for _, block := range response.Content {
		if block.Type == "text" && strings.TrimSpace(block.Text) != "" {
			parts = append(parts, block.Text)
		}
	}
	return strings.TrimSpace(strings.Join(parts, "\n"))
}

// sdkSystemErrorText extracts an error string from a system SDK message payload.
func sdkSystemErrorText(message any) string {
	data, err := json.Marshal(message)
	if err != nil {
		return ""
	}
	var payload map[string]string
	if err := json.Unmarshal(data, &payload); err != nil {
		return ""
	}
	if payload["subtype"] == "error" {
		return payload["error"]
	}
	return ""
}

// The query loop mutates mutableMessages/totalUsage/startTime from a background
// goroutine while GetMessages and cost/usage readers may run on other
// goroutines, so every access goes through e.mu. Locks are held only around the
// field access itself — never across a model or tool call — so the loop is not
// serialized.

func (e *QueryEngine) appendMessages(msgs ...types.Message) {
	if len(msgs) == 0 {
		return
	}
	e.mu.Lock()
	e.mutableMessages = append(e.mutableMessages, msgs...)
	e.mu.Unlock()
}

func (e *QueryEngine) snapshotMessages() []types.Message {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]types.Message, len(e.mutableMessages))
	copy(out, e.mutableMessages)
	return out
}

func (e *QueryEngine) addUsage(inputTokens, outputTokens, cacheCreation, cacheRead, promptTokens int, reasoningTokens ...int) {
	var rTok int
	for _, reasoning := range reasoningTokens {
		rTok += reasoning
	}
	delta := Usage{
		InputTokens:              inputTokens,
		OutputTokens:             outputTokens,
		CacheCreationInputTokens: cacheCreation,
		CacheReadInputTokens:     cacheRead,
		PromptTokens:             promptTokens,
		ReasoningTokens:          rTok,
	}
	e.mu.Lock()
	e.ownUsage = mergeUsage(e.ownUsage, delta)
	e.totalUsage = mergeUsage(e.totalUsage, delta)
	e.mu.Unlock()
}

// RecordChildRunUsage folds a finished child engine's token usage, estimated
// cost, and API duration into this parent engine's session totals while keeping
// the parent's own usage and context-window meter distinct.
func (e *QueryEngine) RecordChildRunUsage(childUsage Usage, childCost CostState, apiDurationMs int64) {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.childRuns++
	e.childrenUsage = mergeUsage(e.childrenUsage, childUsage)
	e.totalUsage = mergeUsage(e.totalUsage, childUsage)
	e.childrenCost = mergeCostState(e.childrenCost, childCost)
	e.cost = mergeCostState(e.cost, childCost)
	if apiDurationMs > 0 {
		e.childAPIDurationMs += apiDurationMs
		e.apiDurationMs += apiDurationMs
	}
	total := e.totalUsage
	e.mu.Unlock()
	if e.config.OnUsage != nil {
		e.config.OnUsage(total)
	}
}

func (e *QueryEngine) getUsage() Usage {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.totalUsage
}

// UsageSnapshot returns cumulative session usage (prompt, output, cache) for
// CLI status/footer rendering, including rolled-up child runs.
func (e *QueryEngine) UsageSnapshot() Usage {
	return e.getUsage()
}

// OwnUsageSnapshot returns token usage spent directly by this engine's model calls.
func (e *QueryEngine) OwnUsageSnapshot() Usage {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.ownUsage
}

// ChildrenUsageSnapshot returns aggregated child-run usage, cost, run count, and API duration.
func (e *QueryEngine) ChildrenUsageSnapshot() (Usage, CostState, int, int64) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.childrenUsage, e.childrenCost, e.childRuns, e.childAPIDurationMs
}

// CostSnapshot returns cumulative CostState (including rolled-up child runs).
func (e *QueryEngine) CostSnapshot() CostState {
	usd, cny, currency, period, source, effective := e.costTotals()
	e.mu.RLock()
	state := e.cost
	e.mu.RUnlock()
	if state.Tracked {
		return state
	}
	if usd == 0 && cny == 0 {
		return CostState{}
	}
	out := CostState{
		TotalUSD:    usd,
		TotalCNY:    cny,
		Tracked:     true,
		SourceURL:   source,
		EffectiveAt: effective,
	}
	switch currency {
	case "CNY":
		out.HasCNY = true
		if period == "peak" {
			out.SawPeak = true
		} else {
			out.SawOffPeak = true
		}
	case "USD":
		out.HasUSD = true
	case "MIXED":
		out.HasCNY = true
		out.HasUSD = true
	}
	return out
}

// OwnCostSnapshot returns CostState spent directly by this engine's own model calls.
func (e *QueryEngine) OwnCostSnapshot() CostState {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.ownCost
}

// APIDurationMsSnapshot returns cumulative provider API latency in ms.
func (e *QueryEngine) APIDurationMsSnapshot() int64 {
	return e.apiDurationMsSnapshot()
}

// NumTurnsSnapshot returns the number of turns executed in the latest run.
func (e *QueryEngine) NumTurnsSnapshot() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.lastNumTurns > 0 {
		return e.lastNumTurns
	}
	return e.currentTurnIndex
}

// CompactionCountSnapshot returns how many context compactions occurred on this engine.
func (e *QueryEngine) CompactionCountSnapshot() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.compactionCount
}

// ActiveSkillsSnapshot returns deduplicated skill names activated on this engine
// (auto-loaded/sticky trigger skill plus any explicit Skill tool loads).
func (e *QueryEngine) ActiveSkillsSnapshot() ([]string, bool) {
	return e.activeSkillNames()
}

func (e *QueryEngine) elapsedSinceStart() time.Duration {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return time.Since(e.startTime)
}

func (e *QueryEngine) addAPIDuration(d time.Duration) {
	if d <= 0 {
		return
	}
	ms := d.Milliseconds()
	e.mu.Lock()
	e.ownAPIDurationMs += ms
	e.apiDurationMs += ms
	e.mu.Unlock()
}

func (e *QueryEngine) apiDurationMsSnapshot() int64 {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.apiDurationMs
}

func (e *QueryEngine) emitTrace(ev TraceEvent) {
	if e.config.OnTrace != nil {
		e.config.OnTrace(ev)
	}
}

// ExportState returns a deep-enough snapshot of the conversation state for a
// host that needs to rebuild the engine with new runtime settings.
func (e *QueryEngine) ExportState() EngineState {
	e.mu.RLock()
	defer e.mu.RUnlock()
	messages := make([]types.Message, len(e.mutableMessages))
	copy(messages, e.mutableMessages)
	manualSkills := append([]string(nil), e.manualLoadedSkills...)
	return EngineState{
		Messages:           messages,
		Usage:              e.totalUsage,
		OwnUsage:           e.ownUsage,
		ChildrenUsage:      e.childrenUsage,
		Cost:               e.cost,
		OwnCost:            e.ownCost,
		ChildrenCost:       e.childrenCost,
		ChildRuns:          e.childRuns,
		CompactionCount:    e.compactionCount,
		LastCompaction:     e.lastCompaction,
		ReadFileState:      e.readFileState,
		StickySkillSection: e.stickySkillSection,
		StickySkillKey:     e.stickySkillKey,
		ManualLoadedSkills: manualSkills,
	}
}

// ImportState restores conversation state captured by ExportState.
func (e *QueryEngine) ImportState(state EngineState) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if state.Messages != nil {
		e.mutableMessages = make([]types.Message, len(state.Messages))
		copy(e.mutableMessages, state.Messages)
	}
	e.totalUsage = state.Usage
	if state.ChildRuns == 0 && state.OwnUsage == (Usage{}) {
		e.ownUsage = state.Usage
	} else {
		e.ownUsage = state.OwnUsage
	}
	e.childrenUsage = state.ChildrenUsage
	e.cost = state.Cost
	if state.ChildRuns == 0 && !state.OwnCost.Tracked {
		e.ownCost = state.Cost
	} else {
		e.ownCost = state.OwnCost
	}
	e.childrenCost = state.ChildrenCost
	e.childRuns = state.ChildRuns
	e.runStartCostUSD = state.Cost.TotalUSD
	e.costWarningEmitted = false
	if len(state.Messages) > 0 || state.Cost.Tracked {
		e.completedRuns = 1
	}
	e.compactionCount = state.CompactionCount
	e.lastCompaction = state.LastCompaction
	e.contextUsage = nil
	e.contextAssistantIndex = -1
	e.contextPrefixTokens = 0
	if state.ReadFileState != nil {
		e.readFileState = state.ReadFileState
	}
	e.stickySkillSection = state.StickySkillSection
	e.stickySkillKey = state.StickySkillKey
	e.manualLoadedSkills = append([]string(nil), state.ManualLoadedSkills...)
}

// GetMessages returns a copy of the current messages so callers never hold a
// slice whose backing array the query loop is still appending to.
func (e *QueryEngine) GetMessages() []types.Message {
	return e.snapshotMessages()
}

// GetSessionID returns the session ID.
func (e *QueryEngine) GetSessionID() string {
	return e.sessionID
}

// SetCwd updates the working directory used by subsequent tool calls and
// system prompts.
func (e *QueryEngine) SetCwd(cwd string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.config.Cwd = cwd
}

// Helper functions

func mustMarshalJSON(v any) json.RawMessage {
	data, _ := json.Marshal(v)
	return data
}

// =============================================================================
// 2.0 Event-Sourced Recording, Safe-Point Checkpoints & Continue(ctx) Recovery
// =============================================================================

func (e *QueryEngine) activeRunID() string {
	e.mu.RLock()
	rid := strings.TrimSpace(e.config.RunID)
	e.mu.RUnlock()
	if rid != "" {
		return rid
	}
	return e.sessionID
}

// SetRunID updates or clears the engine's bound durable RunID (used when the
// host switches or unbinds the active engagement task without resetting the
// engine). Clearing RunID causes the next prompt or turn step to allocate a
// fresh durable run via EnsureRunID.
func (e *QueryEngine) SetRunID(runID string) {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.config.RunID = strings.TrimSpace(runID)
	if e.config.RunID == "" {
		e.lastEventSeq = 0
	}
	e.mu.Unlock()
}

func (e *QueryEngine) hasExplicitRunID() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return strings.TrimSpace(e.config.RunID) != ""
}

func (e *QueryEngine) ensureDurableRunID(ctx context.Context, seedExistingSurface bool) (string, bool) {
	e.mu.RLock()
	cur := strings.TrimSpace(e.config.RunID)
	ensureFn := e.config.EnsureRunID
	e.mu.RUnlock()
	if cur != "" || ensureFn == nil {
		return cur, false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	rid, err := ensureFn(ctx)
	if err != nil || strings.TrimSpace(rid) == "" {
		return "", false
	}
	rid = strings.TrimSpace(rid)
	allocated := false
	e.mu.Lock()
	if strings.TrimSpace(e.config.RunID) == "" {
		e.config.RunID = rid
		e.lastEventSeq = 0
		allocated = true
	} else {
		rid = strings.TrimSpace(e.config.RunID)
	}
	e.mu.Unlock()
	if allocated && seedExistingSurface && e.config.Recorder != nil {
		if msgs := e.snapshotMessages(); len(msgs) > 0 {
			_, _ = e.config.Recorder.AppendEvent(ctx, EventEnvelope{
				RunID:     rid,
				Type:      "compaction_start",
				Trust:     "system",
				SurfaceOp: "meta_only",
				Data:      string(mustMarshalJSON(map[string]any{"reason": "task_switch_surface_seed", "before_messages": len(msgs)})),
			})
			_, _ = e.config.Recorder.AppendEvent(ctx, EventEnvelope{
				RunID:     rid,
				Type:      "compaction_summary",
				Trust:     "system",
				SurfaceOp: "compact_replace",
				Data:      string(mustMarshalJSON(loggedCompactionPayload{ReplacementMessages: msgs})),
			})
			endEv, cerr := e.config.Recorder.AppendEvent(ctx, EventEnvelope{
				RunID:     rid,
				Type:      "compaction_end",
				Trust:     "system",
				SurfaceOp: "meta_only",
				Data:      string(mustMarshalJSON(map[string]any{"reason": "task_switch_surface_seed", "messages": len(msgs)})),
			})
			if cerr == nil {
				e.mu.Lock()
				e.lastEventSeq = endEv.Seq
				e.mu.Unlock()
			}
		}
	}
	return rid, allocated
}

func (e *QueryEngine) activeParentRunID() string {
	if e.config.ParentRunIDFunc != nil {
		if pid := strings.TrimSpace(e.config.ParentRunIDFunc()); pid != "" {
			return pid
		}
	}
	return strings.TrimSpace(e.config.ParentRunID)
}

func (e *QueryEngine) activeAgentRole() string {
	if role := strings.TrimSpace(e.config.AgentRole); role != "" {
		return role
	}
	return "main"
}

func (e *QueryEngine) setCurrentTurnIndex(turn int) {
	e.mu.Lock()
	e.currentTurnIndex = turn
	e.mu.Unlock()
}

func (e *QueryEngine) getCurrentTurnIndex() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.currentTurnIndex
}

func (e *QueryEngine) recordManualSkillLoad(skillName string) {
	skillName = strings.TrimSpace(skillName)
	if skillName == "" {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, existing := range e.manualLoadedSkills {
		if existing == skillName {
			return
		}
	}
	e.manualLoadedSkills = append(e.manualLoadedSkills, skillName)
}

func (e *QueryEngine) activeSkillNames() ([]string, bool) {
	e.mu.RLock()
	autoSkill := strings.TrimSpace(e.turnAutoSkill)
	sticky := e.turnStickySkill
	manual := append([]string(nil), e.manualLoadedSkills...)
	e.mu.RUnlock()

	seen := make(map[string]bool, len(manual)+1)
	var out []string
	if autoSkill != "" {
		seen[autoSkill] = true
		out = append(out, autoSkill)
	}
	for _, name := range manual {
		if name != "" && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out, sticky
}

func (e *QueryEngine) buildTraceContext(turnIndex int, concludeTurn bool) TraceContext {
	skills, sticky := e.activeSkillNames()
	e.mu.RLock()
	promptStyle := e.lastPromptStyle
	promptProfile := e.lastPromptProfile
	workflow := e.lastPromptWorkflow
	provider := e.lastPromptProvider
	promptHash := e.lastPromptHash
	e.mu.RUnlock()
	return TraceContext{
		TraceCallID:     utils.GeneratePrefixedID("tcall_"),
		RunID:           e.activeRunID(),
		ParentRunID:     e.activeParentRunID(),
		SessionID:       e.sessionID,
		TaskID:          strings.TrimSpace(e.activeTaskContext().TaskID),
		AgentRole:       e.activeAgentRole(),
		HypothesisID:    strings.TrimSpace(e.config.HypothesisID),
		TurnIndex:       turnIndex,
		ConcludeTurn:    concludeTurn,
		ActiveSkills:    skills,
		StickySkill:     sticky,
		PromptStyle:     promptStyle,
		PromptProfile:   promptProfile,
		Workflow:        workflow,
		Provider:        provider,
		PromptHash:      promptHash,
		CompactionCount: e.CompactionCountSnapshot(),
	}
}

func (e *QueryEngine) assistantDecisionContextJSON(reqTrace, respTrace TraceEvent) string {
	payload := map[string]any{
		"turn_index":     respTrace.TurnIndex,
		"agent_role":     respTrace.AgentRole,
		"trace_call_id":  respTrace.TraceCallID,
		"model":          respTrace.Model,
		"duration_ms":    respTrace.DurationMs,
		"prefix_sha256":  reqTrace.PrefixSHA256,
		"system_sha256":  reqTrace.SystemSHA256,
		"tools_sha256":   reqTrace.ToolsSHA256,
		"system_chars":   reqTrace.SystemChars,
		"tool_count":     reqTrace.ToolCount,
		"prompt_tokens":  respTrace.PromptTokens,
		"input_tokens":   respTrace.InputTokens,
		"output_tokens":  respTrace.OutputTokens,
		"cache_hit_rate": respTrace.CacheHitRate,
		"cost_usd":       respTrace.CostUSD,
		"tool_use_count": respTrace.ToolUseCount,
	}
	if respTrace.CacheReadInputTokens > 0 {
		payload["cache_read_input_tokens"] = respTrace.CacheReadInputTokens
	}
	if respTrace.CacheCreationInputTokens > 0 {
		payload["cache_creation_input_tokens"] = respTrace.CacheCreationInputTokens
	}
	if respTrace.ReasoningTokens > 0 {
		payload["reasoning_tokens"] = respTrace.ReasoningTokens
	}
	if respTrace.CostCNY > 0 {
		payload["cost_cny"] = respTrace.CostCNY
	}
	if respTrace.HypothesisID != "" {
		payload["hypothesis_id"] = respTrace.HypothesisID
	}
	if respTrace.ParentRunID != "" {
		payload["parent_run_id"] = respTrace.ParentRunID
	}
	if respTrace.TaskID != "" {
		payload["task_id"] = respTrace.TaskID
	}
	if len(respTrace.ActiveSkills) > 0 {
		payload["active_skills"] = respTrace.ActiveSkills
	}
	if respTrace.StickySkill {
		payload["sticky_skill"] = true
	}
	if respTrace.ConcludeTurn {
		payload["conclude_turn"] = true
	}
	if len(respTrace.ToolUseNames) > 0 {
		payload["tool_use_names"] = respTrace.ToolUseNames
	}
	return string(mustMarshalJSON(payload))
}

func (e *QueryEngine) activeRoESummary() (bool, prompt.RoEPromptSummary) {
	if e.config.ActiveRoESummaryFunc == nil {
		return false, prompt.RoEPromptSummary{}
	}
	return e.config.ActiveRoESummaryFunc()
}

func (e *QueryEngine) recordUserMessageEvent(ctx context.Context, msg types.Message) {
	if e.config.Recorder == nil {
		return
	}
	ev, err := e.config.Recorder.AppendEvent(ctx, EventEnvelope{
		RunID:     e.activeRunID(),
		Type:      "user_message",
		Trust:     "operator",
		SurfaceOp: "append",
		Data:      string(mustMarshalJSON(loggedMessagePayload{Message: msg})),
	})
	if err == nil {
		e.mu.Lock()
		e.lastEventSeq = ev.Seq
		e.mu.Unlock()
	}
}

func (e *QueryEngine) recordAssistantMessageEvent(ctx context.Context, msg types.Message, stopReason, decisionContext string) {
	if e.config.Recorder == nil {
		return
	}
	ev, err := e.config.Recorder.AppendEvent(ctx, EventEnvelope{
		RunID:           e.activeRunID(),
		Type:            "assistant_message",
		Trust:           "system",
		StopReason:      stopReason,
		SurfaceOp:       "append",
		DecisionContext: decisionContext,
		Data:            string(mustMarshalJSON(loggedMessagePayload{Message: msg})),
	})
	if err == nil {
		e.mu.Lock()
		e.lastEventSeq = ev.Seq
		e.mu.Unlock()
	}
}

func (e *QueryEngine) recordMetaEvent(ctx context.Context, evType, stopReason string, data json.RawMessage) {
	if e.config.Recorder == nil {
		return
	}
	ev, err := e.config.Recorder.AppendEvent(ctx, EventEnvelope{
		RunID:      e.activeRunID(),
		Type:       evType,
		Trust:      "system",
		StopReason: stopReason,
		SurfaceOp:  "meta_only",
		Data:       string(data),
	})
	if err == nil {
		e.mu.Lock()
		e.lastEventSeq = ev.Seq
		e.mu.Unlock()
	}
}

func (e *QueryEngine) stripLastAssistantTurn(ctx context.Context, attempt int, category string) {
	e.mu.Lock()
	if n := len(e.mutableMessages); n > 0 && e.mutableMessages[n-1].Role == "assistant" {
		e.mutableMessages = e.mutableMessages[:n-1]
	}
	e.mu.Unlock()
	if e.config.Recorder != nil {
		ev, err := e.config.Recorder.AppendEvent(ctx, EventEnvelope{
			RunID:     e.activeRunID(),
			Type:      "refusal_recovery",
			Trust:     "system",
			SurfaceOp: "strip_turn",
			Data:      string(mustMarshalJSON(map[string]any{"attempt": attempt, "category": category})),
		})
		if err == nil {
			e.mu.Lock()
			e.lastEventSeq = ev.Seq
			e.mu.Unlock()
		}
	}
}

func (e *QueryEngine) recordCompactionStart(beforeTokens, beforeMsgs int) {
	if e.config.Recorder == nil {
		return
	}
	_, _ = e.config.Recorder.AppendEvent(context.Background(), EventEnvelope{
		RunID:     e.activeRunID(),
		Type:      "compaction_start",
		Trust:     "system",
		SurfaceOp: "meta_only",
		Data:      string(mustMarshalJSON(map[string]int{"before_tokens": beforeTokens, "before_messages": beforeMsgs})),
	})
}

func (e *QueryEngine) recordCompactionCommit(compacted []types.Message, stats CompactionStats) {
	if e.config.Recorder == nil {
		return
	}
	ctx := context.Background()
	_, _ = e.config.Recorder.AppendEvent(ctx, EventEnvelope{
		RunID:     e.activeRunID(),
		Type:      "compaction_summary",
		Trust:     "system",
		SurfaceOp: "compact_replace",
		Data:      string(mustMarshalJSON(loggedCompactionPayload{ReplacementMessages: compacted})),
	})
	endEv, err := e.config.Recorder.AppendEvent(ctx, EventEnvelope{
		RunID:     e.activeRunID(),
		Type:      "compaction_end",
		Trust:     "system",
		SurfaceOp: "meta_only",
		Data:      string(mustMarshalJSON(stats)),
	})
	if err == nil {
		e.mu.Lock()
		e.lastEventSeq = endEv.Seq
		e.mu.Unlock()
		e.saveSafePointCheckpoint(ctx, "")
	}
}

func (e *QueryEngine) saveSafePointCheckpoint(ctx context.Context, prefixHash string) {
	if e.config.Recorder == nil {
		return
	}
	if e.config.EnsureRunID != nil && !e.hasExplicitRunID() {
		return
	}
	e.mu.RLock()
	seq := e.lastEventSeq
	usage := e.totalUsage
	cost := e.cost
	e.mu.RUnlock()
	if seq <= 0 {
		return
	}
	summary := map[string]any{"last_seq": seq}
	if manifest := marshalResumeManifest(e.buildResumeManifest()); manifest != "" {
		summary["resume_manifest"] = json.RawMessage(manifest)
	}
	_, _ = e.config.Recorder.SaveCheckpoint(ctx, CheckpointRecord{
		RunID:            e.activeRunID(),
		Seq:              seq,
		SurfaceStartSeq:  1,
		SummaryJSON:      string(mustMarshalJSON(summary)),
		BudgetUsageJSON:  encodeCheckpointBudget(usage, cost),
		PromptPrefixHash: prefixHash,
	})
}

func (e *QueryEngine) beforeToolExecuteHook(ctx context.Context, block services.ToolUseBlock, tool types.Tool) (*services.ToolBeforeOutcome, error) {
	runID := e.activeRunID()
	sideEffect := ClassifyToolSideEffect(tool, block.Input)
	idempKey, inHash := ComputeToolIdempotencyKey(runID, block.ID, block.Name, block.Input)
	outcome := &services.ToolBeforeOutcome{
		RunID:          runID,
		IdempotencyKey: idempKey,
		InputHash:      inHash,
	}
	if e.config.Recorder == nil {
		return outcome, nil
	}

	// Deduplicate idempotent/read-only calls if already completed under this key.
	if sideEffect != SideEffectMutating {
		if cachedContent, cachedIsErr, found, ferr := e.config.Recorder.FindIdempotentResult(ctx, runID, idempKey); ferr == nil && found {
			outcome.CachedResult = &services.ToolExecutionResult{
				ToolUseID: block.ID,
				ToolName:  block.Name,
				ToolInput: block.Input,
				Content:   cachedContent,
				IsError:   cachedIsErr,
				Decision:  "cached_idempotent",
			}
			return outcome, nil
		}
	}

	// Write-Ahead Intent BEFORE invoking tool.Call!
	intentDecisionCtx := map[string]any{
		"turn_index":       e.getCurrentTurnIndex(),
		"agent_role":       e.activeAgentRole(),
		"side_effect_kind": sideEffect,
	}
	if hypID := strings.TrimSpace(e.config.HypothesisID); hypID != "" {
		intentDecisionCtx["hypothesis_id"] = hypID
	}
	ev, err := e.config.Recorder.AppendEvent(ctx, EventEnvelope{
		RunID:           runID,
		Type:            "tool_call",
		Trust:           "system",
		Tool:            block.Name,
		IdempotencyKey:  idempKey,
		InputHash:       inHash,
		SurfaceOp:       "meta_only",
		DecisionContext: string(mustMarshalJSON(intentDecisionCtx)),
		Data: string(mustMarshalJSON(loggedToolIntentPayload{
			ToolUseID:      block.ID,
			ToolName:       block.Name,
			SideEffectKind: sideEffect,
			RawInput:       string(block.Input),
		})),
	})
	if err != nil {
		return nil, fmt.Errorf("write-ahead tool intent failed: %w", err)
	}
	outcome.IntentEventSeq = ev.Seq
	e.mu.Lock()
	e.lastEventSeq = ev.Seq
	e.mu.Unlock()

	if capInfo, cerr := e.config.Recorder.OnToolIntent(ctx, runID, block.ID, block.Name, sideEffect, idempKey, inHash, block.Input); cerr == nil {
		outcome.AttemptID = capInfo.AttemptID
	}
	return outcome, nil
}

func isTargetFacingTool(name string) bool {
	return tools.IsTargetFacingToolName(name)
}

// fenceModelTargetOutput wraps target-facing tool output before it reaches the
// model. The durable run event and UI result keep the raw output; only the
// model-facing tool_result is fenced.
func (e *QueryEngine) fenceModelTargetOutput(toolName, content string) string {
	if content == "" || !tools.IsTargetFacingToolName(toolName) || sanitize.IsUntrustedDataFence(content) {
		return content
	}
	sum := sha256.Sum256([]byte(content))
	return sanitize.WrapUntrustedDataWithNonce(toolName, hex.EncodeToString(sum[:]), content, e.targetOutputNonce)
}

func classifySkippedToolDeny(block services.ToolUseBlock, errText string) string {
	if strings.HasPrefix(errText, "Unknown tool:") {
		return "unknown_tool"
	}
	if strings.TrimSpace(block.InputError) != "" {
		return "input_schema_error"
	}
	lower := strings.ToLower(errText)
	switch {
	case strings.Contains(lower, "awaiting operator approval") || strings.Contains(lower, "branch frozen"):
		return "approval_frozen"
	case strings.Contains(lower, "roe") || strings.Contains(lower, "scope") || strings.Contains(lower, "out of scope"):
		return "roe_or_scope_denied"
	case strings.Contains(lower, "sensitive host") || strings.Contains(lower, "credential") || strings.Contains(lower, "taint"):
		return "host_boundary_denied"
	default:
		return "permission_denied"
	}
}

func parseCommaToolListLine(line, prefix string) []string {
	if !strings.HasPrefix(line, prefix) {
		return nil
	}
	rest := strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(line, prefix)), ".")
	if idx := strings.Index(rest, ": "); idx >= 0 && strings.HasPrefix(prefix, "Loaded ") {
		rest = rest[idx+2:]
	}
	parts := strings.Split(rest, ",")
	var out []string
	for _, p := range parts {
		if item := strings.TrimSpace(p); item != "" {
			out = append(out, item)
		}
	}
	return out
}

func (e *QueryEngine) afterToolExecuteHook(ctx context.Context, block services.ToolUseBlock, _ types.Tool, before *services.ToolBeforeOutcome, rawOut string, result services.ToolExecutionResult) services.ToolExecutionResult {
	// Always sanitize dangerous ANSI/OSC-52 sequences from target/external outputs.
	if result.Decision == "executed" && len(result.Images) == 0 && isTargetFacingTool(block.Name) && result.Content != "" {
		result.Content = sanitize.StripTerminalControls([]byte(result.Content))
	}

	// Track explicit Skill loads in engine telemetry even when no RunRecorder is attached.
	var loadedSkill, loadedFile string
	if block.Name == constants.ToolSkill {
		var skillInput struct {
			SkillName string `json:"skill_name"`
			File      string `json:"file"`
		}
		if json.Unmarshal(block.Input, &skillInput) == nil {
			loadedSkill = strings.TrimSpace(skillInput.SkillName)
			loadedFile = strings.TrimSpace(skillInput.File)
			if !result.IsError && loadedSkill != "" {
				e.recordManualSkillLoad(loadedSkill)
			}
		}
	}

	if e.config.Recorder == nil {
		return result
	}
	runID := e.activeRunID()
	switchedMidCall := false
	attemptID := ""
	idempKey := ""
	inHash := ""
	if before != nil {
		if strings.TrimSpace(before.RunID) != "" {
			if before.RunID != runID {
				switchedMidCall = true
			}
			runID = strings.TrimSpace(before.RunID)
		}
		attemptID = before.AttemptID
		idempKey = before.IdempotencyKey
		inHash = before.InputHash
	}
	if idempKey == "" || inHash == "" {
		computedKey, computedHash := ComputeToolIdempotencyKey(runID, block.ID, block.Name, block.Input)
		if idempKey == "" {
			idempKey = computedKey
		}
		if inHash == "" {
			inHash = computedHash
		}
	}

	modelSeenBytes := len(result.Content)
	rawBytes := len(rawOut)
	wasTruncated := len(result.Images) == 0 && rawBytes > 0 && modelSeenBytes < rawBytes

	var artifactID string
	var refs []string
	if result.Decision == "executed" && isTargetFacingTool(block.Name) {
		if capOut, cerr := e.config.Recorder.OnToolCompleted(ctx, runID, attemptID, block.Name, rawOut, result.IsError); cerr == nil {
			var parts []string
			if capOut.AttemptID != "" {
				attemptID = capOut.AttemptID
				parts = append(parts, "attempt="+capOut.AttemptID)
				refs = append(refs, capOut.AttemptID)
			}
			if capOut.ArtifactID != "" {
				artifactID = capOut.ArtifactID
				parts = append(parts, "artifact="+capOut.ArtifactID)
				refs = append(refs, capOut.ArtifactID)
			}
			if len(parts) > 0 && len(result.Images) == 0 {
				header := "[ref: " + strings.Join(parts, " ") + "]"
				if !strings.HasPrefix(result.Content, "[ref: ") {
					result.Content = header + "\n" + result.Content
				}
			}
		}
	}

	decision := result.Decision
	if decision == "" {
		decision = "executed"
	}
	decisionCtx := map[string]any{
		"turn_index":       e.getCurrentTurnIndex(),
		"agent_role":       e.activeAgentRole(),
		"duration_ms":      result.DurationMs,
		"decision":         decision,
		"is_error":         result.IsError,
		"raw_bytes":        rawBytes,
		"model_seen_bytes": modelSeenBytes,
		"was_truncated":    wasTruncated,
	}
	if hypID := strings.TrimSpace(e.config.HypothesisID); hypID != "" {
		decisionCtx["hypothesis_id"] = hypID
	}
	if decision == "skipped" {
		decisionCtx["deny_category"] = classifySkippedToolDeny(block, result.Error)
	}
	if attemptID != "" {
		decisionCtx["attempt_id"] = attemptID
	}
	if artifactID != "" {
		decisionCtx["artifact_id"] = artifactID
	}
	if loadedSkill != "" {
		decisionCtx["loaded_skill"] = loadedSkill
		if loadedFile != "" {
			decisionCtx["loaded_file"] = loadedFile
		}
	}
	if block.Name == tools.ToolSearchName {
		var tsIn struct {
			Query string `json:"query"`
		}
		if json.Unmarshal(block.Input, &tsIn) == nil && strings.TrimSpace(tsIn.Query) != "" {
			decisionCtx["search_query"] = strings.TrimSpace(tsIn.Query)
		}
		if strings.HasPrefix(rawOut, "No deferred tools matched ") {
			decisionCtx["tool_search_miss"] = true
		} else {
			for _, line := range strings.Split(rawOut, "\n") {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "Loaded ") {
					if unlocked := parseCommaToolListLine(line, "Loaded "); len(unlocked) > 0 {
						decisionCtx["unlocked_tools"] = unlocked
					}
				} else if strings.HasPrefix(line, "Already loaded: ") {
					if already := parseCommaToolListLine(line, "Already loaded: "); len(already) > 0 {
						decisionCtx["already_loaded_tools"] = already
					}
				}
			}
		}
	}

	blockMap := map[string]any{
		"type":        "tool_result",
		"tool_use_id": block.ID,
		"content":     result.Content,
	}
	if result.IsError {
		blockMap["is_error"] = true
	}
	trust := "target"
	if decision == "skipped" {
		trust = "system"
	}
	ev, err := e.config.Recorder.AppendEvent(ctx, EventEnvelope{
		RunID:           runID,
		Type:            "tool_result",
		Trust:           trust,
		Tool:            block.Name,
		IdempotencyKey:  idempKey,
		InputHash:       inHash,
		ResultRefs:      refs,
		SurfaceOp:       "append",
		DecisionContext: string(mustMarshalJSON(decisionCtx)),
		Data: string(mustMarshalJSON(loggedToolResultPayload{
			ToolUseID: block.ID,
			ToolName:  block.Name,
			IsError:   result.IsError,
			Block:     mustMarshalJSON(blockMap),
		})),
	})
	if err == nil && !switchedMidCall {
		e.mu.Lock()
		e.lastEventSeq = ev.Seq
		e.mu.Unlock()
	}
	return result
}

// Continue reconstructs EngineState from the durable event log via FoldSurface,
// reconciles any unclosed tool_call intents (marking interrupted side-effect
// mutations status=unknown without blind replay), emits a `resumed` system
// event, and resumes the model loop (CORE-06).
func (e *QueryEngine) Continue(ctx context.Context) (<-chan any, error) {
	if e.config.Recorder == nil {
		return nil, fmt.Errorf("cannot resume run without a configured RunRecorder")
	}
	runID := e.activeRunID()
	cp, fellBack, warnings, _ := e.config.Recorder.LatestCheckpoint(ctx, runID)
	var manifest *ResumeManifest
	if cp != nil {
		manifest = parseResumeManifest(cp.SummaryJSON)
	}
	events, err := e.config.Recorder.ListEvents(ctx, runID, 1)
	if err != nil {
		return nil, fmt.Errorf("load run events for %s: %w", runID, err)
	}
	if len(events) == 0 {
		return nil, fmt.Errorf("run %s has no recorded events to resume", runID)
	}

	surface, unclosed := FoldSurface(events)
	e.mu.Lock()
	e.mutableMessages = surface
	e.lastEventSeq = events[len(events)-1].Seq
	if cp != nil && cp.BudgetUsageJSON != "" {
		usage, cost, ok := decodeCheckpointBudget(cp.BudgetUsageJSON)
		if ok {
			e.totalUsage = usage
			e.ownUsage = usage
			// Only restore the accumulator when the checkpoint carried one;
			// legacy checkpoints fall back to aggregate-usage pricing.
			if cost.Tracked {
				e.cost = cost
				e.ownCost = cost
			}
		}
	}
	e.startTime = time.Now()
	e.apiDurationMs = 0
	e.costWarningEmitted = false
	runCtx, cancel := context.WithCancel(ctx)
	e.abortController.Reset(cancel)
	e.mu.Unlock()

	var restoredTools, missingTools []string
	if manifest != nil {
		restoredTools, missingTools = e.restoreResumeManifest(manifest)
	}
	manifestRestored := manifest != nil
	_, _ = e.config.Recorder.AppendEvent(ctx, EventEnvelope{
		RunID:     runID,
		Type:      "resumed",
		Trust:     "system",
		SurfaceOp: "meta_only",
		Data: string(mustMarshalJSON(map[string]any{
			"unclosed_intents":    len(unclosed),
			"checkpoint_fallback": fellBack,
			"warnings":            warnings,
			"manifest_restored":   manifestRestored,
			"restored_tools":      restoredTools,
			"missing_tools":       missingTools,
		})),
	})

	output := make(chan any, 100)
	go func() {
		defer func() {
			e.mu.Lock()
			e.completedRuns++
			e.mu.Unlock()
		}()
		defer cancel()
		defer close(output)
		cpSeq := int64(0)
		if cp != nil {
			cpSeq = cp.Seq
		}
		e.emitSystem(output, map[string]string{
			"subtype":             "resumed",
			"run_id":              runID,
			"checkpoint_seq":      strconv.FormatInt(cpSeq, 10),
			"unclosed_intents":    strconv.Itoa(len(unclosed)),
			"checkpoint_fallback": strconv.FormatBool(fellBack),
			"manifest_restored":   strconv.FormatBool(manifestRestored),
			"restored_tools":      strings.Join(restoredTools, ","),
			"missing_tools":       strings.Join(missingTools, ","),
		})
		e.executeQueryLoop(runCtx, output)
	}()
	return output, nil
}
