package query

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/expiol/pwnterm/internal/api"
	"github.com/expiol/pwnterm/internal/constants"
)

// TraceContext carries run-tree correlation and decision attribution metadata
// stamped onto paired request/response TraceEvents so concurrent main,
// sub-agent, and scheduler branch calls can be deterministically joined.
type TraceContext struct {
	TraceCallID  string
	RunID        string
	ParentRunID  string
	SessionID    string
	TaskID       string
	AgentRole    string
	HypothesisID string
	TurnIndex    int
	ConcludeTurn bool
	ActiveSkills []string
	StickySkill  bool
}

// TraceEvent is a privacy-preserving, structured record of one model request
// and its response. It records correlation IDs, sizes, fingerprints, tool names,
// active skill names, and token/cost usage instead of full prompts or
// credentials, so it is safe to keep in a trace log for eval and cache tuning.
type TraceEvent struct {
	Phase string `json:"phase"`
	Time  int64  `json:"time_ms"`

	TraceCallID  string   `json:"trace_call_id,omitempty"`
	RunID        string   `json:"run_id,omitempty"`
	ParentRunID  string   `json:"parent_run_id,omitempty"`
	SessionID    string   `json:"session_id,omitempty"`
	TaskID       string   `json:"task_id,omitempty"`
	AgentRole    string   `json:"agent_role,omitempty"`
	HypothesisID string   `json:"hypothesis_id,omitempty"`
	TurnIndex    int      `json:"turn_index,omitempty"`
	ConcludeTurn bool     `json:"conclude_turn,omitempty"`
	ActiveSkills []string `json:"active_skills,omitempty"`
	StickySkill  bool     `json:"sticky_skill,omitempty"`

	Model           string   `json:"model,omitempty"`
	Stream          bool     `json:"stream,omitempty"`
	SystemChars     int      `json:"system_chars,omitempty"`
	SystemSHA256    string   `json:"system_sha256,omitempty"`
	ToolCount       int      `json:"tool_count,omitempty"`
	ToolNames       []string `json:"tool_names,omitempty"`
	ToolSchemaBytes int      `json:"tool_schema_bytes,omitempty"`
	ToolsSHA256     string   `json:"tools_sha256,omitempty"`
	MessageCount    int      `json:"message_count,omitempty"`
	MessageChars    int      `json:"message_chars,omitempty"`
	PrefixSHA256    string   `json:"prefix_sha256,omitempty"`

	// Token-native accounting (pi-style). Request events carry model-aware
	// estimates and the effective window; response events carry real provider
	// usage, which is the ground truth for context already covered by a reply.
	SystemTokens          int     `json:"system_tokens,omitempty"`
	ToolTokens            int     `json:"tool_tokens,omitempty"`
	MessageTokens         int     `json:"message_tokens,omitempty"`
	EstimatedPromptTokens int     `json:"estimated_prompt_tokens,omitempty"`
	TokenProfile          string  `json:"token_profile,omitempty"`
	TokenScale            float64 `json:"token_scale,omitempty"`
	ContextWindowTokens   int     `json:"context_window_tokens,omitempty"`
	ContextLimitTokens    int     `json:"context_limit_tokens,omitempty"`
	PromptTokens          int     `json:"prompt_tokens,omitempty"`
	ContextTokens         int     `json:"context_tokens,omitempty"`

	DurationMs               int64    `json:"duration_ms,omitempty"`
	StopReason               string   `json:"stop_reason,omitempty"`
	InputTokens              int      `json:"input_tokens,omitempty"`
	OutputTokens             int      `json:"output_tokens,omitempty"`
	CacheReadInputTokens     int      `json:"cache_read_input_tokens,omitempty"`
	CacheCreationInputTokens int      `json:"cache_creation_input_tokens,omitempty"`
	ReasoningTokens          int      `json:"reasoning_tokens,omitempty"`
	CacheHitRate             float64  `json:"cache_hit_rate,omitempty"`
	CostUSD                  float64  `json:"cost_usd,omitempty"`
	CostCNY                  float64  `json:"cost_cny,omitempty"`
	ToolUseCount             int      `json:"tool_use_count,omitempty"`
	ToolUseNames             []string `json:"tool_use_names,omitempty"`
	Error                    string   `json:"error,omitempty"`
}

type traceTokenInfo struct {
	Estimate            RequestTokenEstimate
	ContextWindowTokens int
	ContextLimitTokens  int
}

func applyTraceContext(ev *TraceEvent, tc TraceContext) {
	ev.TraceCallID = tc.TraceCallID
	ev.RunID = tc.RunID
	ev.ParentRunID = tc.ParentRunID
	ev.SessionID = tc.SessionID
	ev.TaskID = tc.TaskID
	ev.AgentRole = tc.AgentRole
	ev.HypothesisID = tc.HypothesisID
	ev.TurnIndex = tc.TurnIndex
	ev.ConcludeTurn = tc.ConcludeTurn
	if len(tc.ActiveSkills) > 0 {
		ev.ActiveSkills = append([]string(nil), tc.ActiveSkills...)
	}
	ev.StickySkill = tc.StickySkill
}

func traceRequest(req api.MessageRequest, systemPrompt string, streaming bool, tokens traceTokenInfo, tc ...TraceContext) TraceEvent {
	toolJSON, _ := json.Marshal(req.Tools)
	msgJSON, _ := json.Marshal(req.Messages)
	names := make([]string, 0, len(req.Tools))
	for _, tool := range req.Tools {
		names = append(names, tool.Name)
	}
	ev := TraceEvent{
		Phase:           "request",
		Time:            time.Now().UnixMilli(),
		Model:           req.Model,
		Stream:          streaming,
		SystemChars:     len(systemPrompt),
		SystemSHA256:    shortSHA256([]byte(systemPrompt)),
		ToolCount:       len(req.Tools),
		ToolNames:       names,
		ToolSchemaBytes: len(toolJSON),
		ToolsSHA256:     shortSHA256(toolJSON),
		MessageCount:    len(req.Messages),
		MessageChars:    len(msgJSON),

		SystemTokens:          tokens.Estimate.SystemTokens,
		ToolTokens:            tokens.Estimate.ToolTokens,
		MessageTokens:         tokens.Estimate.MessageTokens,
		EstimatedPromptTokens: tokens.Estimate.TotalTokens,
		TokenProfile:          tokens.Estimate.Profile,
		TokenScale:            tokens.Estimate.Scale,
		ContextWindowTokens:   tokens.ContextWindowTokens,
		ContextLimitTokens:    tokens.ContextLimitTokens,
	}
	ev.PrefixSHA256 = shortSHA256([]byte(systemPrompt + string(toolJSON)))
	if len(tc) > 0 {
		applyTraceContext(&ev, tc[0])
	}
	return ev
}

func traceResponse(req api.MessageRequest, resp *api.MessageResponse, duration time.Duration, callErr error, tc ...TraceContext) TraceEvent {
	now := time.Now()
	ev := TraceEvent{
		Phase:      "response",
		Time:       now.UnixMilli(),
		DurationMs: duration.Milliseconds(),
	}
	if len(tc) > 0 {
		applyTraceContext(&ev, tc[0])
	}
	if callErr != nil {
		ev.Error = callErr.Error()
	}
	if resp != nil {
		ev.Model = resp.Model
		if ev.Model == "" {
			ev.Model = req.Model
		}
		ev.StopReason = resp.StopReason
		ev.InputTokens = resp.Usage.InputTokens
		ev.OutputTokens = resp.Usage.OutputTokens
		ev.CacheReadInputTokens = resp.Usage.CacheReadInputTokens
		ev.CacheCreationInputTokens = resp.Usage.CacheCreationInputTokens
		ev.ReasoningTokens = resp.Usage.ReasoningTokens
		turnUsage := Usage{
			InputTokens:              resp.Usage.InputTokens,
			OutputTokens:             resp.Usage.OutputTokens,
			CacheCreationInputTokens: resp.Usage.CacheCreationInputTokens,
			CacheReadInputTokens:     resp.Usage.CacheReadInputTokens,
			PromptTokens:             resp.Usage.PromptTokens,
			ReasoningTokens:          resp.Usage.ReasoningTokens,
		}
		ev.PromptTokens = turnUsage.PromptTokenCount()
		ev.ContextTokens = turnUsage.ContextTokens()
		ev.CacheHitRate = turnUsage.CacheHitRate()
		est := constants.EstimateCostAt(
			ev.Model,
			turnUsage.UncachedInputTokens(),
			turnUsage.OutputTokens,
			turnUsage.CacheReadInputTokens,
			turnUsage.CacheCreationInputTokens,
			now,
		)
		switch est.Currency {
		case "CNY":
			ev.CostCNY = est.Amount
			ev.CostUSD = est.USDApprox
		case "USD":
			ev.CostUSD = est.Amount
		}
		for _, block := range resp.Content {
			if block.Type == "tool_use" && strings.TrimSpace(block.Name) != "" {
				ev.ToolUseNames = append(ev.ToolUseNames, strings.TrimSpace(block.Name))
			}
		}
		ev.ToolUseCount = len(ev.ToolUseNames)
	} else {
		ev.Model = req.Model
	}
	return ev
}

var traceFileMu sync.Mutex

// WriteTraceEventFile atomically appends one JSONL TraceEvent line to path,
// serializing concurrent main, sub-agent, and scheduler writers within the
// process so lines never interleave.
func WriteTraceEventFile(path string, ev TraceEvent) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	traceFileMu.Lock()
	defer traceFileMu.Unlock()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create trace directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(append(line, '\n'))
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}

func shortSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:8])
}
