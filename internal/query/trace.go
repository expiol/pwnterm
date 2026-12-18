package query

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/expiol/pwnterm/internal/api"
)

// TraceEvent is a privacy-preserving, structured record of one model request
// and its response. It records sizes, fingerprints, tool names and token usage
// instead of full prompts or credentials, so it is safe to keep in a trace log
// for prompt/cache evaluation.
type TraceEvent struct {
	Phase string `json:"phase"`
	Time  int64  `json:"time_ms"`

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

	DurationMs               int64  `json:"duration_ms,omitempty"`
	StopReason               string `json:"stop_reason,omitempty"`
	InputTokens              int    `json:"input_tokens,omitempty"`
	OutputTokens             int    `json:"output_tokens,omitempty"`
	CacheReadInputTokens     int    `json:"cache_read_input_tokens,omitempty"`
	CacheCreationInputTokens int    `json:"cache_creation_input_tokens,omitempty"`
	ReasoningTokens          int    `json:"reasoning_tokens,omitempty"`
	Error                    string `json:"error,omitempty"`
}

type traceTokenInfo struct {
	Estimate            RequestTokenEstimate
	ContextWindowTokens int
	ContextLimitTokens  int
}

func traceRequest(req api.MessageRequest, systemPrompt string, streaming bool, tokens traceTokenInfo) TraceEvent {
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
	return ev
}

func traceResponse(req api.MessageRequest, resp *api.MessageResponse, duration time.Duration, callErr error) TraceEvent {
	ev := TraceEvent{
		Phase:      "response",
		Time:       time.Now().UnixMilli(),
		DurationMs: duration.Milliseconds(),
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
		ev.PromptTokens = resp.Usage.PromptTokens
		if ev.PromptTokens == 0 {
			ev.PromptTokens = resp.Usage.InputTokens + resp.Usage.CacheReadInputTokens + resp.Usage.CacheCreationInputTokens
		}
		ev.ContextTokens = ev.PromptTokens + resp.Usage.OutputTokens
	} else {
		ev.Model = req.Model
	}
	return ev
}

func shortSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:8])
}
