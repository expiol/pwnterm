package query

import (
	"encoding/json"
	"math"

	"github.com/expiol/pwnterm/internal/api"
	"github.com/expiol/pwnterm/internal/tokenest"
	"github.com/expiol/pwnterm/internal/types"
)

// Token estimation is provider-agnostic at the call site and model-aware inside
// tokenest. It mirrors pi's hybrid accounting:
//   - real provider usage (prompt + completion) is the ground truth for context
//     already covered by a response
//   - trailing messages / the first request are estimated with a tokenizer
//     profile selected for the active provider and model family
//
// Model families differ (DeepSeek ~0.6 tokens per CJK char, OpenAI ~0.65,
// local llama.cpp ~0.70), so the same text can estimate differently per model.
type TokenEstimator struct {
	Profile tokenest.Profile
	// Scale is an optional calibration factor learned from provider-reported
	// usage for the active model (actual prompt tokens / estimated prompt
	// tokens). 0 or 1 means uncalibrated.
	Scale float64
	// OmitThinking excludes historical assistant thinking blocks from message
	// estimates. The DeepSeek compatibility path strips them from the wire
	// payload, so counting them would distort token_scale and compact too early
	// (or underestimate newly appended tool results after calibration).
	OmitThinking bool
}

// DefaultTokenEstimator returns the conservative fallback estimator.
func DefaultTokenEstimator() TokenEstimator {
	return TokenEstimator{Profile: tokenest.DefaultProfile(), Scale: 1}
}

// NewTokenEstimator selects a tokenizer profile for a provider/model pair.
func NewTokenEstimator(providerID, baseURL, model string) TokenEstimator {
	return TokenEstimator{Profile: tokenest.ProfileFor(providerID, baseURL, model), Scale: 1}
}

// WithScale returns a copy calibrated by scale (clamped to a sane range).
func (te TokenEstimator) WithScale(scale float64) TokenEstimator {
	if scale <= 0 {
		scale = 1
	}
	if scale < 0.4 {
		scale = 0.4
	}
	if scale > 2.5 {
		scale = 2.5
	}
	te.Scale = scale
	return te
}

func (te TokenEstimator) scale() float64 {
	if te.Scale <= 0 {
		return 1
	}
	return te.Scale
}

func (te TokenEstimator) scaled(n int) int {
	if n <= 0 {
		return n
	}
	s := te.scale()
	if s == 1 {
		return n
	}
	out := int(math.Round(float64(n) * s))
	if out < 1 {
		out = 1
	}
	return out
}

// RequestTokenEstimate is a breakdown of a request's context footprint.
type RequestTokenEstimate struct {
	Profile       string
	Scale         float64
	SystemTokens  int
	ToolTokens    int
	MessageTokens int
	TotalTokens   int
}

func (te TokenEstimator) profile() tokenest.Profile {
	if te.Profile.Name == "" && te.Profile.ASCII == 0 && te.Profile.CJK == 0 {
		return tokenest.DefaultProfile()
	}
	return te.Profile
}

func (te TokenEstimator) messageOverhead() int {
	if te.Profile.MessageOverhead > 0 {
		return te.Profile.MessageOverhead
	}
	return tokenest.DefaultMessageOverhead
}

func (te TokenEstimator) blockOverhead() int {
	if te.Profile.BlockOverhead > 0 {
		return te.Profile.BlockOverhead
	}
	return tokenest.DefaultBlockOverhead
}

func (te TokenEstimator) toolOverhead() int {
	if te.Profile.ToolOverhead > 0 {
		return te.Profile.ToolOverhead
	}
	return tokenest.DefaultToolOverhead
}

func (te TokenEstimator) requestOverhead() int {
	if te.Profile.RequestOverhead > 0 {
		return te.scaled(te.Profile.RequestOverhead)
	}
	return te.scaled(tokenest.DefaultRequestOverhead)
}

func (te TokenEstimator) imageTokens() int {
	if te.Profile.ImageTokens > 0 {
		return te.Profile.ImageTokens
	}
	return tokenest.DefaultImageTokens
}

func (te TokenEstimator) estimateTextUnscaled(text string) int {
	return te.profile().EstimateText(text)
}

// EstimateText returns the calibrated, model-aware token count for text.
func (te TokenEstimator) EstimateText(text string) int {
	return te.scaled(te.estimateTextUnscaled(text))
}

// EstimateMessages estimates the token size of a message history.
func (te TokenEstimator) EstimateMessages(messages []types.Message) int {
	total := 0
	for _, msg := range messages {
		total += te.estimateMessageUnscaled(msg)
	}
	return te.scaled(total)
}

func (te TokenEstimator) estimateMessageUnscaled(msg types.Message) int {
	total := te.messageOverhead() + te.estimateTextUnscaled(msg.Role)
	var blocks []map[string]any
	if err := json.Unmarshal(msg.Content, &blocks); err != nil {
		return total + te.estimateTextUnscaled(string(msg.Content))
	}
	for _, block := range blocks {
		total += te.estimateContentBlock(block)
	}
	return total
}

func (te TokenEstimator) estimateContentBlock(block map[string]any) int {
	total := te.blockOverhead()
	blockType, _ := block["type"].(string)
	if te.OmitThinking && (blockType == "thinking" || blockType == "redacted_thinking") {
		return 0
	}
	if text, ok := block["text"].(string); ok {
		total += te.estimateTextUnscaled(text)
	}
	switch blockType {
	case "tool_use":
		if name, ok := block["name"].(string); ok {
			total += te.estimateTextUnscaled(name)
		}
		if input, ok := block["input"]; ok {
			if raw, err := json.Marshal(input); err == nil {
				total += te.estimateTextUnscaled(string(raw))
			}
		}
		if id, ok := block["id"].(string); ok && id != "" {
			total += te.estimateTextUnscaled(id)
		}
	case "tool_result":
		if id, ok := block["tool_use_id"].(string); ok && id != "" {
			total += te.estimateTextUnscaled(id)
		}
		if content, ok := block["content"]; ok {
			total += te.estimateToolResultContentUnscaled(content)
		}
	case "image":
		total += te.imageTokens()
	case "thinking":
		if thinking, ok := block["thinking"].(string); ok {
			total += te.estimateTextUnscaled(thinking)
		}
		if sig, ok := block["signature"].(string); ok && sig != "" {
			total += te.estimateTextUnscaled(sig)
		}
	}
	return total
}

func (te TokenEstimator) estimateToolResultContentUnscaled(content any) int {
	switch v := content.(type) {
	case string:
		return te.estimateTextUnscaled(v)
	case []any:
		total := 0
		for _, item := range v {
			m, ok := item.(map[string]any)
			if !ok {
				if raw, err := json.Marshal(item); err == nil {
					total += te.estimateTextUnscaled(string(raw))
				}
				continue
			}
			if m["type"] == "image" {
				total += te.imageTokens()
				continue
			}
			if text, ok := m["text"].(string); ok {
				total += te.estimateTextUnscaled(text)
				continue
			}
			if raw, err := json.Marshal(m); err == nil {
				total += te.estimateTextUnscaled(string(raw))
			}
		}
		return total
	default:
		if raw, err := json.Marshal(v); err == nil {
			return te.estimateTextUnscaled(string(raw))
		}
	}
	return 0
}

// EstimateTools estimates the schema footprint of tools sent with a request.
func (te TokenEstimator) EstimateTools(tools []api.ToolDefinition) int {
	if len(tools) == 0 {
		return 0
	}
	raw, err := json.Marshal(tools)
	if err != nil {
		return te.scaled(len(tools) * te.toolOverhead())
	}
	return te.scaled(te.estimateTextUnscaled(string(raw)) + len(tools)*te.toolOverhead())
}

// EstimateRequest returns the estimated context footprint of one model request.
func (te TokenEstimator) EstimateRequest(systemPrompt string, tools []api.ToolDefinition, messages []types.Message) RequestTokenEstimate {
	est := RequestTokenEstimate{
		Profile:       te.profile().Name,
		Scale:         te.scale(),
		SystemTokens:  te.EstimateText(systemPrompt),
		ToolTokens:    te.EstimateTools(tools),
		MessageTokens: te.EstimateMessages(messages),
	}
	est.TotalTokens = est.SystemTokens + est.ToolTokens + est.MessageTokens + te.requestOverhead()
	return est
}

// Package-level helpers use the default profile and are convenient for tests
// and tools that do not know the active model. Runtime accounting uses the
// engine's model-aware TokenEstimator.
func EstimateTextTokens(text string) int {
	return DefaultTokenEstimator().EstimateText(text)
}

func EstimateMessagesTokens(messages []types.Message) int {
	return DefaultTokenEstimator().EstimateMessages(messages)
}

func EstimateToolDefinitionsTokens(tools []api.ToolDefinition) int {
	return DefaultTokenEstimator().EstimateTools(tools)
}

func EstimateRequestTokens(systemPrompt string, tools []api.ToolDefinition, messages []types.Message) RequestTokenEstimate {
	return DefaultTokenEstimator().EstimateRequest(systemPrompt, tools, messages)
}
