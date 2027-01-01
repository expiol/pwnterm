package api

import (
	"context"
	"encoding/json"
	"net"
	"time"
)

// Provider names supported by the high-level client.
const (
	ProviderAnthropic = "anthropic"
	ProviderOpenAI    = "openai"
	ProviderBedrock   = "bedrock"
	ProviderVertex    = "vertex"
	ProviderFoundry   = "foundry"
)

// Default provider endpoints.
const (
	DefaultAnthropicBaseURL = "https://api.anthropic.com/v1"
	DefaultOpenAIBaseURL    = "https://api.openai.com/v1"
)

// Config contains client configuration.
type Config struct {
	Provider      string
	APIKey        string
	BaseURL       string
	MaxRetries    int
	Timeout       time.Duration
	StreamTimeout time.Duration
	// ResponseHeaderTimeout bounds how long a provider may take to send
	// response headers. Non-streaming calls are also bounded by Timeout;
	// streaming calls would otherwise wait for the full StreamTimeout before
	// surfacing a gateway that accepted the connection but never answered.
	ResponseHeaderTimeout time.Duration
	// StreamIdleTimeout bounds inactivity between response body reads after
	// headers arrive. A stalled SSE/NDJSON stream fails instead of holding the
	// run budget until the overall StreamTimeout or an external timeout.
	StreamIdleTimeout time.Duration
	MaxTokens         int
	QuerySource       string
	// Debug enables structured API telemetry (metadata only; never prompts or keys).
	Debug       bool
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
}

// MessageRequest represents a provider-neutral message request.
type MessageRequest struct {
	Model       string           `json:"model"`
	MaxTokens   int              `json:"max_tokens"`
	Messages    []Message        `json:"messages"`
	System      any              `json:"system,omitempty"`
	Tools       []ToolDefinition `json:"tools,omitempty"`
	Temperature float64          `json:"temperature,omitempty"`
	Thinking    *ThinkingConfig  `json:"thinking,omitempty"`
	Metadata    map[string]any   `json:"metadata,omitempty"`
	Stream      bool             `json:"stream,omitempty"`
}

// Message represents a single message.
type Message struct {
	Role    string         `json:"role"`
	Content []ContentBlock `json:"content"`
}

// ContentBlock represents a block of content.
type ContentBlock struct {
	Type string `json:"type"`
	Text string `json:"text,omitempty"`

	// For image/document inputs.
	Source    *ContentBlockSource `json:"source,omitempty"`
	ImageURL  *ContentBlockURL    `json:"image_url,omitempty"`
	File      *ContentBlockFile   `json:"file,omitempty"`
	MediaType string              `json:"media_type,omitempty"`

	// For tool use.
	ID         string          `json:"id,omitempty"`
	Name       string          `json:"name,omitempty"`
	Input      json.RawMessage `json:"input,omitempty"`
	InputError string          `json:"-"`
	ToolUseID  string          `json:"tool_use_id,omitempty"`
	Content    any             `json:"content,omitempty"`

	// For thinking.
	Thinking  string `json:"thinking,omitempty"`
	Signature string `json:"signature,omitempty"`
}

// ContentBlockSource represents inline binary content for providers such as Anthropic.
type ContentBlockSource struct {
	Type      string `json:"type"`
	MediaType string `json:"media_type,omitempty"`
	Data      string `json:"data,omitempty"`
}

// ContentBlockURL represents URL/base64 URL content for OpenAI-compatible chat APIs.
type ContentBlockURL struct {
	URL string `json:"url"`
}

// ContentBlockFile represents inline file content for OpenAI-compatible chat APIs.
type ContentBlockFile struct {
	Filename string `json:"filename,omitempty"`
	FileData string `json:"file_data,omitempty"`
}

// ToolDefinition defines a tool for the API.
type ToolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	InputSchema map[string]any `json:"input_schema"`
}

// ThinkingConfig configures thinking mode for providers that support it.
type ThinkingConfig struct {
	Type        string `json:"type"`
	BudgetToken int    `json:"budget_tokens"`
}

// MessageResponse represents a provider-neutral API response.
type MessageResponse struct {
	ID           string         `json:"id"`
	Type         string         `json:"type"`
	Role         string         `json:"role"`
	Content      []ContentBlock `json:"content"`
	Model        string         `json:"model"`
	StopReason   string         `json:"stop_reason"`
	StopSequence string         `json:"stop_sequence,omitempty"`
	Usage        Usage          `json:"usage"`
}

// Usage contains token usage information.
type Usage struct {
	InputTokens              int `json:"input_tokens"`
	OutputTokens             int `json:"output_tokens"`
	CacheCreationInputTokens int `json:"cache_creation_input_tokens,omitempty"`
	CacheReadInputTokens     int `json:"cache_read_input_tokens,omitempty"`
	// PromptTokens is the total prompt/input token count, including cache hits
	// and cache writes when the provider reports them separately. Providers
	// with inclusive prompt accounting (OpenAI-compatible) set it to prompt_tokens.
	PromptTokens int `json:"prompt_tokens,omitempty"`
	// ReasoningTokens is the subset of output tokens spent on hidden reasoning
	// (DeepSeek completion_tokens_details.reasoning_tokens / OpenAI reasoning
	// models). Anthropic extended-thinking tokens are already part of output_tokens.
	ReasoningTokens int `json:"reasoning_tokens,omitempty"`
}

// PromptTokenCount returns total prompt tokens including cache reads/writes.
func (u Usage) PromptTokenCount() int {
	if u.PromptTokens > 0 {
		return u.PromptTokens
	}
	return u.InputTokens + u.CacheCreationInputTokens + u.CacheReadInputTokens
}

// StreamEvent represents a streaming event.
type StreamEvent struct {
	Type         string           `json:"type"`
	Index        int              `json:"index,omitempty"`
	Delta        *EventDelta      `json:"delta,omitempty"`
	ContentBlock *ContentBlock    `json:"content_block,omitempty"`
	Message      *MessageResponse `json:"message,omitempty"`
	Usage        *Usage           `json:"usage,omitempty"`
	Error        *StreamError     `json:"error,omitempty"`
}

// StreamError carries an Anthropic `type: "error"` stream event (overloaded,
// rate-limit, or upstream failure) so the stream fails loudly instead of ending
// as if it had completed normally.
type StreamError struct {
	Type    string `json:"type,omitempty"`
	Message string `json:"message,omitempty"`
}

func (e *StreamError) text() string {
	switch {
	case e.Message != "":
		return e.Message
	case e.Type != "":
		return e.Type
	default:
		return ""
	}
}

// EventDelta contains the delta for streaming events.
type EventDelta struct {
	Type        string          `json:"type,omitempty"`
	Text        string          `json:"text,omitempty"`
	StopReason  string          `json:"stop_reason,omitempty"`
	Name        string          `json:"name,omitempty"`
	Input       json.RawMessage `json:"input,omitempty"`
	PartialJSON string          `json:"partial_json,omitempty"`
	Thinking    string          `json:"thinking,omitempty"`
	Signature   string          `json:"signature,omitempty"`
}

// StreamChunk is a provider-neutral incremental stream callback.
type StreamChunk struct {
	Type           string          `json:"type"`
	Role           string          `json:"role,omitempty"`
	Text           string          `json:"text,omitempty"`
	ToolID         string          `json:"toolId,omitempty"`
	ToolName       string          `json:"toolName,omitempty"`
	ToolInput      json.RawMessage `json:"toolInput,omitempty"`
	ToolInputError string          `json:"-"`
	StopReason     string          `json:"stopReason,omitempty"`
	Usage          *Usage          `json:"usage,omitempty"`
}
