package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/expiol/pwnterm/internal/services"
	internalapi "github.com/expiol/pwnterm/internal/services/api"
)

// OpenAIProvider calls OpenAI-compatible chat completion APIs.
type OpenAIProvider struct {
	apiKey       string
	baseURL      string
	config       Config
	httpClient   *http.Client
	streamClient *http.Client
}

// NewOpenAIProvider creates an OpenAI-compatible provider.
func NewOpenAIProvider(config Config, httpClient, streamClient *http.Client) *OpenAIProvider {
	baseURL := config.BaseURL
	if baseURL == "" {
		baseURL = DefaultOpenAIBaseURL
	}
	if streamClient == nil {
		streamClient = httpClient
	}

	return &OpenAIProvider{
		apiKey:       config.APIKey,
		baseURL:      trimTrailingSlash(baseURL),
		config:       config,
		httpClient:   httpClient,
		streamClient: streamClient,
	}
}

// CreateMessage sends a message request.
func (p *OpenAIProvider) CreateMessage(ctx context.Context, req MessageRequest) (*MessageResponse, error) {
	openAIReq := convertToOpenAIRequest(req)
	p.applyCompatibility(&openAIReq, req)

	body, err := json.Marshal(openAIReq)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}

	var result openAIChatResponse
	if err := internalapi.DoJSONWithRetry(ctx, requestOptions(p.httpClient, p.config, req.Model), http.MethodPost, p.baseURL+"/chat/completions", body, p.setHeaders, &result); err != nil {
		return nil, formatAPIError("OpenAI", err)
	}
	if err := validateOpenAIChatResponse(&result); err != nil {
		return nil, err
	}

	return convertFromOpenAIResponse(result), nil
}

// StreamMessage sends a message request with streaming.
func (p *OpenAIProvider) StreamMessage(ctx context.Context, req MessageRequest, onEvent func(event StreamEvent) error) error {
	return p.StreamChunks(ctx, req, func(chunk StreamChunk) error {
		event := StreamEvent{Type: chunk.Type}
		switch chunk.Type {
		case "thinking_delta":
			event.Type = "content_block_delta"
			event.Delta = &EventDelta{Type: "thinking_delta", Thinking: chunk.Text}
		case "text_delta":
			event.Type = "content_block_delta"
			event.Delta = &EventDelta{Type: "text_delta", Text: chunk.Text}
		case "stop":
			event.Type = "message_delta"
			event.Delta = &EventDelta{StopReason: chunk.StopReason}
		}
		return onEvent(event)
	})
}

// StreamChunks sends a message request with provider-neutral streaming chunks.
func (p *OpenAIProvider) StreamChunks(ctx context.Context, req MessageRequest, onChunk func(chunk StreamChunk) error) error {
	req.Stream = true
	openAIReq := convertToOpenAIRequest(req)
	p.applyCompatibility(&openAIReq, req)
	if supportsStreamUsage(p.baseURL, req.Model) {
		openAIReq.StreamOptions = &openAIStreamOptions{IncludeUsage: true}
	}

	body, err := json.Marshal(openAIReq)
	if err != nil {
		return fmt.Errorf("failed to marshal request: %w", err)
	}

	resp, err := internalapi.OpenStreamWithRetry(ctx, requestOptions(p.streamClient, p.config, req.Model), http.MethodPost, p.baseURL+"/chat/completions", body, p.setHeaders)
	if err != nil {
		return formatAPIError("OpenAI", err)
	}
	defer resp.Body.Close()

	// A 200 response that is neither SSE/NDJSON nor a valid JSON completion is an
	// error (HTML proxy pages, error JSON, truncated/empty bodies), never a
	// successful empty turn.
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if !isEventStreamContentType(ct) {
		if !isJSONContentType(ct) {
			return unexpectedResponseError("OpenAI-compatible provider", resp)
		}
		raw, rerr := io.ReadAll(io.LimitReader(resp.Body, maxNonStreamBodyBytes))
		if rerr != nil {
			return fmt.Errorf("failed to read non-stream JSON fallback: %w", rerr)
		}
		var single openAIChatResponse
		if err := json.Unmarshal(raw, &single); err != nil {
			return fmt.Errorf("failed to decode non-stream JSON fallback: %w", err)
		}
		if err := validateOpenAIChatResponse(&single); err != nil {
			return err
		}
		return emitChunksFromResponse(convertFromOpenAIResponse(single), onChunk)
	}

	tools := newStreamToolAccumulator()
	var thinkSplitter thinkTagSplitter
	sawExplicitReasoning := false
	flushed := false

	emitSplitContent := func(rawContent string) error {
		if rawContent == "" {
			return nil
		}
		if sawExplicitReasoning {
			// Model already uses dedicated reasoning_content/reasoning fields;
			// pass content verbatim without <think> tag splitting.
			return onChunk(StreamChunk{Type: "text_delta", Role: "assistant", Text: rawContent})
		}
		thinkPart, textPart := thinkSplitter.Feed(rawContent)
		if thinkPart != "" {
			if err := onChunk(StreamChunk{Type: "thinking_delta", Role: "assistant", Text: thinkPart}); err != nil {
				return err
			}
		}
		if textPart != "" {
			if err := onChunk(StreamChunk{Type: "text_delta", Role: "assistant", Text: textPart}); err != nil {
				return err
			}
		}
		return nil
	}
	flushThinkSplitter := func() error {
		if sawExplicitReasoning {
			return nil
		}
		thinkPart, textPart := thinkSplitter.Flush()
		if thinkPart != "" {
			if err := onChunk(StreamChunk{Type: "thinking_delta", Role: "assistant", Text: thinkPart}); err != nil {
				return err
			}
		}
		if textPart != "" {
			if err := onChunk(StreamChunk{Type: "text_delta", Role: "assistant", Text: textPart}); err != nil {
				return err
			}
		}
		return nil
	}

	err = internalapi.ReadServerSentEvents(resp.Body, func(data []byte) error {
		var event openAIStreamResponse
		if err := json.Unmarshal(data, &event); err != nil {
			return fmt.Errorf("failed to decode event: %w", err)
		}
		if event.Error != nil {
			if msg := event.Error.text(); msg != "" {
				return fmt.Errorf("stream error from OpenAI: %s", msg)
			}
		}
		if event.Usage != nil && (event.Usage.PromptTokens > 0 || event.Usage.CompletionTokens > 0) {
			usage := event.Usage.apiUsage()
			if err := onChunk(StreamChunk{
				Type:  "usage",
				Role:  "assistant",
				Usage: &usage,
			}); err != nil {
				return err
			}
		}
		if len(event.Choices) == 0 {
			// Usage-only trailing chunks are valid; a data payload with neither
			// choices, usage nor an error object is an unrecognized event.
			if event.Usage != nil {
				return nil
			}
			return fmt.Errorf("unrecognized OpenAI-compatible stream event: %s", truncateForError(string(data)))
		}

		choice := event.Choices[0]
		if choice.Delta.Role != "" {
			if err := onChunk(StreamChunk{Type: "start", Role: choice.Delta.Role}); err != nil {
				return err
			}
		}
		reasoningDelta := choice.Delta.ReasoningContent
		if reasoningDelta == "" {
			reasoningDelta = choice.Delta.Reasoning
		}
		if reasoningDelta != "" {
			sawExplicitReasoning = true
			if err := onChunk(StreamChunk{Type: "thinking_delta", Role: "assistant", Text: reasoningDelta}); err != nil {
				return err
			}
		}
		deltaText, arrayThinking := extractDeltaTextAndThinking(choice.Delta.Content)
		if arrayThinking != "" {
			sawExplicitReasoning = true
			if err := onChunk(StreamChunk{Type: "thinking_delta", Role: "assistant", Text: arrayThinking}); err != nil {
				return err
			}
		}
		if deltaText != "" {
			if err := emitSplitContent(deltaText); err != nil {
				return err
			}
		}
		for _, toolCall := range choice.Delta.ToolCalls {
			tools.appendArgs(toolCall.Index, toolCall.ID, toolCall.Function.Name, toolCall.Function.Arguments)
		}
		if choice.FinishReason != "" {
			if err := flushThinkSplitter(); err != nil {
				return err
			}
			if err := tools.flushAll(onChunk); err != nil {
				return err
			}
			flushed = true
			return onChunk(StreamChunk{
				Type:       "stop",
				Role:       "assistant",
				StopReason: openAIStopReason(choice.FinishReason),
			})
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := flushThinkSplitter(); err != nil {
		return err
	}

	// Some providers/proxies close a tool-calling stream cleanly without ever
	// sending a finish_reason. Flush the accumulated tool calls so the turn is
	// not silently dropped. Only done on a clean end (err == nil above), never
	// on an interrupted stream where arguments could be truncated.
	if !flushed && !tools.empty() {
		if err := tools.flushAll(onChunk); err != nil {
			return err
		}
		return onChunk(StreamChunk{Type: "stop", Role: "assistant", StopReason: "tool_use"})
	}
	if !flushed {
		return fmt.Errorf("%w: OpenAI-compatible stream ended without finish_reason (truncated or non-SSE response)", internalapi.ErrStreamInterrupted)
	}
	return nil
}

// CountTokens estimates tokens for OpenAI-compatible providers.
func (p *OpenAIProvider) CountTokens(ctx context.Context, req MessageRequest) (int, error) {
	return estimateTokens(req.Messages) + estimateSystemAndToolTokens(req.System, req.Tools), nil
}

// SetAPIKey sets the API key.
func (p *OpenAIProvider) SetAPIKey(apiKey string) {
	p.apiKey = apiKey
}

// SetBaseURL sets the base URL.
func (p *OpenAIProvider) SetBaseURL(baseURL string) {
	p.baseURL = trimTrailingSlash(baseURL)
}

func (p *OpenAIProvider) setHeaders(req *http.Request) {
	req.Header.Set("Content-Type", "application/json")
	if p.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+p.apiKey)
	}
}

type openAIChatRequest struct {
	Model               string               `json:"model"`
	Messages            []openAIMessage      `json:"messages"`
	MaxTokens           int                  `json:"max_tokens,omitempty"`
	MaxCompletionTokens int                  `json:"max_completion_tokens,omitempty"`
	Temperature         *float64             `json:"temperature,omitempty"`
	Tools               []openAITool         `json:"tools,omitempty"`
	ToolChoice          any                  `json:"tool_choice,omitempty"`
	Thinking            any                  `json:"thinking,omitempty"`
	Stream              bool                 `json:"stream,omitempty"`
	StreamOptions       *openAIStreamOptions `json:"stream_options,omitempty"`
	Metadata            any                  `json:"metadata,omitempty"`
}

type openAIStreamOptions struct {
	IncludeUsage bool `json:"include_usage"`
}

type openAIMessage struct {
	Role             string           `json:"role"`
	Content          any              `json:"content,omitempty"`
	ReasoningContent *string          `json:"reasoning_content,omitempty"`
	Reasoning        *string          `json:"reasoning,omitempty"`
	ToolCallID       string           `json:"tool_call_id,omitempty"`
	ToolCalls        []openAIToolCall `json:"tool_calls,omitempty"`
}

type openAIContentPart struct {
	Type     string            `json:"type"`
	Text     string            `json:"text,omitempty"`
	ImageURL *ContentBlockURL  `json:"image_url,omitempty"`
	File     *ContentBlockFile `json:"file,omitempty"`
}

type openAITool struct {
	Type     string         `json:"type"`
	Function openAIFunction `json:"function"`
}

type openAIFunction struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	Parameters  map[string]any `json:"parameters"`
}

type openAIToolCall struct {
	Index    int                `json:"index,omitempty"`
	ID       string             `json:"id"`
	Type     string             `json:"type"`
	Function openAIToolFunction `json:"function"`
}

type openAIThinking struct {
	Type         string `json:"type,omitempty"`
	BudgetTokens int    `json:"budget_tokens,omitempty"`
}

type openAIToolFunction struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

type openAIChatResponse struct {
	ID      string `json:"id"`
	Object  string `json:"object"`
	Created int64  `json:"created"`
	Model   string `json:"model"`
	Choices []struct {
		Index        int           `json:"index"`
		Message      openAIMessage `json:"message"`
		FinishReason string        `json:"finish_reason"`
	} `json:"choices"`
	Usage openAIUsage        `json:"usage"`
	Error *openAIStreamError `json:"error,omitempty"`
}

type openAIUsage struct {
	PromptTokens            int                           `json:"prompt_tokens"`
	CompletionTokens        int                           `json:"completion_tokens"`
	TotalTokens             int                           `json:"total_tokens"`
	PromptCacheHitTokens    int                           `json:"prompt_cache_hit_tokens,omitempty"`
	PromptCacheMissTokens   int                           `json:"prompt_cache_miss_tokens,omitempty"`
	PromptTokensDetails     *openAIPromptTokenDetails     `json:"prompt_tokens_details,omitempty"`
	CompletionTokensDetails *openAICompletionTokenDetails `json:"completion_tokens_details,omitempty"`
}

type openAIPromptTokenDetails struct {
	CachedTokens int `json:"cached_tokens"`
}

type openAICompletionTokenDetails struct {
	ReasoningTokens int `json:"reasoning_tokens"`
}

func (u openAIUsage) apiUsage() Usage {
	cacheRead := u.PromptCacheHitTokens
	if cacheRead == 0 && u.PromptTokensDetails != nil {
		cacheRead = u.PromptTokensDetails.CachedTokens
	}
	reasoning := 0
	if u.CompletionTokensDetails != nil {
		reasoning = u.CompletionTokensDetails.ReasoningTokens
	}
	return Usage{
		InputTokens:          u.PromptTokens,
		OutputTokens:         u.CompletionTokens,
		CacheReadInputTokens: cacheRead,
		PromptTokens:         u.PromptTokens,
		ReasoningTokens:      reasoning,
	}
}

type openAIStreamResponse struct {
	ID      string `json:"id"`
	Object  string `json:"object"`
	Created int64  `json:"created"`
	Model   string `json:"model"`
	Choices []struct {
		Index int `json:"index"`
		Delta struct {
			Role             string           `json:"role,omitempty"`
			Content          any              `json:"content,omitempty"`
			ReasoningContent string           `json:"reasoning_content,omitempty"`
			Reasoning        string           `json:"reasoning,omitempty"`
			ToolCalls        []openAIToolCall `json:"tool_calls,omitempty"`
		} `json:"delta"`
		FinishReason string `json:"finish_reason"`
	} `json:"choices"`
	Usage *openAIUsage       `json:"usage,omitempty"`
	Error *openAIStreamError `json:"error,omitempty"`
}

// openAIStreamError is a top-level error object some providers emit mid-stream
// as a `data:` payload instead of an HTTP error status. Without handling it, the
// chunk decodes with empty Choices and is silently skipped, so a failed stream
// looks like a clean (empty) completion.
type openAIStreamError struct {
	Message string `json:"message"`
	Type    string `json:"type,omitempty"`
	Code    string `json:"code,omitempty"`
}

func (e *openAIStreamError) text() string {
	switch {
	case e.Message != "":
		return e.Message
	case e.Type != "":
		return e.Type
	case e.Code != "":
		return e.Code
	default:
		return ""
	}
}

func convertToOpenAIRequest(req MessageRequest) openAIChatRequest {
	req.Messages = sanitizeToolResultsForProvider(req.Messages)
	openAIReq := openAIChatRequest{
		Model:     req.Model,
		Messages:  convertToOpenAIMessages(req),
		MaxTokens: req.MaxTokens,
		Stream:    req.Stream,
		Metadata:  req.Metadata,
	}
	if req.Temperature > 0 {
		openAIReq.Temperature = &req.Temperature
	}
	if len(req.Tools) > 0 {
		openAIReq.Tools = make([]openAITool, 0, len(req.Tools))
		for _, tool := range req.Tools {
			openAIReq.Tools = append(openAIReq.Tools, openAITool{
				Type: "function",
				Function: openAIFunction{
					Name:        tool.Name,
					Description: tool.Description,
					Parameters:  tool.InputSchema,
				},
			})
		}
		openAIReq.ToolChoice = "auto"
	}
	return openAIReq
}

func (p *OpenAIProvider) applyCompatibility(openAIReq *openAIChatRequest, req MessageRequest) {
	if openAIReq == nil {
		return
	}
	// OpenAI reasoning & next-gen models (o1, o3, o4, gpt-5*) reject `max_tokens`
	// and non-default `temperature` with HTTP 400; convert to `max_completion_tokens`.
	if isOpenAIReasoningModel(req.Model) {
		if openAIReq.MaxTokens > 0 {
			openAIReq.MaxCompletionTokens = openAIReq.MaxTokens
			openAIReq.MaxTokens = 0
		}
		openAIReq.Temperature = nil
	}
	// Strict schema validators (OpenAI, Google Gemini, Mistral, Groq, Cerebras, xAI,
	// Together, Fireworks) reject unknown `reasoning_content` fields on historical
	// messages, whereas DeepSeek thinking models require `reasoning_content` on
	// assistant tool-call turns.
	if !acceptsReasoningContentInHistory(p.baseURL, req.Model) {
		for i := range openAIReq.Messages {
			openAIReq.Messages[i].ReasoningContent = nil
			openAIReq.Messages[i].Reasoning = nil
		}
	} else if isDeepSeekThinkingEndpoint(p.baseURL, req.Model) {
		empty := ""
		for i := range openAIReq.Messages {
			m := &openAIReq.Messages[i]
			if m.Role != "assistant" {
				continue
			}
			if replayHistoryReasoning() {
				if len(m.ToolCalls) > 0 && m.ReasoningContent == nil {
					m.ReasoningContent = &empty
				}
				continue
			}
			// DeepSeek-style thinking models only need the reasoning field
			// present on historical tool-call turns; replaying the full chain of
			// thought every turn made history ~50% of prompt tokens on long SRC
			// runs and encouraged re-reading old arguments. Keep the protocol
			// field empty instead, while retaining visible text + tool calls.
			m.Reasoning = nil
			if len(m.ToolCalls) > 0 {
				m.ReasoningContent = &empty
			} else {
				m.ReasoningContent = nil
			}
		}
	}
	if !isMiMoCompatible(p.baseURL, req.Model) {
		return
	}
	// MiMo expects the model identifier in lower case.
	openAIReq.Model = strings.ToLower(openAIReq.Model)
	if openAIReq.MaxTokens > 0 {
		openAIReq.MaxCompletionTokens = openAIReq.MaxTokens
		openAIReq.MaxTokens = 0
	}
	if req.Thinking != nil {
		openAIReq.Thinking = openAIThinking{
			Type:         req.Thinking.Type,
			BudgetTokens: req.Thinking.BudgetToken,
		}
	} else {
		openAIReq.Thinking = openAIThinking{Type: "disabled"}
	}
}

func isMiMoCompatible(baseURL, model string) bool {
	baseURL = strings.ToLower(strings.TrimSpace(baseURL))
	model = strings.ToLower(strings.TrimSpace(model))
	return strings.Contains(baseURL, "xiaomimimo.com") || strings.HasPrefix(model, "mimo-")
}

func isOpenAIReasoningModel(model string) bool {
	m := strings.ToLower(strings.TrimSpace(model))
	// Strip aggregator prefix like "openai/o3-mini" or "openai/gpt-5".
	if idx := strings.LastIndex(m, "/"); idx >= 0 {
		m = m[idx+1:]
	}
	return m == "o1" || strings.HasPrefix(m, "o1-") ||
		m == "o3" || strings.HasPrefix(m, "o3-") ||
		m == "o4" || strings.HasPrefix(m, "o4-") ||
		m == "gpt-5" || strings.HasPrefix(m, "gpt-5-")
}

func acceptsReasoningContentInHistory(baseURL, model string) bool {
	lowerURL := strings.ToLower(strings.TrimSpace(baseURL))
	lowerModel := strings.ToLower(strings.TrimSpace(model))
	shortModel := lowerModel
	if idx := strings.LastIndex(shortModel, "/"); idx >= 0 {
		shortModel = shortModel[idx+1:]
	}
	// 1. Strict global upstream hosts always reject unknown `reasoning_content` fields.
	for _, strictHost := range []string{
		"api.openai.com",
		"generativelanguage.googleapis.com",
		"api.mistral.ai",
		"api.groq.com",
		"api.cerebras.ai",
		"api.x.ai",
		"api.together.xyz",
		"api.fireworks.ai",
		"api.anthropic.com",
	} {
		if strings.Contains(lowerURL, strictHost) {
			return false
		}
	}
	// 2. Global model families (even when routed via local OneAPI / LiteLLM / OpenRouter)
	// reject unknown `reasoning_content` fields when forwarded upstream.
	for _, strictPrefix := range []string{
		"gpt-", "o1", "o3", "o4", "claude", "gemini", "mistral", "codestral", "grok",
	} {
		if strings.HasPrefix(shortModel, strictPrefix) {
			return false
		}
	}
	// 3. Providers & model families that accept or require `reasoning_content`.
	for _, prefix := range []string{"deepseek", "kimi", "moonshot", "qwen", "qwq", "glm", "minimax"} {
		if strings.Contains(lowerModel, prefix) {
			return true
		}
	}
	for _, host := range []string{
		"api.deepseek.com",
		"api.moonshot.cn",
		"dashscope.aliyuncs.com",
		"open.bigmodel.cn",
		"api.siliconflow.cn",
		"api.minimaxi.com",
		"volces.com",
		"127.0.0.1",
		"localhost",
	} {
		if strings.Contains(lowerURL, host) {
			return true
		}
	}
	return false
}

func isDeepSeekThinkingEndpoint(baseURL, model string) bool {
	lowerURL := strings.ToLower(strings.TrimSpace(baseURL))
	lowerModel := strings.ToLower(strings.TrimSpace(model))
	return strings.Contains(lowerURL, "api.deepseek.com") || strings.HasPrefix(lowerModel, "deepseek-")
}

// OmitsHistoricalReasoning reports whether requests to this endpoint/model will
// strip historical assistant chain-of-thought before sending. It mirrors the
// DeepSeek compatibility path used by applyCompatibility and is consumed by the
// token estimator so stripped thinking is not counted as effective context.
func OmitsHistoricalReasoning(baseURL, model string) bool {
	if replayHistoryReasoning() {
		return false
	}
	return isDeepSeekThinkingEndpoint(baseURL, model) && acceptsReasoningContentInHistory(baseURL, model)
}

// replayHistoryReasoning restores the legacy behavior of sending prior
// chain-of-thought back to DeepSeek-style endpoints. It is opt-in for
// experiments that need the model to see explicit historical reasoning.
func replayHistoryReasoning() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("PWNTERM_REPLAY_HISTORY_REASONING"))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// supportsStreamUsage reports whether the upstream is known to accept OpenAI's
// stream_options.include_usage field. Unknown gateways may reject unknown
// request fields, so we only opt in for documented providers.
func supportsStreamUsage(baseURL, model string) bool {
	lowerURL := strings.ToLower(strings.TrimSpace(baseURL))
	lowerModel := strings.ToLower(strings.TrimSpace(model))
	for _, host := range []string{
		"api.openai.com",
		"api.deepseek.com",
		"openrouter.ai",
		"api.moonshot.cn",
		"openai.azure.com",
	} {
		if strings.Contains(lowerURL, host) {
			return true
		}
	}
	for _, prefix := range []string{"deepseek-", "gpt-4", "gpt-5", "o1", "o3", "o4"} {
		if strings.HasPrefix(lowerModel, prefix) {
			return true
		}
	}
	return false
}

func emitChunksFromResponse(resp *MessageResponse, onChunk func(chunk StreamChunk) error) error {
	if resp == nil {
		return nil
	}
	if err := onChunk(StreamChunk{Type: "start", Role: "assistant"}); err != nil {
		return err
	}
	for _, block := range resp.Content {
		switch block.Type {
		case "thinking":
			if block.Thinking != "" {
				if err := onChunk(StreamChunk{Type: "thinking_delta", Role: "assistant", Text: block.Thinking}); err != nil {
					return err
				}
			}
		case "text":
			if block.Text != "" {
				if err := onChunk(StreamChunk{Type: "text_delta", Role: "assistant", Text: block.Text}); err != nil {
					return err
				}
			}
		case "tool_use":
			if err := onChunk(StreamChunk{
				Type:           "tool_use",
				Role:           "assistant",
				ToolID:         block.ID,
				ToolName:       block.Name,
				ToolInput:      block.Input,
				ToolInputError: block.InputError,
			}); err != nil {
				return err
			}
		}
	}
	if resp.Usage.InputTokens > 0 || resp.Usage.OutputTokens > 0 {
		if err := onChunk(StreamChunk{Type: "usage", Role: "assistant", Usage: &resp.Usage}); err != nil {
			return err
		}
	}
	return onChunk(StreamChunk{Type: "stop", Role: "assistant", StopReason: resp.StopReason})
}

func convertToOpenAIMessages(req MessageRequest) []openAIMessage {
	messages := make([]openAIMessage, 0, len(req.Messages)+1)
	pendingToolCallIDs := map[string]bool{}
	var pendingToolCallOrder []string
	setPendingToolCalls := func(toolCalls []openAIToolCall) {
		pendingToolCallIDs = map[string]bool{}
		pendingToolCallOrder = pendingToolCallOrder[:0]
		for _, toolCall := range toolCalls {
			if toolCall.ID == "" {
				continue
			}
			if pendingToolCallIDs[toolCall.ID] {
				continue
			}
			pendingToolCallIDs[toolCall.ID] = true
			pendingToolCallOrder = append(pendingToolCallOrder, toolCall.ID)
		}
	}
	consumePendingToolCall := func(id string) bool {
		if id == "" || !pendingToolCallIDs[id] {
			return false
		}
		delete(pendingToolCallIDs, id)
		return true
	}
	flushOmittedToolResults := func() {
		for _, id := range pendingToolCallOrder {
			if !pendingToolCallIDs[id] {
				continue
			}
			messages = append(messages, openAIMessage{
				Role:       "tool",
				ToolCallID: id,
				Content:    "[tool result omitted from context]",
			})
		}
		pendingToolCallIDs = map[string]bool{}
		pendingToolCallOrder = nil
	}
	if systemText := systemToText(req.System); systemText != "" {
		messages = append(messages, openAIMessage{
			Role:    "system",
			Content: systemText,
		})
	}

	for _, msg := range req.Messages {
		toolResults := make([]openAIMessage, 0)
		var hoistedImages []openAIContentPart
		assistant := openAIMessage{Role: msg.Role}
		var thinkingParts []string
		var textParts []string
		var contentParts []openAIContentPart
		var toolCalls []openAIToolCall

		for _, block := range msg.Content {
			switch block.Type {
			case "thinking":
				if block.Thinking != "" {
					thinkingParts = append(thinkingParts, block.Thinking)
				}
			case "text":
				if block.Text != "" {
					textParts = append(textParts, block.Text)
					contentParts = append(contentParts, openAIContentPart{Type: "text", Text: block.Text})
				}
			case "image":
				imageURL := block.ImageURL
				if imageURL == nil && block.Source != nil && block.Source.Data != "" {
					imageURL = &ContentBlockURL{URL: dataURL(block.Source.MediaType, block.Source.Data)}
				}
				if imageURL != nil && imageURL.URL != "" {
					contentParts = append(contentParts, openAIContentPart{Type: "image_url", ImageURL: imageURL})
				}
			case "file":
				if block.File != nil && block.File.FileData != "" {
					contentParts = append(contentParts, openAIContentPart{Type: "file", File: block.File})
				}
			case "tool_use":
				args := "{}"
				if len(block.Input) > 0 {
					args = string(block.Input)
				}
				toolCalls = append(toolCalls, openAIToolCall{
					ID:   block.ID,
					Type: "function",
					Function: openAIToolFunction{
						Name:      block.Name,
						Arguments: args,
					},
				})
			case "tool_result":
				// OpenAI tool-role messages only accept text. When a tool result
				// carries images (Anthropic-style block array), keep the text in
				// the tool message and hoist images into a following user message,
				// the OpenAI-idiomatic way to feed images back to the model.
				text, images := openAIToolResultParts(block.Content)
				if text == "" && len(images) > 0 {
					text = "[tool returned an image; see the following message]"
				}
				if consumePendingToolCall(block.ToolUseID) {
					toolResults = append(toolResults, openAIMessage{
						Role:       "tool",
						ToolCallID: block.ToolUseID,
						Content:    text,
					})
				} else {
					orphanText := openAIOrphanToolResultText(block.ToolUseID, text)
					textParts = append(textParts, orphanText)
					contentParts = append(contentParts, openAIContentPart{Type: "text", Text: orphanText})
				}
				hoistedImages = append(hoistedImages, images...)
			}
		}

		if msg.Role == "assistant" {
			if len(pendingToolCallIDs) > 0 {
				flushOmittedToolResults()
			}
			assistant.Content = strings.Join(textParts, "\n")
			if len(thinkingParts) > 0 {
				joinedThinking := strings.Join(thinkingParts, "")
				assistant.ReasoningContent = &joinedThinking
			}
			assistant.ToolCalls = toolCalls
			if assistant.Content != "" || len(assistant.ToolCalls) > 0 || assistant.ReasoningContent != nil {
				messages = append(messages, assistant)
			}
			setPendingToolCalls(toolCalls)
		} else if msg.Role == "user" && len(toolResults) > 0 && len(textParts) == 0 && len(contentParts) == 0 {
			messages = append(messages, toolResults...)
		} else {
			if len(toolResults) > 0 {
				messages = append(messages, toolResults...)
			}
			if len(pendingToolCallIDs) > 0 {
				flushOmittedToolResults()
			}
			var content any = strings.Join(textParts, "\n")
			if len(contentParts) > 0 && len(contentParts) != len(textParts) {
				content = contentParts
			}
			messages = append(messages, openAIMessage{
				Role:    msg.Role,
				Content: content,
			})
		}

		// Hoist any tool-result images into a dedicated user message so OpenAI
		// can actually see them (tool-role messages cannot carry images).
		if len(hoistedImages) > 0 {
			if len(pendingToolCallIDs) > 0 {
				flushOmittedToolResults()
			}
			messages = append(messages, openAIMessage{
				Role:    "user",
				Content: hoistedImages,
			})
		}
	}
	if len(pendingToolCallIDs) > 0 {
		flushOmittedToolResults()
	}

	return messages
}

func openAIOrphanToolResultText(toolUseID, text string) string {
	var b strings.Builder
	b.WriteString("Tool result")
	if strings.TrimSpace(toolUseID) != "" {
		b.WriteString(" for ")
		b.WriteString(toolUseID)
	}
	b.WriteString(" was preserved without the matching assistant tool call.")
	if strings.TrimSpace(text) != "" {
		b.WriteString("\n")
		b.WriteString(text)
	}
	return services.TruncateToolResultContent(b.String(), 0)
}

// openAIToolResultParts splits a tool_result content value into its text and
// image parts. It accepts a plain string, an Anthropic-style content-block
// array ([]map[string]any from an in-process host or []any after a JSON
// round-trip on the query path), and normalizes via JSON into typed blocks.
func openAIToolResultParts(content any) (string, []openAIContentPart) {
	if s, ok := content.(string); ok {
		return s, nil
	}
	data, err := json.Marshal(content)
	if err != nil {
		return stringifyContent(content), nil
	}
	var blocks []ContentBlock
	if err := json.Unmarshal(data, &blocks); err != nil || len(blocks) == 0 {
		return stringifyContent(content), nil
	}

	var textParts []string
	var images []openAIContentPart
	for _, block := range blocks {
		switch block.Type {
		case "text":
			if block.Text != "" {
				textParts = append(textParts, block.Text)
			}
		case "image":
			if block.Source != nil && block.Source.Data != "" {
				images = append(images, openAIContentPart{
					Type:     "image_url",
					ImageURL: &ContentBlockURL{URL: dataURL(block.Source.MediaType, block.Source.Data)},
				})
			} else if block.ImageURL != nil && block.ImageURL.URL != "" {
				images = append(images, openAIContentPart{Type: "image_url", ImageURL: block.ImageURL})
			}
		}
	}
	return strings.Join(textParts, "\n"), images
}

func convertFromOpenAIResponse(resp openAIChatResponse) *MessageResponse {
	result := &MessageResponse{
		ID:    resp.ID,
		Type:  resp.Object,
		Role:  "assistant",
		Model: resp.Model,
		Usage: resp.Usage.apiUsage(),
	}
	if len(resp.Choices) == 0 {
		return result
	}

	choice := resp.Choices[0]
	result.Role = choice.Message.Role
	if result.Role == "" {
		result.Role = "assistant"
	}
	result.StopReason = openAIStopReason(choice.FinishReason)

	reasoning := ""
	if choice.Message.ReasoningContent != nil && *choice.Message.ReasoningContent != "" {
		reasoning = *choice.Message.ReasoningContent
	} else if choice.Message.Reasoning != nil && *choice.Message.Reasoning != "" {
		reasoning = *choice.Message.Reasoning
	}
	rawText, arrayThinking := extractDeltaTextAndThinking(choice.Message.Content)
	if reasoning == "" && arrayThinking != "" {
		reasoning = arrayThinking
	}
	if reasoning == "" && strings.HasPrefix(strings.TrimLeft(rawText, " \t\r\n"), openThinkTag) {
		var sp thinkTagSplitter
		t1, a1 := sp.Feed(rawText)
		t2, a2 := sp.Flush()
		reasoning = t1 + t2
		rawText = a1 + a2
	}
	if reasoning != "" {
		result.Content = append(result.Content, ContentBlock{
			Type:     "thinking",
			Thinking: reasoning,
		})
	}
	if rawText != "" {
		result.Content = append(result.Content, ContentBlock{
			Type: "text",
			Text: rawText,
		})
	}
	for idx, toolCall := range choice.Message.ToolCalls {
		tcID := toolCall.ID
		if tcID == "" && toolCall.Function.Name != "" {
			tcID = fmt.Sprintf("call_%s_%d", toolCall.Function.Name, idx)
		}
		// Ensure input message history doesn't leak response-only `Reasoning` field back.
		result.Content = append(result.Content, ContentBlock{
			Type:  "tool_use",
			ID:    tcID,
			Name:  toolCall.Function.Name,
			Input: json.RawMessage(defaultJSON(toolCall.Function.Arguments)),
		})
	}
	return result
}

func openAIStopReason(reason string) string {
	switch reason {
	case "tool_calls":
		return "tool_use"
	case "length":
		return "max_tokens"
	default:
		return reason
	}
}

func systemToText(system any) string {
	switch v := system.(type) {
	case nil:
		return ""
	case string:
		return v
	case []ContentBlock:
		var parts []string
		for _, block := range v {
			if block.Type == "text" && block.Text != "" {
				parts = append(parts, block.Text)
			}
		}
		return strings.Join(parts, "\n")
	default:
		return stringifyContent(v)
	}
}

func stringifyContent(content any) string {
	switch v := content.(type) {
	case nil:
		return ""
	case string:
		return v
	case []byte:
		return string(v)
	case json.RawMessage:
		var asString string
		if err := json.Unmarshal(v, &asString); err == nil {
			return asString
		}
		var blocks []ContentBlock
		if err := json.Unmarshal(v, &blocks); err == nil {
			return contentBlocksToText(blocks)
		}
		return string(v)
	case []ContentBlock:
		return contentBlocksToText(v)
	default:
		data, err := json.Marshal(v)
		if err != nil {
			return fmt.Sprint(v)
		}
		return string(data)
	}
}

func contentBlocksToText(blocks []ContentBlock) string {
	var parts []string
	for _, block := range blocks {
		if block.Type == "text" && block.Text != "" {
			parts = append(parts, block.Text)
		}
	}
	return strings.Join(parts, "\n")
}

func dataURL(mediaType, data string) string {
	if strings.TrimSpace(mediaType) == "" {
		mediaType = "application/octet-stream"
	}
	return "data:" + mediaType + ";base64," + data
}

func defaultJSON(value string) string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" || !json.Valid([]byte(trimmed)) {
		return "{}"
	}
	return trimmed
}

func streamedToolJSON(value string) (json.RawMessage, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return nil, fmt.Errorf("stream ended before tool input JSON was received")
	}
	if !json.Valid([]byte(trimmed)) {
		return nil, fmt.Errorf("stream ended with incomplete or invalid JSON")
	}
	return json.RawMessage(trimmed), nil
}

func estimateTokens(messages []Message) int {
	chars := 0
	for _, msg := range messages {
		chars += len(msg.Role) + 4
		for _, block := range msg.Content {
			chars += len(block.Type) + len(block.Text) + len(block.Name) + len(block.ID) + len(block.ToolUseID)
			chars += len(block.Input)
			if block.Content != nil {
				chars += len(stringifyContent(block.Content))
			}
		}
	}
	if chars == 0 {
		return 0
	}
	return chars/4 + 1
}

// estimateSystemAndToolTokens roughly estimates the tokens contributed by the
// system prompt and tool schemas, which also count toward the context window.
// Excluding them made the estimate systematically low and delayed compaction.
func estimateSystemAndToolTokens(system any, tools []ToolDefinition) int {
	chars := 0
	if s, ok := system.(string); ok {
		chars += len(s)
	} else if system != nil {
		chars += len(stringifyContent(system))
	}
	for _, tool := range tools {
		chars += len(tool.Name) + len(tool.Description)
		if tool.InputSchema != nil {
			chars += len(stringifyContent(tool.InputSchema))
		}
	}
	if chars == 0 {
		return 0
	}
	return chars/4 + 1
}
