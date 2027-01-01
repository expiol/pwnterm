package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	internalapi "github.com/expiol/pwnterm/internal/services/api"
)

// AnthropicProvider calls Anthropic's Messages API.
type AnthropicProvider struct {
	apiKey          string
	baseURL         string
	explicitBaseURL bool
	config          Config
	httpClient      *http.Client
	streamClient    *http.Client
}

// NewAnthropicProvider creates an Anthropic Messages API provider.
func NewAnthropicProvider(config Config, httpClient, streamClient *http.Client) *AnthropicProvider {
	baseURL := config.BaseURL
	explicitBaseURL := baseURL != ""
	if baseURL == "" {
		switch normalizeProvider(config.Provider) {
		case ProviderBedrock:
			baseURL = internalapi.BedrockBaseURL("")
		case ProviderVertex:
			baseURL = internalapi.VertexBaseURL("")
		case ProviderFoundry:
			// Never fall back to api.anthropic.com: a missing Foundry resource
			// must fail closed instead of sending data to another provider.
			baseURL = internalapi.FoundryBaseURL()
		default:
			baseURL = DefaultAnthropicBaseURL
		}
	}
	if explicitBaseURL && normalizeProvider(config.Provider) == ProviderFoundry {
		// Foundry's Messages API lives under .../anthropic/v1; accept either
		// .../anthropic or .../anthropic/v1 as an explicit base URL (matching the
		// ANTHROPIC_FOUNDRY_BASE_URL normalization).
		trimmed := strings.TrimRight(baseURL, "/")
		if strings.HasSuffix(strings.ToLower(trimmed), "/anthropic") {
			baseURL = trimmed + "/v1"
		}
	}
	if streamClient == nil {
		streamClient = httpClient
	}

	return &AnthropicProvider{
		apiKey:          config.APIKey,
		baseURL:         trimTrailingSlash(baseURL),
		explicitBaseURL: explicitBaseURL,
		config:          config,
		httpClient:      httpClient,
		streamClient:    streamClient,
	}
}

// providerKind returns the normalized underlying provider protocol.
func (p *AnthropicProvider) providerKind() string {
	return normalizeProvider(p.config.Provider)
}

// validateCloudConfig fails closed before any cloud request when endpoint or
// credentials are missing.
func (p *AnthropicProvider) validateCloudConfig(ctx context.Context, model string) error {
	switch p.providerKind() {
	case ProviderBedrock:
		return internalapi.ValidateBedrockAuth(ctx, model)
	case ProviderVertex:
		return internalapi.ValidateVertexConfig(ctx, model)
	case ProviderFoundry:
		baseURL := internalapi.FoundryBaseURL()
		if p.explicitBaseURL {
			baseURL = p.baseURL
		}
		return internalapi.ValidateFoundryConfigWithBaseURL(baseURL)
	default:
		return nil
	}
}

// apiPathFor returns the provider-specific messages path.
func (p *AnthropicProvider) apiPathFor(model string, streaming bool) string {
	switch p.providerKind() {
	case ProviderBedrock:
		// AWS Bedrock Runtime Anthropic Messages API: <base>/anthropic/v1/messages
		return "/v1/messages"
	case ProviderVertex:
		suffix := ":rawPredict"
		if streaming {
			suffix = ":streamRawPredict"
		}
		return "/models/" + vertexModelSegment(model) + suffix
	default:
		return "/messages"
	}
}

func (p *AnthropicProvider) countTokensPathFor(model string) string {
	switch p.providerKind() {
	case ProviderBedrock:
		return "/v1/messages/count_tokens"
	case ProviderVertex:
		return "/models/" + vertexModelSegment(model) + ":countTokens"
	default:
		return "/messages/count_tokens"
	}
}

// vertexModelSegment encodes a Vertex model ID path segment while preserving the
// characters commonly used in Claude model IDs (for example the "@" in
// claude-sonnet-4@20250514).
func vertexModelSegment(model string) string {
	escaped := url.PathEscape(strings.TrimSpace(model))
	escaped = strings.ReplaceAll(escaped, "%40", "@")
	escaped = strings.ReplaceAll(escaped, "%3A", ":")
	return escaped
}

// marshalRequestBody adapts the provider-neutral request to each cloud
// protocol's required body shape:
//   - Bedrock Messages API: adds anthropic_version=bedrock-2023-05-31 and keeps
//     model/stream in the body.
//   - Vertex Anthropic: adds anthropic_version=vertex-2023-10-16; model is in
//     the URL and streaming uses :streamRawPredict, so both are stripped.
//   - Anthropic direct / Foundry: body unchanged.
func (p *AnthropicProvider) marshalRequestBody(req MessageRequest, streaming bool) ([]byte, error) {
	kind := p.providerKind()
	if kind != ProviderBedrock && kind != ProviderVertex {
		data, err := json.Marshal(req)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal request: %w", err)
		}
		return data, nil
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, fmt.Errorf("failed to prepare cloud request: %w", err)
	}
	switch kind {
	case ProviderBedrock:
		payload["anthropic_version"] = "bedrock-2023-05-31"
		if !streaming {
			delete(payload, "stream")
		}
	case ProviderVertex:
		payload["anthropic_version"] = "vertex-2023-10-16"
		delete(payload, "model")
		delete(payload, "stream")
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal cloud request: %w", err)
	}
	return data, nil
}

// CreateMessage sends a message request.
func (p *AnthropicProvider) CreateMessage(ctx context.Context, req MessageRequest) (*MessageResponse, error) {
	req.Messages = repairAnthropicToolPairs(sanitizeToolResultsForProvider(req.Messages))
	if err := p.validateCloudConfig(ctx, req.Model); err != nil {
		return nil, err
	}
	body, err := p.marshalRequestBody(req, false)
	if err != nil {
		return nil, err
	}

	var envelope struct {
		MessageResponse
		Error *StreamError `json:"error,omitempty"`
	}
	if err := internalapi.DoJSONWithRetry(ctx, requestOptions(p.httpClient, p.config, req.Model), http.MethodPost, p.endpoint(p.apiPathFor(req.Model, false), req.Model), body, p.setHeadersForModel(req.Model), &envelope); err != nil {
		return nil, formatAPIError("Anthropic", err)
	}
	if envelope.Error != nil || strings.EqualFold(envelope.Type, "error") {
		msg := "unknown API error"
		if envelope.Error != nil && envelope.Error.text() != "" {
			msg = envelope.Error.text()
		}
		return nil, fmt.Errorf("anthropic API error: %s", msg)
	}
	result := envelope.MessageResponse
	if err := validateAnthropicMessageResponse(&result); err != nil {
		return nil, err
	}
	result.Usage = normalizeAnthropicUsage(result.Usage)

	return &result, nil
}

// StreamMessage sends a message request with streaming.
func (p *AnthropicProvider) StreamMessage(ctx context.Context, req MessageRequest, onEvent func(event StreamEvent) error) error {
	return p.streamEvents(ctx, req, onEvent)
}

// StreamChunks sends a message request with provider-neutral streaming chunks.
func (p *AnthropicProvider) StreamChunks(ctx context.Context, req MessageRequest, onChunk func(chunk StreamChunk) error) error {
	tools := newStreamToolAccumulator()

	err := p.streamEvents(ctx, req, func(event StreamEvent) error {
		switch event.Type {
		case "message_start":
			if event.Message != nil && (event.Message.Usage.InputTokens > 0 || event.Message.Usage.OutputTokens > 0) {
				u := normalizeAnthropicUsage(event.Message.Usage)
				if err := onChunk(StreamChunk{Type: "usage", Role: "assistant", Usage: &u}); err != nil {
					return err
				}
			}
			return onChunk(StreamChunk{Type: "start", Role: "assistant"})
		case "content_block_start":
			if event.ContentBlock != nil && event.ContentBlock.Type == "tool_use" {
				tools.start(event.Index, event.ContentBlock.ID, event.ContentBlock.Name)
			}
		case "content_block_delta":
			if event.Delta == nil {
				return nil
			}
			if event.Delta.Thinking != "" {
				return onChunk(StreamChunk{Type: "thinking_delta", Role: "assistant", Text: event.Delta.Thinking})
			}
			if event.Delta.Signature != "" {
				return onChunk(StreamChunk{Type: "thinking_signature", Role: "assistant", Text: event.Delta.Signature})
			}
			if event.Delta.Text != "" {
				return onChunk(StreamChunk{Type: "text_delta", Role: "assistant", Text: event.Delta.Text})
			}
			if event.Delta.PartialJSON != "" {
				tools.appendPartial(event.Index, event.Delta.PartialJSON)
			}
		case "content_block_stop":
			return tools.emit(event.Index, onChunk)
		case "message_delta":
			if event.Usage != nil && (event.Usage.InputTokens > 0 || event.Usage.OutputTokens > 0) {
				u := normalizeAnthropicUsage(*event.Usage)
				if err := onChunk(StreamChunk{Type: "usage", Role: "assistant", Usage: &u}); err != nil {
					return err
				}
			}
			if event.Delta != nil && event.Delta.StopReason != "" {
				if err := tools.flushAll(onChunk); err != nil {
					return err
				}
				return onChunk(StreamChunk{Type: "stop", Role: "assistant", StopReason: event.Delta.StopReason})
			}
		case "message_stop":
			if err := tools.flushAll(onChunk); err != nil {
				return err
			}
			return onChunk(StreamChunk{Type: "stop", Role: "assistant"})
		}
		return nil
	})
	if err != nil {
		return err
	}
	// Final safety net: the stream may have ended cleanly without a message_stop.
	return tools.flushAll(onChunk)
}

func (p *AnthropicProvider) streamEvents(ctx context.Context, req MessageRequest, onEvent func(event StreamEvent) error) error {
	req.Stream = true
	req.Messages = repairAnthropicToolPairs(sanitizeToolResultsForProvider(req.Messages))
	if err := p.validateCloudConfig(ctx, req.Model); err != nil {
		return err
	}

	body, err := p.marshalRequestBody(req, true)
	if err != nil {
		return err
	}

	resp, err := internalapi.OpenStreamWithRetry(ctx, requestOptions(p.streamClient, p.config, req.Model), http.MethodPost, p.endpoint(p.apiPathFor(req.Model, true), req.Model), body, p.setHeadersForModel(req.Model))
	if err != nil {
		return formatAPIError("Anthropic", err)
	}
	defer resp.Body.Close()

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if !isEventStreamContentType(ct) {
		if !isJSONContentType(ct) {
			return unexpectedResponseError("Anthropic", resp)
		}
		raw, rerr := io.ReadAll(io.LimitReader(resp.Body, maxNonStreamBodyBytes))
		if rerr != nil {
			return fmt.Errorf("failed to read non-stream JSON fallback: %w", rerr)
		}
		single, derr := decodeAnthropicJSONBody(raw)
		if derr != nil {
			return derr
		}
		single.Usage = normalizeAnthropicUsage(single.Usage)
		if err := onEvent(StreamEvent{Type: "message_start", Message: single}); err != nil {
			return err
		}
		for idx, block := range single.Content {
			cb := block
			switch block.Type {
			case "thinking":
				if block.Thinking != "" {
					if err := onEvent(StreamEvent{Type: "content_block_delta", Index: idx, Delta: &EventDelta{Type: "thinking_delta", Thinking: block.Thinking}}); err != nil {
						return err
					}
				}
				if block.Signature != "" {
					if err := onEvent(StreamEvent{Type: "content_block_delta", Index: idx, Delta: &EventDelta{Type: "signature_delta", Signature: block.Signature}}); err != nil {
						return err
					}
				}
			case "text":
				if block.Text != "" {
					if err := onEvent(StreamEvent{Type: "content_block_delta", Index: idx, Delta: &EventDelta{Type: "text_delta", Text: block.Text}}); err != nil {
						return err
					}
				}
			case "tool_use":
				if err := onEvent(StreamEvent{Type: "content_block_start", Index: idx, ContentBlock: &cb}); err != nil {
					return err
				}
				if len(block.Input) > 0 {
					if err := onEvent(StreamEvent{Type: "content_block_delta", Index: idx, Delta: &EventDelta{PartialJSON: string(block.Input)}}); err != nil {
						return err
					}
				}
				if err := onEvent(StreamEvent{Type: "content_block_stop", Index: idx}); err != nil {
					return err
				}
			}
		}
		return onEvent(StreamEvent{Type: "message_delta", Delta: &EventDelta{StopReason: single.StopReason}})
	}

	sawMessageStop := false
	sawStopReason := false
	knownEventTypes := map[string]bool{
		"message_start": true, "message_delta": true, "message_stop": true,
		"content_block_start": true, "content_block_delta": true, "content_block_stop": true,
		"ping": true,
	}
	err = internalapi.ReadServerSentEvents(resp.Body, func(data []byte) error {
		var event StreamEvent
		if err := json.Unmarshal(data, &event); err != nil {
			return fmt.Errorf("failed to decode event: %w", err)
		}
		if event.Type == "" && event.Error != nil {
			event.Type = "error"
		}
		if event.Type == "error" || event.Error != nil {
			msg := "unknown stream error"
			if event.Error != nil {
				if t := event.Error.text(); t != "" {
					msg = t
				}
			}
			return fmt.Errorf("stream error from Anthropic: %s", msg)
		}
		if event.Type == "" || !knownEventTypes[event.Type] {
			return fmt.Errorf("unrecognized Anthropic stream event %q: %s", event.Type, truncateForError(string(data)))
		}
		switch event.Type {
		case "message_stop":
			sawMessageStop = true
		case "message_delta":
			if event.Delta != nil && strings.TrimSpace(event.Delta.StopReason) != "" {
				sawStopReason = true
			}
		}
		if event.Message != nil {
			event.Message.Usage = normalizeAnthropicUsage(event.Message.Usage)
		}
		if event.Usage != nil {
			u := normalizeAnthropicUsage(*event.Usage)
			event.Usage = &u
		}
		return onEvent(event)
	})
	if err != nil {
		return err
	}
	if !sawMessageStop && !sawStopReason {
		return fmt.Errorf("%w: anthropic stream ended before a terminal event (message_stop/message_delta); response was truncated or not SSE", internalapi.ErrStreamInterrupted)
	}
	return nil
}

// normalizeAnthropicUsage computes the total prompt-token count. Anthropic's
// input_tokens excludes cache reads/writes while OpenAI-compatible providers
// report an inclusive prompt_tokens; PromptTokens normalizes both.
func normalizeAnthropicUsage(u Usage) Usage {
	if u.PromptTokens == 0 {
		u.PromptTokens = u.InputTokens + u.CacheCreationInputTokens + u.CacheReadInputTokens
	}
	return u
}

// CountTokens counts tokens for a message.
func (p *AnthropicProvider) CountTokens(ctx context.Context, req MessageRequest) (int, error) {
	req.Messages = repairAnthropicToolPairs(sanitizeToolResultsForProvider(req.Messages))
	if err := p.validateCloudConfig(ctx, req.Model); err != nil {
		return 0, err
	}
	// system and tools both count toward the context window; omitting them (as
	// this did) underestimates usage and makes auto-compaction fire too late.
	payload := MessageRequest{
		Model:    req.Model,
		Messages: req.Messages,
		System:   req.System,
		Tools:    req.Tools,
	}
	body, err := p.marshalRequestBody(payload, false)
	if err != nil {
		return 0, err
	}

	var result struct {
		InputTokens int `json:"input_tokens"`
	}
	if err := internalapi.DoJSONWithRetry(ctx, requestOptions(p.httpClient, p.config, req.Model), http.MethodPost, p.endpoint(p.countTokensPathFor(req.Model), req.Model), body, p.setHeadersForModel(req.Model), &result); err != nil {
		return 0, formatAPIError("Anthropic", err)
	}

	return result.InputTokens, nil
}

// SetAPIKey sets the API key.
func (p *AnthropicProvider) SetAPIKey(apiKey string) {
	p.apiKey = apiKey
}

// SetBaseURL sets the base URL.
func (p *AnthropicProvider) SetBaseURL(baseURL string) {
	p.baseURL = trimTrailingSlash(baseURL)
	p.explicitBaseURL = true
}

func (p *AnthropicProvider) endpoint(path, model string) string {
	baseURL := p.baseURL
	if !p.explicitBaseURL {
		switch normalizeProvider(p.config.Provider) {
		case ProviderBedrock:
			baseURL = internalapi.BedrockBaseURL(model)
		case ProviderVertex:
			baseURL = internalapi.VertexBaseURL(model)
		case ProviderFoundry:
			if foundryURL := internalapi.FoundryBaseURL(); foundryURL != "" {
				baseURL = foundryURL
			}
		}
	}
	return trimTrailingSlash(baseURL) + path
}

func (p *AnthropicProvider) setHeadersForModel(model string) func(*http.Request) {
	return func(req *http.Request) {
		p.setHeaders(req, model)
	}
}

func (p *AnthropicProvider) setHeaders(req *http.Request, model string) {
	req.Header.Set("Content-Type", "application/json")
	switch p.providerKind() {
	case ProviderBedrock:
		// SigV4/bearer auth; anthropic_version travels in the body for Bedrock.
		_ = internalapi.ConfigureBedrockHeaders(req.Context(), req, model)
	case ProviderVertex:
		// OAuth bearer auth; anthropic_version travels in the body for Vertex.
		_ = internalapi.ConfigureVertexHeaders(req.Context(), req)
	case ProviderFoundry:
		_ = internalapi.ConfigureFoundryHeaders(req.Context(), req)
		req.Header.Set("anthropic-version", "2023-06-01")
	default:
		req.Header.Set("x-api-key", p.apiKey)
		req.Header.Set("anthropic-version", "2023-06-01")
	}
}
