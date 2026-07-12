package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"

	internalapi "autopentest-go/internal/services/api"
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
			baseURL = internalapi.FoundryBaseURL()
			if baseURL == "" {
				baseURL = DefaultAnthropicBaseURL
			}
		default:
			baseURL = DefaultAnthropicBaseURL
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

// CreateMessage sends a message request.
func (p *AnthropicProvider) CreateMessage(ctx context.Context, req MessageRequest) (*MessageResponse, error) {
	req.Messages = repairAnthropicToolPairs(sanitizeToolResultsForProvider(req.Messages))
	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}

	var result MessageResponse
	if err := internalapi.DoJSONWithRetry(ctx, requestOptions(p.httpClient, p.config, req.Model), http.MethodPost, p.endpoint("/messages", req.Model), body, p.setHeadersForModel(req.Model), &result); err != nil {
		return nil, formatAPIError("Anthropic", err)
	}

	return &result, nil
}

// StreamMessage sends a message request with streaming.
func (p *AnthropicProvider) StreamMessage(ctx context.Context, req MessageRequest, onEvent func(event StreamEvent) error) error {
	return p.streamEvents(ctx, req, onEvent)
}

// StreamChunks sends a message request with provider-neutral streaming chunks.
func (p *AnthropicProvider) StreamChunks(ctx context.Context, req MessageRequest, onChunk func(chunk StreamChunk) error) error {
	type toolAccum struct {
		id      string
		name    string
		partial string
	}
	toolInputs := make(map[int]*toolAccum)

	// emitTool flushes one accumulated tool_use block and removes it so it is
	// never emitted twice.
	emitTool := func(idx int) error {
		item := toolInputs[idx]
		if item == nil {
			return nil
		}
		delete(toolInputs, idx)
		toolInput, err := streamedToolJSON(item.partial)
		if err != nil {
			return fmt.Errorf("invalid streamed input for tool %q: %w", item.name, err)
		}
		return onChunk(StreamChunk{
			Type:      "tool_use",
			Role:      "assistant",
			ToolID:    item.id,
			ToolName:  item.name,
			ToolInput: toolInput,
		})
	}
	// flushTools emits any tool blocks that never received a content_block_stop.
	// Some gateways close the stream (or send message_stop) without per-block
	// stops; without this, accumulated tool calls would be silently dropped.
	flushTools := func() error {
		if len(toolInputs) == 0 {
			return nil
		}
		idxs := make([]int, 0, len(toolInputs))
		for idx := range toolInputs {
			idxs = append(idxs, idx)
		}
		sort.Ints(idxs)
		for _, idx := range idxs {
			if err := emitTool(idx); err != nil {
				return err
			}
		}
		return nil
	}

	err := p.streamEvents(ctx, req, func(event StreamEvent) error {
		switch event.Type {
		case "message_start":
			return onChunk(StreamChunk{Type: "start", Role: "assistant"})
		case "content_block_start":
			if event.ContentBlock != nil && event.ContentBlock.Type == "tool_use" {
				toolInputs[event.Index] = &toolAccum{id: event.ContentBlock.ID, name: event.ContentBlock.Name}
			}
		case "content_block_delta":
			if event.Delta == nil {
				return nil
			}
			if event.Delta.Text != "" {
				return onChunk(StreamChunk{Type: "text_delta", Role: "assistant", Text: event.Delta.Text})
			}
			if event.Delta.PartialJSON != "" {
				if item := toolInputs[event.Index]; item != nil {
					item.partial += event.Delta.PartialJSON
				}
			}
		case "content_block_stop":
			return emitTool(event.Index)
		case "message_delta":
			if event.Delta != nil && event.Delta.StopReason != "" {
				if err := flushTools(); err != nil {
					return err
				}
				return onChunk(StreamChunk{Type: "stop", Role: "assistant", StopReason: event.Delta.StopReason})
			}
		case "message_stop":
			if err := flushTools(); err != nil {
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
	return flushTools()
}

func (p *AnthropicProvider) streamEvents(ctx context.Context, req MessageRequest, onEvent func(event StreamEvent) error) error {
	req.Stream = true
	req.Messages = repairAnthropicToolPairs(sanitizeToolResultsForProvider(req.Messages))

	body, err := json.Marshal(req)
	if err != nil {
		return fmt.Errorf("failed to marshal request: %w", err)
	}

	resp, err := internalapi.OpenStreamWithRetry(ctx, requestOptions(p.streamClient, p.config, req.Model), http.MethodPost, p.endpoint("/messages", req.Model), body, p.setHeadersForModel(req.Model))
	if err != nil {
		return formatAPIError("Anthropic", err)
	}
	defer resp.Body.Close()

	return internalapi.ReadServerSentEvents(resp.Body, func(data []byte) error {
		var event StreamEvent
		if err := json.Unmarshal(data, &event); err != nil {
			return fmt.Errorf("failed to decode event: %w", err)
		}
		if event.Type == "error" {
			msg := "unknown stream error"
			if event.Error != nil {
				if t := event.Error.text(); t != "" {
					msg = t
				}
			}
			return fmt.Errorf("stream error from Anthropic: %s", msg)
		}
		return onEvent(event)
	})
}

// CountTokens counts tokens for a message.
func (p *AnthropicProvider) CountTokens(ctx context.Context, req MessageRequest) (int, error) {
	req.Messages = repairAnthropicToolPairs(sanitizeToolResultsForProvider(req.Messages))
	body, err := json.Marshal(map[string]any{
		"model":    req.Model,
		"messages": req.Messages,
	})
	if err != nil {
		return 0, fmt.Errorf("failed to marshal request: %w", err)
	}

	var result struct {
		InputTokens int `json:"input_tokens"`
	}
	if err := internalapi.DoJSONWithRetry(ctx, requestOptions(p.httpClient, p.config, req.Model), http.MethodPost, p.endpoint("/messages/count_tokens", req.Model), body, p.setHeadersForModel(req.Model), &result); err != nil {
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
	switch normalizeProvider(p.config.Provider) {
	case ProviderBedrock:
		_ = internalapi.ConfigureBedrockHeaders(req.Context(), req, model)
	case ProviderVertex:
		_ = internalapi.ConfigureVertexHeaders(req.Context(), req)
	case ProviderFoundry:
		_ = internalapi.ConfigureFoundryHeaders(req.Context(), req)
	default:
		req.Header.Set("x-api-key", p.apiKey)
	}
	req.Header.Set("anthropic-version", "2023-06-01")
}
