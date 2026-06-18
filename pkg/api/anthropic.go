package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"claude-code-go/internal/constants"
	internalapi "claude-code-go/internal/services/api"
	"claude-code-go/internal/utils"
)

// AnthropicProvider calls Anthropic's Messages API.
type AnthropicProvider struct {
	apiKey       string
	baseURL      string
	config       Config
	httpClient   *http.Client
	streamClient *http.Client
}

// NewAnthropicProvider creates an Anthropic Messages API provider.
func NewAnthropicProvider(config Config, httpClient, streamClient *http.Client) *AnthropicProvider {
	baseURL := config.BaseURL
	if baseURL == "" {
		baseURL = DefaultAnthropicBaseURL
	}
	if streamClient == nil {
		streamClient = httpClient
	}

	return &AnthropicProvider{
		apiKey:       config.APIKey,
		baseURL:      trimTrailingSlash(baseURL),
		config:       config,
		httpClient:   httpClient,
		streamClient: streamClient,
	}
}

// CreateMessage sends a message request.
func (p *AnthropicProvider) CreateMessage(ctx context.Context, req MessageRequest) (*MessageResponse, error) {
	req.Messages = sanitizeToolResultsForProvider(req.Messages)
	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}

	var result MessageResponse
	if err := internalapi.DoJSONWithRetry(ctx, requestOptions(p.httpClient, p.config, req.Model), http.MethodPost, p.baseURL+"/messages", body, p.setHeaders, &result); err != nil {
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
	toolInputs := make(map[int]struct {
		id      string
		name    string
		partial string
	})
	return p.streamEvents(ctx, req, func(event StreamEvent) error {
		switch event.Type {
		case "message_start":
			return onChunk(StreamChunk{Type: "start", Role: "assistant"})
		case "content_block_start":
			if event.ContentBlock != nil && event.ContentBlock.Type == "tool_use" {
				toolInputs[event.Index] = struct {
					id      string
					name    string
					partial string
				}{id: event.ContentBlock.ID, name: event.ContentBlock.Name}
			}
		case "content_block_delta":
			if event.Delta == nil {
				return nil
			}
			if event.Delta.Text != "" {
				return onChunk(StreamChunk{Type: "text_delta", Role: "assistant", Text: event.Delta.Text})
			}
			if event.Delta.PartialJSON != "" {
				item := toolInputs[event.Index]
				item.partial += event.Delta.PartialJSON
				toolInputs[event.Index] = item
			}
		case "content_block_stop":
			if item, ok := toolInputs[event.Index]; ok {
				return onChunk(StreamChunk{
					Type:      "tool_use",
					Role:      "assistant",
					ToolID:    item.id,
					ToolName:  item.name,
					ToolInput: json.RawMessage(defaultJSON(item.partial)),
				})
			}
		case "message_delta":
			if event.Delta != nil && event.Delta.StopReason != "" {
				return onChunk(StreamChunk{Type: "stop", Role: "assistant", StopReason: event.Delta.StopReason})
			}
		case "message_stop":
			return onChunk(StreamChunk{Type: "stop", Role: "assistant"})
		}
		return nil
	})
}

func (p *AnthropicProvider) streamEvents(ctx context.Context, req MessageRequest, onEvent func(event StreamEvent) error) error {
	req.Stream = true
	req.Messages = sanitizeToolResultsForProvider(req.Messages)

	body, err := json.Marshal(req)
	if err != nil {
		return fmt.Errorf("failed to marshal request: %w", err)
	}

	resp, err := internalapi.OpenStreamWithRetry(ctx, requestOptions(p.streamClient, p.config, req.Model), http.MethodPost, p.baseURL+"/messages", body, p.setHeaders)
	if err != nil {
		return formatAPIError("Anthropic", err)
	}
	defer resp.Body.Close()

	return internalapi.ReadServerSentEvents(resp.Body, func(data []byte) error {
		var event StreamEvent
		if err := json.Unmarshal(data, &event); err != nil {
			return fmt.Errorf("failed to decode event: %w", err)
		}
		return onEvent(event)
	})
}

// CountTokens counts tokens for a message.
func (p *AnthropicProvider) CountTokens(ctx context.Context, req MessageRequest) (int, error) {
	req.Messages = sanitizeToolResultsForProvider(req.Messages)
	body, err := json.Marshal(map[string]interface{}{
		"model":    req.Model,
		"messages": req.Messages,
	})
	if err != nil {
		return 0, fmt.Errorf("failed to marshal request: %w", err)
	}

	var result struct {
		InputTokens int `json:"input_tokens"`
	}
	if err := internalapi.DoJSONWithRetry(ctx, requestOptions(p.httpClient, p.config, req.Model), http.MethodPost, p.baseURL+"/messages/count_tokens", body, p.setHeaders, &result); err != nil {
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
}

func (p *AnthropicProvider) setHeaders(req *http.Request) {
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-api-key", p.apiKey)
	req.Header.Set("anthropic-version", "2023-06-01")
}

func sanitizeToolResultsForProvider(messages []Message) []Message {
	out := make([]Message, len(messages))
	for i, message := range messages {
		out[i] = message
		if len(message.Content) == 0 {
			continue
		}
		out[i].Content = append([]ContentBlock(nil), message.Content...)
		toolResultCount := 0
		for _, block := range out[i].Content {
			if block.Type == "tool_result" {
				toolResultCount++
			}
		}
		perBlockLimit := constants.DefaultMaxResultSizeChars
		if toolResultCount > 0 && toolResultCount*perBlockLimit > constants.MaxToolResultsPerMessageChars {
			perBlockLimit = constants.MaxToolResultsPerMessageChars / toolResultCount
			if perBlockLimit <= 0 {
				perBlockLimit = 1
			}
		}
		for j := range out[i].Content {
			if out[i].Content[j].Type == "tool_result" {
				out[i].Content[j].Content = utils.TruncateToolResultContent(out[i].Content[j].Content, perBlockLimit)
			}
		}
	}
	return out
}
