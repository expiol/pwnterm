package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// AnthropicProvider calls Anthropic's Messages API.
type AnthropicProvider struct {
	apiKey       string
	baseURL      string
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
		httpClient:   httpClient,
		streamClient: streamClient,
	}
}

// CreateMessage sends a message request.
func (p *AnthropicProvider) CreateMessage(ctx context.Context, req MessageRequest) (*MessageResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.baseURL+"/messages", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}
	p.setHeaders(httpReq)

	resp, err := p.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, parseAPIError("Anthropic API", resp.Status, respBody)
	}

	var result MessageResponse
	if err := json.Unmarshal(respBody, &result); err != nil {
		return nil, fmt.Errorf("failed to parse response: %w", err)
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

	body, err := json.Marshal(req)
	if err != nil {
		return fmt.Errorf("failed to marshal request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.baseURL+"/messages", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}
	p.setHeaders(httpReq)

	resp, err := p.streamClient.Do(httpReq)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return parseAPIError("Anthropic API", resp.Status, respBody)
	}

	return readServerSentEvents(resp.Body, func(data []byte) error {
		var event StreamEvent
		if err := json.Unmarshal(data, &event); err != nil {
			return fmt.Errorf("failed to decode event: %w", err)
		}
		return onEvent(event)
	})
}

// CountTokens counts tokens for a message.
func (p *AnthropicProvider) CountTokens(ctx context.Context, req MessageRequest) (int, error) {
	body, err := json.Marshal(map[string]interface{}{
		"model":    req.Model,
		"messages": req.Messages,
	})
	if err != nil {
		return 0, fmt.Errorf("failed to marshal request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.baseURL+"/messages/count_tokens", bytes.NewReader(body))
	if err != nil {
		return 0, fmt.Errorf("failed to create request: %w", err)
	}
	p.setHeaders(httpReq)

	resp, err := p.httpClient.Do(httpReq)
	if err != nil {
		return 0, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, fmt.Errorf("failed to read response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return 0, parseAPIError("Anthropic API", resp.Status, respBody)
	}

	var result struct {
		InputTokens int `json:"input_tokens"`
	}
	if err := json.Unmarshal(respBody, &result); err != nil {
		return 0, fmt.Errorf("failed to parse response: %w", err)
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
