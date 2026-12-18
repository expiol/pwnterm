package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const maxUnexpectedResponseBytes = 2048

// maxNonStreamBodyBytes bounds a non-stream JSON fallback read.
const maxNonStreamBodyBytes = 8 << 20

// isEventStreamContentType reports whether a response should be parsed as SSE
// or NDJSON streaming. Empty content types are treated as streams so local
// gateways that omit headers keep working; the terminal-event checks still fail
// closed when the payload is not a valid stream.
func isEventStreamContentType(contentType string) bool {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if ct == "" {
		return true
	}
	return strings.Contains(ct, "text/event-stream") ||
		strings.Contains(ct, "ndjson") ||
		strings.Contains(ct, "jsonl") ||
		strings.HasPrefix(ct, "text/plain")
}

func isJSONContentType(contentType string) bool {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if ct == "" {
		return false
	}
	if strings.Contains(ct, "event-stream") || strings.Contains(ct, "ndjson") || strings.Contains(ct, "jsonl") {
		return false
	}
	return strings.Contains(ct, "application/json") || strings.HasSuffix(ct, "+json")
}

// unexpectedResponseError reads a bounded response body and returns a clear
// error for a 200 response that is neither SSE nor valid JSON (for example an
// HTML proxy login/error page).
func unexpectedResponseError(provider string, resp *http.Response) error {
	if resp == nil {
		return fmt.Errorf("%s returned an empty response", provider)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxUnexpectedResponseBytes))
	snippet := strings.Join(strings.Fields(string(body)), " ")
	if len(snippet) > 240 {
		snippet = snippet[:240] + "…"
	}
	ct := strings.TrimSpace(resp.Header.Get("Content-Type"))
	if snippet == "" {
		snippet = "(empty body)"
	}
	return fmt.Errorf("%s returned HTTP %d with unexpected content-type %q: %s", provider, resp.StatusCode, ct, snippet)
}

// decodeAnthropicJSONBody decodes a non-stream 200 body and surfaces JSON error
// envelopes (`{"type":"error",...}`, `{"error":...}`) instead of treating them
// as an empty successful message.
func decodeAnthropicJSONBody(body []byte) (*MessageResponse, error) {
	var envelope struct {
		MessageResponse
		Error *StreamError `json:"error,omitempty"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil, fmt.Errorf("failed to decode Anthropic JSON response: %w", err)
	}
	if envelope.Error != nil || strings.EqualFold(envelope.Type, "error") {
		msg := ""
		if envelope.Error != nil {
			msg = envelope.Error.text()
		}
		if msg == "" {
			msg = "unknown API error"
		}
		return nil, fmt.Errorf("anthropic API error: %s", msg)
	}
	resp := envelope.MessageResponse
	if err := validateAnthropicMessageResponse(&resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// validateAnthropicMessageResponse rejects empty/structurally invalid 200
// payloads (for example `{}` or an unrecognized JSON object) so callers never
// record an empty assistant turn as success.
func validateAnthropicMessageResponse(resp *MessageResponse) error {
	if resp == nil {
		return errors.New("anthropic returned an empty response")
	}
	if strings.EqualFold(resp.Type, "error") {
		return errors.New("anthropic API returned an error envelope")
	}
	if len(resp.Content) == 0 && strings.TrimSpace(resp.StopReason) == "" &&
		resp.Usage.InputTokens == 0 && resp.Usage.OutputTokens == 0 &&
		resp.Usage.PromptTokens == 0 && resp.Usage.CacheReadInputTokens == 0 && resp.Usage.CacheCreationInputTokens == 0 {
		return fmt.Errorf("anthropic returned HTTP 200 with no message content, stop_reason or usage")
	}
	return nil
}

// validateOpenAIChatResponse rejects JSON error envelopes and choice-less 200
// responses.
func validateOpenAIChatResponse(resp *openAIChatResponse) error {
	if resp == nil {
		return errors.New("OpenAI-compatible provider returned an empty response")
	}
	if resp.Error != nil {
		msg := resp.Error.text()
		if msg == "" {
			msg = "unknown API error"
		}
		return fmt.Errorf("OpenAI-compatible API error: %s", msg)
	}
	if len(resp.Choices) == 0 {
		return errors.New("OpenAI-compatible provider returned HTTP 200 without choices")
	}
	return nil
}

// truncateForError bounds an untrusted payload snippet included in an error.
func truncateForError(text string) string {
	cleaned := strings.Join(strings.Fields(text), " ")
	if len(cleaned) > 240 {
		return cleaned[:240] + "…"
	}
	return cleaned
}
