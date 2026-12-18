package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func h8Server(t *testing.T, contentType, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if contentType != "" {
			w.Header().Set("Content-Type", contentType)
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func anthropicStreamErr(t *testing.T, baseURL, contentType, body string) error {
	t.Helper()
	client := NewClient(Config{Provider: ProviderAnthropic, BaseURL: baseURL, APIKey: "test", Timeout: time.Second})
	return client.StreamChunks(context.Background(), MessageRequest{
		Model: "test-model", Messages: []Message{{Role: "user", Content: []ContentBlock{{Type: "text", Text: "hi"}}}},
	}, func(StreamChunk) error { return nil })
}

func openAIStreamErr(t *testing.T, baseURL, contentType, body string) error {
	t.Helper()
	client := NewClient(Config{Provider: ProviderOpenAI, BaseURL: baseURL, Timeout: time.Second})
	return client.StreamChunks(context.Background(), MessageRequest{
		Model: "test-model", Messages: []Message{{Role: "user", Content: []ContentBlock{{Type: "text", Text: "hi"}}}},
	}, func(StreamChunk) error { return nil })
}

func TestAnthropic200ErrorEnvelopesAndHTMLFail(t *testing.T) {
	// Non-stream error envelope.
	srv := h8Server(t, "application/json", `{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`)
	client := NewClient(Config{Provider: ProviderAnthropic, BaseURL: srv.URL, APIKey: "test", Timeout: time.Second})
	if _, err := client.CreateMessage(context.Background(), MessageRequest{Model: "m", Messages: []Message{{Role: "user", Content: []ContentBlock{{Type: "text", Text: "hi"}}}}}); err == nil || !strings.Contains(err.Error(), "Overloaded") {
		t.Fatalf("Anthropic 200 error envelope error = %v, want Overloaded", err)
	}
	// Empty 200 JSON must not look like a successful empty message.
	srv = h8Server(t, "application/json", `{}`)
	client = NewClient(Config{Provider: ProviderAnthropic, BaseURL: srv.URL, APIKey: "test", Timeout: time.Second})
	if _, err := client.CreateMessage(context.Background(), MessageRequest{Model: "m", Messages: []Message{{Role: "user", Content: []ContentBlock{{Type: "text", Text: "hi"}}}}}); err == nil {
		t.Fatal("Anthropic empty 200 JSON was treated as success")
	}
	// HTML 200 on both non-stream and stream paths.
	html := h8Server(t, "text/html", `<html><body>SSO login required</body></html>`)
	client = NewClient(Config{Provider: ProviderAnthropic, BaseURL: html.URL, APIKey: "test", Timeout: time.Second})
	if _, err := client.CreateMessage(context.Background(), MessageRequest{Model: "m", Messages: []Message{{Role: "user", Content: []ContentBlock{{Type: "text", Text: "hi"}}}}}); err == nil {
		t.Fatal("Anthropic HTML 200 was treated as success")
	}
	if err := anthropicStreamErr(t, html.URL, "", ""); err == nil || !strings.Contains(err.Error(), "unexpected content-type") {
		t.Fatalf("Anthropic stream HTML error = %v, want unexpected content-type", err)
	}
	// 200 JSON error on the streaming path.
	errSrv := h8Server(t, "application/json", `{"type":"error","error":{"type":"overloaded_error","message":"Stream Overloaded"}}`)
	if err := anthropicStreamErr(t, errSrv.URL, "", ""); err == nil || !strings.Contains(err.Error(), "Stream Overloaded") {
		t.Fatalf("Anthropic stream JSON error = %v, want Stream Overloaded", err)
	}
	errSrv2 := h8Server(t, "application/json", `{"error":{"message":"bad gateway"}}`)
	if err := anthropicStreamErr(t, errSrv2.URL, "", ""); err == nil || !strings.Contains(err.Error(), "bad gateway") {
		t.Fatalf("Anthropic stream generic error envelope = %v, want bad gateway", err)
	}
}

func TestAnthropicTruncatedUnknownAndEmptyStreamsFail(t *testing.T) {
	// Truncated SSE: content arrives, but no message_delta/message_stop.
	truncated := `data: {"type":"message_start","message":{"id":"m","role":"assistant","content":[],"usage":{"input_tokens":5,"output_tokens":0}}}` + "\n\n" +
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"partial"}}` + "\n\n"
	srv := h8Server(t, "text/event-stream", truncated)
	if err := anthropicStreamErr(t, srv.URL, "", ""); err == nil || !strings.Contains(err.Error(), "terminal event") {
		t.Fatalf("Anthropic truncated stream error = %v, want terminal event error", err)
	}
	// Unknown JSON event type must fail rather than being silently ignored.
	unknown := `data: {"type":"mystery_event","foo":"bar"}` + "\n\n" +
		`data: {"type":"message_stop"}` + "\n\n"
	srv = h8Server(t, "text/event-stream", unknown)
	if err := anthropicStreamErr(t, srv.URL, "", ""); err == nil || !strings.Contains(err.Error(), "unrecognized Anthropic stream event") {
		t.Fatalf("Anthropic unknown event error = %v", err)
	}
	// Empty 200 SSE body.
	srv = h8Server(t, "text/event-stream", "")
	if err := anthropicStreamErr(t, srv.URL, "", ""); err == nil || !strings.Contains(err.Error(), "terminal event") {
		t.Fatalf("Anthropic empty stream error = %v, want terminal event error", err)
	}
}

func TestOpenAI200ErrorsHTMLTruncatedAndUnknownEventsFail(t *testing.T) {
	// Non-stream 200 error envelope.
	srv := h8Server(t, "application/json", `{"error":{"message":"quota exceeded","type":"insufficient_quota"}}`)
	client := NewClient(Config{Provider: ProviderOpenAI, BaseURL: srv.URL, Timeout: time.Second})
	if _, err := client.CreateMessage(context.Background(), MessageRequest{Model: "m", Messages: []Message{{Role: "user", Content: []ContentBlock{{Type: "text", Text: "hi"}}}}}); err == nil || !strings.Contains(err.Error(), "quota exceeded") {
		t.Fatalf("OpenAI CreateMessage 200 error = %v, want quota exceeded", err)
	}
	// Empty choices without error is invalid.
	srv = h8Server(t, "application/json", `{"id":"x","object":"chat.completion","choices":[]}`)
	client = NewClient(Config{Provider: ProviderOpenAI, BaseURL: srv.URL, Timeout: time.Second})
	if _, err := client.CreateMessage(context.Background(), MessageRequest{Model: "m", Messages: []Message{{Role: "user", Content: []ContentBlock{{Type: "text", Text: "hi"}}}}}); err == nil {
		t.Fatal("OpenAI choice-less 200 JSON was treated as success")
	}
	// HTML 200 on streaming path.
	html := h8Server(t, "text/html", `<html>blocked by proxy</html>`)
	if err := openAIStreamErr(t, html.URL, "", ""); err == nil || !strings.Contains(err.Error(), "unexpected content-type") {
		t.Fatalf("OpenAI stream HTML error = %v", err)
	}
	// 200 JSON error on streaming path.
	jsonErr := h8Server(t, "application/json", `{"error":{"message":"model unavailable","type":"server_error"}}`)
	if err := openAIStreamErr(t, jsonErr.URL, "", ""); err == nil || !strings.Contains(err.Error(), "model unavailable") {
		t.Fatalf("OpenAI stream JSON error = %v", err)
	}
	// Text stream ending with [DONE] but no finish_reason is truncated/invalid.
	noFinish := fmt.Sprintf("data: %s\n\ndata: [DONE]\n\n", `{"choices":[{"index":0,"delta":{"content":"partial"}}]}`)
	srv = h8Server(t, "text/event-stream", noFinish)
	if err := openAIStreamErr(t, srv.URL, "", ""); err == nil || !strings.Contains(err.Error(), "finish_reason") {
		t.Fatalf("OpenAI missing finish_reason error = %v", err)
	}
	// Unknown JSON event with no choices/usage/error must fail.
	unknown := fmt.Sprintf("data: %s\n\ndata: [DONE]\n\n", `{"mystery":true}`)
	srv = h8Server(t, "text/event-stream", unknown)
	if err := openAIStreamErr(t, srv.URL, "", ""); err == nil || !strings.Contains(err.Error(), "unrecognized OpenAI-compatible stream event") {
		t.Fatalf("OpenAI unknown event error = %v", err)
	}
	// Empty 200 SSE body must fail.
	srv = h8Server(t, "text/event-stream", "")
	if err := openAIStreamErr(t, srv.URL, "", ""); err == nil || !strings.Contains(err.Error(), "finish_reason") {
		t.Fatalf("OpenAI empty stream error = %v", err)
	}
}
