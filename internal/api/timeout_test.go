package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	internalapi "github.com/expiol/pwnterm/internal/services/api"
)

func TestNewClientSetsStreamTimeoutDefaults(t *testing.T) {
	client := NewClient(Config{Provider: ProviderOpenAI, BaseURL: "http://127.0.0.1:1"})
	provider, ok := client.provider.(*OpenAIProvider)
	if !ok {
		t.Fatalf("provider = %T, want *OpenAIProvider", client.provider)
	}
	if provider.httpClient.Timeout != defaultRequestTimeout {
		t.Fatalf("httpClient timeout = %v, want %v", provider.httpClient.Timeout, defaultRequestTimeout)
	}
	if provider.streamClient.Timeout != defaultStreamTimeout {
		t.Fatalf("streamClient timeout = %v, want %v", provider.streamClient.Timeout, defaultStreamTimeout)
	}
	transport, ok := provider.streamClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("stream transport = %T, want *http.Transport", provider.streamClient.Transport)
	}
	if transport.ResponseHeaderTimeout != defaultResponseHeaderTimeout {
		t.Fatalf("response header timeout = %v, want %v", transport.ResponseHeaderTimeout, defaultResponseHeaderTimeout)
	}
	httpTransport, ok := provider.httpClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("http transport = %T, want *http.Transport", provider.httpClient.Transport)
	}
	if httpTransport.ResponseHeaderTimeout != 0 {
		t.Fatalf("non-stream response header timeout = %v, want 0 (bounded by http.Client.Timeout)", httpTransport.ResponseHeaderTimeout)
	}
	if provider.config.ResponseHeaderTimeout != defaultResponseHeaderTimeout {
		t.Fatalf("config header timeout = %v, want %v", provider.config.ResponseHeaderTimeout, defaultResponseHeaderTimeout)
	}
	if provider.config.StreamIdleTimeout != defaultStreamIdleTimeout {
		t.Fatalf("config idle timeout = %v, want %v", provider.config.StreamIdleTimeout, defaultStreamIdleTimeout)
	}
}

func TestStreamResponseHeaderTimeoutBoundsHangingGateway(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-time.After(2 * time.Second):
		}
	}))
	defer func() {
		close(release)
		server.Close()
	}()

	client := NewClient(Config{
		Provider:              ProviderOpenAI,
		BaseURL:               server.URL,
		Timeout:               time.Second,
		StreamTimeout:         5 * time.Second,
		ResponseHeaderTimeout: 40 * time.Millisecond,
	})
	start := time.Now()
	err := client.StreamChunks(context.Background(), MessageRequest{
		Model:    "test-model",
		Messages: []Message{{Role: "user", Content: []ContentBlock{{Type: "text", Text: "ping"}}}},
	}, func(chunk StreamChunk) error { return nil })
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("StreamChunks() error = nil, want response header timeout")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "timeout") {
		t.Fatalf("StreamChunks() error = %v, want timeout", err)
	}
	if elapsed > time.Second {
		t.Fatalf("StreamChunks() took %v, want bounded by response header timeout", elapsed)
	}
	if !IsRetryableError(err) {
		t.Fatalf("response header timeout error = %v, want retryable", err)
	}
}

func TestStreamResponseHeaderTimeoutRetriesWhenProviderRetriesEnabled(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			time.Sleep(180 * time.Millisecond)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, `data: {"choices":[{"index":0,"delta":{"content":"ok"}}]}`+"\n\n")
		fmt.Fprint(w, `data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`+"\n\n")
		fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer server.Close()

	client := NewClient(Config{
		Provider:              ProviderOpenAI,
		BaseURL:               server.URL,
		MaxRetries:            1,
		Timeout:               time.Second,
		StreamTimeout:         3 * time.Second,
		ResponseHeaderTimeout: 40 * time.Millisecond,
	})
	var text string
	err := client.StreamChunks(context.Background(), MessageRequest{
		Model:    "test-model",
		Messages: []Message{{Role: "user", Content: []ContentBlock{{Type: "text", Text: "ping"}}}},
	}, func(chunk StreamChunk) error {
		if chunk.Type == "text_delta" {
			text += chunk.Text
		}
		return nil
	})
	if err != nil {
		t.Fatalf("StreamChunks() error = %v", err)
	}
	if text != "ok" {
		t.Fatalf("streamed text = %q, want ok", text)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("server calls = %d, want 2 (initial + provider retry)", got)
	}
}

func TestStreamIdleTimeoutInterruptsStalledBody(t *testing.T) {
	release := make(chan struct{})
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, `data: {"choices":[{"index":0,"delta":{"content":"pa"}}]}`+"\n\n")
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		select {
		case <-release:
		case <-time.After(2 * time.Second):
		}
	}))
	defer func() {
		close(release)
		server.Close()
	}()

	client := NewClient(Config{
		Provider:          ProviderOpenAI,
		BaseURL:           server.URL,
		MaxRetries:        2,
		Timeout:           time.Second,
		StreamTimeout:     5 * time.Second,
		StreamIdleTimeout: 60 * time.Millisecond,
	})
	start := time.Now()
	var text string
	err := client.StreamChunks(context.Background(), MessageRequest{
		Model:    "test-model",
		Messages: []Message{{Role: "user", Content: []ContentBlock{{Type: "text", Text: "ping"}}}},
	}, func(chunk StreamChunk) error {
		if chunk.Type == "text_delta" {
			text += chunk.Text
		}
		return nil
	})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("StreamChunks() error = nil, want idle timeout")
	}
	if !errors.Is(err, ErrStreamInterrupted) {
		t.Fatalf("StreamChunks() error = %v, want ErrStreamInterrupted", err)
	}
	if !errors.Is(err, internalapi.ErrStreamIdleTimeout) {
		t.Fatalf("StreamChunks() error = %v, want ErrStreamIdleTimeout", err)
	}
	if !IsRetryableError(err) {
		t.Fatalf("idle timeout error = %v, want retryable", err)
	}
	if !IsFallbackEligibleError(err) {
		t.Fatalf("idle timeout error = %v, want fallback-eligible", err)
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("idle timeout error = %v, must not classify as an interrupted run", err)
	}
	if elapsed > time.Second {
		t.Fatalf("StreamChunks() took %v, want bounded by idle timeout", elapsed)
	}
	if text != "pa" {
		t.Fatalf("partial text = %q, want pa before the stall", text)
	}
	// The response was already opened and partial output emitted; provider-level
	// retry must not replay the request behind the caller's back.
	if got := calls.Load(); got != 1 {
		t.Fatalf("server calls = %d, want 1 after mid-stream stall", got)
	}
}

func TestStreamIdleTimeoutResetsOnData(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		for _, ch := range []string{"a", "b", "c", "d", "e", "f", "g"} {
			fmt.Fprintf(w, `data: {"choices":[{"index":0,"delta":{"content":%q}}]}`+"\n\n", ch)
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
			time.Sleep(55 * time.Millisecond)
		}
		fmt.Fprint(w, `data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`+"\n\n")
		fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer server.Close()

	// Total stream time (~385ms) exceeds the idle timeout (300ms); each gap
	// between chunks is well below it, so a correctly re-armed timer must let
	// the active stream finish.
	client := NewClient(Config{
		Provider:          ProviderOpenAI,
		BaseURL:           server.URL,
		Timeout:           time.Second,
		StreamTimeout:     3 * time.Second,
		StreamIdleTimeout: 300 * time.Millisecond,
	})
	var text string
	err := client.StreamChunks(context.Background(), MessageRequest{
		Model:    "test-model",
		Messages: []Message{{Role: "user", Content: []ContentBlock{{Type: "text", Text: "ping"}}}},
	}, func(chunk StreamChunk) error {
		if chunk.Type == "text_delta" {
			text += chunk.Text
		}
		return nil
	})
	if err != nil {
		t.Fatalf("StreamChunks() error = %v", err)
	}
	if text != "abcdefg" {
		t.Fatalf("streamed text = %q, want abcdefg", text)
	}
}

func TestNonStreamRequestIgnoresStreamHeaderTimeout(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Stream bool `json:"stream"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		time.Sleep(80 * time.Millisecond)
		if body.Stream {
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, `data: {"choices":[{"index":0,"delta":{"content":"ok"}}]}`+"\n\n")
			fmt.Fprint(w, `data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`+"\n\n")
			fmt.Fprint(w, "data: [DONE]\n\n")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":"chatcmpl-test","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`)
	}))
	defer server.Close()

	client := NewClient(Config{
		Provider:              ProviderOpenAI,
		BaseURL:               server.URL,
		Timeout:               500 * time.Millisecond,
		StreamTimeout:         2 * time.Second,
		ResponseHeaderTimeout: 30 * time.Millisecond,
	})
	// Non-streaming calls are bounded by Timeout, not by the streaming header
	// timeout: an 80ms header delay must still succeed here.
	resp, err := client.CreateMessage(context.Background(), MessageRequest{
		Model:    "test-model",
		Messages: []Message{{Role: "user", Content: []ContentBlock{{Type: "text", Text: "ping"}}}},
	})
	if err != nil {
		t.Fatalf("CreateMessage() error = %v, want success", err)
	}
	if len(resp.Content) == 0 || resp.Content[0].Text != "ok" {
		t.Fatalf("CreateMessage() content = %+v, want ok", resp.Content)
	}
	start := time.Now()
	err = client.StreamChunks(context.Background(), MessageRequest{
		Model:    "test-model",
		Messages: []Message{{Role: "user", Content: []ContentBlock{{Type: "text", Text: "ping"}}}},
	}, func(chunk StreamChunk) error { return nil })
	if err == nil {
		t.Fatal("StreamChunks() error = nil, want streaming response header timeout")
	}
	if elapsed := time.Since(start); elapsed > 300*time.Millisecond {
		t.Fatalf("StreamChunks() took %v, want bounded by 30ms header timeout", elapsed)
	}
}

func TestStreamIdleTimeoutRespectsParentCancel(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, `data: {"choices":[{"index":0,"delta":{"content":"pa"}}]}`+"\n\n")
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		select {
		case <-release:
		case <-time.After(2 * time.Second):
		}
	}))
	defer func() {
		close(release)
		server.Close()
	}()

	client := NewClient(Config{
		Provider:          ProviderOpenAI,
		BaseURL:           server.URL,
		Timeout:           time.Second,
		StreamTimeout:     5 * time.Second,
		StreamIdleTimeout: 2 * time.Second,
	})
	ctx, cancel := context.WithCancel(context.Background())
	start := time.Now()
	err := client.StreamChunks(ctx, MessageRequest{
		Model:    "test-model",
		Messages: []Message{{Role: "user", Content: []ContentBlock{{Type: "text", Text: "ping"}}}},
	}, func(chunk StreamChunk) error {
		if chunk.Type == "text_delta" && chunk.Text == "pa" {
			cancel()
		}
		return nil
	})
	if err == nil {
		t.Fatal("StreamChunks() error = nil, want context cancellation")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("StreamChunks() error = %v, want context.Canceled", err)
	}
	if errors.Is(err, ErrStreamIdleTimeout) {
		t.Fatalf("StreamChunks() error = %v, parent cancellation must win over idle timeout", err)
	}
	if IsRetryableError(err) {
		t.Fatalf("cancellation error = %v, want non-retryable", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("StreamChunks() took %v, want prompt cancellation", elapsed)
	}
}

func TestAnthropicTruncatedStreamIsRetryableInterruption(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer server.Close()

	client := NewClient(Config{
		Provider:      ProviderAnthropic,
		BaseURL:       server.URL,
		APIKey:        "test",
		Timeout:       time.Second,
		StreamTimeout: 2 * time.Second,
	})
	err := client.StreamChunks(context.Background(), MessageRequest{
		Model:    "test-model",
		Messages: []Message{{Role: "user", Content: []ContentBlock{{Type: "text", Text: "hi"}}}},
	}, func(chunk StreamChunk) error { return nil })
	if err == nil {
		t.Fatal("StreamChunks() error = nil, want truncated stream error")
	}
	if !errors.Is(err, ErrStreamInterrupted) {
		t.Fatalf("StreamChunks() error = %v, want ErrStreamInterrupted", err)
	}
	if !IsRetryableError(err) || !IsFallbackEligibleError(err) {
		t.Fatalf("truncated stream error = %v, want retryable and fallback-eligible", err)
	}
}
