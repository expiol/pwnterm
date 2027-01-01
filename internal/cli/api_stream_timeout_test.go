package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/api"
	servicesapi "github.com/expiol/pwnterm/internal/services/api"
	"github.com/expiol/pwnterm/internal/settings"
)

func TestNewAPIClientWiresResponseHeaderTimeoutFromEnv(t *testing.T) {
	t.Setenv("PWNTERM_API_TIMEOUT", "1s")
	t.Setenv("PWNTERM_STREAM_TIMEOUT", "5s")
	t.Setenv("PWNTERM_RESPONSE_HEADER_TIMEOUT", "40ms")
	t.Setenv("PWNTERM_STREAM_IDLE_TIMEOUT", "250ms")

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

	app := &App{}
	client := app.newAPIClient(settings.Effective{
		Provider: "openai",
		BaseURL:  server.URL,
		Model:    "test-model",
	})
	start := time.Now()
	err := client.StreamChunks(context.Background(), api.MessageRequest{
		Model:    "test-model",
		Messages: []api.Message{{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: "ping"}}}},
	}, func(chunk api.StreamChunk) error { return nil })
	if err == nil {
		t.Fatal("StreamChunks() error = nil, want response header timeout")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "timeout") {
		t.Fatalf("StreamChunks() error = %v, want timeout", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("StreamChunks() took %v, want bounded by env response header timeout", elapsed)
	}
}

func TestNewAPIClientWiresStreamIdleTimeoutFromEnv(t *testing.T) {
	t.Setenv("PWNTERM_API_TIMEOUT", "1s")
	t.Setenv("PWNTERM_STREAM_TIMEOUT", "5s")
	t.Setenv("PWNTERM_RESPONSE_HEADER_TIMEOUT", "1s")
	t.Setenv("PWNTERM_STREAM_IDLE_TIMEOUT", "60ms")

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

	app := &App{}
	client := app.newAPIClient(settings.Effective{
		Provider: "openai",
		BaseURL:  server.URL,
		Model:    "test-model",
	})
	start := time.Now()
	err := client.StreamChunks(context.Background(), api.MessageRequest{
		Model:    "test-model",
		Messages: []api.Message{{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: "ping"}}}},
	}, func(chunk api.StreamChunk) error { return nil })
	if err == nil {
		t.Fatal("StreamChunks() error = nil, want idle timeout")
	}
	if !errors.Is(err, servicesapi.ErrStreamIdleTimeout) {
		t.Fatalf("StreamChunks() error = %v, want ErrStreamIdleTimeout", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("StreamChunks() took %v, want bounded by env idle timeout", elapsed)
	}
}
