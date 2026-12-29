package query

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/api"
	internalapi "github.com/expiol/pwnterm/internal/services/api"
)

func TestTraceV2PromptCacheAndRetryMetadata(t *testing.T) {
	caller := &flakyCaller{
		failures:  []error{&internalapi.APIError{Status: 429, Message: "rate limit exceeded"}},
		responses: []*api.MessageResponse{textResponse("recovered after retry")},
	}
	var traces []TraceEvent
	cfg := QueryEngineConfig{
		ModelTargets: []ModelTarget{{
			ProfileName: "primary", Provider: "openai", ProviderID: "deepseek",
			Model: "deepseek-flash", PromptStyle: "relaxed", Caller: caller,
		}},
		RetryPolicy:   RetryPolicy{Enabled: true, MaxRetries: 2, BaseDelay: time.Millisecond, MaxDelay: 10 * time.Millisecond},
		RetrySleep:    func(context.Context, time.Duration) error { return nil },
		PromptStyle:   "relaxed",
		PromptProfile: "deepseek",
		WorkflowMode:  "recon",
		OnTrace: func(ev TraceEvent) {
			traces = append(traces, ev)
		},
	}
	result, _ := runRetryEngine(t, cfg, "inspect the in-scope target")
	if result.IsError {
		t.Fatalf("result unexpectedly errored: %+v", result)
	}
	var req, resp *TraceEvent
	for i := range traces {
		switch traces[i].Phase {
		case "request":
			if req == nil {
				req = &traces[i]
			}
		case "response":
			if resp == nil {
				resp = &traces[i]
			}
		}
	}
	if req == nil || resp == nil {
		t.Fatalf("missing request/response trace pair: %+v", traces)
	}
	if req.SchemaVersion != 2 || resp.SchemaVersion != 2 {
		t.Fatalf("trace schema version = %d/%d, want 2/2", req.SchemaVersion, resp.SchemaVersion)
	}
	if req.PromptStyle != "relaxed" || req.PromptProfile != "deepseek" || req.Workflow != "recon" || req.Provider != "deepseek" {
		t.Fatalf("prompt metadata missing: %+v", req)
	}
	if req.PromptHash == "" || req.MessagePrefixSHA256 == "" || req.RequestedModel != "deepseek-flash" {
		t.Fatalf("cache/model metadata missing: %+v", req)
	}
	if resp.AttemptCount != 2 || resp.RetryCount != 1 || resp.FallbackCount != 0 || resp.BackoffMs <= 0 {
		t.Fatalf("retry metadata = attempts:%d retries:%d fallbacks:%d backoff:%d", resp.AttemptCount, resp.RetryCount, resp.FallbackCount, resp.BackoffMs)
	}
	if resp.RespondingModel != "deepseek-flash" || resp.RequestedModel != "deepseek-flash" {
		t.Fatalf("model metadata = requested:%q responding:%q", resp.RequestedModel, resp.RespondingModel)
	}
	if resp.ErrorType != "" {
		t.Fatalf("successful retry left error_type=%q", resp.ErrorType)
	}
}

func TestTraceV2MessagePrefixStableAcrossAppendAndDetectsRewrite(t *testing.T) {
	msg := func(text string) api.Message {
		return api.Message{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: text}}}
	}
	messages := []api.Message{msg("m1"), msg("m2"), msg("m3"), msg("m4")}
	req := api.MessageRequest{Model: "deepseek-flash", Messages: messages}
	ev1 := traceRequest(req, "system", true, traceTokenInfo{})
	req.Messages = append(req.Messages, msg("m5"))
	ev2 := traceRequest(req, "system", true, traceTokenInfo{})
	if ev1.MessagePrefixSHA256 == "" || ev1.MessagePrefixSHA256 != ev2.MessagePrefixSHA256 {
		t.Fatalf("message prefix hash changed on append: %q vs %q", ev1.MessagePrefixSHA256, ev2.MessagePrefixSHA256)
	}
	req.Messages[0] = msg("rewritten")
	ev3 := traceRequest(req, "system", true, traceTokenInfo{})
	if ev3.MessagePrefixSHA256 == ev1.MessagePrefixSHA256 {
		t.Fatalf("message prefix hash did not change after history rewrite: %q", ev3.MessagePrefixSHA256)
	}
}

func TestTraceV2SanitizesErrorsAndEnforcesFileMode(t *testing.T) {
	req := api.MessageRequest{Model: "deepseek-flash"}
	ev := traceResponse(req, nil, time.Millisecond, fmt.Errorf("Authorization: Bearer sk-super-secret-123456 failed at https://user:pass@example.test/x"))
	if strings.Contains(ev.Error, "sk-super-secret") || strings.Contains(ev.Error, "Bearer sk-") || strings.Contains(ev.Error, "user:pass@") {
		t.Fatalf("trace error leaked sensitive material: %q", ev.Error)
	}
	if !strings.Contains(ev.Error, "[REDACTED]") || ev.ErrorType == "" {
		t.Fatalf("trace error was not classified/sanitized: %+v", ev)
	}

	path := filepath.Join(t.TempDir(), "trace.jsonl")
	if err := os.WriteFile(path, []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := WriteTraceEventFile(path, ev); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("trace file mode = %o, want 0600", info.Mode().Perm())
	}
}
