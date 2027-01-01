package query

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/api"
	internalapi "github.com/expiol/pwnterm/internal/services/api"
)

type flakyCaller struct {
	mu        sync.Mutex
	models    []string
	failures  []error
	responses []*api.MessageResponse
	calls     int
}

func (f *flakyCaller) CreateMessage(_ context.Context, req api.MessageRequest) (*api.MessageResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.models = append(f.models, req.Model)
	if len(f.failures) >= f.calls {
		return nil, f.failures[f.calls-1]
	}
	idx := f.calls - len(f.failures) - 1
	if idx >= 0 && idx < len(f.responses) {
		return f.responses[idx], nil
	}
	return textResponse("ok"), nil
}

func (f *flakyCaller) StreamChunks(context.Context, api.MessageRequest, func(api.StreamChunk) error) error {
	return nil
}

func (f *flakyCaller) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *flakyCaller) requestModels() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.models...)
}

func runRetryEngine(t *testing.T, cfg QueryEngineConfig, promptText string) (ResultMessage, []map[string]string) {
	t.Helper()
	cfg.Cwd = t.TempDir()
	cfg.MaxTurns = 3
	engine := NewQueryEngine(cfg)
	output, err := engine.SubmitMessage(context.Background(), promptText)
	if err != nil {
		t.Fatalf("SubmitMessage: %v", err)
	}
	var result ResultMessage
	var systems []map[string]string
	for event := range output {
		switch msg := event.(type) {
		case SDKMessage:
			if msg.Type == "system" {
				if m, ok := msg.Message.(map[string]string); ok {
					systems = append(systems, m)
				}
			}
		case ResultMessage:
			result = msg
		}
	}
	return result, systems
}

func TestRunModelTurnRetriesTransientErrorsWithBackoff(t *testing.T) {
	caller := &flakyCaller{
		failures: []error{
			&internalapi.APIError{Status: 429, Message: "rate limit exceeded"},
			&internalapi.APIError{Status: 503, Message: "service temporarily unavailable"},
		},
		responses: []*api.MessageResponse{textResponse("recovered after retry")},
	}
	var sleeps []time.Duration
	policy := RetryPolicy{Enabled: true, MaxRetries: 3, BaseDelay: 10 * time.Millisecond, MaxDelay: 100 * time.Millisecond}
	result, events := runRetryEngine(t, QueryEngineConfig{
		ModelTargets: []ModelTarget{{ProfileName: "primary", Provider: "openai", ProviderID: "deepseek", Model: "deepseek-flash", PromptStyle: "relaxed", Caller: caller}},
		RetryPolicy:  policy,
		RetrySleep: func(_ context.Context, d time.Duration) error {
			sleeps = append(sleeps, d)
			return nil
		},
	}, "do the task")
	if result.IsError {
		t.Fatalf("result unexpectedly errored: %+v", result)
	}
	if caller.callCount() != 3 {
		t.Fatalf("model calls = %d, want 3 (2 retries + success)", caller.callCount())
	}
	if len(sleeps) != 2 || sleeps[0] != 10*time.Millisecond || sleeps[1] != 20*time.Millisecond {
		t.Fatalf("sleep delays = %v, want [10ms 20ms]", sleeps)
	}
	starts, ends := 0, 0
	for _, ev := range events {
		switch ev["subtype"] {
		case "auto_retry_start":
			starts++
			if ev["attempt"] == "" || ev["delay_ms"] == "" || ev["error_message"] == "" {
				t.Fatalf("retry start event missing fields: %+v", ev)
			}
		case "auto_retry_end":
			ends++
			if ev["success"] != "true" {
				t.Fatalf("retry end event = %+v, want success true", ev)
			}
		}
	}
	if starts != 2 || ends != 1 {
		t.Fatalf("retry events starts=%d ends=%d, want 2/1", starts, ends)
	}
}

func TestRunModelTurnRetryExhaustionFallsBackToNextProfile(t *testing.T) {
	primary := &flakyCaller{failures: []error{
		&internalapi.APIError{Status: 500, Message: "server error"},
		&internalapi.APIError{Status: 502, Message: "bad gateway"},
		&internalapi.APIError{Status: 503, Message: "unavailable"},
	}}
	secondary := &flakyCaller{responses: []*api.MessageResponse{textResponse("fallback answered")}}
	policy := RetryPolicy{Enabled: true, MaxRetries: 2, BaseDelay: time.Millisecond, MaxDelay: 10 * time.Millisecond}
	result, events := runRetryEngine(t, QueryEngineConfig{
		ModelTargets: []ModelTarget{
			{ProfileName: "primary", Provider: "openai", ProviderID: "openai", Model: "gpt-4o-mini", PromptStyle: "guarded", Caller: primary},
			{ProfileName: "backup", Provider: "openai", ProviderID: "deepseek", Model: "deepseek-flash", PromptStyle: "relaxed", Caller: secondary},
		},
		RetryPolicy: policy,
		RetrySleep:  func(context.Context, time.Duration) error { return nil },
	}, "do the task")
	if result.IsError {
		t.Fatalf("result unexpectedly errored: %+v", result)
	}
	if primary.callCount() != 3 {
		t.Fatalf("primary calls = %d, want initial + 2 retries", primary.callCount())
	}
	if secondary.callCount() != 1 {
		t.Fatalf("secondary calls = %d, want 1", secondary.callCount())
	}
	models := secondary.requestModels()
	if len(models) != 1 || models[0] != "deepseek-flash" {
		t.Fatalf("secondary model requests = %v, want deepseek-flash", models)
	}
	var sawFallback, sawRetryEndFail bool
	for _, ev := range events {
		if ev["subtype"] == "model_fallback" {
			sawFallback = true
			if ev["from_profile"] != "primary" || ev["to_profile"] != "backup" || ev["to_model"] != "deepseek-flash" {
				t.Fatalf("fallback event = %+v", ev)
			}
		}
		if ev["subtype"] == "auto_retry_end" && ev["success"] == "false" {
			sawRetryEndFail = true
		}
	}
	if !sawFallback {
		t.Fatalf("missing model_fallback event in %+v", events)
	}
	if !sawRetryEndFail {
		t.Fatalf("missing failure auto_retry_end after exhaustion in %+v", events)
	}
}

func TestRunModelTurnQuotaErrorSkipsRetryButFallsBack(t *testing.T) {
	primary := &flakyCaller{failures: []error{&internalapi.APIError{Status: 429, Message: "insufficient_quota"}}}
	secondary := &flakyCaller{responses: []*api.MessageResponse{textResponse("fallback ok")}}
	result, events := runRetryEngine(t, QueryEngineConfig{
		ModelTargets: []ModelTarget{
			{ProfileName: "primary", Provider: "openai", ProviderID: "openai", Model: "gpt-4o-mini", PromptStyle: "guarded", Caller: primary},
			{ProfileName: "backup", Provider: "openai", ProviderID: "deepseek", Model: "deepseek-flash", PromptStyle: "relaxed", Caller: secondary},
		},
		RetryPolicy: RetryPolicy{Enabled: true, MaxRetries: 3, BaseDelay: time.Millisecond, MaxDelay: 10 * time.Millisecond},
		RetrySleep:  func(context.Context, time.Duration) error { return nil },
	}, "do the task")
	if result.IsError {
		t.Fatalf("result unexpectedly errored: %+v", result)
	}
	if primary.callCount() != 1 {
		t.Fatalf("primary calls = %d, want 1 (quota error not retried)", primary.callCount())
	}
	sawFallback := false
	for _, ev := range events {
		if ev["subtype"] == "auto_retry_start" {
			t.Fatalf("quota error should not retry same provider: %+v", ev)
		}
		if ev["subtype"] == "model_fallback" {
			sawFallback = true
		}
	}
	if !sawFallback || secondary.callCount() != 1 {
		t.Fatalf("expected single fallback call; sawFallback=%v secondary=%d", sawFallback, secondary.callCount())
	}
}

func TestRunModelTurnNonRetryableFailureSkipsFallback(t *testing.T) {
	primary := &flakyCaller{failures: []error{&internalapi.APIError{Status: 400, Message: "malformed tool schema"}}}
	secondary := &flakyCaller{responses: []*api.MessageResponse{textResponse("should not run")}}
	result, events := runRetryEngine(t, QueryEngineConfig{
		ModelTargets: []ModelTarget{
			{ProfileName: "primary", Provider: "openai", ProviderID: "openai", Model: "gpt-4o-mini", PromptStyle: "guarded", Caller: primary},
			{ProfileName: "backup", Provider: "openai", ProviderID: "deepseek", Model: "deepseek-flash", PromptStyle: "relaxed", Caller: secondary},
		},
		RetryPolicy: RetryPolicy{Enabled: true, MaxRetries: 2, BaseDelay: time.Millisecond, MaxDelay: 10 * time.Millisecond},
		RetrySleep:  func(context.Context, time.Duration) error { return nil },
	}, "do the task")
	_ = result
	if primary.callCount() != 1 || secondary.callCount() != 0 {
		t.Fatalf("calls primary=%d secondary=%d, want 1/0", primary.callCount(), secondary.callCount())
	}
	sawError := false
	for _, ev := range events {
		if ev["subtype"] == "model_fallback" {
			t.Fatalf("unexpected fallback event for non-retryable 400: %+v", ev)
		}
		if ev["subtype"] == "error" && strings.Contains(ev["error"], "malformed tool schema") {
			sawError = true
		}
	}
	if !sawError {
		t.Fatalf("missing system error event with upstream message in %+v", events)
	}
}

func TestRunModelTurnExhaustedProviderTimeoutEmitsErrorNotInterrupted(t *testing.T) {
	timeoutErr := func() error {
		// Mirrors net/http ResponseHeaderTimeout / Client.Timeout: the error
		// chain contains context.DeadlineExceeded while the run context is
		// still alive.
		return fmt.Errorf("OpenAI API error: request timed out awaiting response headers: %w", context.DeadlineExceeded)
	}
	primary := &flakyCaller{failures: []error{timeoutErr(), timeoutErr(), timeoutErr()}}
	result, events := runRetryEngine(t, QueryEngineConfig{
		ModelTargets: []ModelTarget{{ProfileName: "primary", Provider: "openai", ProviderID: "deepseek", Model: "deepseek-flash", PromptStyle: "relaxed", Caller: primary}},
		RetryPolicy:  RetryPolicy{Enabled: true, MaxRetries: 2, BaseDelay: time.Millisecond, MaxDelay: 10 * time.Millisecond},
		RetrySleep:   func(context.Context, time.Duration) error { return nil },
	}, "do the task")
	if primary.callCount() != 3 {
		t.Fatalf("model calls = %d, want 3 (initial + 2 retries)", primary.callCount())
	}
	if result.Subtype != "error" || !result.IsError {
		t.Fatalf("result = %+v, want error result after provider timeout exhaustion", result)
	}
	if result.Subtype == "interrupted" {
		t.Fatal("provider timeout exhaustion must not be reported as a run interruption")
	}
	if !strings.Contains(result.Result, "timed out") {
		t.Fatalf("result text = %q, want provider timeout detail", result.Result)
	}
	retryStarts, interruptedEvents := 0, 0
	for _, ev := range events {
		if ev["subtype"] == "auto_retry_start" {
			retryStarts++
		}
		if ev["subtype"] == "interrupted" {
			interruptedEvents++
		}
	}
	if retryStarts != 2 {
		t.Fatalf("auto_retry_start events = %d, want 2", retryStarts)
	}
	if interruptedEvents != 0 {
		t.Fatalf("interrupted events = %d, want 0 for live run context", interruptedEvents)
	}
}

func TestQueryEngineContextDeadlineIsInterrupted(t *testing.T) {
	engine := NewQueryEngine(QueryEngineConfig{})
	engine.caller = cancelingCaller{}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()

	output, err := engine.SubmitMessage(ctx, "wait")
	if err != nil {
		t.Fatalf("SubmitMessage err = %v", err)
	}
	result := drainForResult(t, output)
	if result.Subtype != "interrupted" || !result.IsError {
		t.Fatalf("result = %+v, want interrupted error result for run-context deadline", result)
	}
}

func TestRunModelTurnIdleTimeoutFallsBackToNextProfile(t *testing.T) {
	idleErr := fmt.Errorf("%w: no data received: %w", internalapi.ErrStreamInterrupted, internalapi.ErrStreamIdleTimeout)
	primary := &flakyCaller{failures: []error{idleErr, idleErr, idleErr}}
	secondary := &flakyCaller{responses: []*api.MessageResponse{textResponse("fallback answered")}}
	result, events := runRetryEngine(t, QueryEngineConfig{
		ModelTargets: []ModelTarget{
			{ProfileName: "primary", Provider: "openai", ProviderID: "openai", Model: "gpt-4o-mini", PromptStyle: "guarded", Caller: primary},
			{ProfileName: "backup", Provider: "openai", ProviderID: "deepseek", Model: "deepseek-flash", PromptStyle: "relaxed", Caller: secondary},
		},
		RetryPolicy: RetryPolicy{Enabled: true, MaxRetries: 2, BaseDelay: time.Millisecond, MaxDelay: 10 * time.Millisecond},
		RetrySleep:  func(context.Context, time.Duration) error { return nil },
	}, "do the task")
	if result.IsError {
		t.Fatalf("result unexpectedly errored: %+v", result)
	}
	if primary.callCount() != 3 || secondary.callCount() != 1 {
		t.Fatalf("calls primary=%d secondary=%d, want 3/1", primary.callCount(), secondary.callCount())
	}
	sawFallback := false
	for _, ev := range events {
		if ev["subtype"] == "model_fallback" {
			sawFallback = true
			if !strings.Contains(ev["reason"], "stream idle timeout") {
				t.Fatalf("fallback reason = %q, want idle timeout detail", ev["reason"])
			}
		}
	}
	if !sawFallback {
		t.Fatalf("missing model_fallback event in %+v", events)
	}
}
