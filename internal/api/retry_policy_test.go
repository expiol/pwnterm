package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	internalapi "github.com/expiol/pwnterm/internal/services/api"
)

func TestIsRetryableErrorClassification(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"429", &internalapi.APIError{Status: 429, Message: "Too many requests"}, true},
		{"500", &internalapi.APIError{Status: 500, Message: "server error"}, true},
		{"529 provider pattern", &internalapi.APIError{Status: 529, Message: "overloaded"}, true},
		{"408", &internalapi.APIError{Status: 408, Message: "timeout"}, true},
		{"409", &internalapi.APIError{Status: 409, Message: "conflict"}, true},
		{"x-should-retry false overrides status", &internalapi.APIError{Status: 500, Message: "server error", Headers: map[string]string{"X-Should-Retry": "false"}}, false},
		{"x-should-retry true overrides 400", &internalapi.APIError{Status: 400, Message: "bad request", Headers: map[string]string{"X-Should-Retry": "true"}}, true},
		{"401 not retryable", &internalapi.APIError{Status: 401, Message: "invalid api key"}, false},
		{"403 not retryable", &internalapi.APIError{Status: 403, Message: "forbidden"}, false},
		{"400 not retryable", &internalapi.APIError{Status: 400, Message: "bad request"}, false},
		{"429 quota not retryable", &internalapi.APIError{Status: 429, Message: "insufficient_quota"}, false},
		{"usage limit pattern", &internalapi.APIError{Status: 429, Message: "Monthly usage limit reached"}, false},
		{"context overflow not retryable", &internalapi.APIError{Status: 400, Message: "context_length_exceeded"}, false},
		{"overloaded pattern", errors.New("provider returned error: overloaded_error"), true},
		{"stream interruption", errors.New("stream ended before message_stop"), true},
		{"connection error", &internalapi.APIConnectionError{Message: "connection refused"}, true},
		{"timeout error", &internalapi.APIConnectionTimeoutError{Message: "request timed out"}, true},
		{"context canceled", context.Canceled, false},
		{"deadline exceeded", context.DeadlineExceeded, true},
		{"unknown plain error", errors.New("something odd"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsRetryableError(tc.err); got != tc.want {
				t.Fatalf("IsRetryableError(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestIsFallbackEligibleErrorClassification(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"rate limit", &internalapi.APIError{Status: 429, Message: "too many requests"}, true},
		{"auth", &internalapi.APIError{Status: 401, Message: "invalid api key"}, true},
		{"not found", &internalapi.APIError{Status: 404, Message: "model not found"}, true},
		{"quota", &internalapi.APIError{Status: 429, Message: "insufficient_quota"}, true},
		{"bad request model", &internalapi.APIError{Status: 400, Message: "invalid model id"}, true},
		{"bad request generic", &internalapi.APIError{Status: 400, Message: "malformed tool schema"}, false},
		{"connection", &internalapi.APIConnectionError{Message: "connection refused"}, true},
		{"context canceled", context.Canceled, false},
		{"unknown", errors.New("odd"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsFallbackEligibleError(tc.err); got != tc.want {
				t.Fatalf("IsFallbackEligibleError(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestRetryDelayUsesServerHeadersAndExponentialCap(t *testing.T) {
	base := 100 * time.Millisecond
	maxDelay := time.Second
	if got := RetryDelay(1, nil, base, maxDelay); got != base {
		t.Fatalf("attempt 1 = %v, want %v", got, base)
	}
	if got := RetryDelay(2, nil, base, maxDelay); got != 2*base {
		t.Fatalf("attempt 2 = %v, want %v", got, 2*base)
	}
	if got := RetryDelay(10, nil, base, maxDelay); got != maxDelay {
		t.Fatalf("attempt cap = %v, want %v", got, maxDelay)
	}
	retryAfterMs := &internalapi.APIError{Status: 429, Message: "rate limited", Headers: map[string]string{"Retry-After-Ms": "25"}}
	if got := RetryDelay(1, retryAfterMs, base, maxDelay); got != 25*time.Millisecond {
		t.Fatalf("Retry-After-Ms delay = %v, want 25ms", got)
	}
	retryAfterSec := &internalapi.APIError{Status: 429, Message: "rate limited", Headers: map[string]string{"Retry-After": "2"}}
	if got := RetryDelay(1, retryAfterSec, base, maxDelay); got != maxDelay {
		t.Fatalf("Retry-After delay = %v, want capped %v", got, maxDelay)
	}
	retryAfterDate := &internalapi.APIError{Status: 429, Message: "rate limited", Headers: map[string]string{"Retry-After": time.Now().Add(3 * time.Second).UTC().Format(http.TimeFormat)}}
	if got := RetryDelay(1, retryAfterDate, base, 5*time.Second); got <= 0 || got > 5*time.Second {
		t.Fatalf("Retry-After HTTP date delay = %v, want within (0,5s]", got)
	}
}

func TestProviderLevelRetriesDefaultToZero(t *testing.T) {
	server := newCountingServer(t, http.StatusTooManyRequests, 3)
	defer server.Close()
	client := NewClient(Config{Provider: ProviderOpenAI, BaseURL: server.URL, Timeout: time.Second})
	_, err := client.CreateMessage(context.Background(), MessageRequest{
		Model:    "test-model",
		Messages: []Message{{Role: "user", Content: []ContentBlock{{Type: "text", Text: "ping"}}}},
	})
	if err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatalf("error = %v, want 429", err)
	}
	if server.Calls() != 1 {
		t.Fatalf("attempts = %d, want 1 (provider retries default 0)", server.Calls())
	}
}

type countingTestServer struct {
	*httptest.Server
	calls int32
}

func (s *countingTestServer) Calls() int32 { return atomic.LoadInt32(&s.calls) }

func newCountingServer(t *testing.T, status int, retryAfterSeconds int) *countingTestServer {
	t.Helper()
	cs := &countingTestServer{}
	cs.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&cs.calls, 1)
		w.Header().Set("Content-Type", "application/json")
		if retryAfterSeconds >= 0 {
			w.Header().Set("Retry-After", "0")
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"error":{"message":"Too many requests"}}`))
	}))
	return cs
}
