package api

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestShouldRetryTransportErrors(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "timeout while awaiting headers",
			err:  errors.New(`Post "https://api.example.com/v1/chat/completions": context deadline exceeded (Client.Timeout exceeded while awaiting headers)`),
			want: true,
		},
		{
			name: "tls bad record mac",
			err:  errors.New(`Post "https://api.example.com/v1/chat/completions": local error: tls: bad record MAC`),
			want: true,
		},
		{
			name: "unexpected eof",
			err:  errors.New("unexpected EOF"),
			want: true,
		},
		{
			name: "non transient parse error",
			err:  errors.New("invalid request payload"),
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ShouldRetry(tt.err, nil); got != tt.want {
				t.Fatalf("ShouldRetry() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestShouldRetryStatusCodes(t *testing.T) {
	tests := []struct {
		name string
		err  *APIError
		want bool
	}{
		{"invalid credentials 401 not retried", &APIError{Status: 401, Message: "invalid api key"}, false},
		{"oauth revoked 403 retried", &APIError{Status: 403, Message: "OAuth token has been revoked"}, true},
		{"forbidden 403 not retried", &APIError{Status: 403, Message: "forbidden"}, false},
		{"rate limit 429 retried", &APIError{Status: 429, Message: "slow down"}, true},
		{"server error 500 retried", &APIError{Status: 500, Message: "boom"}, true},
		{"server-directed retry header overrides 401", &APIError{Status: 401, Headers: map[string]string{"X-Should-Retry": "true"}}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ShouldRetry(tt.err, nil); got != tt.want {
				t.Fatalf("ShouldRetry(status=%d) = %v, want %v", tt.err.Status, got, tt.want)
			}
		})
	}
}

func TestGetRateLimitResetDelayMs(t *testing.T) {
	future := float64(time.Now().Add(2*time.Second).UnixMilli()) / 1000
	err := &APIError{Status: 429, Headers: map[string]string{
		"Anthropic-Ratelimit-Unified-Reset": fmt.Sprintf("%.3f", future),
	}}
	got := GetRateLimitResetDelayMs(err)
	if got < 1000 || got > 2500 {
		t.Fatalf("GetRateLimitResetDelayMs() = %d, want ~2000ms", got)
	}
	if GetRateLimitResetDelayMs(&APIError{Status: 429}) != 0 {
		t.Fatal("missing reset header should yield 0")
	}
	if GetRateLimitResetDelayMs(nil) != 0 {
		t.Fatal("nil error should yield 0")
	}
}

// TestExecuteWithRetryHonorsResetWindow verifies a 429 carrying a reset window
// longer than the exponential backoff makes the retry wait for the window
// rather than hammering with the short backoff.
func TestExecuteWithRetryHonorsResetWindow(t *testing.T) {
	resetAt := float64(time.Now().Add(1100*time.Millisecond).UnixMilli()) / 1000
	attempts := 0
	start := time.Now()
	err := ExecuteWithRetry(context.Background(), func(attempt int) error {
		attempts++
		if attempts == 1 {
			return &APIError{Status: 429, Message: "slow down", Headers: map[string]string{
				"Anthropic-Ratelimit-Unified-Reset": fmt.Sprintf("%.3f", resetAt),
			}}
		}
		return nil
	}, &RetryOptions{MaxRetries: 3})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("ExecuteWithRetry() error = %v", err)
	}
	if attempts != 2 {
		t.Fatalf("attempts = %d, want 2", attempts)
	}
	// Exponential backoff for attempt 1 caps well under 700ms; waiting ~1s proves
	// the reset window was honored instead.
	if elapsed < 900*time.Millisecond {
		t.Fatalf("elapsed = %v, want >= ~1s (reset window honored)", elapsed)
	}
}
