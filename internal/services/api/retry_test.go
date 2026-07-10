package api

import (
	"errors"
	"testing"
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
