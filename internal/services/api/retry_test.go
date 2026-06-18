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
