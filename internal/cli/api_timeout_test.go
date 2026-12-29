package cli

import (
	"testing"
	"time"
)

func TestAPITimeoutFromEnv(t *testing.T) {
	t.Setenv("PWNTERM_API_TIMEOUT", "")
	if got := apiTimeoutFromEnv("PWNTERM_API_TIMEOUT"); got != 0 {
		t.Fatalf("empty timeout = %v, want 0", got)
	}
	t.Setenv("PWNTERM_API_TIMEOUT", "45s")
	if got := apiTimeoutFromEnv("PWNTERM_API_TIMEOUT"); got != 45*time.Second {
		t.Fatalf("duration timeout = %v, want 45s", got)
	}
	t.Setenv("PWNTERM_API_TIMEOUT", "90")
	if got := apiTimeoutFromEnv("PWNTERM_API_TIMEOUT"); got != 90*time.Second {
		t.Fatalf("seconds timeout = %v, want 90s", got)
	}
	t.Setenv("PWNTERM_API_TIMEOUT", "bogus")
	if got := apiTimeoutFromEnv("PWNTERM_API_TIMEOUT"); got != 0 {
		t.Fatalf("invalid timeout = %v, want 0", got)
	}
}
