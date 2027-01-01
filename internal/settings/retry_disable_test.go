package settings

import "testing"

func TestNoRetryDisablesProviderRetries(t *testing.T) {
	t.Setenv("PWNTERM_PROVIDER_MAX_RETRIES", "2")
	t.Setenv("PWNTERM_NO_RETRY", "1")
	t.Setenv("PWNTERM_RETRY_MAX", "")
	t.Setenv("PWNTERM_RETRY_DISABLED", "")

	eff := (&Config{}).Resolve(Overrides{})
	if eff.Retry.MaxRetries != 0 {
		t.Fatalf("agent retries = %d, want 0", eff.Retry.MaxRetries)
	}
	if eff.Retry.ProviderMaxRetries != 0 {
		t.Fatalf("provider retries = %d, want 0 when retries are disabled", eff.Retry.ProviderMaxRetries)
	}
}

func TestProviderRetriesDefaultToZeroAndEnvOverride(t *testing.T) {
	clean := []string{
		"PWNTERM_PROVIDER_MAX_RETRIES", "PWNTERM_NO_RETRY", "PWNTERM_RETRY_MAX",
		"PWNTERM_RETRY_DISABLED", "PWNTERM_RETRY_BASE_DELAY_MS", "PWNTERM_RETRY_MAX_DELAY_MS",
	}
	for _, name := range clean {
		t.Setenv(name, "")
	}
	if got := (&Config{}).Resolve(Overrides{}).Retry.ProviderMaxRetries; got != 0 {
		t.Fatalf("default provider retries = %d, want 0", got)
	}
	t.Setenv("PWNTERM_PROVIDER_MAX_RETRIES", "1")
	if got := (&Config{}).Resolve(Overrides{}).Retry.ProviderMaxRetries; got != 1 {
		t.Fatalf("env provider retries = %d, want 1", got)
	}
}
