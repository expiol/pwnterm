package cli

import (
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/query"
)

func TestCacheHitRateMetricsMatchDSHDefinition(t *testing.T) {
	// DeepSeek/OpenAI inclusive prompt_tokens: 896 cached out of 8,576 total.
	deepseek := query.Usage{
		InputTokens:          8576,
		PromptTokens:         8576,
		OutputTokens:         2,
		CacheReadInputTokens: 896,
	}
	if got := usageMetricsPlain(deepseek); got != "↑7.7k ↓2 · cache 10.4%" {
		t.Fatalf("deepseek metrics = %q", got)
	}
	if got := usageDetailLine(deepseek); !strings.Contains(got, "cache: 10.4% hit") || !strings.Contains(got, "uncached 7,680") {
		t.Fatalf("deepseek detail = %q", got)
	}

	// Anthropic exclusive input_tokens: 500 uncached + 300 read + 100 write.
	anthropic := query.Usage{
		InputTokens:              500,
		PromptTokens:             900,
		OutputTokens:             50,
		CacheReadInputTokens:     300,
		CacheCreationInputTokens: 100,
	}
	if got := usageMetricsPlain(anthropic); got != "↑500 ↓50 · cache 33.3%" {
		t.Fatalf("anthropic metrics = %q", got)
	}
	if got := usageDetailLine(anthropic); !strings.Contains(got, "uncached 500") || !strings.Contains(got, "write 100") {
		t.Fatalf("anthropic detail = %q", got)
	}

	empty := query.Usage{}
	if got := usageMetricsPlain(empty); got != "" {
		t.Fatalf("empty metrics = %q, want empty", got)
	}
	if got := usageDetailLine(empty); got != "usage: —" {
		t.Fatalf("empty detail = %q", got)
	}
}

func TestUsageMetricsStyledAndEventDecode(t *testing.T) {
	usage := query.Usage{PromptTokens: 1000, InputTokens: 1000, OutputTokens: 20, CacheReadInputTokens: 800}
	styled := usageMetricsStyled(usage, func(code, text string) string { return code + text + ansiReset })
	for _, want := range []string{ansiCyan, "↑200", ansiGreen, "↓20", ansiGreen, "cache 80.0%"} {
		if !strings.Contains(styled, want) {
			t.Fatalf("styled metrics missing %q: %q", want, styled)
		}
	}
	decoded, ok := usageFromSystemEvent(map[string]string{
		"subtype": "usage", "prompt_tokens": "1000", "cache_read_tokens": "800",
		"cache_creation_tokens": "0", "output_tokens": "20",
	})
	if !ok || decoded.PromptTokens != 1000 || decoded.CacheReadInputTokens != 800 || decoded.OutputTokens != 20 {
		t.Fatalf("decoded usage = %+v ok=%v", decoded, ok)
	}
	if _, ok := usageFromSystemEvent(map[string]string{"subtype": "compacted"}); ok {
		t.Fatal("non-usage event decoded as usage")
	}
}

func TestSpinnerSuspendIsNestedAndRecoverable(t *testing.T) {
	if spinnerIsSuspended() {
		t.Fatal("spinner should start unsuspended")
	}
	resume1 := suspendActiveSpinner()
	resume2 := suspendActiveSpinner()
	if !spinnerIsSuspended() {
		t.Fatal("spinner should be suspended")
	}
	resume1()
	if !spinnerIsSuspended() {
		t.Fatal("nested suspend released too early")
	}
	resume2()
	if spinnerIsSuspended() {
		t.Fatal("spinner should resume after all releases")
	}
	// Extra releases must not underflow into a negative/unsuspended state.
	resume2()
	if spinnerIsSuspended() {
		t.Fatal("spinner suspension state corrupted")
	}
}
