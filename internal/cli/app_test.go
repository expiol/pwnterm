package cli

import (
	"testing"

	"github.com/expiol/pwnterm/internal/query"
)

func TestSDKSystemErrorText(t *testing.T) {
	got := sdkSystemErrorText(map[string]string{
		"subtype": "error",
		"error":   "Anthropic API error: x-api-key header is required",
	})
	if got != "Anthropic API error: x-api-key header is required" {
		t.Fatalf("sdkSystemErrorText() = %q", got)
	}
}

func TestSDKSystemErrorTextIgnoresNonErrors(t *testing.T) {
	got := sdkSystemErrorText(map[string]string{
		"subtype": "interrupted",
	})
	if got != "" {
		t.Fatalf("sdkSystemErrorText() = %q, want empty string", got)
	}
}

func TestResultErrorTextPrefersResult(t *testing.T) {
	got := resultErrorText(query.ResultMessage{
		Subtype: "max_turns_reached",
		Result:  "model stopped before completion",
	})
	if got != "model stopped before completion" {
		t.Fatalf("resultErrorText() = %q", got)
	}
}

func TestResultErrorTextFallsBackToSubtype(t *testing.T) {
	got := resultErrorText(query.ResultMessage{Subtype: "max_turns_reached"})
	if got != "max_turns_reached" {
		t.Fatalf("resultErrorText() = %q", got)
	}
}
