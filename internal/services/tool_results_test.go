package services

import (
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/constants"
)

func TestTruncateToolResultContentKeepsSmallOutput(t *testing.T) {
	got := TruncateToolResultContent("small output", constants.DefaultMaxResultSizeChars)
	if got != "small output" {
		t.Fatalf("content = %q, want unchanged", got)
	}
}

func TestTruncateToolResultContentCapsLargeOutput(t *testing.T) {
	input := strings.Repeat("x", constants.DefaultMaxResultSizeChars+1000)

	got := TruncateToolResultContent(input, constants.DefaultMaxResultSizeChars)
	if len([]rune(got)) > constants.DefaultMaxResultSizeChars {
		t.Fatalf("content length = %d, want <= %d", len([]rune(got)), constants.DefaultMaxResultSizeChars)
	}
	if !strings.Contains(got, "tool result truncated") {
		t.Fatalf("content missing truncation notice")
	}
	if !strings.Contains(got, "original length 51000 characters") {
		t.Fatalf("content missing original length: %q", got[len(got)-160:])
	}
}

func TestTruncateToolResultContentRespectsSmallerToolLimit(t *testing.T) {
	got := TruncateToolResultContent(strings.Repeat("x", 200), 80)
	if len([]rune(got)) > 80 {
		t.Fatalf("content length = %d, want <= 80", len([]rune(got)))
	}
	if !strings.Contains(got, "tool result truncated") {
		t.Fatalf("content missing truncation notice")
	}
}

func TestTruncateToolResultContentStringifiesNonString(t *testing.T) {
	got := TruncateToolResultContent(map[string]int{"count": 3}, constants.DefaultMaxResultSizeChars)
	if !strings.Contains(got, "count") || !strings.Contains(got, "3") {
		t.Fatalf("content = %q, want stringified map", got)
	}
}
