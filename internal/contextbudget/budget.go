// Package contextbudget contains PwnTerm's token-native context-window and
// compaction budget helpers. All user-facing values are tokens, not characters.
package contextbudget

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

const (
	// DefaultHostedWindowTokens is the fallback model context window for hosted
	// APIs when neither model metadata nor an operator override is available.
	DefaultHostedWindowTokens = 128000
	// DefaultLocalWindowTokens is the fallback for localhost / self-hosted
	// OpenAI-compatible servers.
	DefaultLocalWindowTokens = 32768
	// DefaultReserveTokens mirrors pi's default headroom for the model response.
	DefaultReserveTokens = 16384
	// DefaultKeepRecentTokens mirrors pi's default recent conversation budget.
	DefaultKeepRecentTokens = 20000
	// MinWindowTokens is the smallest accepted explicit context window.
	MinWindowTokens = 2048
)

// Budget is the effective token budget after applying pi-style defaults and
// safety clamps. Limit is the auto-compaction trigger (Window - Reserve).
type Budget struct {
	Window     int
	Reserve    int
	KeepRecent int
	Limit      int
}

// Resolve normalizes configured token values. It mirrors pi's
// contextWindow/reserveTokens/keepRecentTokens model while keeping small local
// model windows usable: reserve and keepRecent are clamped so compaction can
// actually move context below the trigger threshold.
func Resolve(window, reserve, keepRecent int) Budget {
	if window <= 0 {
		window = DefaultHostedWindowTokens
	}
	if window < MinWindowTokens {
		window = MinWindowTokens
	}
	if reserve <= 0 {
		reserve = DefaultReserveTokens
	}
	if reserve*2 >= window {
		reserve = window / 4
	}
	if reserve < 256 {
		reserve = 256
	}
	if reserve >= window {
		reserve = window / 8
	}
	if keepRecent <= 0 {
		keepRecent = DefaultKeepRecentTokens
	}
	maxKeep := (window - reserve) / 2
	if maxKeep < 256 {
		maxKeep = 256
	}
	if keepRecent > maxKeep {
		keepRecent = maxKeep
	}
	return Budget{
		Window:     window,
		Reserve:    reserve,
		KeepRecent: keepRecent,
		Limit:      window - reserve,
	}
}

// ParseTokens parses a positive token count. It accepts plain integers plus
// human-friendly decimal suffixes: 300k / 1m / 1.5m (and comma separators).
func ParseTokens(raw string) (int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, fmt.Errorf("token count is required")
	}
	s = strings.ReplaceAll(s, ",", "")
	s = strings.ReplaceAll(s, "_", "")
	lower := strings.ToLower(s)
	multiplier := 1.0
	if strings.HasSuffix(lower, "k") {
		multiplier = 1000
		lower = strings.TrimSpace(strings.TrimSuffix(lower, "k"))
	} else if strings.HasSuffix(lower, "m") {
		multiplier = 1000000
		lower = strings.TrimSpace(strings.TrimSuffix(lower, "m"))
	}
	value, err := strconv.ParseFloat(lower, 64)
	if err != nil || math.IsNaN(value) || math.IsInf(value, 0) {
		return 0, fmt.Errorf("invalid token count %q", raw)
	}
	if value <= 0 {
		return 0, fmt.Errorf("token count must be greater than zero")
	}
	tokens := int(math.Round(value * multiplier))
	if tokens <= 0 {
		return 0, fmt.Errorf("token count must be greater than zero")
	}
	return tokens, nil
}

// FormatTokens renders a token count with thousands separators for UI output.
func FormatTokens(tokens int) string {
	if tokens < 0 {
		return "-" + FormatTokens(-tokens)
	}
	digits := strconv.Itoa(tokens)
	if len(digits) <= 3 {
		return digits
	}
	var b strings.Builder
	first := len(digits) % 3
	if first > 0 {
		b.WriteString(digits[:first])
		if len(digits) > first {
			b.WriteByte(',')
		}
	}
	for i := first; i < len(digits); i += 3 {
		if i > first {
			b.WriteByte(',')
		}
		b.WriteString(digits[i : i+3])
	}
	return b.String()
}
