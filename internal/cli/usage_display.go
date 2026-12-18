package cli

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/expiol/pwnterm/internal/contextbudget"
	"github.com/expiol/pwnterm/internal/query"
)

// formatCompactTokenCount renders a token count for footers: 980 -> "980",
// 7,680 -> "7.7k", 1,048,576 -> "1.05M".
func formatCompactTokenCount(n int) string {
	if n < 0 {
		return "-" + formatCompactTokenCount(-n)
	}
	switch {
	case n < 1000:
		return strconv.Itoa(n)
	case n < 1_000_000:
		return fmt.Sprintf("%.1fk", float64(n)/1000)
	default:
		return fmt.Sprintf("%.2fM", float64(n)/1_000_000)
	}
}

// cacheRatePercent formats the prompt-cache hit rate. The denominator is the
// normalized total prompt token count (uncached input + cache read + cache
// write), matching DeepSeek Harness's cacheRead / prompt-total definition.
func cacheRatePercent(usage query.Usage) string {
	if usage.PromptTokenCount() <= 0 {
		return "—"
	}
	return fmt.Sprintf("%.1f%%", usage.CacheHitRate())
}

func cacheRateColor(rate float64) string {
	switch {
	case rate >= 70:
		return ansiGreen
	case rate >= 30:
		return ansiYellow
	default:
		return ansiGray
	}
}

// usageMetricsPlain renders the DSH-style compact token/cache footer:
// "↑7.7k ↓2 · cache 10.4%". It returns "" when no usage exists yet.
func usageMetricsPlain(usage query.Usage) string {
	if usage.PromptTokenCount() <= 0 && usage.OutputTokens <= 0 {
		return ""
	}
	return fmt.Sprintf("↑%s ↓%s · cache %s",
		formatCompactTokenCount(usage.UncachedInputTokens()),
		formatCompactTokenCount(usage.OutputTokens),
		cacheRatePercent(usage))
}

// usageMetricsStyled renders usageMetricsPlain with cyan input, green output
// and a severity-colored cache rate. style must respect the ui/editor color
// setting (pass u.style or e.style).
func usageMetricsStyled(usage query.Usage, style func(code, text string) string) string {
	if usage.PromptTokenCount() <= 0 && usage.OutputTokens <= 0 {
		return ""
	}
	inPart := style(ansiBold+ansiCyan, "↑"+formatCompactTokenCount(usage.UncachedInputTokens()))
	outPart := style(ansiBold+ansiGreen, "↓"+formatCompactTokenCount(usage.OutputTokens))
	sep := style(ansiGray, " · ")
	rate := usage.CacheHitRate()
	cacheText := "cache " + cacheRatePercent(usage)
	cacheColor := ansiGray
	if usage.PromptTokenCount() > 0 {
		cacheColor = cacheRateColor(rate)
	}
	return inPart + " " + outPart + sep + style(cacheColor, cacheText)
}

// usageDetailLine renders exact cache/token accounting for /status and
// /context. It returns "" when no usage is available.
func usageDetailLine(usage query.Usage) string {
	if usage.PromptTokenCount() <= 0 && usage.OutputTokens <= 0 {
		return "usage: —"
	}
	return fmt.Sprintf("cache: %s hit · read %s / prompt %s · write %s · uncached %s · output %s · context %s",
		cacheRatePercent(usage),
		contextbudget.FormatTokens(usage.CacheReadInputTokens),
		contextbudget.FormatTokens(usage.PromptTokenCount()),
		contextbudget.FormatTokens(usage.CacheCreationInputTokens),
		contextbudget.FormatTokens(usage.UncachedInputTokens()),
		contextbudget.FormatTokens(usage.OutputTokens),
		contextbudget.FormatTokens(usage.ContextTokens()))
}

// usageFromSystemEvent decodes the lightweight "usage" system event emitted
// after each model response so TUI footers can update mid-turn.
func usageFromSystemEvent(ev map[string]string) (query.Usage, bool) {
	if strings.TrimSpace(ev["subtype"]) != "usage" {
		return query.Usage{}, false
	}
	parse := func(key string) int {
		n, _ := strconv.Atoi(strings.TrimSpace(ev[key]))
		return n
	}
	usage := query.Usage{
		PromptTokens:             parse("prompt_tokens"),
		CacheReadInputTokens:     parse("cache_read_tokens"),
		CacheCreationInputTokens: parse("cache_creation_tokens"),
		OutputTokens:             parse("output_tokens"),
	}
	usage.InputTokens = usage.PromptTokens
	if usage.PromptTokenCount() <= 0 && usage.OutputTokens <= 0 {
		return query.Usage{}, false
	}
	return usage, true
}
