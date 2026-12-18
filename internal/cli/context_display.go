package cli

import (
	"fmt"

	"github.com/expiol/pwnterm/internal/contextbudget"
	"github.com/expiol/pwnterm/internal/query"
)

// contextStatusCompact formats current token occupancy for /status and the
// runtime banner: e.g. "8,421 / 1,048,576 tokens (0%) · 1 messages".
func contextStatusCompact(status query.ContextStatus) string {
	return fmt.Sprintf("%s / %s tokens (%d%%) · %d messages",
		contextbudget.FormatTokens(status.Tokens),
		contextbudget.FormatTokens(status.WindowTokens),
		status.Percent,
		status.Messages)
}

// contextStatusDetail formats the full token budget breakdown for /context.
func contextStatusDetail(status query.ContextStatus, usage query.Usage) string {
	source := status.WindowSource
	if source == "" {
		source = "config"
	}
	usageSource := status.Source
	if usageSource == "" {
		usageSource = "token estimate"
	}
	text := fmt.Sprintf("context: %s / %s tokens (%d%%) · %d messages · compactions=%d\n",
		contextbudget.FormatTokens(status.Tokens),
		contextbudget.FormatTokens(status.WindowTokens),
		status.Percent,
		status.Messages,
		status.Compactions)
	text += fmt.Sprintf("window: %s tokens (%s) · auto-compact limit %s · reserve %s · keep recent %s\n",
		contextbudget.FormatTokens(status.WindowTokens),
		source,
		contextbudget.FormatTokens(status.LimitTokens),
		contextbudget.FormatTokens(status.ReserveTokens),
		contextbudget.FormatTokens(status.KeepRecentTokens))
	profile := status.TokenProfile
	if profile == "" {
		profile = "default"
	}
	if status.EstimateScale > 0 && status.EstimateScale != 1 {
		profile = fmt.Sprintf("%s (calibrated ×%.2f)", profile, status.EstimateScale)
	}
	text += fmt.Sprintf("tokens: system ≈%s · tools ≈%s · messages ≈%s · tokenizer=%s · source=%s\n",
		contextbudget.FormatTokens(status.SystemTokens),
		contextbudget.FormatTokens(status.ToolTokens),
		contextbudget.FormatTokens(status.MessageTokens),
		profile,
		usageSource)
	if status.LastCompaction.Compacted {
		text += fmt.Sprintf("last compaction: %d → %d messages · %s → %s tokens\n",
			status.LastCompaction.BeforeMessages,
			status.LastCompaction.AfterMessages,
			contextbudget.FormatTokens(status.LastCompaction.BeforeTokens),
			contextbudget.FormatTokens(status.LastCompaction.AfterTokens))
	}
	text += usageDetailLine(usage)
	return text
}
