package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
)

const (
	wafPressureWindow       = 10 * time.Minute
	wafHistoryWindow        = 24 * time.Hour
	wafPressureMinBlocks    = 8
	wafPressureMinSample    = 12
	wafPressureRatioPercent = 60
)

func shouldRenderWAFPressure(p platform.TrafficPressureSummary) bool {
	if p.PersistentRootBlock {
		return true
	}
	if p.Total == 0 {
		return false
	}
	if p.WAFPunishHeaders > 0 || p.RootBlocked > 0 {
		return true
	}
	return p.Blockish >= wafPressureMinBlocks && p.Total >= wafPressureMinSample && p.BlockishPercent >= wafPressureRatioPercent
}

func renderWAFPressureSection(p platform.TrafficPressureSummary) string {
	if !shouldRenderWAFPressure(p) {
		return ""
	}
	age := "just now"
	if p.LastBlockAge > 0 {
		age = p.LastBlockAge.Round(time.Second).String() + " ago"
	}
	var b strings.Builder
	b.WriteString("# Shared Task WAF Pressure (live across concurrent runs)\n")
	if p.Total > 0 {
		fmt.Fprintf(&b, "Last %s of task traffic: %d/%d responses are WAF blocks (403/405/429/456, %d%%); %d have WAF punishment headers; %d root-path requests were blocked; most recent block %s.\n",
			p.Window.Round(time.Second), p.Blockish, p.Total, p.BlockishPercent, p.WAFPunishHeaders, p.RootBlocked, age)
	}
	if p.PersistentRootBlock {
		histAge := p.LastRootBlockAge.Round(time.Second).String()
		if p.LastRootBlockAge <= 0 {
			histAge = "just now"
		}
		fmt.Fprintf(&b, "Persistent WAF history (last %s): the most recent root-path response is still a WAF block (%s ago) with no clean root baseline since. Treat the egress IP/task as likely still punished even though the recent traffic window may be quiet; a quiet window is not evidence that a full-site penalty lifted.\n", p.HistoryWindow.Round(time.Second), histAge)
	}
	b.WriteString("This may be an egress-IP/task-wide WAF punishment window affecting other runs too. Repeated 403/405 on fresh paths are not new findings. Prefer offline analysis of already collected JS/traffic, pause low-value probes and retries, and use at most a single baseline check to test whether the penalty lifted; `force_retest` is for a specific unresolved lead, not to bypass this signal.")
	return b.String()
}

// wafPressureSection is appended to the live tail context on each turn so
// concurrent runs share a recent WAF-punishment signal without stale memory.
func (a *App) wafPressureSection(ctx context.Context) string {
	if a == nil || a.platform == nil {
		return ""
	}
	a.taskMu.RLock()
	task := a.task
	a.taskMu.RUnlock()
	if task == nil {
		return ""
	}
	now := time.Now()
	summary, err := a.platform.Store().TrafficPressureSummary(ctx, task.ID, now.Add(-wafPressureWindow), now)
	if err != nil {
		return ""
	}
	if persistent, age, herr := a.platform.Store().TrafficWAFHistory(ctx, task.ID, now.Add(-wafHistoryWindow), now); herr == nil {
		summary.HistoryWindow = wafHistoryWindow
		summary.PersistentRootBlock = persistent
		summary.LastRootBlockAge = age
	}
	return renderWAFPressureSection(summary)
}
