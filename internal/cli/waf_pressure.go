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
	wafPressureMinBlocks    = 8
	wafPressureMinSample    = 12
	wafPressureRatioPercent = 60
)

func shouldRenderWAFPressure(p platform.TrafficPressureSummary) bool {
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
	fmt.Fprintf(&b, "Last %s of task traffic: %d/%d responses are 403/405/429 (%d%%); %d have WAF punishment headers; %d root-path requests were blocked; most recent block %s.\n",
		p.Window.Round(time.Second), p.Blockish, p.Total, p.BlockishPercent, p.WAFPunishHeaders, p.RootBlocked, age)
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
	return renderWAFPressureSection(summary)
}
