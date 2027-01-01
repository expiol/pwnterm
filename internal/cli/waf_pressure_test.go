package cli

import (
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
)

func TestShouldRenderWAFPressureUsesPunishOrBlockStorm(t *testing.T) {
	if shouldRenderWAFPressure(platform.TrafficPressureSummary{}) {
		t.Fatal("empty summary must not render")
	}
	if shouldRenderWAFPressure(platform.TrafficPressureSummary{Total: 10, Blockish: 4}) {
		t.Fatal("small block storm should not render")
	}
	if !shouldRenderWAFPressure(platform.TrafficPressureSummary{Total: 30, Blockish: 4, WAFPunishHeaders: 1}) {
		t.Fatal("any WAF punishment header should render")
	}
	if !shouldRenderWAFPressure(platform.TrafficPressureSummary{Total: 20, Blockish: 12, BlockishPercent: 60}) {
		t.Fatal("60% blockish storm should render")
	}
	if !shouldRenderWAFPressure(platform.TrafficPressureSummary{PersistentRootBlock: true}) {
		t.Fatal("persistent root block must render even when recent traffic is quiet")
	}
}

func TestRenderWAFPressureSectionSharesSignalAndAdvice(t *testing.T) {
	p := platform.TrafficPressureSummary{
		Window: 10 * time.Minute, Total: 40, Blockish: 25, BlockishPercent: 62,
		WAFPunishHeaders: 18, RootBlocked: 6, LastBlockAge: 15 * time.Second,
	}
	out := renderWAFPressureSection(p)
	for _, want := range []string{
		"Shared Task WAF Pressure",
		"25/40",
		"62%",
		"18 have WAF punishment headers",
		"6 root-path",
		"15s ago",
		"not new findings",
		"force_retest",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("pressure section missing %q:\n%s", want, out)
		}
	}
}

func TestRenderWAFPressureIncludesPersistentHistoryWhenQuiet(t *testing.T) {
	p := platform.TrafficPressureSummary{
		HistoryWindow: 24 * time.Hour, PersistentRootBlock: true, LastRootBlockAge: 8*time.Hour + 12*time.Minute,
	}
	out := renderWAFPressureSection(p)
	for _, want := range []string{
		"Shared Task WAF Pressure",
		"Persistent WAF history (last 24h0m0s)",
		"most recent root-path response is still a WAF block",
		"8h12m0s ago",
		"a quiet window is not evidence",
		"force_retest",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("persistent pressure section missing %q:\n%s", want, out)
		}
	}
}
