package query

import (
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/api"
	"github.com/expiol/pwnterm/internal/types"
)

func TestTokenEstimatorOmitsStrippedHistoricalThinking(t *testing.T) {
	thinking := strings.Repeat("internal chain-of-thought ", 200)
	contentWith := mustMarshalJSON([]api.ContentBlock{
		{Type: "thinking", Thinking: thinking},
		{Type: "text", Text: "next action"},
	})
	contentWithout := mustMarshalJSON([]api.ContentBlock{{Type: "text", Text: "next action"}})
	withMsg := []types.Message{{Role: "assistant", Content: contentWith}}
	withoutMsg := []types.Message{{Role: "assistant", Content: contentWithout}}

	full := DefaultTokenEstimator().EstimateMessages(withMsg)
	effective := DefaultTokenEstimator()
	effective.OmitThinking = true
	got := effective.EstimateMessages(withMsg)
	want := effective.EstimateMessages(withoutMsg)
	if got != want {
		t.Fatalf("effective estimate with thinking = %d, without thinking = %d, want equal", got, want)
	}
	if full <= got {
		t.Fatalf("full estimate %d should exceed effective estimate %d", full, got)
	}
}

func TestEngineBaseEstimatorMarksDeepSeekHistoryThinkingOmitted(t *testing.T) {
	engine := NewQueryEngine(QueryEngineConfig{
		APIBaseURL:         "https://api.deepseek.com/v1",
		APIProvider:        "deepseek",
		UserSpecifiedModel: "deepseek-flash",
	})
	key, est := engine.baseTokenEstimator()
	if !est.OmitThinking {
		t.Fatalf("DeepSeek estimator did not omit stripped history thinking (key=%q)", key)
	}
	if !strings.Contains(key, "no-history-thinking") {
		t.Fatalf("calibration key %q missing omit marker", key)
	}
	t.Setenv("PWNTERM_REPLAY_HISTORY_REASONING", "1")
	key2, est2 := engine.baseTokenEstimator()
	if est2.OmitThinking {
		t.Fatalf("replay env should restore full history estimation (key=%q)", key2)
	}
}
