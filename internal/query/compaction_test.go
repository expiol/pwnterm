package query

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/api"
	internalapi "github.com/expiol/pwnterm/internal/services/api"
	"github.com/expiol/pwnterm/internal/types"
)

func testTextMessage(role, text string) types.Message {
	return types.Message{Role: role, Content: mustMarshalJSON([]map[string]string{{"type": "text", "text": text}})}
}

func testToolUseMessage(id, name, args string) types.Message {
	return types.Message{Role: "assistant", Content: mustMarshalJSON([]map[string]any{
		{"type": "tool_use", "id": id, "name": name, "input": json.RawMessage(args)},
	})}
}

func testToolResultMessage(id, content string) types.Message {
	return types.Message{Role: "user", Content: mustMarshalJSON([]map[string]any{
		{"type": "tool_result", "tool_use_id": id, "content": content},
	})}
}

func TestTokenEstimatorHandlesASCIIAndCJK(t *testing.T) {
	english := EstimateTextTokens(strings.Repeat("hello world ", 100))
	if english < 50 || english > 400 {
		t.Fatalf("English estimate = %d, want a plausible 50..400", english)
	}
	chinese := EstimateTextTokens(strings.Repeat("这是一个用于测试的中文句子", 100))
	englishSameChars := EstimateTextTokens(strings.Repeat("a", 1400))
	if chinese < 800 || chinese <= englishSameChars*2 {
		t.Fatalf("CJK estimate = %d, same-char ASCII = %d; CJK should be much larger", chinese, englishSameChars)
	}
	if got := EstimateTextTokens(""); got != 0 {
		t.Fatalf("empty estimate = %d", got)
	}
}

func TestCompactMessagesKeepsRecentToolPairAndSummarizesHistory(t *testing.T) {
	messages := []types.Message{
		testTextMessage("user", "Old reconnaissance request "+strings.Repeat("a", 4000)),
		testTextMessage("assistant", "Old answer "+strings.Repeat("b", 4000)),
		testToolUseMessage("call_old", "bash", `{"command":"old"}`),
		testToolResultMessage("call_old", strings.Repeat("c", 4000)),
		testTextMessage("user", "Current request"),
		testToolUseMessage("call_new", "FileRead", `{"target_file":"notes.txt"}`),
		testToolResultMessage("call_new", "fresh tool output"),
	}
	before := EstimateMessagesTokens(messages)
	target := before / 2
	if target < 200 {
		target = 200
	}
	compacted, stats := compactMessages(messages, target, 300)
	if !stats.Compacted {
		t.Fatalf("expected compaction, stats=%+v", stats)
	}
	if stats.AfterTokens >= stats.BeforeTokens {
		t.Fatalf("expected smaller context, before=%d after=%d", stats.BeforeTokens, stats.AfterTokens)
	}
	if len(compacted) >= len(messages) {
		t.Fatalf("expected fewer messages, got %d/%d", len(compacted), len(messages))
	}
	// The newest tool_use/tool_result pair must survive intact and in order.
	last := compacted[len(compacted)-1]
	if !messageContainsToolResult(last.Content) || !strings.Contains(string(last.Content), "fresh tool output") {
		t.Fatalf("recent tool_result missing: %s", last.Content)
	}
	prev := compacted[len(compacted)-2]
	if prev.Role != "assistant" || !strings.Contains(string(prev.Content), "call_new") {
		t.Fatalf("recent tool_use missing: %s", prev.Content)
	}
	var combined strings.Builder
	for _, msg := range compacted {
		combined.WriteString(string(msg.Content))
	}
	if !strings.Contains(combined.String(), "context compacted") {
		t.Fatal("compaction summary marker missing")
	}
	if !strings.Contains(combined.String(), "Old reconnaissance request") {
		t.Fatal("earlier context summary lost the user request heading")
	}
}

func TestCompactMessagesNoopWhenUnderBudget(t *testing.T) {
	messages := []types.Message{testTextMessage("user", "hi"), testTextMessage("assistant", "hello")}
	compacted, stats := compactMessages(messages, 5000, 300)
	if stats.Compacted {
		t.Fatalf("unexpected compaction: %+v", stats)
	}
	if len(compacted) != len(messages) {
		t.Fatalf("messages changed: %d", len(compacted))
	}
}

func TestContextSnapshotTrustsProviderUsagePlusTrailing(t *testing.T) {
	engine := NewQueryEngine(QueryEngineConfig{SessionID: "s"})
	engine.mutableMessages = []types.Message{
		testTextMessage("user", "first"),
		testTextMessage("assistant", "answer"),
	}
	system := "system prompt"
	prefix := EstimateTextTokens(system) + DefaultTokenEstimator().requestOverhead()
	trailing := testTextMessage("user", "next question with some detail")
	engine.appendMessages(trailing)
	engine.recordContextUsage(Usage{InputTokens: 500, PromptTokens: 900, OutputTokens: 100}, 1, prefix)
	got := engine.contextSnapshot(system, nil)
	want := 1000 + EstimateMessagesTokens([]types.Message{trailing})
	if got.Tokens != want {
		t.Fatalf("provider-usage snapshot = %d, want %d", got.Tokens, want)
	}
	if got.Source != "provider usage + estimate" {
		t.Fatalf("source = %q", got.Source)
	}
	// A changed system prompt/tool prefix should be reflected as a delta.
	got2 := engine.contextSnapshot(system+" extra system tokens here", nil)
	if got2.Tokens <= got.Tokens {
		t.Fatalf("prefix delta not reflected: before=%d after=%d", got.Tokens, got2.Tokens)
	}
}

func TestQueryEngineAutomaticCompactionEmitsTokenSystemEvent(t *testing.T) {
	caller := &scriptedCaller{responses: []*api.MessageResponse{textResponse("done")}}
	engine := NewQueryEngine(QueryEngineConfig{
		ContextWindowTokens:  8000,
		ContextReserveTokens: 1000,
		KeepRecentTokens:     500,
		SessionID:            "session_test",
	})
	engine.caller = caller
	engine.mutableMessages = []types.Message{
		testTextMessage("user", strings.Repeat("old-user ", 1200)),
		testTextMessage("assistant", strings.Repeat("old-assistant ", 1200)),
		testTextMessage("user", "latest question"),
	}

	output, err := engine.SubmitMessage(context.Background(), "next question")
	if err != nil {
		t.Fatal(err)
	}
	sawCompacted := false
	sawTokens := false
	for event := range output {
		if msg, ok := event.(SDKMessage); ok && msg.Type == "system" {
			if payload, ok := msg.Message.(map[string]string); ok && payload["subtype"] == "compacted" {
				sawCompacted = true
				if payload["before_tokens"] != "" && payload["after_tokens"] != "" && payload["reason"] == "threshold" {
					sawTokens = true
				}
			}
		}
	}
	if !sawCompacted || !sawTokens {
		t.Fatalf("expected token compaction event, sawCompacted=%v sawTokens=%v", sawCompacted, sawTokens)
	}
	status := engine.ContextStatus()
	if status.Compactions != 1 {
		t.Fatalf("compactions = %d, want 1", status.Compactions)
	}
	if status.Tokens <= 0 || status.Percent <= 0 || status.WindowTokens != 8000 || status.LimitTokens != 7000 {
		t.Fatalf("unexpected context status: %+v", status)
	}
}

func TestQueryEngineCompactNowUsesTokenBudget(t *testing.T) {
	engine := NewQueryEngine(QueryEngineConfig{
		ContextWindowTokens:  100000,
		ContextReserveTokens: 1000,
		KeepRecentTokens:     500,
		SessionID:            "s",
	})
	engine.mutableMessages = []types.Message{
		testTextMessage("user", strings.Repeat("x", 4000)),
		testTextMessage("assistant", strings.Repeat("y", 4000)),
		testTextMessage("user", strings.Repeat("z", 4000)),
	}
	stats := engine.CompactNow()
	if !stats.Compacted {
		t.Fatalf("CompactNow did not compact: %+v", stats)
	}
	if stats.AfterMessages >= stats.BeforeMessages || stats.AfterTokens >= stats.BeforeTokens {
		t.Fatalf("compaction did not reduce history: %+v", stats)
	}
	status := engine.ContextStatus()
	if status.Compactions != 1 || !status.LastCompaction.Compacted {
		t.Fatalf("status = %+v", status)
	}
}

type overflowOnceCaller struct {
	calls int
}

func (c *overflowOnceCaller) CreateMessage(_ context.Context, _ api.MessageRequest) (*api.MessageResponse, error) {
	c.calls++
	if c.calls == 1 {
		return nil, &internalapi.APIError{Status: 400, Message: "This model's maximum context length is 128000 tokens. context_length_exceeded"}
	}
	return textResponse("recovered after compaction"), nil
}

func (c *overflowOnceCaller) StreamChunks(context.Context, api.MessageRequest, func(api.StreamChunk) error) error {
	return nil
}

func TestQueryEngineOverflowRecoveryCompactsAndRetriesOnce(t *testing.T) {
	caller := &overflowOnceCaller{}
	engine := NewQueryEngine(QueryEngineConfig{
		ContextWindowTokens:  100000,
		ContextReserveTokens: 1000,
		KeepRecentTokens:     500,
		SessionID:            "overflow",
	})
	engine.caller = caller
	engine.mutableMessages = []types.Message{
		testTextMessage("user", strings.Repeat("old-user ", 1200)),
		testTextMessage("assistant", strings.Repeat("old-assistant ", 1200)),
		testTextMessage("user", "latest question"),
	}
	start := time.Now()
	output, err := engine.SubmitMessage(context.Background(), "please continue")
	if err != nil {
		t.Fatal(err)
	}
	var sawOverflowCompaction bool
	for event := range output {
		if msg, ok := event.(SDKMessage); ok && msg.Type == "system" {
			if payload, ok := msg.Message.(map[string]string); ok && payload["subtype"] == "compacted" && payload["reason"] == "overflow" {
				sawOverflowCompaction = true
			}
		}
	}
	if !sawOverflowCompaction {
		t.Fatal("overflow recovery did not emit a compaction event")
	}
	if caller.calls != 2 {
		t.Fatalf("caller calls = %d, want 2 (overflow + retry)", caller.calls)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("overflow recovery took unexpectedly long")
	}
	if status := engine.ContextStatus(); status.Compactions != 1 {
		t.Fatalf("compactions = %d, want 1; status=%+v", status.Compactions, status)
	}
}

func TestEngineEstimatorUsesActiveModelTokenizerProfile(t *testing.T) {
	deepseek := NewQueryEngine(QueryEngineConfig{ModelTargets: []ModelTarget{{
		ProviderID: "deepseek", BaseURL: "https://api.deepseek.com/v1", Model: "deepseek-flash",
	}}})
	openai := NewQueryEngine(QueryEngineConfig{ModelTargets: []ModelTarget{{
		ProviderID: "openai", BaseURL: "https://api.openai.com/v1", Model: "gpt-4.1-mini",
	}}})
	if got := deepseek.tokenEstimator().Profile.Name; got != "deepseek" {
		t.Fatalf("deepseek profile = %q", got)
	}
	if got := openai.tokenEstimator().Profile.Name; got != "openai" {
		t.Fatalf("openai profile = %q", got)
	}
	chinese := strings.Repeat("上下文预算测试", 100)
	dsTokens := deepseek.tokenEstimator().EstimateText(chinese)
	oaTokens := openai.tokenEstimator().EstimateText(chinese)
	if dsTokens >= oaTokens {
		t.Fatalf("model-specific CJK estimates = deepseek %d, openai %d; want deepseek lower", dsTokens, oaTokens)
	}
	// A fallback target switch changes the estimator used for the next request.
	deepseek.targets = append(deepseek.targets, ModelTarget{ProviderID: "openai", BaseURL: "https://api.openai.com/v1", Model: "gpt-4o"})
	deepseek.setActiveTarget(1)
	if got := deepseek.tokenEstimator().Profile.Name; got != "openai" {
		t.Fatalf("profile after fallback switch = %q, want openai", got)
	}
}

func TestContextSnapshotReportsProfileAndToolTokens(t *testing.T) {
	engine := NewQueryEngine(QueryEngineConfig{ModelTargets: []ModelTarget{{
		ProviderID: "deepseek", BaseURL: "https://api.deepseek.com/v1", Model: "deepseek-flash",
	}}})
	engine.mutableMessages = []types.Message{testTextMessage("user", "hello")}
	tools := []api.ToolDefinition{{
		Name:        "bash",
		Description: "run a command",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{"command": map[string]any{"type": "string"}}},
	}}
	snapshot := engine.contextSnapshot("system", tools)
	if snapshot.Profile != "deepseek" {
		t.Fatalf("snapshot profile = %q, want deepseek", snapshot.Profile)
	}
	if snapshot.ToolTokens <= 0 || snapshot.SystemTokens <= 0 || snapshot.MessageTokens <= 0 {
		t.Fatalf("snapshot breakdown missing tokens: %+v", snapshot)
	}
	est := engine.tokenEstimator()
	want := est.EstimateText("system") + est.EstimateTools(tools) + est.EstimateMessages(engine.mutableMessages) + est.requestOverhead()
	if snapshot.Tokens != want {
		t.Fatalf("snapshot tokens = %d, want %d", snapshot.Tokens, want)
	}
}

func TestTokenCalibrationLearnsMultiplicatively(t *testing.T) {
	key := "openai|https://api.openai.com/v1|gpt-4o"
	engine := NewQueryEngine(QueryEngineConfig{
		SessionID: "calib",
		ModelTargets: []ModelTarget{{
			ProviderID: "openai", BaseURL: "https://api.openai.com/v1", Model: "gpt-4o",
		}},
	})
	engine.updateTokenCalibration(key, 1600, 2000) // first observation: 0.8
	if got := engine.calibrationScale(key); got < 0.79 || got > 0.81 {
		t.Fatalf("initial calibration = %.3f, want 0.8", got)
	}
	// With scale 0.8, a perfect estimate of 1600 must keep the scale stable, not
	// decay toward 1.0.
	engine.updateTokenCalibration(key, 1600, 1600)
	if got := engine.calibrationScale(key); got < 0.79 || got > 0.81 {
		t.Fatalf("stable calibration = %.3f, want 0.8", got)
	}
	// A 10% overestimate at the current scale moves the target to 0.72 and EMA to 0.76.
	engine.updateTokenCalibration(key, 1440, 1600)
	if got := engine.calibrationScale(key); got < 0.75 || got > 0.77 {
		t.Fatalf("updated calibration = %.3f, want 0.76", got)
	}
	// Very small requests do not affect calibration.
	engine.updateTokenCalibration(key, 50, 100)
	if got := engine.calibrationScale(key); got < 0.75 || got > 0.77 {
		t.Fatalf("small-request calibration changed scale to %.3f", got)
	}
	// Estimator applies the learned scale.
	base := EstimateTextTokens(strings.Repeat("a", 400))
	scaled := engine.tokenEstimator().EstimateText(strings.Repeat("a", 400))
	if scaled >= base {
		t.Fatalf("calibrated estimate %d should be below base %d", scaled, base)
	}
}

func TestExtractWorldGraphIDs(t *testing.T) {
	text := "found finding fnd_cafe00000002 and evidence evd_123456789abc; retry hypothesis hyp_abcd, traffic trf_1111"
	ids := extractWorldGraphIDs(text)
	want := map[string]bool{"fnd_cafe00000002": true, "evd_123456789abc": true, "hyp_abcd": true, "trf_1111": true}
	for _, id := range ids {
		if !want[id] {
			t.Fatalf("unexpected id %q", id)
		}
		delete(want, id)
	}
	if len(want) != 0 {
		t.Fatalf("missing ids %v", want)
	}
}

func TestCompactionSummaryPreservesWorldGraphIDs(t *testing.T) {
	messages := []types.Message{
		testTextMessage("user", "goal touching ast_deadbeef0001"),
		testToolUseMessage("call_1", "bash", `{"command":"run"}`),
		testToolResultMessage("call_1", "found fnd_cafe00000002 and evd_123456789abc "+strings.Repeat("x", 300)),
	}
	summary := buildCompactionSummary(messages, 900, DefaultTokenEstimator())
	if !strings.Contains(summary, "Preserved World Graph IDs") {
		t.Fatalf("summary missing ID line: %s", summary)
	}
	for _, id := range []string{"ast_deadbeef0001", "fnd_cafe00000002", "evd_123456789abc"} {
		if !strings.Contains(summary, id) {
			t.Fatalf("summary missing %s: %s", id, summary)
		}
	}
}

func TestCompactionSummaryGoalAnchorPriority(t *testing.T) {
	dropped := []types.Message{
		testTextMessage("user", "Original goal: verify SQLi on api.example.com/login"),
		testTextMessage("assistant", strings.Repeat("long intermediate ", 60)),
		testTextMessage("user", strings.Repeat("another intermediate ", 60)),
	}
	summary := buildCompactionSummary(dropped, 220, DefaultTokenEstimator())
	if !strings.Contains(summary, "verify SQLi") {
		t.Fatalf("goal anchor dropped under tight budget: %s", summary)
	}
}

func TestCompactionOversizedToolResultEmergencyCap(t *testing.T) {
	huge := strings.Repeat("H", 200000)
	messages := []types.Message{
		testTextMessage("user", "please scan"),
		testToolResultMessage("call_big", huge),
	}
	compacted, stats := compactMessages(messages, 500, 100)
	if !stats.Compacted {
		t.Fatalf("expected emergency cap compaction: %+v", stats)
	}
	var joined strings.Builder
	for _, m := range compacted {
		joined.WriteString(string(m.Content))
	}
	if !strings.Contains(joined.String(), "truncated oversized tool_result") {
		t.Fatalf("oversized tool_result not capped")
	}
	if joined.Len() > 100000 {
		t.Fatalf("oversized content not reduced: %d bytes", joined.Len())
	}
}

func TestMaybeCompactZeroProgressGuardUsesMessageCount(t *testing.T) {
	engine := NewQueryEngine(QueryEngineConfig{
		ContextWindowTokens:  2000,
		ContextReserveTokens: 500,
		KeepRecentTokens:     400,
		SessionID:            "osc",
	})
	engine.mutableMessages = []types.Message{testTextMessage("user", strings.Repeat("x", 10000))}
	engine.lastNoProgressMsgs = 1
	stats := engine.maybeCompact("sys", nil)
	if stats.Compacted || stats.RemovedMessages != 0 {
		t.Fatalf("guarded maybeCompact should short-circuit: %+v", stats)
	}
}
