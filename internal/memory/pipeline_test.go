package memory

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"autopentest-go/internal/api"
)

type fixedTokenCounter struct{}

func (fixedTokenCounter) CountText(text string) int {
	if strings.TrimSpace(text) == "" {
		return 0
	}
	return len(strings.Fields(text))
}

func (c fixedTokenCounter) CountMessage(message api.Message) int {
	total := c.CountText(message.Role)
	for _, block := range message.Content {
		total += c.CountText(block.Type)
		total += c.CountText(block.Text)
		if text, ok := block.Content.(string); ok {
			total += c.CountText(text)
		}
	}
	return total
}

func TestContextBuilderHardBudgetDropsMemoryBeforeCurrentRequest(t *testing.T) {
	builder := newBudgetedContextBuilder(DefaultSettings(), fixedTokenCounter{})
	current := api.Message{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: "current request must stay intact"}}}
	req := BuildContextRequest{
		SessionID: "session-budget",
		Messages: []api.Message{
			{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: "old context"}}},
			current,
		},
		Budget: TokenBudget{
			MaxContextTokens:     8,
			ReservedOutputTokens: 0,
			MemoryBudgetTokens:   20,
			RecentWindowTokens:   2,
		},
	}
	candidates := []RankedMemory{{
		Entry: Entry{
			ID:              "memory-1",
			Scope:           "session",
			Category:        "preference",
			Text:            "very large memory should be removed first",
			Confidence:      0.9,
			SourceSessionID: req.SessionID,
		},
		Score: 1,
	}}

	bundle, messages, err := builder.Build(context.Background(), req, candidates)
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	if strings.Contains(messagesText(messages), "very large memory") {
		t.Fatalf("memory was kept despite hard budget: %#v", messages)
	}
	if !strings.Contains(messagesText(messages), "current request must stay intact") {
		t.Fatalf("current request was dropped: %#v", messages)
	}
	if !bundle.Degraded || (!strings.Contains(bundle.DegradedReason, "memory context dropped") && !strings.Contains(bundle.DegradedReason, "memories omitted")) {
		t.Fatalf("bundle degradation = %#v, want memory budget reason", bundle)
	}
}

func TestContextBuilderSlidingWindowPreservesNewestMessages(t *testing.T) {
	builder := newBudgetedContextBuilder(DefaultSettings(), fixedTokenCounter{})
	req := BuildContextRequest{
		SessionID: "session-window",
		Messages: []api.Message{
			{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: "old one"}}},
			{Role: "assistant", Content: []api.ContentBlock{{Type: "text", Text: "middle two"}}},
			{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: "newest three"}}},
			{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: "current four"}}},
		},
		Budget: TokenBudget{MaxContextTokens: 12, RecentWindowTokens: 5},
	}

	bundle, messages, err := builder.Build(context.Background(), req, nil)
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	text := messagesText(messages)
	if strings.Contains(text, "old one") || strings.Contains(text, "middle two") {
		t.Fatalf("old messages kept outside sliding window: %q", text)
	}
	if !strings.Contains(text, "newest three") || !strings.Contains(text, "current four") {
		t.Fatalf("newest/current messages missing: %q", text)
	}
	if !bundle.Degraded || !strings.Contains(bundle.DegradedReason, "sliding window") {
		t.Fatalf("bundle degradation = %#v, want sliding window reason", bundle)
	}
}

func TestContextBuilderDropsTranscriptWhenOnlyCurrentFits(t *testing.T) {
	builder := newBudgetedContextBuilder(DefaultSettings(), fixedTokenCounter{})
	req := BuildContextRequest{
		SessionID: "session-tight",
		Messages: []api.Message{
			{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: "old message should disappear"}}},
			{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: "current only"}}},
		},
		Budget: TokenBudget{MaxContextTokens: 3, RecentWindowTokens: 100},
	}

	bundle, messages, err := builder.Build(context.Background(), req, nil)
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	text := messagesText(messages)
	if strings.Contains(text, "old message") {
		t.Fatalf("old transcript kept despite zero remaining budget: %q", text)
	}
	if !strings.Contains(text, "current only") {
		t.Fatalf("current message missing: %q", text)
	}
	if !bundle.Degraded {
		t.Fatalf("bundle = %#v, want degraded sliding-window omission", bundle)
	}
}

func TestRetrieverFallsBackToRecentMemoriesWhenIndexesDegrade(t *testing.T) {
	service := newServiceForTest(t)
	sessionID := service.StartSession().ID
	_, err := service.UpsertMemory(context.Background(), Entry{
		Category:        "decision",
		Text:            "Use httpx before nuclei for live host probing",
		Confidence:      0.8,
		SourceSessionID: sessionID,
	}, "batch-fallback")
	if err != nil {
		t.Fatalf("UpsertMemory() error = %v", err)
	}
	retriever := newSessionRetriever(service.store, nil, nil)
	hits, err := retriever.Retrieve(context.Background(), RetrieveRequest{
		SessionID: sessionID,
		Query:     "What should run before nuclei?",
		Limit:     5,
	})
	if err != nil {
		t.Fatalf("Retrieve() error = %v", err)
	}
	if len(hits) == 0 || !strings.Contains(hits[0].Entry.Text, "httpx") {
		t.Fatalf("fallback hits = %#v, want recent httpx memory", hits)
	}
}

func TestRetrieverRankingUsesConfidenceRecencyAndCategory(t *testing.T) {
	service := newServiceForTest(t)
	sessionID := service.StartSession().ID
	old := time.Now().Add(-60 * 24 * time.Hour).UnixMilli()
	newer := time.Now().Add(-time.Hour).UnixMilli()
	oldEntry, err := service.UpsertMemory(context.Background(), Entry{
		ID:              "00000000-0000-4000-8000-000000000011",
		Category:        "session_fact",
		Text:            "scanner order includes nuclei",
		Confidence:      0.2,
		SourceSessionID: sessionID,
		CreatedAt:       old,
	}, "batch-ranking")
	if err != nil {
		t.Fatalf("UpsertMemory(old) error = %v", err)
	}
	newEntry, err := service.UpsertMemory(context.Background(), Entry{
		ID:              "00000000-0000-4000-8000-000000000012",
		Category:        "preference",
		Text:            "scanner order includes nuclei",
		Confidence:      0.95,
		SourceSessionID: sessionID,
		CreatedAt:       newer,
	}, "batch-ranking")
	if err != nil {
		t.Fatalf("UpsertMemory(new) error = %v", err)
	}
	_, _ = service.db.ExecContext(context.Background(), `UPDATE memories SET updated_at = ? WHERE id = ?`, old, oldEntry.ID)
	_, _ = service.db.ExecContext(context.Background(), `UPDATE memories SET updated_at = ? WHERE id = ?`, newer, newEntry.ID)
	hits, err := service.retriever.Retrieve(context.Background(), RetrieveRequest{
		SessionID: sessionID,
		Query:     "scanner order nuclei",
		Limit:     5,
	})
	if err != nil {
		t.Fatalf("Retrieve() error = %v", err)
	}
	if len(hits) < 2 || hits[0].Entry.ID != newEntry.ID {
		t.Fatalf("ranked hits = %#v, want high confidence recent preference first", hits)
	}
}

func TestCoordinatorBeginTurnPersistsAndBudgetsContext(t *testing.T) {
	service := newServiceForTest(t)
	sessionID := service.StartSession().ID
	_, err := service.UpsertMemory(context.Background(), Entry{
		Category:        "preference",
		Text:            "Prefer concise pentest summaries",
		Confidence:      0.9,
		SourceSessionID: sessionID,
	}, "batch-begin")
	if err != nil {
		t.Fatalf("UpsertMemory() error = %v", err)
	}
	user := api.Message{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: "How should I summarize results?"}}}
	result, err := service.coordinator.BeginTurn(context.Background(), BeginTurnRequest{
		SessionID:       sessionID,
		UserText:        "How should I summarize results?",
		HistoryMessage:  user,
		CurrentMessage:  user,
		Budget:          TokenBudget{MaxContextTokens: 200, MemoryBudgetTokens: 80, RecentWindowTokens: 80},
		PersistUserTurn: true,
	})
	if err != nil {
		t.Fatalf("BeginTurn() error = %v", err)
	}
	if len(result.Context.Memories) == 0 || !strings.Contains(result.Context.Text, "concise") {
		t.Fatalf("context = %#v, want injected concise memory", result.Context)
	}
	loaded, err := service.loadAPIMessages(sessionID)
	if err != nil {
		t.Fatalf("loadAPIMessages() error = %v", err)
	}
	if len(loaded) != 1 || !strings.Contains(messagesText(loaded), "summarize results") {
		t.Fatalf("persisted messages = %#v, want user history message", loaded)
	}
	if result.Context.TotalTokens != result.Context.MessageTokens || result.Context.MessageTokens == 0 || result.Context.TotalTokens > 200 {
		t.Fatalf("token accounting looks wrong: %#v", result.Context)
	}
}

func messagesText(messages []api.Message) string {
	var b strings.Builder
	for i, message := range messages {
		if i > 0 {
			b.WriteString("\n")
		}
		b.WriteString(message.Role)
		for _, block := range message.Content {
			if block.Text != "" {
				b.WriteString(" ")
				b.WriteString(block.Text)
			}
			if text, ok := block.Content.(string); ok {
				b.WriteString(" ")
				b.WriteString(text)
			}
		}
	}
	return b.String()
}

func TestTokenBudgetEffectiveValues(t *testing.T) {
	budget := TokenBudget{
		MaxContextTokens:     100,
		ReservedOutputTokens: 30,
		ReservedSystemTokens: 10,
		MemoryBudgetTokens:   80,
	}
	if got := budget.MaxInputTokens(); got != 60 {
		t.Fatalf("MaxInputTokens() = %d, want 60", got)
	}
	if got := budget.EffectiveMemoryBudget(DefaultSettings()); got != 60 {
		t.Fatalf("EffectiveMemoryBudget() = %d, want clamp to 60", got)
	}
	if got := fmt.Sprint(budget.EffectiveRecentWindow()); got == "" {
		t.Fatal("EffectiveRecentWindow() returned empty string representation")
	}
}
