package cli

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestStatusAndContextShowCacheHitRate(t *testing.T) {
	_ = setupEvalWorkspace(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp := map[string]any{
			"id":      "chatcmpl-cache",
			"object":  "chat.completion",
			"created": 1,
			"model":   "cache-test-model",
			"choices": []map[string]any{{
				"index":         0,
				"message":       map[string]any{"role": "assistant", "content": "cache reply"},
				"finish_reason": "stop",
			}},
			"usage": map[string]any{
				"prompt_tokens":           1000,
				"completion_tokens":       20,
				"total_tokens":            1020,
				"prompt_cache_hit_tokens": 800,
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	app := NewApp(&Config{
		Cwd:         t.TempDir(),
		Provider:    "openai",
		BaseURL:     server.URL + "/v1",
		APIKey:      "sk-cache-test",
		Model:       "cache-test-model",
		AutoApprove: true,
		PrintMode:   true,
		SessionID:   "session_cache_status",
		MaxTurns:    2,
	}, "test")
	if err := app.Initialize(); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	defer app.Shutdown()

	output, err := app.queryEngine.SubmitMessage(context.Background(), "hello cache")
	if err != nil {
		t.Fatalf("SubmitMessage: %v", err)
	}
	for range output {
	}
	usage := app.queryEngine.UsageSnapshot()
	if usage.PromptTokenCount() != 1000 || usage.CacheReadInputTokens != 800 || usage.OutputTokens != 20 {
		t.Fatalf("usage snapshot = %+v", usage)
	}

	status, handled, _ := app.handleSlash("/status")
	if !handled {
		t.Fatal("/status not handled")
	}
	for _, want := range []string{"cache: 80.0% hit", "read 800 / prompt 1,000", "uncached 200", "output 20", "tools: "} {
		if !strings.Contains(status, want) {
			t.Fatalf("/status missing %q:\n%s", want, status)
		}
	}

	ctxOut, handled, _ := app.handleSlash("/context")
	if !handled {
		t.Fatal("/context not handled")
	}
	for _, want := range []string{"cache: 80.0% hit", "tokenizer=", "read 800"} {
		if !strings.Contains(ctxOut, want) {
			t.Fatalf("/context missing %q:\n%s", want, ctxOut)
		}
	}

	// The turn footer uses the same DSH-style summary and omits unknown cost.
	u := app.newUI(false)
	u.out = &strings.Builder{}
	u.compactTurnFooter(1, 1200, 0, 0, "", usage)
	footer := u.out.(*strings.Builder).String()
	for _, want := range []string{"1 turns", "1.20s", "↑200 ↓20", "cache 80.0%"} {
		if !strings.Contains(footer, want) {
			t.Fatalf("turn footer missing %q: %q", want, footer)
		}
	}
	if strings.Contains(footer, "$") {
		t.Fatalf("unknown-price footer should omit cost: %q", footer)
	}

	// Known-priced models keep the cost segment alongside cache metrics.
	priced := app.newUI(false)
	priced.out = &strings.Builder{}
	priced.compactTurnFooter(2, 2500, 0.0123, 0, "USD", usage)
	pricedFooter := priced.out.(*strings.Builder).String()
	if !strings.Contains(pricedFooter, "$0.0123") || !strings.Contains(pricedFooter, "cache 80.0%") {
		t.Fatalf("priced footer = %q", pricedFooter)
	}

	cnyUI := app.newUI(false)
	cnyUI.out = &strings.Builder{}
	cnyUI.compactTurnFooter(1, 1200, 0.01475, 0.1047, "CNY", usage)
	cnyFooter := cnyUI.out.(*strings.Builder).String()
	if !strings.Contains(cnyFooter, "¥0.1047") || strings.Contains(cnyFooter, "$") {
		t.Fatalf("CNY footer = %q, want native CNY cost and no USD symbol", cnyFooter)
	}
}
