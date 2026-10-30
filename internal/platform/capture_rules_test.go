package platform

import (
	"context"
	"testing"
)

func TestCaptureRulesCRUDAndMatching(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)

	block, err := store.SaveCaptureRule(ctx, CaptureRule{Pattern: "*.cdn.example.com", Action: CaptureBlock, Note: "noise"})
	if err != nil {
		t.Fatalf("save rule: %v", err)
	}
	if block.ID == "" || block.Action != CaptureBlock {
		t.Fatalf("unexpected rule: %+v", block)
	}
	allow, err := store.SaveCaptureRule(ctx, CaptureRule{Pattern: "api.example.com", Action: CaptureAllow})
	if err != nil {
		t.Fatal(err)
	}
	rules, err := store.ListCaptureRules(ctx)
	if err != nil || len(rules) != 2 {
		t.Fatalf("rules = %+v, %v", rules, err)
	}

	if MatchCaptureHost(nil, "anything.example.com") != true {
		t.Fatal("no rules should record everything")
	}
	if MatchCaptureHost([]CaptureRule{block}, "img.cdn.example.com:443") {
		t.Fatal("blocked wildcard host should not record")
	}
	if !MatchCaptureHost([]CaptureRule{block}, "api.example.com") {
		t.Fatal("unrelated host should record")
	}
	// With an allow list present, only matching hosts pass; block still wins.
	rules = []CaptureRule{allow, block}
	if !MatchCaptureHost(rules, "api.example.com") {
		t.Fatal("allowlisted host should record")
	}
	if MatchCaptureHost(rules, "www.example.com") {
		t.Fatal("non-allowlisted host should be dropped")
	}
	if MatchCaptureHost(rules, "x.cdn.example.com") {
		t.Fatal("block should win over a broad allow")
	}
	if err := store.DeleteCaptureRule(ctx, allow.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetCaptureRule(ctx, allow.ID); err != ErrNotFound {
		t.Fatalf("deleted rule still present: %v", err)
	}
	if err := store.DeleteCaptureRule(ctx, "missing"); err != ErrNotFound {
		t.Fatalf("missing delete should be ErrNotFound, got %v", err)
	}
	if _, err := store.SaveCaptureRule(ctx, CaptureRule{Pattern: "x", Action: "nope"}); err == nil {
		t.Fatal("invalid action should fail")
	}
}
