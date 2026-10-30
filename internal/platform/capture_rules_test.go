package platform

import (
	"context"
	"errors"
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
	if _, err := store.GetCaptureRule(ctx, allow.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted rule still present: %v", err)
	}
	if err := store.DeleteCaptureRule(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing delete should be ErrNotFound, got %v", err)
	}
	if _, err := store.SaveCaptureRule(ctx, CaptureRule{Pattern: "x", Action: "nope"}); err == nil {
		t.Fatal("invalid action should fail")
	}
}

func TestNotifyChannelCRUDAndDeliveries(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	channel, err := store.SaveNotifyChannel(ctx, NotifyChannel{
		Name: "安全群", Kind: "feishu", URL: "https://open.feishu.cn/hook/x", Secret: "s", Events: []string{"finding"}, Enabled: true,
	})
	if err != nil {
		t.Fatalf("save channel: %v", err)
	}
	if channel.ID == "" || !channel.Enabled || len(channel.Events) != 1 {
		t.Fatalf("unexpected channel: %+v", channel)
	}
	channels, err := store.ListNotifyChannels(ctx)
	if err != nil || len(channels) != 1 || channels[0].Events[0] != "finding" {
		t.Fatalf("list channels: %+v %v", channels, err)
	}
	channel.Enabled = false
	if _, err := store.SaveNotifyChannel(ctx, channel); err != nil {
		t.Fatal(err)
	}
	channels, _ = store.ListNotifyChannels(ctx)
	if channels[0].Enabled {
		t.Fatalf("enabled flag not updated: %+v", channels[0])
	}
	if _, err := store.AddNotifyDelivery(ctx, NotifyDelivery{ChannelID: channel.ID, Event: "finding", Status: "failed", Error: "boom"}); err != nil {
		t.Fatal(err)
	}
	deliveries, err := store.ListNotifyDeliveries(ctx, 10)
	if err != nil || len(deliveries) != 1 || deliveries[0].Status != "failed" {
		t.Fatalf("deliveries: %+v %v", deliveries, err)
	}
	if err := store.DeleteNotifyChannel(ctx, channel.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SaveNotifyChannel(ctx, NotifyChannel{Name: "x", URL: "not-a-url"}); err == nil {
		t.Fatal("missing URL scheme validation")
	}
}
