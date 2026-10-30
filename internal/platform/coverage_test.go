package platform

import (
	"context"
	"testing"
)

func TestTaskCoverage(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "coverage"})
	if err != nil {
		t.Fatal(err)
	}
	assets := []Asset{
		{TaskID: task.ID, Type: AssetDomain, Value: "example.com"},
		{TaskID: task.ID, Type: AssetURL, Value: "https://a.example.com/login", URL: "https://a.example.com/login"},
		{TaskID: task.ID, Type: AssetDomain, Value: "api.example.com"},
		{TaskID: task.ID, Type: AssetIP, Value: "10.0.0.1", IP: "10.0.0.1"},
		{TaskID: task.ID, Type: AssetDomain, Value: "orphan.example.org"},
	}
	for _, asset := range assets {
		if _, err := store.UpsertAsset(ctx, asset); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.AddTraffic(ctx, Traffic{TaskID: task.ID, Method: "GET", URL: "https://a.example.com/login", Host: "a.example.com"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateFinding(ctx, Finding{TaskID: task.ID, Title: "auth bypass", Severity: "high", Target: "api.example.com"}); err != nil {
		t.Fatal(err)
	}

	coverage, err := store.TaskCoverage(ctx, task.ID)
	if err != nil {
		t.Fatalf("coverage: %v", err)
	}
	// example.com is covered through the child host; a.example.com by traffic;
	// api.example.com by the finding; the IP and orphan stay untested.
	if coverage.Total != 5 || coverage.Tested != 3 || coverage.Untested != 2 {
		t.Fatalf("coverage wrong: %+v", coverage)
	}
	if coverage.Ratio < 0.59 || coverage.Ratio > 0.61 {
		t.Fatalf("ratio wrong: %f", coverage.Ratio)
	}
	untested := map[string]bool{}
	for _, asset := range coverage.UntestedAssets {
		untested[asset.Value] = true
	}
	if !untested["10.0.0.1"] || !untested["orphan.example.org"] || untested["example.com"] {
		t.Fatalf("untested set wrong: %+v", untested)
	}

	// Empty task reports zero coverage without error.
	empty, _ := store.CreateTask(ctx, CreateTaskInput{Goal: "empty"})
	coverage, err = store.TaskCoverage(ctx, empty.ID)
	if err != nil || coverage.Total != 0 || coverage.Ratio != 0 {
		t.Fatalf("empty coverage: %+v %v", coverage, err)
	}
}

func TestCoverageHostNormalization(t *testing.T) {
	if got := normalizeCoverageHost("HTTPS://API.Example.com:8443/x"); got != "api.example.com" {
		t.Fatalf("url normalize = %q", got)
	}
	if got := normalizeCoverageHost("api.example.com:443"); got != "api.example.com" {
		t.Fatalf("host:port normalize = %q", got)
	}
	if got := assetHost(Asset{Value: "*.example.com"}); got != "*.example.com" {
		t.Fatalf("wildcard asset host = %q", got)
	}
}
