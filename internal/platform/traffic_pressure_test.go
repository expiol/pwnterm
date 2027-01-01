package platform

import (
	"context"
	"testing"
	"time"
)

func TestTrafficPressureSummaryCountsRecentBlocksAcrossTask(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "waf pressure"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	add := func(status int, path, headers string, age time.Duration) {
		t.Helper()
		if _, err := store.AddTraffic(ctx, Traffic{
			TaskID: task.ID, Method: "GET", URL: "https://example.test" + path, Host: "example.test", Path: path,
			StatusCode: status, ResponseHeaders: headers, CreatedAt: now.Add(-age),
		}); err != nil {
			t.Fatal(err)
		}
	}
	add(405, "/", "Server: Tengine\nPunish-Loc: keepper\n", 60*time.Second)
	add(200, "/ok", "", 30*time.Second)
	add(403, "/blocked", "X-Waf: blocked\n", 10*time.Second)
	// Older than the window: must not be included.
	add(405, "/", "Punish-Loc: keepper\n", 15*time.Minute)

	summary, err := store.TrafficPressureSummary(ctx, task.ID, now.Add(-10*time.Minute), now)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Total != 3 || summary.Blockish != 2 || summary.WAFPunishHeaders != 1 || summary.RootBlocked != 1 {
		t.Fatalf("unexpected pressure summary: %+v", summary)
	}
	if summary.BlockishPercent != 66 {
		t.Fatalf("blockish percent = %d, want 66", summary.BlockishPercent)
	}
	if summary.LastBlockAge < 5*time.Second || summary.LastBlockAge > 20*time.Second {
		t.Fatalf("last block age = %s, want about 10s", summary.LastBlockAge)
	}
}

func TestTrafficWAFHistoryPersistsAcrossQuietWindowUntilCleanRoot(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "waf history"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	add := func(status int, path, headers string, age time.Duration) {
		t.Helper()
		if _, err := store.AddTraffic(ctx, Traffic{
			TaskID: task.ID, Method: "GET", URL: "https://example.test" + path, Host: "example.test", Path: path,
			StatusCode: status, ResponseHeaders: headers, CreatedAt: now.Add(-age),
		}); err != nil {
			t.Fatal(err)
		}
	}
	add(405, "/", "Server: Tengine\nPunish-Loc: keepper\n", 8*time.Hour)
	persistent, age, err := store.TrafficWAFHistory(ctx, task.ID, now.Add(-24*time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	if !persistent {
		t.Fatal("expected persistent root WAF block 8h ago with no clean root since")
	}
	if age < 7*time.Hour+55*time.Minute || age > 8*time.Hour+5*time.Minute {
		t.Fatalf("last block age = %s, want about 8h", age)
	}
	// A clean root baseline clears the persistent state even after the 10-minute
	// pressure window has gone quiet.
	add(302, "/", "Location: /login\n", 1*time.Minute)
	persistent, age, err = store.TrafficWAFHistory(ctx, task.ID, now.Add(-24*time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	if persistent || age != 0 {
		t.Fatalf("clean root should clear persistent state: persistent=%v age=%s", persistent, age)
	}
	// Blocks older than the lookback window are ignored.
	task2, _ := store.CreateTask(ctx, CreateTaskInput{Goal: "waf history old"})
	if _, err := store.AddTraffic(ctx, Traffic{
		TaskID: task2.ID, Method: "GET", URL: "https://example.test/", Host: "example.test", Path: "/",
		StatusCode: 405, ResponseHeaders: "Punish-Loc: keepper\n", CreatedAt: now.Add(-25 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if persistent, _, _ := store.TrafficWAFHistory(ctx, task2.ID, now.Add(-24*time.Hour), now); persistent {
		t.Fatal("block outside 24h history window must not be persistent")
	}
}
