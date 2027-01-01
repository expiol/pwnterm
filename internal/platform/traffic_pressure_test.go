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
