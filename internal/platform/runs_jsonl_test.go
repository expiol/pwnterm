package platform

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestRunsEventsAndCheckpointsJSONL(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)

	task, err := store.CreateTask(ctx, CreateTaskInput{
		Goal:  "Verify JSONL hash-chained run events and checkpoints",
		Scope: []string{"api.acme.test"},
	})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}

	run, err := store.CreateRun(ctx, Run{
		TaskID:  task.ID,
		Kind:    RunKindMain,
		ModelID: "deepseek-chat",
	})
	if err != nil {
		t.Fatalf("CreateRun: %v", err)
	}

	// 1. Append hash-chained RunEvents into engagements/<IssueKey>/sessions/run_<id>.events.jsonl.
	ev1, err := store.AppendRunEvent(ctx, RunEvent{
		RunID:      run.ID,
		Type:       RunEventStarted,
		Data:       `{"prompt":"start"}`,
		ResultRefs: []string{"evd_1"},
	})
	if err != nil {
		t.Fatalf("AppendRunEvent 1: %v", err)
	}
	if ev1.Seq != 1 || ev1.PrevEventHash != "genesis" || ev1.EventHash == "" {
		t.Fatalf("unexpected ev1 chain: %+v", ev1)
	}
	wantHash1 := computeRunEventHash(run.ID, 1, "genesis", `{"prompt":"start"}`)
	if ev1.EventHash != wantHash1 {
		t.Fatalf("ev1.EventHash = %q, want %q", ev1.EventHash, wantHash1)
	}

	ev2, err := store.AppendRunEvent(ctx, RunEvent{
		RunID:          run.ID,
		Type:           RunEventToolResult,
		Tool:           "http_request",
		IdempotencyKey: "idem_get_home",
		Data:           `{"status":200}`,
	})
	if err != nil {
		t.Fatalf("AppendRunEvent 2: %v", err)
	}
	if ev2.Seq != 2 || ev2.PrevEventHash != ev1.EventHash {
		t.Fatalf("ev2 chain broken: seq=%d prev=%q wantPrev=%q", ev2.Seq, ev2.PrevEventHash, ev1.EventHash)
	}

	ev3, err := store.AppendRunEvent(ctx, RunEvent{
		RunID:          run.ID,
		Type:           RunEventToolResult,
		Tool:           "http_request",
		IdempotencyKey: "idem_get_home",
		Data:           `{"status":200,"attempt":2}`,
	})
	if err != nil {
		t.Fatalf("AppendRunEvent 3: %v", err)
	}
	if ev3.Seq != 3 || ev3.PrevEventHash != ev2.EventHash {
		t.Fatalf("ev3 chain broken: seq=%d prev=%q wantPrev=%q", ev3.Seq, ev3.PrevEventHash, ev2.EventHash)
	}

	eventsPath, err := store.runEventsFilePath(ctx, task.ID, run.ID)
	if err != nil {
		t.Fatalf("runEventsFilePath: %v", err)
	}
	engDir, _ := store.EngagementDir(ctx, task.ID)
	if !strings.HasPrefix(eventsPath, filepath.Join(engDir, "sessions")) {
		t.Fatalf("eventsPath = %q, want inside %s/sessions", eventsPath, engDir)
	}
	if runtime.GOOS != "windows" {
		info, serr := os.Stat(eventsPath)
		if serr != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("eventsPath mode = %v (err %v), want 0600", info.Mode().Perm(), serr)
		}
	}

	listed, err := store.ListRunEvents(ctx, run.ID, 2, 10)
	if err != nil || len(listed) != 2 || listed[0].Seq != 2 || listed[1].Seq != 3 {
		t.Fatalf("ListRunEvents(fromSeq=2) = %+v (err %v)", listed, err)
	}

	// FindCompletedIdempotentToolResult scans backwards and returns newest match (seq 3).
	idemEv, found, err := store.FindCompletedIdempotentToolResult(ctx, run.ID, "idem_get_home")
	if err != nil || !found || idemEv.Seq != 3 {
		t.Fatalf("FindCompletedIdempotentToolResult = (%+v, found=%v, err=%v), want seq 3", idemEv, found, err)
	}
	if _, found, err := store.FindCompletedIdempotentToolResult(ctx, run.ID, "missing_key"); err != nil || found {
		t.Fatalf("expected missing idempotency key not found: found=%v err=%v", found, err)
	}

	// 2. Checkpoints retention (keepMax), size cap, and corrupt JSONL fallback.
	oversized := `{"pad":"` + strings.Repeat("X", MaxCheckpointSummaryBytes+1) + `"}`
	if _, err := store.SaveRunCheckpoint(ctx, RunCheckpoint{RunID: run.ID, Seq: 1, SummaryJSON: oversized}, 2); !errors.Is(err, ErrCheckpointTooLarge) {
		t.Fatalf("expected ErrCheckpointTooLarge, got %v", err)
	}

	cp1, err := store.SaveRunCheckpoint(ctx, RunCheckpoint{RunID: run.ID, Seq: 1, SummaryJSON: `{"step":1}`, WorldRev: 2}, 2)
	if err != nil {
		t.Fatalf("SaveRunCheckpoint 1: %v", err)
	}
	cp2, err := store.SaveRunCheckpoint(ctx, RunCheckpoint{RunID: run.ID, Seq: 2, SummaryJSON: `{"step":2}`, WorldRev: 5}, 2)
	if err != nil {
		t.Fatalf("SaveRunCheckpoint 2: %v", err)
	}
	cp3, err := store.SaveRunCheckpoint(ctx, RunCheckpoint{RunID: run.ID, Seq: 3, SummaryJSON: `{"step":3}`, WorldRev: 4}, 2)
	if err != nil {
		t.Fatalf("SaveRunCheckpoint 3: %v", err)
	}
	_ = cp1
	_ = cp2

	cpPath, err := store.runCheckpointsFilePath(ctx, task.ID, run.ID)
	if err != nil {
		t.Fatalf("runCheckpointsFilePath: %v", err)
	}
	rawCP, err := os.ReadFile(cpPath)
	if err != nil {
		t.Fatalf("read checkpoints.jsonl: %v", err)
	}
	lines := 0
	for _, line := range bytes.Split(rawCP, []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) > 0 {
			lines++
		}
	}
	if lines != 2 {
		t.Fatalf("checkpoints.jsonl line count = %d, want keepMax=2", lines)
	}

	updatedRun, err := store.GetRun(ctx, run.ID)
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	if updatedRun.CheckpointID != cp3.ID || updatedRun.WorldRev != 5 {
		t.Fatalf("run header = %+v, want checkpoint=%s world_rev=5", updatedRun, cp3.ID)
	}

	// Inject a newer corrupt checkpoint entry + a mangled raw line to verify LatestValidCheckpoint fallback.
	corruptEntry := `{"id":"chk_bad","runId":"` + run.ID + `","seq":9,"surfaceStartSeq":1,"summaryJson":"{broken-json"}` + "\n" + `{corrupt-raw-line` + "\n"
	if err := store.appendRawBytes(cpPath, []byte(corruptEntry)); err != nil {
		t.Fatalf("append corrupt checkpoint: %v", err)
	}
	validCP, fellBack, warnings, err := store.LatestValidCheckpoint(ctx, run.ID)
	if err != nil || !fellBack || validCP.ID != cp3.ID || len(warnings) < 2 {
		t.Fatalf("LatestValidCheckpoint = (%+v, fellBack=%v, warnings=%v, err=%v), want cp3 with fallback", validCP, fellBack, warnings, err)
	}

	// 3. Unbound run (taskID == "") writes to GlobalRunsDir() and seamlessly migrates if bound mid-flight.
	unboundRun, err := store.CreateRun(ctx, Run{Kind: RunKindMain})
	if err != nil {
		t.Fatalf("CreateRun unbound: %v", err)
	}
	u1, err := store.AppendRunEvent(ctx, RunEvent{RunID: unboundRun.ID, Type: RunEventStarted, Data: `{"unbound":true}`})
	if err != nil {
		t.Fatalf("AppendRunEvent unbound: %v", err)
	}
	globalEventsPath, err := store.runEventsFilePath(ctx, "", unboundRun.ID)
	if err != nil {
		t.Fatalf("global runEventsFilePath: %v", err)
	}
	if _, err := os.Stat(globalEventsPath); err != nil {
		t.Fatalf("expected global events file %s: %v", globalEventsPath, err)
	}

	// Simulate mid-flight binding of unboundRun to task.ID.
	if _, err := store.DB().ExecContext(ctx, `UPDATE runs SET task_id = ? WHERE id = ?`, task.ID, unboundRun.ID); err != nil {
		t.Fatalf("bind run mid-flight: %v", err)
	}
	// Reading before any post-bind write still finds u1 via GlobalRunsDir() fallback!
	beforePostWrite, err := store.ListRunEvents(ctx, unboundRun.ID, 1, 10)
	if err != nil || len(beforePostWrite) != 1 || beforePostWrite[0].Seq != 1 {
		t.Fatalf("ListRunEvents mid-flight fallback = %+v (err %v)", beforePostWrite, err)
	}
	// Appending post-bind adopts u1 into engagement sessions/ and continues seq=2 & hash chain!
	u2, err := store.AppendRunEvent(ctx, RunEvent{RunID: unboundRun.ID, Type: RunEventAssistantMessage, Data: `{"bound":true}`})
	if err != nil {
		t.Fatalf("AppendRunEvent post-bind: %v", err)
	}
	if u2.Seq != 2 || u2.PrevEventHash != u1.EventHash {
		t.Fatalf("post-bind chain broken: u2=%+v want seq=2 prev=%s", u2, u1.EventHash)
	}
	afterPostWrite, err := store.ListRunEvents(ctx, unboundRun.ID, 1, 10)
	if err != nil || len(afterPostWrite) != 2 {
		t.Fatalf("ListRunEvents after adoption = %+v (err %v)", afterPostWrite, err)
	}
}
