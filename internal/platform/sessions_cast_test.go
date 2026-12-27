package platform

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSessionAsciinemaCastChunksAndListenersJSON(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)

	taskA, err := store.CreateTask(ctx, CreateTaskInput{
		Goal:  "Verify standard asciinema v2 .cast and listeners.json",
		Scope: []string{"10.10.10.5"},
	})
	if err != nil {
		t.Fatalf("CreateTask A: %v", err)
	}
	taskB, err := store.CreateTask(ctx, CreateTaskInput{
		Goal:  "Second engagement for listener fan-in",
		Scope: []string{"10.10.10.6"},
	})
	if err != nil {
		t.Fatalf("CreateTask B: %v", err)
	}

	t0 := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	sessID := "ses_cast_001"
	if err := store.UpsertStoredSession(ctx, StoredSession{
		ID:        sessID,
		TaskID:    taskA.ID,
		Backend:   "pty",
		Name:      "reverse-shell",
		Command:   "/bin/bash -i",
		Rows:      0, // should default to 36 in .cast header
		Cols:      0, // should default to 120 in .cast header
		Status:    "running",
		CreatedAt: t0,
		LastSeen:  t0,
	}); err != nil {
		t.Fatalf("UpsertStoredSession: %v", err)
	}

	gotSess, err := store.GetStoredSession(ctx, sessID)
	if err != nil || gotSess.Name != "reverse-shell" {
		t.Fatalf("GetStoredSession = %+v (err %v)", gotSess, err)
	}

	seq1, err := store.AppendStoredSessionChunk(ctx, StoredSessionChunk{
		SessionID:    sessID,
		StartOffset:  0,
		EndOffset:    24,
		RawText:      "\x1b[32mwww-data@box\x1b[0m$ ",
		StrippedText: "www-data@box$ ",
		SHA256:       "sha1",
		CreatedAt:    t0.Add(250 * time.Millisecond),
	})
	if err != nil || seq1 != 1 {
		t.Fatalf("AppendStoredSessionChunk 1 = (%d, %v), want seq=1", seq1, err)
	}

	seq2, err := store.AppendStoredSessionChunk(ctx, StoredSessionChunk{
		SessionID:    sessID,
		StartOffset:  24,
		EndOffset:    36,
		RawText:      "id\r\nuid=33\r\n",
		StrippedText: "id\nuid=33\n",
		SHA256:       "sha2",
		CreatedAt:    t0.Add(1500 * time.Millisecond),
	})
	if err != nil || seq2 != 2 {
		t.Fatalf("AppendStoredSessionChunk 2 = (%d, %v), want seq=2", seq2, err)
	}

	// Verify SessionCastFilePath & asciinema v2 format on disk.
	castPath, err := store.SessionCastFilePath(ctx, sessID)
	if err != nil {
		t.Fatalf("SessionCastFilePath: %v", err)
	}
	engDirA, _ := store.EngagementDir(ctx, taskA.ID)
	if castPath != filepath.Join(engDirA, "sessions", sessID+".cast") {
		t.Fatalf("castPath = %q, want %q", castPath, filepath.Join(engDirA, "sessions", sessID+".cast"))
	}
	castRaw, err := os.ReadFile(castPath)
	if err != nil {
		t.Fatalf("ReadFile .cast: %v", err)
	}
	castLines := bytes.Split(bytes.TrimSpace(castRaw), []byte{'\n'})
	if len(castLines) != 3 {
		t.Fatalf(".cast lines = %d, want 1 header + 2 frames:\n%s", len(castLines), string(castRaw))
	}

	var hdr asciinemaV2Header
	if err := json.Unmarshal(castLines[0], &hdr); err != nil {
		t.Fatalf("decode .cast header: %v", err)
	}
	if hdr.Version != 2 || hdr.Width != 120 || hdr.Height != 36 || hdr.Timestamp != t0.Unix() || hdr.Title != "reverse-shell" || hdr.Command != "/bin/bash -i" {
		t.Fatalf("unexpected .cast header: %+v", hdr)
	}

	var frame1, frame2 []any
	if err := json.Unmarshal(castLines[1], &frame1); err != nil || len(frame1) != 3 {
		t.Fatalf("decode frame1: %v (%v)", err, frame1)
	}
	if frame1[1] != "o" || frame1[2] != "\x1b[32mwww-data@box\x1b[0m$ " {
		t.Fatalf("unexpected frame1: %#v", frame1)
	}
	if elapsed, _ := frame1[0].(float64); elapsed < 0.249 || elapsed > 0.251 {
		t.Fatalf("frame1 elapsed = %v, want ~0.25", frame1[0])
	}
	if err := json.Unmarshal(castLines[2], &frame2); err != nil || len(frame2) != 3 || frame2[2] != "id\r\nuid=33\r\n" {
		t.Fatalf("unexpected frame2: %#v (err %v)", frame2, err)
	}

	// Verify sidecar <ses_id>.chunks.jsonl omits RawText and supports ReadStoredSessionChunks(afterSeq).
	chunksPath := filepath.Join(engDirA, "sessions", sessID+".chunks.jsonl")
	chunksRaw, err := os.ReadFile(chunksPath)
	if err != nil {
		t.Fatalf("ReadFile .chunks.jsonl: %v", err)
	}
	if strings.Contains(string(chunksRaw), "rawText") || strings.Contains(string(chunksRaw), "\x1b[32m") {
		t.Fatalf(".chunks.jsonl duplicated raw ANSI text:\n%s", string(chunksRaw))
	}
	chunks, err := store.ReadStoredSessionChunks(ctx, sessID, 0, 10)
	if err != nil || len(chunks) != 2 || chunks[0].Seq != 1 || chunks[1].Seq != 2 {
		t.Fatalf("ReadStoredSessionChunks(afterSeq=0) = %+v (err %v)", chunks, err)
	}
	after1, err := store.ReadStoredSessionChunks(ctx, sessID, 1, 10)
	if err != nil || len(after1) != 1 || after1[0].Seq != 2 || after1[0].StrippedText != "id\nuid=33\n" {
		t.Fatalf("ReadStoredSessionChunks(afterSeq=1) = %+v (err %v)", after1, err)
	}
	gotSessAfter, err := store.GetStoredSession(ctx, sessID)
	if err != nil || gotSessAfter.LastSeq != 2 {
		t.Fatalf("sessions.last_seq = %d (err %v), want 2", gotSessAfter.LastSeq, err)
	}

	// Verify listeners.json per-task upsert and cross-engagement + global fan-in when taskID == "".
	if err := store.UpsertStoredListener(ctx, StoredListener{
		ID:        "lst_b",
		TaskID:    taskB.ID,
		Protocol:  "tcp",
		BindAddr:  "0.0.0.0:4445",
		Port:      4445,
		Status:    "open",
		CreatedAt: t0.Add(2 * time.Second),
	}); err != nil {
		t.Fatalf("UpsertStoredListener B: %v", err)
	}
	if err := store.UpsertStoredListener(ctx, StoredListener{
		ID:        "lst_a",
		TaskID:    taskA.ID,
		Protocol:  "tcp",
		BindAddr:  "0.0.0.0:4444",
		Port:      4444,
		Status:    "open",
		CreatedAt: t0.Add(1 * time.Second),
	}); err != nil {
		t.Fatalf("UpsertStoredListener A: %v", err)
	}
	if err := store.UpsertStoredListener(ctx, StoredListener{
		ID:        "lst_global",
		TaskID:    "",
		Protocol:  "tcp",
		BindAddr:  "127.0.0.1:9000",
		Port:      9000,
		Status:    "open",
		CreatedAt: t0.Add(3 * time.Second),
	}); err != nil {
		t.Fatalf("UpsertStoredListener global: %v", err)
	}
	// Upsert update by ID preserves BindAddr/CreatedAt and updates Status/SessionID.
	if err := store.UpsertStoredListener(ctx, StoredListener{
		ID:        "lst_a",
		TaskID:    taskA.ID,
		SessionID: sessID,
		Status:    "connected",
	}); err != nil {
		t.Fatalf("UpsertStoredListener A update: %v", err)
	}

	listA, err := store.ListStoredListeners(ctx, taskA.ID)
	if err != nil || len(listA) != 1 || listA[0].ID != "lst_a" || listA[0].Status != "connected" || listA[0].SessionID != sessID || listA[0].Port != 4444 {
		t.Fatalf("ListStoredListeners(taskA) = %+v (err %v)", listA, err)
	}

	allListeners, err := store.ListStoredListeners(ctx, "")
	if err != nil || len(allListeners) != 3 {
		t.Fatalf("ListStoredListeners('') fan-in = %+v (err %v), want 3", allListeners, err)
	}
	if allListeners[0].ID != "lst_a" || allListeners[1].ID != "lst_b" || allListeners[2].ID != "lst_global" {
		t.Fatalf("fan-in CreatedAt ASC ordering wrong: %+v", allListeners)
	}

	// Explicit Rows/Cols, StrippedText fallback when RawText == "", and LastSeq floor monotonicity.
	sess2 := "ses_cast_002"
	if err := store.UpsertStoredSession(ctx, StoredSession{
		ID:        sess2,
		TaskID:    taskB.ID,
		Backend:   "pipe",
		Name:      "custom-dims",
		Command:   "sh",
		Rows:      48,
		Cols:      160,
		LastSeq:   10, // pre-existing floor
		Status:    "running",
		CreatedAt: t0,
		LastSeen:  t0,
	}); err != nil {
		t.Fatalf("UpsertStoredSession 2: %v", err)
	}
	seqFloor, err := store.AppendStoredSessionChunk(ctx, StoredSessionChunk{
		SessionID:    sess2,
		StartOffset:  0,
		EndOffset:    6,
		StrippedText: "whoami",
		SHA256:       "sha_floor",
		CreatedAt:    t0.Add(500 * time.Millisecond),
	})
	if err != nil || seqFloor != 11 {
		t.Fatalf("AppendStoredSessionChunk with LastSeq=10 floor = (%d, %v), want 11", seqFloor, err)
	}
	cast2Path, err := store.SessionCastFilePath(ctx, sess2)
	if err != nil {
		t.Fatalf("SessionCastFilePath 2: %v", err)
	}
	cast2Raw, err := os.ReadFile(cast2Path)
	if err != nil {
		t.Fatalf("ReadFile cast2: %v", err)
	}
	cast2Lines := bytes.Split(bytes.TrimSpace(cast2Raw), []byte{'\n'})
	var hdr2 asciinemaV2Header
	if err := json.Unmarshal(cast2Lines[0], &hdr2); err != nil || hdr2.Width != 160 || hdr2.Height != 48 {
		t.Fatalf("unexpected custom-dims .cast header: %+v (err %v)", hdr2, err)
	}
	var fallbackFrame []any
	if err := json.Unmarshal(cast2Lines[1], &fallbackFrame); err != nil || fallbackFrame[2] != "whoami" {
		t.Fatalf("expected StrippedText fallback in .cast frame, got %#v (err %v)", fallbackFrame, err)
	}

	// DeleteTask removes engagement .cast, .chunks.jsonl, and listeners.json cleanly.
	if err := store.DeleteTask(ctx, taskA.ID); err != nil {
		t.Fatalf("DeleteTask A: %v", err)
	}
	if _, err := os.Stat(castPath); !os.IsNotExist(err) {
		t.Fatalf("expected %s removed after DeleteTask, err=%v", castPath, err)
	}
	if _, err := os.Stat(chunksPath); !os.IsNotExist(err) {
		t.Fatalf("expected %s removed after DeleteTask, err=%v", chunksPath, err)
	}
	remListeners, err := store.ListStoredListeners(ctx, "")
	if err != nil || len(remListeners) != 2 {
		t.Fatalf("fan-in listeners after DeleteTask(taskA) = %+v (err %v), want 2", remListeners, err)
	}
}
