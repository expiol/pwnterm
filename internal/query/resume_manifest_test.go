package query

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/expiol/pwnterm/internal/agentloop"
	"github.com/expiol/pwnterm/internal/api"
	"github.com/expiol/pwnterm/internal/types"
)

func TestResumeManifestRestoresExecutionContext(t *testing.T) {
	ctx := context.Background()
	rec := NewMemoryRunRecorder()
	runID := "run_manifest"
	rec.events[runID] = []EventEnvelope{{
		RunID:     runID,
		Seq:       1,
		Type:      "user_message",
		SurfaceOp: "append",
		Data:      string(mustMarshalJSON(loggedMessagePayload{Message: types.Message{Role: "user", Content: mustMarshalJSON([]map[string]string{{"type": "text", "text": "continue"}})}})),
	}}
	manifest := ResumeManifest{
		Version:             resumeManifestVersion,
		LoadedTools:         []string{"http_request", "raw_http_request"},
		StickySkillSection:  "playbook body",
		StickySkillKey:      "session|task",
		ManualLoadedSkills:  []string{"bughunt-auth-boundary"},
		CompactionCount:     2,
		LastCompaction:      CompactionStats{Compacted: true, BeforeMessages: 10, AfterMessages: 6},
		TokenCalibration:    map[string]float64{"openai|http://x|m": 1.25},
		DriftLastKey:        "http_request|abc",
		DriftRepeatFailures: 2,
		DriftTotalFailures:  3,
		ActiveTarget:        1,
		PromptHash:          "prompt-hash",
	}
	if _, err := rec.SaveCheckpoint(ctx, CheckpointRecord{
		RunID:       runID,
		Seq:         1,
		SummaryJSON: string(mustMarshalJSON(map[string]any{"last_seq": 1, "resume_manifest": manifest})),
	}); err != nil {
		t.Fatal(err)
	}

	var restored []string
	caller := &fakeModelCaller{fn: func(_ api.MessageRequest) (*api.MessageResponse, error) {
		return &api.MessageResponse{
			ID:         "msg_resume",
			Role:       "assistant",
			StopReason: "end_turn",
			Content:    []api.ContentBlock{{Type: "text", Text: "resumed"}},
			Usage:      api.Usage{InputTokens: 10, OutputTokens: 2},
		}, nil
	}}
	eng := NewQueryEngine(QueryEngineConfig{
		RunID:    runID,
		Recorder: rec,
		ModelTargets: []ModelTarget{
			{ProfileName: "one", Caller: agentloop.ModelCaller(caller)},
			{ProfileName: "two", Caller: agentloop.ModelCaller(caller)},
		},
		RestoreLoadedTools: func(names []string) []string {
			restored = append([]string(nil), names...)
			return []string{"raw_http_request"}
		},
	})
	ch, err := eng.Continue(ctx)
	if err != nil {
		t.Fatalf("Continue: %v", err)
	}
	for range ch {
	}
	if eng.stickySkillSection != "playbook body" || eng.stickySkillKey != "session|task" {
		t.Fatalf("sticky skill not restored: %q / %q", eng.stickySkillSection, eng.stickySkillKey)
	}
	if len(eng.manualLoadedSkills) != 1 || eng.manualLoadedSkills[0] != "bughunt-auth-boundary" {
		t.Fatalf("manual skills = %v", eng.manualLoadedSkills)
	}
	if eng.compactionCount != 2 || !eng.lastCompaction.Compacted {
		t.Fatalf("compaction state = %d %+v", eng.compactionCount, eng.lastCompaction)
	}
	if got := eng.calibrationScale("openai|http://x|m"); got != 1.25 {
		t.Fatalf("calibration scale = %v, want 1.25", got)
	}
	eng.driftMu.Lock()
	drift := eng.drift
	eng.driftMu.Unlock()
	if drift.lastKey != "http_request|abc" || drift.repeatFailures != 2 || drift.totalFailures != 3 {
		t.Fatalf("drift = %+v", drift)
	}
	if got := eng.currentTargetIndex(); got != 1 {
		t.Fatalf("active target = %d, want 1", got)
	}
	if len(restored) != 2 || restored[0] != "http_request" || restored[1] != "raw_http_request" {
		t.Fatalf("restore callback names = %v", restored)
	}
	// The resumed event records both restored and missing tools.
	rec.mu.Lock()
	events := append([]EventEnvelope(nil), rec.events[runID]...)
	rec.mu.Unlock()
	var resumedData string
	for _, ev := range events {
		if ev.Type == "resumed" {
			resumedData = ev.Data
		}
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(resumedData), &payload); err != nil {
		t.Fatalf("resumed event data: %v", err)
	}
	if payload["manifest_restored"] != true {
		t.Fatalf("resumed event missing manifest_restored: %s", resumedData)
	}
	missing, _ := payload["missing_tools"].([]any)
	if len(missing) != 1 || missing[0] != "raw_http_request" {
		t.Fatalf("resumed event missing_tools = %v", payload["missing_tools"])
	}
}
