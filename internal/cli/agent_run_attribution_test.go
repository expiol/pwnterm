package cli

import (
	"testing"

	"github.com/expiol/pwnterm/internal/agentruns"
	"github.com/expiol/pwnterm/internal/tools"
	"github.com/expiol/pwnterm/internal/types"
)

func TestSnapshotPreservesExplicitAgentRunRuntimeAttribution(t *testing.T) {
	app := &App{
		config:    &Config{},
		version:   "test",
		agentRuns: agentruns.New(),
	}
	app.ensureLiveBuffer().SetRuntimeID("rt_coordinator")
	app.agentRuns.Upsert(types.AgentRun{
		ID:        "arun_remote",
		RuntimeID: "rt_recon",
		Title:     "probe remote host",
		Status:    types.AgentRunRunning,
	})
	app.agentRuns.Upsert(types.AgentRun{
		ID:     "arun_local",
		Title:  "inspect local workspace",
		Status: types.AgentRunRunning,
	})

	snap := app.Snapshot()
	runs := make(map[string]types.AgentRun, len(snap.AgentRuns))
	for _, run := range snap.AgentRuns {
		runs[run.ID] = run
	}
	if got := runs["arun_remote"].RuntimeID; got != "rt_recon" {
		t.Fatalf("remote run RuntimeID = %q, want rt_recon", got)
	}
	if got := runs["arun_local"].RuntimeID; got != "rt_coordinator" {
		t.Fatalf("unattributed local run RuntimeID = %q, want rt_coordinator", got)
	}
}

func TestAgentRunRuntimeIDFallsBackToCanonicalNodeRequestField(t *testing.T) {
	if got := agentRunRuntimeID(tools.AgentRunRequest{RuntimeID: "rt_recon", Node: "@recon-box"}); got != "rt_recon" {
		t.Fatalf("explicit RuntimeID fallback = %q, want rt_recon", got)
	}
	if got := agentRunRuntimeID(tools.AgentRunRequest{Node: "rt_recon"}); got != "rt_recon" {
		t.Fatalf("Node fallback = %q, want rt_recon", got)
	}
	if got := agentRunRuntimeID(tools.AgentRunRequest{}); got != "" {
		t.Fatalf("local run attribution = %q, want empty", got)
	}
}
