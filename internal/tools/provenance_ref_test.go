package tools

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
)

func TestWorkspaceProvenanceCanonicalizesNodeAliases(t *testing.T) {
	ctx := context.Background()
	store, err := platform.Open(filepath.Join(t.TempDir(), "provenance.db"))
	if err != nil {
		t.Fatalf("platform.Open: %v", err)
	}
	defer store.Close()
	svc := platform.NewService(store)

	for _, node := range []platform.RuntimeNode{
		{ID: "rt_recon", Name: "recon-box", Role: "recon", Status: "online"},
		{ID: "rt_relay", Name: "jumpbox", Role: "relay", Status: "online"},
	} {
		if _, err := store.UpsertRuntime(ctx, node); err != nil {
			t.Fatalf("UpsertRuntime(%s): %v", node.ID, err)
		}
	}
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{Name: "prov", Goal: "provenance"})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}

	var insertAssets types.Tool
	for _, candidate := range NewPlatformToolsForTask(svc, "sess_prov", task.ID) {
		if candidate.Name() == "insert_assets" {
			insertAssets = candidate
			break
		}
	}
	if insertAssets == nil {
		t.Fatal("insert_assets tool not found")
	}
	if _, err := insertAssets.Call(ctx, json.RawMessage(`{
		"node":"@recon-box",
		"via":"@jumpbox",
		"assets":[{"type":"url","value":"http://10.10.0.20:9090/headers"}]
	}`), &types.ToolContext{ToolUseId: "tu_asset"}, nil, nil, nil); err != nil {
		t.Fatalf("insert_assets: %v", err)
	}
	assets, err := store.ListAssets(ctx, task.ID, "", 10)
	if err != nil || len(assets) != 1 {
		t.Fatalf("ListAssets = %d (err=%v), want 1", len(assets), err)
	}
	if assets[0].RuntimeID != "rt_recon" || assets[0].ViaRuntimeID != "rt_relay" {
		t.Fatalf("asset provenance = runtime:%q via:%q, want canonical rt_recon/rt_relay",
			assets[0].RuntimeID, assets[0].ViaRuntimeID)
	}

	var recordEvidence types.Tool
	for _, candidate := range NewWorldV2Tools(store, func() string { return task.ID }, nil) {
		if candidate.Name() == "record_evidence" {
			recordEvidence = candidate
			break
		}
	}
	if recordEvidence == nil {
		t.Fatal("record_evidence tool not found")
	}
	if _, err := recordEvidence.Call(ctx, json.RawMessage(`{
		"title":"alias provenance proof",
		"kind":"http",
		"host":"10.10.0.20:9090",
		"content":"proof body",
		"node":"@recon-box",
		"via":"@jumpbox"
	}`), &types.ToolContext{ToolUseId: "tu_ev"}, nil, nil, nil); err != nil {
		t.Fatalf("record_evidence: %v", err)
	}
	evidence, err := store.ListEvidence(ctx, task.ID, "", 10)
	if err != nil || len(evidence) != 1 {
		t.Fatalf("ListEvidence = %d (err=%v), want 1", len(evidence), err)
	}
	if evidence[0].RuntimeID != "rt_recon" || evidence[0].ViaRuntimeID != "rt_relay" {
		t.Fatalf("evidence provenance = runtime:%q via:%q, want canonical rt_recon/rt_relay",
			evidence[0].RuntimeID, evidence[0].ViaRuntimeID)
	}
}
