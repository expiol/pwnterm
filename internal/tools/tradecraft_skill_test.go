package tools

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
)

func TestTradecraftSkillLoadsInResidentCatalogAndProgressiveReferences(t *testing.T) {
	t.Setenv("PWNTERM_HOME", t.TempDir())

	skills, errs := LoadSkillDefinitions("")
	if len(errs) > 0 {
		t.Fatalf("LoadSkillDefinitions() errors = %v", errs)
	}
	skill, ok := findSkillForTest(skills, "pwnterm-tradecraft")
	if !ok {
		t.Fatal("builtin pwnterm-tradecraft skill not loaded")
	}
	if skill.Source != "builtin" || !skill.Embedded {
		t.Fatalf("pwnterm-tradecraft source=%q embedded=%v, want builtin embedded", skill.Source, skill.Embedded)
	}
	if skill.Priority != 3 {
		t.Fatalf("pwnterm-tradecraft priority = %d, want 3 (below specific bughunt-* playbooks)", skill.Priority)
	}

	// Appears in the resident catalog even on untriggered prompts.
	unmatched := strings.Join(SkillPromptSections("explain the weather"), "\n\n")
	if !strings.Contains(unmatched, "- pwnterm-tradecraft: ") {
		t.Fatalf("resident skill catalog missing pwnterm-tradecraft:\n%s", unmatched)
	}
	if strings.Contains(unmatched, "# Auto-loaded skill: pwnterm-tradecraft") {
		t.Fatalf("unmatched prompt should not auto-load pwnterm-tradecraft")
	}

	// Auto-loads on explicit tradecraft / WAF / persona / no-dump / port-sweep prompts,
	// while keeping references/ on demand.
	prompts := []string{
		"目标有 WAF，注意限速策略不要被封 IP",
		"Web 项目需要先注册测试账号，注意测试账号命名",
		"发现漏洞做最小证明就好，默认不要拖库",
		"先探一下资产，不要上来全端口扫描 1-65535",
	}
	for _, p := range prompts {
		combined := strings.Join(SkillPromptSections(p), "\n\n")
		if !strings.Contains(combined, "# Auto-loaded skill: pwnterm-tradecraft") {
			t.Fatalf("prompt %q did not auto-load pwnterm-tradecraft:\n%s", p, combined)
		}
		for _, ref := range []string{
			"references/recon-and-waf.md",
			"references/identity-and-safety.md",
			"references/minimal-proof-and-cleanup.md",
		} {
			if !strings.Contains(combined, ref) {
				t.Fatalf("auto-loaded pwnterm-tradecraft missing reference link %s", ref)
			}
		}
		// Deeper reference body must stay progressive (not eagerly inlined).
		if strings.Contains(combined, "AkamaiGHost") {
			t.Fatalf("recon-and-waf reference body leaked eagerly into main prompt")
		}
	}

	// When paired with a specific vulnerability class, the higher-priority
	// bughunt-* playbook wins the single auto-load slot and pwnterm-tradecraft
	// is listed by name under Other trigger-matched skills.
	coMatched := strings.Join(SkillPromptSections("Test /api/search?q= for blind SQL injection with waf bypass and minimal proof"), "\n\n")
	if !strings.Contains(coMatched, "# Auto-loaded skill: bughunt-sqli") {
		t.Fatalf("specific bughunt-sqli playbook should outrank pwnterm-tradecraft:\n%s", coMatched)
	}
	if strings.Contains(coMatched, "# Auto-loaded skill: pwnterm-tradecraft") {
		t.Fatalf("only one skill body may be auto-loaded:\n%s", coMatched)
	}
	if !strings.Contains(coMatched, "Other trigger-matched skills (load only if needed): pwnterm-tradecraft") {
		t.Fatalf("co-matched tradecraft skill should be listed by name:\n%s", coMatched)
	}

	// Verify progressive reference loading through the Skill tool.
	skillTool := NewSkillTool()
	for _, tc := range []struct {
		file   string
		needle string
	}{
		{"references/recon-and-waf.md", "Four-Stage Progressive Port & Asset Discovery"},
		{"references/identity-and-safety.md", "Natural Test Account Persona Rules"},
		{"references/minimal-proof-and-cleanup.md", "Minimal Proof of Impact"},
	} {
		args, _ := json.Marshal(map[string]any{
			"skill_name": "pwnterm-tradecraft",
			"file":       tc.file,
		})
		res, err := skillTool.Call(context.Background(), args, &types.ToolContext{
			Options: types.ToolOptions{Cwd: t.TempDir()},
		}, nil, nil, nil)
		if err != nil || res == nil || res.Error != nil {
			t.Fatalf("Skill(pwnterm-tradecraft, %s) failed: err=%v res=%+v", tc.file, err, res)
		}
		out, _ := res.Output.(string)
		if !strings.Contains(out, tc.needle) {
			t.Fatalf("Skill(pwnterm-tradecraft, %s) missing %q:\n%s", tc.file, tc.needle, out)
		}
	}
}

func TestMemoryNoteCleanupLedgerLifecycleAndToolSearch(t *testing.T) {
	dir := t.TempDir()
	store, err := platform.Open(filepath.Join(dir, "platform.db"))
	if err != nil {
		t.Fatalf("platform.Open: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Goal:  "Assess app.example.com",
		Scope: []string{"app.example.com"},
	})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}

	v2Tools := NewWorldV2Tools(store, func() string { return task.ID }, nil)
	var memTool types.Tool
	for _, tool := range v2Tools {
		if tool.Name() == "memory_note" {
			memTool = tool
			break
		}
	}
	if memTool == nil {
		t.Fatal("memory_note tool not found in NewWorldV2Tools")
	}

	// ToolSearch("cleanup") surfaces memory_note without making it resident.
	loader := NewToolLoader(nil, func() []types.Tool { return v2Tools })
	results, _ := loader.SearchAndLoad("cleanup", 5)
	found := false
	for _, r := range results {
		if r.Name == "memory_note" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("ToolSearch(\"cleanup\") did not surface memory_note: %+v", results)
	}

	// Read-only & concurrency-safe classification checks across all 5 actions + empty fail-closed.
	for _, tc := range []struct {
		raw      string
		readOnly bool
	}{
		{`{}`, false},
		{`{"action":"save","text":"waf note"}`, false},
		{`{"action":"list"}`, true},
		{`{"action":"record_cleanup","target":"claire.bennett84@example.com"}`, false},
		{`{"action":"update_cleanup","cleanup_id":"cln_1","status":"cleaned"}`, false},
		{`{"action":"list_cleanup"}`, true},
	} {
		if got := memTool.IsReadOnly(json.RawMessage(tc.raw)); got != tc.readOnly {
			t.Fatalf("IsReadOnly(%s) = %v, want %v", tc.raw, got, tc.readOnly)
		}
		if got := memTool.IsConcurrencySafe(json.RawMessage(tc.raw)); got != tc.readOnly {
			t.Fatalf("IsConcurrencySafe(%s) = %v, want %v", tc.raw, got, tc.readOnly)
		}
	}

	// Reject caller-supplied cleanup_id on record_cleanup and unverified/cross-task evidence_id.
	if _, err := memTool.Call(ctx, json.RawMessage(`{"action":"record_cleanup","cleanup_id":"Bearer_SECRET","target":"x"}`), nil, nil, nil, nil); err == nil {
		t.Fatal("expected record_cleanup to reject caller-supplied cleanup_id")
	}
	if _, err := memTool.Call(ctx, json.RawMessage(`{"action":"record_cleanup","target":"x","evidence_id":"evd_fake_or_secret"}`), nil, nil, nil, nil); err == nil {
		t.Fatal("expected record_cleanup to reject non-existent evidence_id")
	}
	otherTask, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "Other task", Scope: []string{"other.example.com"}})
	if err != nil {
		t.Fatalf("CreateTask(other): %v", err)
	}
	otherTrf, err := store.AddTraffic(ctx, platform.Traffic{
		TaskID: otherTask.ID, Method: "GET", URL: "https://other.example.com/", StatusCode: 200,
	})
	if err != nil {
		t.Fatalf("AddTraffic(other): %v", err)
	}
	if _, err := memTool.Call(ctx, json.RawMessage(`{"action":"record_cleanup","target":"x","evidence_id":"`+otherTrf.ID+`"}`), nil, nil, nil, nil); err == nil {
		t.Fatal("expected record_cleanup to reject cross-task traffic evidence_id")
	}

	ownTrf, err := store.AddTraffic(ctx, platform.Traffic{
		TaskID: task.ID, Method: "POST", URL: "https://app.example.com/register", StatusCode: 201,
	})
	if err != nil {
		t.Fatalf("AddTraffic(own): %v", err)
	}

	// 1. Record a self-registered test account footprint with valid task-owned traffic evidence_id.
	recArgs := json.RawMessage(`{
		"action": "record_cleanup",
		"cleanup_kind": "account",
		"target": "claire.bennett84@example.com",
		"detail": "Self-registered baseline test persona bound to user_a",
		"cleanup_cmd": "curl -H 'Authorization: Bearer SECRET_CLEANUP_TOKEN_123' -X DELETE https://app.example.com/users/8492",
		"evidence_id": "` + ownTrf.ID + `"
	}`)
	recRes, err := memTool.Call(ctx, recArgs, nil, nil, nil, nil)
	if err != nil || recRes == nil {
		t.Fatalf("record_cleanup failed: err=%v res=%+v", err, recRes)
	}
	recOut, _ := recRes.Output.(string)
	if !strings.Contains(recOut, "Cleanup footprint recorded:") || !strings.Contains(recOut, "kind=account") {
		t.Fatalf("unexpected record_cleanup output: %q", recOut)
	}

	items, err := store.ListCleanupItems(ctx, task.ID, "open")
	if err != nil || len(items) != 1 {
		t.Fatalf("ListCleanupItems(open) = %+v, err=%v; want 1 item", items, err)
	}
	cleanupID := items[0].ID

	// Reject unrecognized list_cleanup status filter instead of silently returning empty.
	if _, err := memTool.Call(ctx, json.RawMessage(`{"action":"list_cleanup","status":"pending"}`), nil, nil, nil, nil); err == nil {
		t.Fatal("expected list_cleanup to reject invalid status filter 'pending'")
	}

	// 2. List cleanup items via tool.
	listRes, err := memTool.Call(ctx, json.RawMessage(`{"action":"list_cleanup","status":"open"}`), nil, nil, nil, nil)
	if err != nil || listRes == nil {
		t.Fatalf("list_cleanup failed: err=%v res=%+v", err, listRes)
	}
	listOut, _ := listRes.Output.(string)
	if !strings.Contains(listOut, cleanupID) || !strings.Contains(listOut, "claire.bennett84@example.com") {
		t.Fatalf("list_cleanup missing recorded item:\n%s", listOut)
	}

	// Verify ExportBundle scrubs secrets from cleanup_cmd while keeping valid task-owned evidence_id.
	svc := platform.NewService(store)
	_, bundleBytes, err := svc.ExportBundle(ctx, task.ID)
	if err != nil {
		t.Fatalf("ExportBundle: %v", err)
	}
	zipPath := filepath.Join(dir, "bundle.zip")
	if err := os.WriteFile(zipPath, bundleBytes, 0o600); err != nil {
		t.Fatalf("WriteFile(bundle.zip): %v", err)
	}
	if vr, err := platform.VerifyBundle(zipPath); err != nil || !vr.Valid {
		t.Fatalf("VerifyBundle failed: valid=%v err=%v res=%+v", vr.Valid, err, vr)
	}
	zr, err := zip.NewReader(bytes.NewReader(bundleBytes), int64(len(bundleBytes)))
	if err != nil {
		t.Fatalf("zip.NewReader: %v", err)
	}
	var rawManifest string
	for _, f := range zr.File {
		if f.Name == "cleanup_manifest.json" {
			rc, err := f.Open()
			if err != nil {
				t.Fatalf("open cleanup_manifest.json: %v", err)
			}
			b, _ := io.ReadAll(rc)
			_ = rc.Close()
			rawManifest = string(b)
			break
		}
	}
	if !strings.Contains(rawManifest, ownTrf.ID) || strings.Contains(rawManifest, "SECRET_CLEANUP_TOKEN_123") {
		t.Fatalf("unexpected cleanup_manifest.json redaction result:\n%s", rawManifest)
	}

	// 3. Mark cleaned via update_cleanup.
	updArgs, _ := json.Marshal(map[string]any{
		"action":     "update_cleanup",
		"cleanup_id": cleanupID,
		"status":     "cleaned",
	})
	updRes, err := memTool.Call(ctx, updArgs, nil, nil, nil, nil)
	if err != nil || updRes == nil {
		t.Fatalf("update_cleanup failed: err=%v res=%+v", err, updRes)
	}
	openItems, _ := store.ListCleanupItems(ctx, task.ID, "open")
	if len(openItems) != 0 {
		t.Fatalf("expected 0 open items after update_cleanup, got %+v", openItems)
	}
	cleanedItems, _ := store.ListCleanupItems(ctx, task.ID, "cleaned")
	if len(cleanedItems) != 1 || cleanedItems[0].Target != "claire.bennett84@example.com" {
		t.Fatalf("expected 1 cleaned item preserving target, got %+v", cleanedItems)
	}
}
