package cli

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/expiol/pwnterm/internal/fleet"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/storage"
	"github.com/expiol/pwnterm/internal/types"
)

func TestDeniedRelayPrecheckWritesFleetAudit(t *testing.T) {
	t.Setenv("PWNTERM_NO_NATIVE_CLIPBOARD", "1")
	t.Setenv("PWNTERM_NO_BROWSER", "1")
	home := filepath.Join(t.TempDir(), "pwnterm-home")
	t.Setenv("PWNTERM_HOME", home)
	layout := storage.Current()
	if err := layout.Ensure(); err != nil {
		t.Fatalf("layout.Ensure: %v", err)
	}
	store, err := platform.Open(layout.PlatformFile)
	if err != nil {
		t.Fatalf("platform.Open: %v", err)
	}
	task, err := store.CreateTask(context.Background(), platform.CreateTaskInput{
		Name:  "relay-precheck-audit",
		Goal:  "Verify preflight scope denials are visible in Relay Audit",
		Scope: []string{"allowed.example.test", "blocked.example.test"},
		ScopePolicy: &platform.ScopePolicy{
			Include:         []string{"allowed.example.test"},
			Exclude:         []string{"blocked.example.test"},
			AllowPrivateIPs: true,
		},
	})
	if err != nil {
		_ = store.Close()
		t.Fatalf("CreateTask: %v", err)
	}
	roe := platform.DefaultConservativeRoE(task.ID, []string{"allowed.example.test"}, nil)
	roe.Targets.AllowPrivateIPs = true
	roe.Targets.Exclude = []string{"blocked.example.test"}
	if _, err := store.SaveActiveRoE(context.Background(), task.ID, roe, "operator", "operator"); err != nil {
		_ = store.Close()
		t.Fatalf("SaveActiveRoE: %v", err)
	}
	_ = store.Close()

	app := NewApp(&Config{
		Cwd:            t.TempDir(),
		Provider:       "openai",
		BaseURL:        "http://127.0.0.1:1/v1",
		APIKey:         "test-key",
		Model:          "eval-model",
		TaskID:         task.ID,
		PermissionMode: "bypassPermissions",
		AutoApprove:    true,
		PrintMode:      true,
		SessionID:      "sess_relay_audit_precheck",
		MaxTurns:       2,
	}, "eval")
	if err := app.Initialize(); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	defer app.Shutdown()
	if _, err := app.ensureWebCompanionStarted("127.0.0.1:0", false, nil, nil, true); err != nil {
		t.Fatalf("ensureWebCompanionStarted: %v", err)
	}
	attachInProcessDroneToApp(t, app, "rt_pre_recon", "recon-pre", fleet.RoleRecon)
	attachInProcessDroneToApp(t, app, "rt_pre_gateway", "gateway-pre", fleet.RoleRelay)
	waitForOnlineFleetNodes(t, app, "rt_pre_recon", "rt_pre_gateway")

	input := rawJSON(t, map[string]any{
		"url": "http://blocked.example.test:9090/health", "node": "@recon-pre", "via": "@gateway-pre",
	})
	decision, err := app.canUseTool(context.Background(), "http_request", input)
	if err != nil {
		t.Fatalf("canUseTool: %v", err)
	}
	if decision.Behavior != types.PermissionBehaviorDeny {
		t.Fatalf("blocked http_request behavior = %s, want deny", decision.Behavior)
	}

	audits, err := app.platform.Store().ListRelayAudit(context.Background(), task.ID, "rt_pre_gateway", 10)
	if err != nil {
		t.Fatalf("ListRelayAudit: %v", err)
	}
	if len(audits) != 1 {
		t.Fatalf("relay_audit entries = %d, want exactly one denied entry: %+v", len(audits), audits)
	}
	audit := audits[0]
	if audit.Outcome != "denied" {
		t.Errorf("outcome = %q, want denied", audit.Outcome)
	}
	if audit.SrcRuntimeID != "rt_pre_recon" || audit.ViaRuntimeID != "rt_pre_gateway" {
		t.Errorf("provenance = %q -> %q, want rt_pre_recon -> rt_pre_gateway", audit.SrcRuntimeID, audit.ViaRuntimeID)
	}
	if audit.Target != "blocked.example.test:9090" {
		t.Errorf("target = %q, want blocked.example.test:9090", audit.Target)
	}
	if audit.Reason == "" || audit.RoEHash == "" {
		t.Errorf("denied audit missing reason/roeHash: %+v", audit)
	}

	// The same generic hook must cover Bash relay calls too (not only http_request).
	bashInput := rawJSON(t, map[string]any{
		"command": "curl -sS http://blocked.example.test:9090/health",
		"node":    "@recon-pre", "via": "@gateway-pre",
	})
	bashDecision, err := app.canUseTool(context.Background(), "Bash", bashInput)
	if err != nil {
		t.Fatalf("canUseTool(Bash): %v", err)
	}
	if bashDecision.Behavior != types.PermissionBehaviorDeny {
		t.Fatalf("blocked Bash behavior = %s, want deny", bashDecision.Behavior)
	}
	audits, err = app.platform.Store().ListRelayAudit(context.Background(), task.ID, "rt_pre_gateway", 10)
	if err != nil {
		t.Fatalf("ListRelayAudit(Bash): %v", err)
	}
	if len(audits) != 2 {
		t.Fatalf("relay_audit entries after Bash = %d, want 2: %+v", len(audits), audits)
	}
	foundBash := false
	for _, item := range audits {
		if item.Outcome == "denied" && item.Target == "blocked.example.test:9090" &&
			item.SrcRuntimeID == "rt_pre_recon" && item.ViaRuntimeID == "rt_pre_gateway" {
			foundBash = true
		}
	}
	if !foundBash {
		t.Fatalf("missing denied Bash relay audit: %+v", audits)
	}
}
