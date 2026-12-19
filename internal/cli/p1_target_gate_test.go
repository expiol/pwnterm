package cli

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
)

// TestTargetGateSlashListApproveDeny covers the operator slash surface
// (/targets, /target approve|deny), decided_by/activity audit, and that host
// normalization accepts a URL.
func TestTargetGateSlashListApproveDeny(t *testing.T) {
	app := newProxyCLIApp(t, nil)
	task := bindProxyTestTask(t, app, "", nil)
	ctx := context.Background()
	store := app.platform.Store()

	for _, host := range []string{"api.example.test", "deny.example.test"} {
		if _, err := store.UpsertAsset(ctx, platform.Asset{TaskID: task.ID, Type: platform.AssetDomain, Value: host}); err != nil {
			t.Fatalf("UpsertAsset %s: %v", host, err)
		}
	}
	// Discovered hosts for a scope of 127.0.0.1 start pending.
	out, handled, _ := app.handleSlash("/targets")
	if !handled || !strings.Contains(out, "Target approval gate for") || !strings.Contains(out, "[pending] api.example.test") {
		t.Fatalf("/targets output = %q (handled=%v)", out, handled)
	}
	if !strings.Contains(out, "pending=2") {
		t.Fatalf("/targets should summarize pending=2:\n%s", out)
	}

	// Approve the first host via the active task (URL normalized to host).
	out, handled, _ = app.handleSlash("/target approve https://api.example.test:8443/v1 looks good")
	if !handled || !strings.Contains(out, "Target approved: api.example.test") || !strings.Contains(out, "decided_by=operator:slash") {
		t.Fatalf("/target approve output = %q (handled=%v)", out, handled)
	}
	row, err := store.GetTargetApproval(ctx, task.ID, "api.example.test")
	if err != nil || row.State != platform.TargetStateApproved || row.DecidedBy != "operator:slash" || row.Feedback != "looks good" {
		t.Fatalf("approved target row = %+v (err %v)", row, err)
	}

	// Deny the second host with an explicit task id before the host.
	out, handled, _ = app.handleSlash("/target deny " + task.ID + " deny.example.test out of bounds")
	if !handled || !strings.Contains(out, "Target denied: deny.example.test") || !strings.Contains(out, "decided_by=operator:slash") {
		t.Fatalf("/target deny output = %q (handled=%v)", out, handled)
	}
	row, err = store.GetTargetApproval(ctx, task.ID, "deny.example.test")
	if err != nil || row.State != platform.TargetStateDenied || row.DecidedBy != "operator:slash" || row.Feedback != "out of bounds" {
		t.Fatalf("denied target row = %+v (err %v)", row, err)
	}

	// Lists now reflect both decisions (explicit task reference too).
	out, _, _ = app.handleSlash("/targets " + task.ID)
	if !strings.Contains(out, "[approved] api.example.test") || !strings.Contains(out, "[denied] deny.example.test") || !strings.Contains(out, "pending=0") {
		t.Fatalf("/targets after decisions = %q", out)
	}
	out, _, _ = app.handleSlash("/target list")
	if !strings.Contains(out, "[approved] api.example.test") || !strings.Contains(out, "[denied] deny.example.test") {
		t.Fatalf("/target list = %q", out)
	}

	// decided_by + activity audit recorded.
	activities, err := store.ListActivity(ctx, task.ID, 0, 200)
	if err != nil {
		t.Fatalf("ListActivity: %v", err)
	}
	seenApprove, seenDeny := false, false
	for _, a := range activities {
		if a.Kind != platform.ActivityTarget {
			continue
		}
		if strings.Contains(a.Title, "api.example.test") && strings.Contains(a.Detail, "decided_by=operator:slash") && strings.Contains(a.Detail, "state=approved") {
			seenApprove = true
		}
		if strings.Contains(a.Title, "deny.example.test") && strings.Contains(a.Detail, "decided_by=operator:slash") && strings.Contains(a.Detail, "state=denied") {
			seenDeny = true
		}
	}
	if !seenApprove || !seenDeny {
		t.Fatalf("target approval activity audit missing: approve=%v deny=%v (%+v)", seenApprove, seenDeny, activities)
	}

	// Unknown subcommand surfaces usage rather than silently doing nothing.
	out, _, _ = app.handleSlash("/target wat")
	if !strings.Contains(out, "usage: /targets") {
		t.Fatalf("/target unknown output = %q", out)
	}
}

// TestTargetGateDisableRequiresInteractiveConfirmation mirrors the proxy task
// policy test: disabling target_gate_enabled (the only agent-reachable path that
// can weaken the gate) is denied in non-interactive --yes and bypassPermissions
// modes, requires a live [y/N], and enabling (tightening) is allowed without a
// prompt. The change is applied only after the interactive confirmation.
func TestTargetGateDisableRequiresInteractiveConfirmation(t *testing.T) {
	app := newProxyCLIApp(t, nil)
	bindProxyTestTask(t, app, "", nil)
	ctx := context.Background()
	engTool := appTool(t, app, "configure_engagement")
	reqArgs := map[string]any{"action": "start_or_update", "target_gate_enabled": false}

	// Non-interactive --yes: denied and --yes cannot bypass.
	app.config.PrintMode = true
	app.config.AutoApprove = true
	msg := decisionDenied(t, app, "configure_engagement", reqArgs)
	if !strings.Contains(msg, "operator declined disabling target approval gate") {
		t.Fatalf("non-interactive target gate disable = %q, want deny", msg)
	}
	// bypassPermissions does not bypass the interactive-only gate.
	app.permissionManager.SetMode(types.PermissionModeBypassPermissions)
	msg = decisionDenied(t, app, "configure_engagement", reqArgs)
	if !strings.Contains(msg, "operator declined disabling target approval gate") {
		t.Fatalf("bypassPermissions target gate disable = %q, want deny", msg)
	}
	raw, _ := json.Marshal(reqArgs)
	dec, err := app.canUseTool(ctx, "configure_engagement", raw)
	if err != nil || dec == nil || dec.Behavior != types.PermissionBehaviorDeny {
		t.Fatalf("direct canUseTool target gate disable = (%+v, %v), want deny", dec, err)
	}
	app.taskMu.RLock()
	if !app.task.TargetGateEnabled {
		app.taskMu.RUnlock()
		t.Fatalf("target gate disabled despite denied confirmation")
	}
	app.taskMu.RUnlock()

	// Explicit interactive yes permits it.
	app.config.PrintMode = false
	app.asyncPromptHook = func(ctx context.Context, message, label string, secret bool) (string, error) {
		return "y", nil
	}
	dec, err = app.canUseTool(ctx, "configure_engagement", raw)
	if err != nil || dec == nil || dec.Behavior == types.PermissionBehaviorDeny {
		t.Fatalf("interactive-confirmed target gate disable not allowed: dec=%+v err=%v", dec, err)
	}
	res, err := callToolJSON(t, engTool, ctx, reqArgs)
	if err != nil || res == nil || res.Error != nil {
		t.Fatalf("configure_engagement target gate disable apply: err=%v result=%+v", err, res)
	}
	app.taskMu.RLock()
	task := *app.task
	app.taskMu.RUnlock()
	if task.TargetGateEnabled {
		t.Fatalf("target gate not disabled after interactive confirmation")
	}

	// Enabling (tightening) needs no confirmation, even in non-interactive --yes.
	app.config.PrintMode = true
	app.config.AutoApprove = true
	onArgs := map[string]any{"action": "start_or_update", "target_gate_enabled": true}
	rawOn, _ := json.Marshal(onArgs)
	dec, err = app.canUseTool(ctx, "configure_engagement", rawOn)
	if err != nil || dec == nil || dec.Behavior == types.PermissionBehaviorDeny {
		t.Fatalf("target gate enable should be allowed without prompt: dec=%+v err=%v", dec, err)
	}
	res, err = callToolJSON(t, engTool, ctx, onArgs)
	if err != nil || res == nil || res.Error != nil {
		t.Fatalf("configure_engagement target gate enable apply: err=%v result=%+v", err, res)
	}
	app.taskMu.RLock()
	task = *app.task
	app.taskMu.RUnlock()
	if !task.TargetGateEnabled {
		t.Fatalf("target gate not re-enabled")
	}

	// target_gate_enabled is only valid with start_or_update/new/replace_scope.
	bad := map[string]any{"action": "list", "target_gate_enabled": false}
	if msg := decisionDenied(t, app, "configure_engagement", bad); !strings.Contains(msg, "only supported with action") {
		t.Fatalf("invalid action target gate denial = %q", msg)
	}
}
