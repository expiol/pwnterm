package cli

import (
	"context"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/types"
)

// TestBrowserUploadRequiresConfirmation pins the permission policy for the
// browser upload action: browser actions stay auto-allowed by default, but an
// upload reads local files and sends them to a page, so it must be confirmed
// interactively unless --yes / bypassPermissions applies. The approval detail
// lists file base names (not contents, not full paths) and the selector.
func TestBrowserUploadRequiresConfirmation(t *testing.T) {
	ctx := context.Background()
	uploadInput := rawJSON(t, map[string]any{
		"action":   "upload",
		"selector": "#file-input",
		"paths":    []string{"/home/alice/private/passwords.txt", "/tmp/report.pdf"},
	})

	// Non-interactive default (print mode, no --yes): snapshot stays allowed,
	// upload is denied because it needs confirmation.
	app := newPermissionTestApp(true)
	snap, err := app.canUseTool(ctx, "browser", rawJSON(t, map[string]any{"action": "snapshot"}))
	if err != nil || snap.Behavior != types.PermissionBehaviorAllow {
		t.Fatalf("default print-mode browser snapshot = %+v err=%v, want allow", snap, err)
	}
	dec, err := app.canUseTool(ctx, "browser", uploadInput)
	if err != nil {
		t.Fatalf("canUseTool upload: %v", err)
	}
	if dec.Behavior != types.PermissionBehaviorDeny {
		t.Fatalf("default print-mode browser upload = %+v, want deny (confirmation required)", dec)
	}
	msg := dec.Message
	for _, want := range []string{"operator declined browser file upload", "action=upload", "selector=#file-input", "passwords.txt", "report.pdf"} {
		if !strings.Contains(msg, want) {
			t.Errorf("upload denial message missing %q: %q", want, msg)
		}
	}
	for _, leak := range []string{"/home/alice", "/tmp/report.pdf", "private/"} {
		if strings.Contains(msg, leak) {
			t.Errorf("upload approval detail leaked full path %q: %q", leak, msg)
		}
	}

	// --yes / AutoApprove follows the existing confirmation semantics: the
	// confirmation helper auto-approves.
	app.config.AutoApprove = true
	dec, err = app.canUseTool(ctx, "browser", uploadInput)
	if err != nil || dec.Behavior != types.PermissionBehaviorAllow {
		t.Fatalf("--yes browser upload = %+v err=%v, want allow", dec, err)
	}
	app.config.AutoApprove = false

	// Bypass permissions mode (same existing bypass semantics as --yes).
	app.permissionManager.SetMode(types.PermissionModeBypassPermissions)
	dec, err = app.canUseTool(ctx, "browser", uploadInput)
	if err != nil || dec.Behavior != types.PermissionBehaviorAllow {
		t.Fatalf("bypassPermissions browser upload = %+v err=%v, want allow", dec, err)
	}
}

func TestBrowserUploadInteractiveOneOffPrompt(t *testing.T) {
	ctx := context.Background()
	app := newPermissionTestApp(false)

	var labels []string
	answer := "y"
	app.promptHook = func(label string, secret bool) (string, error) {
		labels = append(labels, label)
		return answer, nil
	}
	uploadInput := rawJSON(t, map[string]any{
		"action":   "upload",
		"selector": "#upload",
		"paths":    []string{"docs/evidence.txt"},
	})

	// Ordinary browser actions stay auto-allowed and never prompt.
	dec, err := app.canUseTool(ctx, "browser", rawJSON(t, map[string]any{"action": "snapshot"}))
	if err != nil || dec.Behavior != types.PermissionBehaviorAllow || len(labels) != 0 {
		t.Fatalf("interactive browser snapshot = %+v err=%v prompts=%d, want allow with 0 prompts", dec, err, len(labels))
	}

	// Upload prompts once with the file name and selector in the detail.
	dec, err = app.canUseTool(ctx, "browser", uploadInput)
	if err != nil || dec.Behavior != types.PermissionBehaviorAllow {
		t.Fatalf("interactive upload (approved) = %+v err=%v, want allow", dec, err)
	}
	if len(labels) != 1 {
		t.Fatalf("upload prompts = %d, want 1", len(labels))
	}
	label := labels[0]
	for _, want := range []string{"browser requires approval", "Upload local file(s) to a web page", "evidence.txt", "selector=#upload", "files=1"} {
		if !strings.Contains(label, want) {
			t.Errorf("upload approval prompt missing %q: %s", want, label)
		}
	}
	if strings.Contains(label, "docs/evidence.txt") {
		t.Errorf("upload approval prompt leaked the full path: %s", label)
	}

	// Declining denies the call.
	answer = "n"
	dec, err = app.canUseTool(ctx, "browser", uploadInput)
	if err != nil || dec.Behavior != types.PermissionBehaviorDeny {
		t.Fatalf("interactive upload (declined) = %+v err=%v, want deny", dec, err)
	}
	if len(labels) != 2 {
		t.Fatalf("upload prompts = %d, want 2", len(labels))
	}

	// The upload prompt is a one-off [y/N]: answering "a"/"always" approves only
	// this call (it never blanket-allows the browser tool for uploads), so the
	// next upload prompts again.
	answer = "a"
	dec, err = app.canUseTool(ctx, "browser", uploadInput)
	if err != nil || dec.Behavior != types.PermissionBehaviorAllow {
		t.Fatalf("interactive upload (always answer) = %+v err=%v, want allow for this call", dec, err)
	}
	if len(labels) != 3 {
		t.Fatalf("upload prompts = %d, want 3", len(labels))
	}
	answer = "y"
	dec, err = app.canUseTool(ctx, "browser", uploadInput)
	if err != nil || dec.Behavior != types.PermissionBehaviorAllow {
		t.Fatalf("interactive upload after 'always' = %+v err=%v, want allow", dec, err)
	}
	if len(labels) != 4 {
		t.Fatalf("upload prompts = %d, want 4 (one-off prompt; no blanket allow)", len(labels))
	}
}

func TestBrowserNonUploadActionsStayAutoAllowed(t *testing.T) {
	ctx := context.Background()
	app := newPermissionTestApp(true)
	for _, action := range []string{"downloads", "download_wait", "console", "har", "dialog", "download"} {
		dec, err := app.canUseTool(ctx, "browser", rawJSON(t, map[string]any{"action": action}))
		if err != nil || dec.Behavior != types.PermissionBehaviorAllow {
			t.Errorf("default browser %s = %+v err=%v, want allow (only upload is confirmed)", action, dec, err)
		}
	}
}

func TestBrowserProfileDeleteRequiresConfirmation(t *testing.T) {
	ctx := context.Background()
	app := newPermissionTestApp(true)
	input := rawJSON(t, map[string]any{"action": "profile_delete", "profile": "engagement-a"})
	// Non-interactive default: delete needs a confirmation and is denied.
	dec, err := app.canUseTool(ctx, "browser", input)
	if err != nil || dec.Behavior != types.PermissionBehaviorDeny {
		t.Fatalf("default print-mode profile_delete = %+v err=%v, want deny", dec, err)
	}
	for _, want := range []string{"browser profile deletion", "action=profile_delete", "engagement-a"} {
		if !strings.Contains(dec.Message, want) {
			t.Errorf("profile_delete denial missing %q: %q", want, dec.Message)
		}
	}
	// Read-only profiles list stays auto-allowed.
	dec, err = app.canUseTool(ctx, "browser", rawJSON(t, map[string]any{"action": "profiles"}))
	if err != nil || dec.Behavior != types.PermissionBehaviorAllow {
		t.Fatalf("profiles list = %+v err=%v, want allow", dec, err)
	}
	// Auto-approve preserves existing semantics.
	app.config.AutoApprove = true
	dec, err = app.canUseTool(ctx, "browser", input)
	if err != nil || dec.Behavior != types.PermissionBehaviorAllow {
		t.Fatalf("--yes profile_delete = %+v err=%v, want allow", dec, err)
	}
}
