package cli

import (
	"context"
	"testing"

	"autopentest-go/internal/types"
)

func TestToCLIPermissionMode(t *testing.T) {
	cases := map[string]types.PermissionMode{
		string(types.PermissionModeAcceptEdits):       types.PermissionModeAcceptEdits,
		string(types.PermissionModeBypassPermissions): types.PermissionModeBypassPermissions,
		string(types.PermissionModeDontAsk):           types.PermissionModeDontAsk,
		string(types.PermissionModePlan):              types.PermissionModePlan,
		"":                                            types.PermissionModeDefault,
		"unrecognized":                                types.PermissionModeDefault,
		"  plan  ":                                    types.PermissionModePlan,
	}
	for in, want := range cases {
		if got := toCLIPermissionMode(in); got != want {
			t.Errorf("toCLIPermissionMode(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCanUseToolAllowsWhenNoPermissionManager(t *testing.T) {
	app := &App{}
	decision, err := app.canUseTool(context.Background(), "Bash", []byte(`{}`))
	if err != nil {
		t.Fatalf("canUseTool err: %v", err)
	}
	if decision == nil || decision.Behavior != types.PermissionBehaviorAllow {
		t.Fatalf("decision = %+v, want allow when no permission manager", decision)
	}
}
