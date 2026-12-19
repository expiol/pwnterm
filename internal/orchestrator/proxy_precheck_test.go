package orchestrator

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/tools"
	"github.com/expiol/pwnterm/internal/types"
)

// TestSchedulerAuthorizeWorkerToolRunsProxyPrecheck verifies the scheduler-owned
// canUse callback runs the host proxy-profile + sensitive-path precheck (the
// CLI injects proxyPermissionPrecheck), so autonomous workers cannot bypass
// ~/.pwnterm read/write blocks, task proxy allowlists or the global /proxy lock.
func TestSchedulerAuthorizeWorkerToolRunsProxyPrecheck(t *testing.T) {
	called := false
	var gotTool, gotInput string
	s := New(Config{ProxyPrecheck: func(ctx context.Context, toolName string, input json.RawMessage) (*types.PermissionDecision, error) {
		called = true
		gotTool = toolName
		gotInput = string(input)
		return &types.PermissionDecision{Behavior: types.PermissionBehaviorDeny, Message: "blocked by proxy precheck"}, nil
	}})
	dec, err := s.authorizeWorkerTool(context.Background(), "Bash", json.RawMessage(`{"command":"cat ~/.pwnterm/config.json"}`))
	if err != nil {
		t.Fatalf("authorizeWorkerTool: %v", err)
	}
	if !called || gotTool != "Bash" || !strings.Contains(gotInput, ".pwnterm") {
		t.Fatalf("ProxyPrecheck not invoked as expected: called=%v tool=%q input=%q", called, gotTool, gotInput)
	}
	if dec == nil || dec.Behavior != types.PermissionBehaviorDeny || !strings.Contains(dec.Message, "proxy precheck") {
		t.Fatalf("ProxyPrecheck decision not propagated: %+v", dec)
	}

	// Without a host precheck the scheduler's own risk gate is unchanged.
	s2 := New(Config{})
	if dec, err := s2.authorizeWorkerTool(context.Background(), "Bash", json.RawMessage(`{"command":"echo hi"}`)); err != nil || dec != nil {
		t.Fatalf("nil ProxyPrecheck = (%+v, %v), want (nil, nil)", dec, err)
	}
	// The planner's new permission callback runs the same precheck: a blocked
	// Read is denied, a normal planner tool is allowed as before.
	blocked, err := s.plannerCanUse(context.Background(), "Read", json.RawMessage(`{"target_file":"~/.pwnterm/config.json"}`))
	if err != nil || blocked == nil || blocked.Behavior != types.PermissionBehaviorDeny {
		t.Fatalf("plannerCanUse blocked Read = (%+v, %v), want deny", blocked, err)
	}
	allowed, err := s2.plannerCanUse(context.Background(), "list_assets", json.RawMessage(`{}`))
	if err != nil || allowed == nil || allowed.Behavior != types.PermissionBehaviorAllow {
		t.Fatalf("plannerCanUse list_assets = (%+v, %v), want allow", allowed, err)
	}
}

// TestStartTaskRunContextCarriesProxyTaskScope verifies the helper used by
// StartTask to attach the task to the run context that planner/worker tool calls
// and the permission precheck inherit.
func TestStartTaskRunContextCarriesProxyTaskScope(t *testing.T) {
	ctx := withTaskProxyScope(context.Background(), " tsk_scope_test ")
	scope := tools.ProxyRunScopeFrom(ctx)
	if scope.TaskID != "tsk_scope_test" {
		t.Fatalf("run scope task id = %q, want tsk_scope_test", scope.TaskID)
	}
	if !scope.Delegated {
		t.Fatal("worker/planner run scope must be marked Delegated (operator-approval-only tools fail closed)")
	}
}
