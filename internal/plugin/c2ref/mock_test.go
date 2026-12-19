package c2ref

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/plugin/c2protocol"
)

func decodeEnv(t *testing.T, env c2protocol.Envelope, out any) {
	t.Helper()
	if env.Status == "" {
		t.Fatal("empty envelope status")
	}
	if env.Retryable {
		t.Fatal("adapter envelope marked retryable")
	}
	if out == nil {
		return
	}
	if err := json.Unmarshal(env.Data, out); err != nil {
		t.Fatalf("decode envelope data: %v (%s)", err, string(env.Data))
	}
}

func TestMockReadListsAreDeterministic(t *testing.T) {
	a := newMockAdapter("c2-mock")
	ctx := context.Background()
	raw, _ := json.Marshal(c2protocol.ListParams{PwntermTaskID: "task-1", Limit: 1})
	env, rpcErr := a.Handle(ctx, c2protocol.MethodListSessions, raw)
	if rpcErr != nil {
		t.Fatalf("list_sessions: %v", rpcErr)
	}
	var sessions c2protocol.ListSessionsData
	decodeEnv(t, env, &sessions)
	if len(sessions.Sessions) != 1 || sessions.Sessions[0].ID != mockSessionOne {
		t.Fatalf("sessions = %+v", sessions.Sessions)
	}
	firstSessionsData := append([]byte(nil), env.Data...)
	env, _ = a.Handle(ctx, c2protocol.MethodListListeners, raw)
	var listeners c2protocol.ListListenersData
	decodeEnv(t, env, &listeners)
	if len(listeners.Listeners) != 1 || listeners.Listeners[0].Protocol == "" {
		t.Fatalf("listeners = %+v", listeners.Listeners)
	}
	env, _ = a.Handle(ctx, c2protocol.MethodListOperations, raw)
	var ops c2protocol.ListOperationsData
	decodeEnv(t, env, &ops)
	if len(ops.Operations) != 1 || ops.Operations[0].ID != "mock-op-1" {
		t.Fatalf("operations = %+v", ops.Operations)
	}
	// A second call yields identical data (stateless determinism).
	env2, _ := a.Handle(ctx, c2protocol.MethodListSessions, raw)
	if string(firstSessionsData) != string(env2.Data) {
		t.Fatalf("mock list_sessions not deterministic:\n%s\n%s", firstSessionsData, env2.Data)
	}
}

func TestMockExecuteOutputStop(t *testing.T) {
	a := newMockAdapter("c2-mock")
	ctx := context.Background()
	exec := c2protocol.TaskExecuteParams{
		PwntermTaskID: "task-1", ActionID: "act-1", SessionID: mockSessionOne,
		CommandKind: "shell", Command: "id",
	}
	exec.CommandHash = c2protocol.CanonicalCommandHash(exec.CommandKind, exec.OperationID, exec.Command, exec.Args, exec.TimeoutSec)
	raw, _ := json.Marshal(exec)
	env, rpcErr := a.Handle(ctx, c2protocol.MethodTaskExecute, raw)
	if rpcErr != nil {
		t.Fatalf("execute: %v", rpcErr)
	}
	var ex c2protocol.TaskExecuteData
	decodeEnv(t, env, &ex)
	if env.Status != c2protocol.StatusAccepted || ex.ProviderTaskID != "mock:act-1:"+exec.CommandHash || ex.Status != c2protocol.StatusAccepted || ex.CommandHash != exec.CommandHash {
		t.Fatalf("execute data = %+v env=%+v", ex, env)
	}
	if ex.SessionID != mockSessionOne || ex.Target != "mock-host-1.invalid" {
		t.Fatalf("execute session/target = %+v", ex)
	}

	out := c2protocol.TaskOutputParams{PwntermTaskID: "task-1", ActionID: "act-1", ProviderTaskID: ex.ProviderTaskID}
	raw, _ = json.Marshal(out)
	env, rpcErr = a.Handle(ctx, c2protocol.MethodTaskOutput, raw)
	if rpcErr != nil {
		t.Fatalf("output: %v", rpcErr)
	}
	var od c2protocol.TaskOutputData
	decodeEnv(t, env, &od)
	if env.Status != c2protocol.StatusCompleted || od.Status != c2protocol.StatusCompleted || od.Output == "" {
		t.Fatalf("output = %+v env=%+v", od, env)
	}
	if od.Output != "[c2-mock] action act-1 completed; command sha256 "+exec.CommandHash+"\n" {
		t.Fatalf("output not deterministic: %q", od.Output)
	}

	// Crash reconciliation: the broker lost providerTaskId but still has the
	// action id + command hash, so the stateless mock can still answer.
	raw, _ = json.Marshal(c2protocol.TaskOutputParams{PwntermTaskID: "task-1", ActionID: "act-1", CommandHash: exec.CommandHash})
	env, rpcErr = a.Handle(ctx, c2protocol.MethodTaskOutput, raw)
	if rpcErr != nil {
		t.Fatalf("reconcile output: %v", rpcErr)
	}
	var od2 c2protocol.TaskOutputData
	decodeEnv(t, env, &od2)
	if od2.ProviderTaskID != ex.ProviderTaskID || od2.Status != c2protocol.StatusCompleted {
		t.Fatalf("reconciled output = %+v", od2)
	}
	if _, rpcErr := a.Handle(ctx, c2protocol.MethodTaskOutput, mustJSON(t, c2protocol.TaskOutputParams{PwntermTaskID: "t", ActionID: "act-x"})); rpcErr == nil || rpcErr.Data.ErrorCode != "provider_task_not_found" {
		t.Fatalf("output without identity should fail: %v", rpcErr)
	}

	// task_stop
	raw, _ = json.Marshal(c2protocol.TaskStopParams{PwntermTaskID: "task-1", ActionID: "act-1", ProviderTaskID: ex.ProviderTaskID})
	env, rpcErr = a.Handle(ctx, c2protocol.MethodTaskStop, raw)
	if rpcErr != nil {
		t.Fatalf("stop: %v", rpcErr)
	}
	var sd c2protocol.TaskStopData
	decodeEnv(t, env, &sd)
	if env.Status != c2protocol.StatusStopped || sd.Status != c2protocol.StatusStopped || sd.StoppedAt == "" {
		t.Fatalf("stop = %+v env=%+v", sd, env)
	}
}

func TestMockBehaviours(t *testing.T) {
	a := newMockAdapter("c2-mock")
	ctx := context.Background()
	mk := func(cmd string) c2protocol.TaskExecuteParams {
		p := c2protocol.TaskExecuteParams{PwntermTaskID: "t", ActionID: "a", SessionID: mockSessionOne, CommandKind: "shell", Command: cmd}
		p.CommandHash = c2protocol.CanonicalCommandHash(p.CommandKind, p.OperationID, p.Command, p.Args, p.TimeoutSec)
		return p
	}

	// Explicit rejection: JSON-RPC error (not a crash; broker marks failed).
	env, rpcErr := a.Handle(ctx, c2protocol.MethodTaskExecute, mustJSON(t, mk("mock:reject")))
	if rpcErr == nil || rpcErr.Data == nil || rpcErr.Data.ErrorCode != "mock_rejected" || rpcErr.Data.Retryable {
		t.Fatalf("mock:reject = env %+v err %+v", env, rpcErr)
	}
	if env.Status != "" {
		t.Fatalf("reject returned an envelope: %+v", env)
	}

	// Simulated crash sentinel: Serve must not write a response.
	_, rpcErr = a.Handle(ctx, c2protocol.MethodTaskExecute, mustJSON(t, mk("mock:crash")))
	if rpcErr == nil || rpcErr.Data == nil || rpcErr.Data.ErrorCode != ErrorCodeSimulatedCrash {
		t.Fatalf("mock:crash sentinel = %+v", rpcErr)
	}

	// Slow command honours context cancellation.
	slowCtx, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	_, rpcErr = a.Handle(slowCtx, c2protocol.MethodTaskExecute, mustJSON(t, mk("mock:slow:5000")))
	if rpcErr == nil || rpcErr.Code != c2protocol.CodeTimeout {
		t.Fatalf("slow command error = %+v", rpcErr)
	}

	// Unknown session is rejected before doing anything.
	bad := mk("id")
	bad.SessionID = "nope"
	_, rpcErr = a.Handle(ctx, c2protocol.MethodTaskExecute, mustJSON(t, bad))
	if rpcErr == nil || rpcErr.Data.ErrorCode != "session_not_found" {
		t.Fatalf("unknown session error = %+v", rpcErr)
	}
}

func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
