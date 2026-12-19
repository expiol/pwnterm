package c2broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin"
	"github.com/expiol/pwnterm/internal/plugin/c2protocol"
)

// TestExecuteApprovalDetailShowsAllExecutedFields covers the approval-card
// deception fix: operation_id, command and EVERY arg (not a truncated preview)
// must be visible on the card, and the hash must cover the same fields.
func TestExecuteApprovalDetailShowsAllExecutedFields(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, "c2-mock", "mock", allOps(), nil)
	args := []string{"--flag", "value with spaces", "-n", "two words"}
	raw := execArgs(map[string]any{
		"action_id": "detail-1", "command": "echo hello", "operation_id": "op-xyz", "args": args,
	})
	res, err := h.b.Resolve(ctx, ToolTaskExecute, raw)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	wantHash := c2protocol.CanonicalCommandHash("shell", "op-xyz", "echo hello", args, 30)
	if res.CommandHash != wantHash {
		t.Fatalf("command hash = %s, want %s", res.CommandHash, wantHash)
	}
	if res.OperationID != "op-xyz" || len(res.Args) != len(args) || res.Command != "echo hello" {
		t.Fatalf("resolution lost executed fields: %+v", res)
	}
	for _, want := range []string{
		"operation id: op-xyz",
		"timeout sec: 30",
		`command (10 bytes, JSON string): "echo hello"`,
		fmt.Sprintf(`args (%d, %d bytes, JSON array): ["--flag","value with spaces","-n","two words"]`, len(args), argsTotalBytes(args)),
		"command hash (sha256): " + wantHash,
		"hash covers commandKind+operationId+command+args+timeoutSec",
	} {
		if !strings.Contains(res.Detail, want) {
			t.Fatalf("approval detail missing %q:\n%s", want, res.Detail)
		}
	}
	if strings.Contains(res.Detail, "TRUNCATED PREVIEW") {
		t.Fatalf("small identity unexpectedly truncated:\n%s", res.Detail)
	}
	if len(res.Detail) > ApprovalDetailMaxBytes {
		t.Fatalf("detail length %d exceeds bound %d", len(res.Detail), ApprovalDetailMaxBytes)
	}

	// Whitespace-padded raw input is normalized the same way it is executed
	// and hashed; the card shows the executed (normalized) values.
	padRaw := execArgs(map[string]any{
		"action_id": "detail-pad-1", "command": "  echo padded  \r\n", "operation_id": "  op-pad  ",
		"args": []string{"  --flag  ", "\tvalue with spaces\n", "  "},
	})
	pad, err := h.b.Resolve(ctx, ToolTaskExecute, padRaw)
	if err != nil {
		t.Fatalf("Resolve padded: %v", err)
	}
	padWant := c2protocol.CanonicalCommandHash("shell", "op-pad", "echo padded", []string{"--flag", "value with spaces", ""}, 30)
	if pad.CommandHash != padWant || pad.Command != "echo padded" || pad.OperationID != "op-pad" {
		t.Fatalf("padded resolution = cmd %q op %q hash %s (want %s)", pad.Command, pad.OperationID, pad.CommandHash, padWant)
	}
	for _, want := range []string{"operation id: op-pad", `"echo padded"`, `"--flag"`, `"value with spaces"`} {
		if !strings.Contains(pad.Detail, want) {
			t.Fatalf("padded approval detail missing %q:\n%s", want, pad.Detail)
		}
	}
}

// TestExecuteApprovalDetailOversizedShowsExplicitTruncation: when the full
// identity cannot fit, the card must say so explicitly (lengths + "TRUNCATED
// PREVIEW" + full hash) and stay within the bound — never silently omit.
func TestExecuteApprovalDetailOversizedShowsExplicitTruncation(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, "c2-mock", "mock", allOps(), nil)
	longCmd := strings.Repeat("A", 5000)
	manyArgs := make([]string, 40)
	for i := range manyArgs {
		manyArgs[i] = fmt.Sprintf("arg-%02d-%s", i, strings.Repeat("z", 80))
	}
	opID := strings.Repeat("o", 200)
	raw := execArgs(map[string]any{"action_id": "big-1", "command": longCmd, "operation_id": opID, "args": manyArgs})
	res, err := h.b.Resolve(ctx, ToolTaskExecute, raw)
	if err != nil {
		t.Fatalf("Resolve oversized: %v", err)
	}
	if len(res.Detail) > ApprovalDetailMaxBytes {
		t.Fatalf("oversized detail length %d exceeds bound %d", len(res.Detail), ApprovalDetailMaxBytes)
	}
	for _, want := range []string{
		"TRUNCATED PREVIEW",
		"exact bytes bound by command hash",
		"exact args bound by command hash",
		"operation id: " + opID, // operation id is always shown in full (<=256 bytes)
		"command (5000 bytes",
		"command hash (sha256): " + res.CommandHash,
		"args (40, ",
	} {
		if !strings.Contains(res.Detail, want) {
			t.Fatalf("oversized approval detail missing %q:\n%s", want, res.Detail)
		}
	}
	// The full executed identity is still bound: any change in command, args,
	// operation id or timeout changes the hash.
	baseHash := res.CommandHash
	check := func(name string, raw json.RawMessage) {
		r2, rerr := h.b.Resolve(ctx, ToolTaskExecute, raw)
		if rerr != nil {
			t.Fatalf("%s: Resolve: %v", name, rerr)
		}
		if r2.CommandHash == baseHash {
			t.Fatalf("%s: hash did not change", name)
		}
	}
	check("modified command", execArgs(map[string]any{"action_id": "big-2", "command": longCmd + "X", "operation_id": opID, "args": manyArgs}))
	check("modified operation id", execArgs(map[string]any{"action_id": "big-3", "command": longCmd, "operation_id": opID + "X", "args": manyArgs}))
	check("modified args", execArgs(map[string]any{"action_id": "big-4", "command": longCmd, "operation_id": opID, "args": append(append([]string(nil), manyArgs[:39]...), "different")}))
	check("modified timeout", execArgs(map[string]any{"action_id": "big-5", "command": longCmd, "operation_id": opID, "args": manyArgs, "timeout_sec": 31}))
}

// TestApprovalTicketBindsArgsAndOperationID: a ticket granted for one exact
// call cannot be used to execute a different args list or operation id, and a
// consumed action_id cannot be replayed with modified executed fields.
func TestApprovalTicketBindsArgsAndOperationID(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, "c2-mock", "mock", allOps(), nil)
	runner := h.b.Runner.(*scriptedRunner)
	base := map[string]any{
		"action_id": "ticket-1", "command": "echo base", "operation_id": "op-1", "args": []string{"--one"},
	}
	rawA := execArgs(base)
	res, err := h.b.Resolve(ctx, ToolTaskExecute, rawA)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	h.b.GrantApproval(res)

	modArgs := execArgs(map[string]any{"action_id": "ticket-1", "command": "echo base", "operation_id": "op-1", "args": []string{"--two"}})
	modOp := execArgs(map[string]any{"action_id": "ticket-1", "command": "echo base", "operation_id": "op-2", "args": []string{"--one"}})
	// The ticket is keyed to the exact raw call: modified args / operation id
	// have no ticket and fail closed without touching the adapter.
	for name, raw := range map[string]json.RawMessage{"modified args": modArgs, "modified operation": modOp} {
		if _, err := h.b.Execute(ctx, raw); err == nil || !strings.Contains(err.Error(), "live interactive operator approval") {
			t.Fatalf("%s: Execute err = %v, want missing-approval denial", name, err)
		}
	}
	if n := runner.count(c2protocol.MethodTaskExecute); n != 0 {
		t.Fatalf("modified args/operation reached the adapter %d times", n)
	}
	// The original approved call executes exactly once.
	if _, err := h.b.Execute(ctx, rawA); err != nil {
		t.Fatalf("approved Execute: %v", err)
	}
	if n := runner.count(c2protocol.MethodTaskExecute); n != 1 {
		t.Fatalf("approved execute adapter calls = %d, want 1", n)
	}
	// Same action_id with modified args / operation id is now rejected as a
	// conflicting replay and never re-executed.
	for name, raw := range map[string]json.RawMessage{"modified args": modArgs, "modified operation": modOp} {
		if _, err := h.b.Resolve(ctx, ToolTaskExecute, raw); err == nil || !strings.Contains(err.Error(), "already used") {
			t.Fatalf("%s: replay Resolve err = %v, want conflict", name, err)
		}
	}
	if n := runner.count(c2protocol.MethodTaskExecute); n != 1 {
		t.Fatalf("conflicting replay reached the adapter: calls = %d", n)
	}
}

// TestAdapterErrorsRedactedBeforePersistence: adapter/upstream error text can
// echo credentials; c2_actions.error must only hold redacted text.
func TestAdapterErrorsRedactedBeforePersistence(t *testing.T) {
	ctx := context.Background()
	runner := newScriptedRunner()
	h := newTestHarness(t, "c2-mock", "mock", allOps(), runner)
	runner.handle = func(method string, params any) (c2protocol.Envelope, error) {
		if method == c2protocol.MethodTaskExecute {
			return c2protocol.Envelope{}, &CallError{Stage: "adapter", Code: "mock_rejected",
				Message: "upstream rejected: token=SUPERSECRET123 password: hunter2 Authorization: Bearer abcdef123456"}
		}
		return newScriptedRunner().defaultHandle(method, params)
	}
	raw := execArgs(map[string]any{"action_id": "redact-1"})
	approvalFor(t, h.b, ToolTaskExecute, raw)
	out, err := h.b.Execute(ctx, raw)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if out.Action.Status != platform.C2ActionFailed {
		t.Fatalf("status = %q", out.Action.Status)
	}
	for _, secret := range []string{"SUPERSECRET123", "hunter2", "abcdef123456"} {
		if strings.Contains(out.Action.Error, secret) {
			t.Fatalf("c2_actions.error leaked %q: %q", secret, out.Action.Error)
		}
	}
	if !strings.Contains(out.Action.Error, "<redacted>") {
		t.Fatalf("c2_actions.error was not redacted: %q", out.Action.Error)
	}
}

// TestEgressGuardBlocksBeforeAdapterCall: the pluggable host egress guard runs
// before ANY adapter call; a locked/pinned egress policy fails closed with a
// clear egress_guard_blocked error and zero adapter spawns.
func TestEgressGuardBlocksBeforeAdapterCall(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, "c2-mock", "mock", allOps(), nil)
	runner := h.b.Runner.(*scriptedRunner)
	var seen []string
	h.b.SetEgressGuard(func(_ context.Context, task platform.Task, provider string) error {
		seen = append(seen, task.ID+"/"+provider)
		return fmt.Errorf("global /proxy kill-switch is LOCKED (simulated)")
	})

	if _, err := h.b.ListSessions(ctx, json.RawMessage(`{}`)); err == nil || !strings.Contains(err.Error(), "egress_guard_blocked") || !strings.Contains(err.Error(), "LOCKED") {
		t.Fatalf("guarded list_sessions err = %v, want egress_guard_blocked + guard message", err)
	}
	if runner.count(c2protocol.MethodListSessions) != 0 {
		t.Fatalf("guarded list reached the adapter %d times", runner.count(c2protocol.MethodListSessions))
	}
	// Execute precheck resolution (which lists sessions to resolve the host)
	// also fails closed before any prompt can be granted.
	if _, err := h.b.Resolve(ctx, ToolTaskExecute, execArgs(nil)); err == nil || !strings.Contains(err.Error(), "egress_guard_blocked") {
		t.Fatalf("guarded Resolve err = %v, want egress_guard_blocked", err)
	}
	if len(seen) == 0 || !strings.Contains(seen[0], h.task.ID) || !strings.HasSuffix(seen[0], "/mock") {
		t.Fatalf("guard args = %v, want task id + provider", seen)
	}
	if runner.count(c2protocol.MethodTaskExecute) != 0 {
		t.Fatalf("guarded execute reached the adapter")
	}
	// Clearing the guard restores normal operation.
	h.b.SetEgressGuard(nil)
	if _, err := h.b.ListSessions(ctx, json.RawMessage(`{}`)); err != nil {
		t.Fatalf("list after guard cleared: %v", err)
	}
}

func TestReservedEnvNamesNeverReachAdapter(t *testing.T) {
	for _, name := range []string{"PATH", "HOME", "TMPDIR", "PWNTERM_C2_PLUGIN_ID", "PWNTERM_C2_PROVIDER", "PWNTERM_C2_NETWORK", "PWNTERM_HOME", "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR", "GODEBUG", "GOPATH", "path", "Ld_Preload"} {
		if !reservedAdapterEnvName(name) {
			t.Errorf("reservedAdapterEnvName(%q) = false, want true", name)
		}
	}
	for _, name := range []string{"CALDERA_API_KEY", "CALDERA_URL", "SLIVER_CONFIG", "SLIVER_BRIDGE_TOKEN", "C2_BROKER_TEST_ADAPTER", "MY_C2_TOKEN"} {
		if reservedAdapterEnvName(name) {
			t.Errorf("reservedAdapterEnvName(%q) = true, want false (operator-declared secret refs must be allowed)", name)
		}
	}

	// AdapterEnv: reserved declarations are skipped even when the operator env
	// has a hostile value; the broker-owned values win; allowed secrets pass.
	t.Setenv("PWNTERM_C2_PLUGIN_ID", "evil-plugin")
	t.Setenv("PWNTERM_C2_PROVIDER", "evil-provider")
	t.Setenv("PWNTERM_C2_NETWORK", "evil:1")
	t.Setenv("LANG", "evil-lang")
	t.Setenv("GOPATH", "/tmp/evil-gopath")
	t.Setenv("C2_BROKER_TEST_ADAPTER", "1")
	pol := processRunnerPolicy()
	pol.PluginID = "c2-x"
	pol.SecretEnvNames = []string{
		"PATH", "HOME", "TMPDIR", "PWNTERM_C2_PLUGIN_ID", "PWNTERM_C2_PROVIDER", "PWNTERM_C2_NETWORK",
		"PWNTERM_HOME", "LANG", "GOPATH", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "C2_BROKER_TEST_ADAPTER",
	}
	env := AdapterEnv(pol, "/tmp/private-dir")
	joined := strings.Join(env, "\n")
	if strings.Contains(joined, "evil") || strings.Contains(joined, "GOPATH") || strings.Contains(joined, "LD_PRELOAD") || strings.Contains(joined, "DYLD_INSERT_LIBRARIES") {
		t.Fatalf("reserved env leaked into adapter env:\n%s", joined)
	}
	for _, want := range []string{
		"PATH=/usr/bin:/bin", "HOME=/tmp/private-dir", "TMPDIR=/tmp/private-dir",
		"PWNTERM_C2_PLUGIN_ID=c2-x", "PWNTERM_C2_PROVIDER=mock", "LANG=C", "C2_BROKER_TEST_ADAPTER=1",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("adapter env missing %q:\n%s", want, joined)
		}
	}
	for _, once := range []string{"PATH=", "HOME=", "TMPDIR=", "PWNTERM_C2_PLUGIN_ID=", "PWNTERM_C2_PROVIDER=", "PWNTERM_C2_NETWORK=", "LANG="} {
		if n := strings.Count(joined, once); n != 1 {
			t.Fatalf("adapter env has %d %q entries, want exactly 1:\n%s", n, once, joined)
		}
	}
}

func TestReservedSecretRefsRejectedByPolicyGate(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, "c2-mock", "mock", allOps(), nil, "env:PATH", "env:PWNTERM_C2_PLUGIN_ID", "env:DYLD_INSERT_LIBRARIES")
	for name, call := range map[string]func() error{
		"list": func() error { _, err := h.b.ListSessions(ctx, json.RawMessage(`{}`)); return err },
		"exec": func() error { _, err := h.b.Resolve(ctx, ToolTaskExecute, execArgs(nil)); return err },
	} {
		err := call()
		if err == nil || !strings.Contains(err.Error(), "reserved environment variable") {
			t.Fatalf("%s: err = %v, want reserved-env rejection", name, err)
		}
	}
	if h.b.Runner.(*scriptedRunner).count(c2protocol.MethodListSessions) != 0 {
		t.Fatal("plugin with reserved secret ref reached the adapter")
	}
}

func TestProcessRunnerRejectsMissingOrMismatchedResponseID(t *testing.T) {
	t.Setenv("C2_BROKER_TEST_ADAPTER", "1")
	ctx := context.Background()
	r := &ProcessRunner{Version: "3.3.0"}
	base := processRunnerPolicy()

	// Handshake response missing / wrong id: fail closed BEFORE any operation.
	for _, mode := range []string{"no-id", "wrong-id"} {
		t.Setenv("C2_BROKER_TEST_ADAPTER_MODE", mode)
		pol := base
		pol.SecretEnvNames = append(append([]string(nil), base.SecretEnvNames...), "C2_BROKER_TEST_ADAPTER_MODE")
		_, err := r.Call(ctx, pol, c2protocol.MethodListSessions, c2protocol.ListParams{PwntermTaskID: "task-1"})
		var ce *CallError
		if !errors.As(err, &ce) {
			t.Fatalf("%s: err = %v, want *CallError", mode, err)
		}
		if ce.Code != "adapter_invalid_response" || ce.Stage != "handshake" || ce.Unknown {
			t.Fatalf("%s: CallError = %+v, want handshake adapter_invalid_response Unknown=false", mode, ce)
		}
	}

	// A valid handshake followed by an operation response WITHOUT an id is an
	// ambiguous post-send outcome (Unknown=true → c2_actions unknown_crash).
	t.Setenv("C2_BROKER_TEST_ADAPTER_MODE", "no-op-id")
	pol := base
	pol.SecretEnvNames = append(append([]string(nil), base.SecretEnvNames...), "C2_BROKER_TEST_ADAPTER_MODE")
	_, err := r.Call(ctx, pol, c2protocol.MethodListSessions, c2protocol.ListParams{PwntermTaskID: "task-1"})
	var ce *CallError
	if !errors.As(err, &ce) {
		t.Fatalf("no-op-id: err = %v, want *CallError", err)
	}
	if ce.Code != "adapter_invalid_response" || ce.Stage != "response" || !ce.Unknown {
		t.Fatalf("no-op-id: CallError = %+v, want post-send adapter_invalid_response Unknown=true", ce)
	}
}

func TestProcessRunnerStderrNeverLeaksIntoErrors(t *testing.T) {
	t.Setenv("C2_BROKER_TEST_ADAPTER", "1")
	t.Setenv("C2_BROKER_TEST_ADAPTER_MODE", "stderr-secret")
	ctx := context.Background()
	pol := processRunnerPolicy()
	pol.SecretEnvNames = append(append([]string(nil), pol.SecretEnvNames...), "C2_BROKER_TEST_ADAPTER_MODE")
	_, err := (&ProcessRunner{Version: "3.3.0"}).Call(ctx, pol, c2protocol.MethodListSessions, c2protocol.ListParams{PwntermTaskID: "task-1"})
	var ce *CallError
	if !errors.As(err, &ce) {
		t.Fatalf("err = %v, want *CallError", err)
	}
	if ce.Code != "adapter_eof" {
		t.Fatalf("crash code = %q, want adapter_eof", ce.Code)
	}
	for _, secret := range []string{"SUPER_SECRET_STDERR_VALUE", "abc123", "ZZZ", "adapter-boom"} {
		if strings.Contains(ce.Message, secret) {
			t.Fatalf("adapter stderr text leaked into CallError.Message (%q): %q", secret, ce.Message)
		}
	}
	if !strings.Contains(ce.Message, "adapter stderr suppressed") || !strings.Contains(ce.Message, "sha256:") {
		t.Fatalf("stderr hint should be hash/length-only: %q", ce.Message)
	}
}

func TestRedactAdapterText(t *testing.T) {
	got := redactAdapterText("dial failed: token=abc123 password: hunter2 Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.sig")
	for _, secret := range []string{"abc123", "hunter2", "eyJhbGciOiJIUzI1NiJ9"} {
		if strings.Contains(got, secret) {
			t.Fatalf("redactAdapterText leaked %q: %q", secret, got)
		}
	}
	if !strings.Contains(got, "<redacted>") {
		t.Fatalf("redactAdapterText = %q, want <redacted>", got)
	}
}

// TestExecuteApprovalDetailWorstCaseStaysBounded drives the detail builder with
// the largest identity ValidateExecute accepts (max command/args/session/op id)
// and checks the bound still holds with explicit truncation + full hash.
func TestExecuteApprovalDetailWorstCaseStaysBounded(t *testing.T) {
	bigArg := strings.Repeat("z", c2protocol.MaxCommandArgBytes)
	args := make([]string, c2protocol.MaxCommandArgs)
	for i := range args {
		args[i] = bigArg
	}
	res := Resolution{
		Tool: ToolTaskExecute, Operation: c2protocol.OpTaskExecute,
		Policy:   plugin.LaunchPolicy{PluginID: strings.Repeat("p", 48), Version: "1.0.0", ManifestSHA256: strings.Repeat("a", 64)},
		ActionID: strings.Repeat("x", 128), SessionID: strings.Repeat("s", c2protocol.MaxSessionIDBytes), Target: strings.Repeat("t", 200),
		CommandKind: "shell", TimeoutSec: c2protocol.MaxTimeoutSec, OperationID: strings.Repeat("o", c2protocol.MaxOperationIDBytes),
		Command: strings.Repeat("c", c2protocol.MaxCommandBytes), Args: args,
		CommandHash: strings.Repeat("h", 64),
	}
	detail := executeApprovalDetail(res)
	if len(detail) > ApprovalDetailMaxBytes {
		t.Fatalf("worst-case detail length %d exceeds bound %d", len(detail), ApprovalDetailMaxBytes)
	}
	for _, want := range []string{
		"TRUNCATED PREVIEW",
		"operation id: " + res.OperationID,
		"command hash (sha256): " + res.CommandHash,
		"exact bytes bound by command hash",
		"exact args bound by command hash",
		"command (16384 bytes",
		"args (64, ",
	} {
		if !strings.Contains(detail, want) {
			t.Fatalf("worst-case detail missing %q (len=%d):\n%s", want, len(detail), detail)
		}
	}
}
