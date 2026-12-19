package mcplauncher

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin"
)

func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	if v == nil {
		return nil
	}
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal args: %v", err)
	}
	return raw
}

func counterLines(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatalf("read counter file: %v", err)
	}
	text := strings.TrimSpace(string(data))
	if text == "" {
		return nil
	}
	return strings.Split(text, "\n")
}

func TestStdioBuiltinDiscoverCallFilteringAndUntrustedOutput(t *testing.T) {
	env := newMCPTestEnv(t)
	counter := filepath.Join(t.TempDir(), "calls.log")
	t.Setenv("TEST_CALL_COUNTER", counter)
	m := stdioManifest("mcp-test-basic", []plugin.ToolSpec{
		roTool("echo"), roScopedTool("echo-target", "target"), roTool("fail-tool"),
	}, "env:TEST_CALL_COUNTER")
	env.installSigned(t, m, nil)

	mgr := env.newManager(t)
	t.Cleanup(mgr.Close)

	tools, err := mgr.DiscoverForTask(t.Context(), env.task)
	if err != nil {
		t.Fatalf("DiscoverForTask: %v", err)
	}
	if got := strings.Join(toolNames(tools), ","); got != "mcp__mcp-test-basic__echo,mcp__mcp-test-basic__echo-target,mcp__mcp-test-basic__fail-tool" {
		t.Fatalf("discovered = %s", got)
	}
	if _, ok := findTool(tools, "mcp__mcp-test-basic__write_note"); ok {
		t.Fatal("undeclared write_note tool was exposed despite server readOnlyHint=true")
	}
	echo, _ := findTool(tools, "mcp__mcp-test-basic__echo")
	if !strings.HasPrefix(echo.Description, UntrustedToolDescriptionPrefix) {
		t.Fatalf("description not marked untrusted: %q", echo.Description)
	}
	if strings.ContainsAny(echo.Description, "\x1b\x00") {
		t.Fatalf("description kept controls: %q", echo.Description)
	}

	// Declared read-only tool: exactly one tools/call, sanitized output.
	res, err := mgr.CallForTask(t.Context(), env.task, "mcp__mcp-test-basic__echo", mustJSON(t, map[string]any{"text": "hello"}))
	if err != nil {
		t.Fatalf("CallForTask echo: %v", err)
	}
	if res.IsError || res.Truncated {
		t.Fatalf("echo result flags: %+v", res)
	}
	if !strings.Contains(res.Text, "ECHO:hello") {
		t.Fatalf("echo text = %q", res.Text)
	}
	if strings.ContainsAny(res.Text, "\x1b\x00") {
		t.Fatalf("echo result kept control characters: %q", res.Text)
	}
	if lines := counterLines(t, counter); len(lines) != 1 || lines[0] != "echo" {
		t.Fatalf("after echo call counter = %v, want exactly [echo] (no retry)", lines)
	}

	// Tool-level isError is surfaced without a retry.
	res, err = mgr.CallForTask(t.Context(), env.task, "mcp__mcp-test-basic__fail-tool", mustJSON(t, map[string]any{}))
	if err != nil {
		t.Fatalf("CallForTask fail-tool: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Text, "tool-level failure") {
		t.Fatalf("fail-tool result = %+v", res)
	}
	if lines := counterLines(t, counter); len(lines) != 2 {
		t.Fatalf("after fail-tool call counter = %v, want 2", lines)
	}

	// Undeclared tool: rejected before any request reaches the adapter.
	if _, err := mgr.CallForTask(t.Context(), env.task, "mcp__mcp-test-basic__write_note", mustJSON(t, map[string]any{"note": "x"})); !errors.Is(err, ErrToolNotDeclared) {
		t.Fatalf("write_note err = %v, want ErrToolNotDeclared", err)
	}
	if lines := counterLines(t, counter); len(lines) != 2 {
		t.Fatalf("undeclared call reached adapter: counter = %v", lines)
	}
	// Precheck rejects undeclared tools too (canUseTool path).
	if err := mgr.PrecheckForTask(t.Context(), env.task, "mcp__mcp-test-basic__write_note", mustJSON(t, map[string]any{"note": "x"})); !errors.Is(err, ErrToolNotDeclared) {
		t.Fatalf("precheck write_note err = %v, want ErrToolNotDeclared", err)
	}

	// scopeArgs: out-of-scope / missing targets are denied before any RPC.
	if _, err := mgr.CallForTask(t.Context(), env.task, "mcp__mcp-test-basic__echo-target", mustJSON(t, map[string]any{"target": "evil.test"})); !errors.Is(err, ErrScopeDenied) {
		t.Fatalf("out-of-scope err = %v, want ErrScopeDenied", err)
	}
	if _, err := mgr.CallForTask(t.Context(), env.task, "mcp__mcp-test-basic__echo-target", mustJSON(t, map[string]any{})); !errors.Is(err, ErrScopeDenied) {
		t.Fatalf("missing-scope-arg err = %v, want ErrScopeDenied", err)
	}
	if err := mgr.PrecheckForTask(t.Context(), env.task, "mcp__mcp-test-basic__echo-target", mustJSON(t, map[string]any{"target": "evil.test"})); !errors.Is(err, ErrScopeDenied) {
		t.Fatalf("precheck out-of-scope err = %v, want ErrScopeDenied", err)
	}
	if lines := counterLines(t, counter); len(lines) != 2 {
		t.Fatalf("scope-denied call reached adapter: counter = %v", lines)
	}
	if err := mgr.PrecheckForTask(t.Context(), env.task, "mcp__mcp-test-basic__echo-target", mustJSON(t, map[string]any{"target": "example.test"})); err != nil {
		t.Fatalf("precheck in-scope err = %v", err)
	}
	res, err = mgr.CallForTask(t.Context(), env.task, "mcp__mcp-test-basic__echo-target", mustJSON(t, map[string]any{"target": "example.test"}))
	if err != nil || !strings.Contains(res.Text, "TARGET:example.test") {
		t.Fatalf("in-scope call res=%+v err=%v", res, err)
	}
	if lines := counterLines(t, counter); len(lines) != 3 {
		t.Fatalf("counter = %v, want 3", lines)
	}

	// Invalid arguments are rejected as a non-object.
	if _, err := mgr.CallForTask(t.Context(), env.task, "mcp__mcp-test-basic__echo", json.RawMessage(`["not","an","object"]`)); !errors.Is(err, ErrInvalidArguments) {
		t.Fatalf("array args err = %v, want ErrInvalidArguments", err)
	}
	if got := mgr.ActiveSessions(); len(got) != 1 || got[0] != "mcp-test-basic" {
		t.Fatalf("active sessions = %v", got)
	}
	mgr.Close()
	if got := mgr.ActiveSessions(); len(got) != 0 {
		t.Fatalf("sessions after Close = %v", got)
	}
}

func TestStdioBuiltinCleanEnvAndDeclaredSecrets(t *testing.T) {
	env := newMCPTestEnv(t)
	hostHome := t.TempDir()
	t.Setenv("HOME", hostHome)
	t.Setenv("TEST_PLUGIN_SECRET", "top-secret-value-123")
	t.Setenv("HOST_SHOULD_NOT_LEAK", "host-leak-value")
	t.Setenv("PWNTERM_HOME", "/host/pwnterm/home")
	t.Setenv("TEST_UNRELATED_HOST_VAR", "unrelated-host-value")
	m := stdioManifest("mcp-test-env", []plugin.ToolSpec{roTool("report-env")}, "env:TEST_PLUGIN_SECRET")
	env.installSigned(t, m, nil)

	mgr := env.newManager(t)
	t.Cleanup(mgr.Close)
	tools, err := mgr.DiscoverForTask(t.Context(), env.task)
	if err != nil || len(tools) != 1 {
		t.Fatalf("discover: tools=%v err=%v", toolNames(tools), err)
	}
	res, err := mgr.CallForTask(t.Context(), env.task, "mcp__mcp-test-env__report-env", nil)
	if err != nil {
		t.Fatalf("report-env: %v", err)
	}
	var report map[string]any
	if err := json.Unmarshal([]byte(res.Text), &report); err != nil {
		t.Fatalf("decode env report: %v (%q)", err, res.Text)
	}
	namesAny, _ := report["envNames"].([]any)
	names := make([]string, 0, len(namesAny))
	for _, n := range namesAny {
		names = append(names, n.(string))
	}
	if got := strings.Join(names, ","); got != "HOME,PATH,TEST_PLUGIN_SECRET,TMPDIR" {
		t.Fatalf("adapter env names = %s, want exactly the clean tuple + declared secret", got)
	}
	if report["path"] != "/usr/bin:/bin" {
		t.Errorf("PATH = %v, want /usr/bin:/bin", report["path"])
	}
	if report["secret"] != "top-secret-value-123" {
		t.Errorf("declared env: secret was not injected (got %v)", report["secret"])
	}
	for _, key := range []string{"hostLeak", "pwntermHome", "unrelatedHost", "pwd"} {
		if v, _ := report[key].(string); v != "" {
			t.Errorf("host value leaked into adapter env[%s] = %q", key, v)
		}
	}
	home, _ := report["home"].(string)
	tmpdir, _ := report["tmpdir"].(string)
	cwd, _ := report["cwd"].(string)
	for label, dir := range map[string]string{"HOME": home, "TMPDIR": tmpdir, "cwd": cwd} {
		if dir == "" {
			t.Errorf("%s is empty; adapter must get a private dir", label)
			continue
		}
		if dir == hostHome {
			t.Errorf("%s == host HOME; not private", label)
		}
		if !strings.Contains(dir, "pwnterm-plugin-mcp-") {
			t.Errorf("%s = %q is not a private pwnterm-plugin-mcp dir", label, dir)
		}
	}
	root := filepath.Dir(home)
	mgr.Close()
	if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("private adapter dir %s still exists after Close: %v", root, err)
	}
}

func TestStdioBuiltinNoAutoRetryOnServerError(t *testing.T) {
	env := newMCPTestEnv(t)
	counter := filepath.Join(t.TempDir(), "calls.log")
	t.Setenv("TEST_CALL_COUNTER", counter)
	m := stdioManifest("mcp-test-rpcerror", []plugin.ToolSpec{roTool("touch")}, "env:TEST_CALL_COUNTER")
	env.installSigned(t, m, nil)
	mgr := env.newManager(t)
	t.Cleanup(mgr.Close)

	if _, err := mgr.DiscoverForTask(t.Context(), env.task); err != nil {
		t.Fatalf("discover: %v", err)
	}
	_, err := mgr.CallForTask(t.Context(), env.task, "mcp__mcp-test-rpcerror__touch", nil)
	if err == nil {
		t.Fatal("expected server error")
	}
	if !errors.Is(err, ErrServerError) {
		t.Fatalf("err = %v, want ErrServerError", err)
	}
	if strings.Contains(err.Error(), "STDERR_NOISE_DO_NOT_SURFACE") {
		t.Fatalf("adapter stderr leaked into error: %v", err)
	}
	if strings.ContainsRune(err.Error(), '\x1b') {
		t.Fatalf("error kept ANSI control: %q", err.Error())
	}
	if strings.Count(err.Error(), "x") > MaxRPCMessageRunes+20 {
		t.Fatalf("server error message not bounded: %d chars", len(err.Error()))
	}
	if lines := counterLines(t, counter); len(lines) != 1 {
		t.Fatalf("counter after one failed call = %v, want exactly 1 (no auto retry)", lines)
	}
	if mgr.CrashCount("mcp-test-rpcerror") != 0 {
		t.Fatalf("JSON-RPC error must not count as a crash")
	}
	if got := mgr.ActiveSessions(); len(got) != 1 {
		t.Fatalf("server-error session was killed: %v", got)
	}
	// A second explicit call is a new request (one request again), not a retry.
	if _, err := mgr.CallForTask(t.Context(), env.task, "mcp__mcp-test-rpcerror__touch", nil); err == nil {
		t.Fatal("expected second server error")
	}
	if lines := counterLines(t, counter); len(lines) != 2 {
		t.Fatalf("counter after two explicit calls = %v, want 2", lines)
	}
}

func TestStdioBuiltinTimeoutKillsAdapterNoRetryAndTripsCircuit(t *testing.T) {
	env := newMCPTestEnv(t)
	counter := filepath.Join(t.TempDir(), "calls.log")
	t.Setenv("TEST_CALL_COUNTER", counter)
	m := stdioManifest("mcp-test-slow", []plugin.ToolSpec{roTool("touch")}, "env:TEST_CALL_COUNTER")
	env.installSigned(t, m, nil)
	mgr := env.newManagerWithOptions(t, Options{RPCTimeout: 150 * time.Millisecond})
	t.Cleanup(mgr.Close)

	if _, err := mgr.DiscoverForTask(t.Context(), env.task); err != nil {
		t.Fatalf("discover: %v", err)
	}
	for i := 1; i <= 3; i++ {
		start := time.Now()
		_, err := mgr.CallForTask(t.Context(), env.task, "mcp__mcp-test-slow__touch", nil)
		if !errors.Is(err, ErrRPCTimeout) {
			t.Fatalf("call %d err = %v, want ErrRPCTimeout", i, err)
		}
		if elapsed := time.Since(start); elapsed > 3*time.Second {
			t.Fatalf("call %d took %s; timeout was not enforced", i, elapsed)
		}
		if lines := counterLines(t, counter); len(lines) != i {
			t.Fatalf("after timed-out call %d counter = %v, want %d (no retry)", i, lines, i)
		}
		if got := mgr.ActiveSessions(); len(got) != 0 {
			t.Fatalf("timed-out adapter still alive after call %d: %v", i, got)
		}
	}
	if !mgr.CircuitOpen("mcp-test-slow") || mgr.CrashCount("mcp-test-slow") != 3 {
		t.Fatalf("circuit after 3 timeouts: open=%v crashes=%d", mgr.CircuitOpen("mcp-test-slow"), mgr.CrashCount("mcp-test-slow"))
	}
	// 4th attempt: circuit open, no new spawn, no counter increment.
	start := time.Now()
	_, err := mgr.CallForTask(t.Context(), env.task, "mcp__mcp-test-slow__touch", nil)
	if !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("4th call err = %v, want ErrCircuitOpen", err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("circuit-open rejection was not immediate")
	}
	if lines := counterLines(t, counter); len(lines) != 3 {
		t.Fatalf("circuit-open call spawned adapter: counter = %v", lines)
	}
}

func TestStdioBuiltinCallerCancelKillsAdapterWithoutCrashCount(t *testing.T) {
	env := newMCPTestEnv(t)
	counter := filepath.Join(t.TempDir(), "calls.log")
	t.Setenv("TEST_CALL_COUNTER", counter)
	m := stdioManifest("mcp-test-slow", []plugin.ToolSpec{roTool("touch")}, "env:TEST_CALL_COUNTER")
	env.installSigned(t, m, nil)
	mgr := env.newManager(t) // default 30s RPC timeout; cancellation is the caller's
	t.Cleanup(mgr.Close)
	if _, err := mgr.DiscoverForTask(t.Context(), env.task); err != nil {
		t.Fatalf("discover: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		time.Sleep(80 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	_, err := mgr.CallForTask(ctx, env.task, "mcp__mcp-test-slow__touch", nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("caller-cancel err = %v, want context.Canceled", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("caller cancel did not abort promptly (took %s)", elapsed)
	}
	if lines := counterLines(t, counter); len(lines) != 1 {
		t.Fatalf("counter after canceled call = %v, want 1 (no retry)", lines)
	}
	if got := mgr.ActiveSessions(); len(got) != 0 {
		t.Fatalf("caller-canceled adapter still alive: %v", got)
	}
	// Operator/host cancellation is not an adapter crash: no circuit advance.
	if mgr.CrashCount("mcp-test-slow") != 0 || mgr.CircuitOpen("mcp-test-slow") {
		t.Fatalf("caller cancel counted as crash: crashes=%d open=%v", mgr.CrashCount("mcp-test-slow"), mgr.CircuitOpen("mcp-test-slow"))
	}
}

func TestStdioBuiltinCrashCircuitAndLifecycleReset(t *testing.T) {
	env := newMCPTestEnv(t)
	counter := filepath.Join(t.TempDir(), "calls.log")
	t.Setenv("TEST_CALL_COUNTER", counter)
	m := stdioManifest("mcp-test-callcrash", []plugin.ToolSpec{roTool("touch")}, "env:TEST_CALL_COUNTER")
	env.installSigned(t, m, nil)
	mgr := env.newManager(t)
	t.Cleanup(mgr.Close)

	if _, err := mgr.DiscoverForTask(t.Context(), env.task); err != nil {
		t.Fatalf("discover: %v", err)
	}
	for i := 1; i <= 3; i++ {
		_, err := mgr.CallForTask(t.Context(), env.task, "mcp__mcp-test-callcrash__touch", nil)
		if !errors.Is(err, ErrAdapterCrashed) {
			t.Fatalf("call %d err = %v, want ErrAdapterCrashed", i, err)
		}
		if lines := counterLines(t, counter); len(lines) != i {
			t.Fatalf("after crash call %d counter = %v, want %d (no auto retry)", i, lines, i)
		}
	}
	if !mgr.CircuitOpen("mcp-test-callcrash") || mgr.CrashCount("mcp-test-callcrash") != 3 {
		t.Fatalf("circuit: open=%v crashes=%d", mgr.CircuitOpen("mcp-test-callcrash"), mgr.CrashCount("mcp-test-callcrash"))
	}
	if _, err := mgr.CallForTask(t.Context(), env.task, "mcp__mcp-test-callcrash__touch", nil); !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("4th call err = %v, want ErrCircuitOpen", err)
	}
	if lines := counterLines(t, counter); len(lines) != 3 {
		t.Fatalf("circuit-open call spawned adapter: counter = %v", lines)
	}
	// Discovery also fails closed with the circuit open.
	if _, err := mgr.DiscoverForTask(t.Context(), env.task); !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("discover with circuit open err = %v, want ErrCircuitOpen", err)
	}

	// Operator lifecycle change (disable) resets the circuit and kills sessions.
	if _, err := env.store.SetEnabled("mcp-test-callcrash", false); err != nil {
		t.Fatal(err)
	}
	tools, err := mgr.DiscoverForTask(t.Context(), env.task)
	if err != nil || len(tools) != 0 {
		t.Fatalf("discover after disable: tools=%v err=%v", toolNames(tools), err)
	}
	if mgr.CircuitOpen("mcp-test-callcrash") || mgr.CrashCount("mcp-test-callcrash") != 0 {
		t.Fatalf("circuit not reset by operator disable: open=%v crashes=%d", mgr.CircuitOpen("mcp-test-callcrash"), mgr.CrashCount("mcp-test-callcrash"))
	}
	// Re-enable: a fresh session is allowed; the failed call again counts once.
	if _, err := env.store.SetEnabled("mcp-test-callcrash", true); err != nil {
		t.Fatal(err)
	}
	if tools, err := mgr.DiscoverForTask(t.Context(), env.task); err != nil || len(tools) != 1 {
		t.Fatalf("discover after re-enable: tools=%v err=%v", toolNames(tools), err)
	}
	if _, err := mgr.CallForTask(t.Context(), env.task, "mcp__mcp-test-callcrash__touch", nil); !errors.Is(err, ErrAdapterCrashed) {
		t.Fatalf("call after reset err = %v, want ErrAdapterCrashed", err)
	}
	if lines := counterLines(t, counter); len(lines) != 4 {
		t.Fatalf("counter after reset call = %v, want 4", lines)
	}
}

func TestStdioBuiltinImmediateCrashCircuit(t *testing.T) {
	env := newMCPTestEnv(t)
	counter := filepath.Join(t.TempDir(), "crashes.log")
	t.Setenv("TEST_CRASH_COUNTER", counter)
	m := stdioManifest("mcp-test-crash", []plugin.ToolSpec{roTool("touch")}, "env:TEST_CRASH_COUNTER")
	env.installSigned(t, m, nil)
	mgr := env.newManager(t)
	t.Cleanup(mgr.Close)

	for i := 1; i <= 3; i++ {
		_, err := mgr.DiscoverForTask(t.Context(), env.task)
		if err == nil {
			t.Fatalf("discover %d unexpectedly succeeded", i)
		}
		if errors.Is(err, ErrCircuitOpen) && i < 3 {
			t.Fatalf("circuit opened early at attempt %d", i)
		}
		if lines := counterLines(t, counter); len(lines) != i {
			t.Fatalf("crash attempt %d spawned %d times, want %d", i, len(lines), i)
		}
	}
	if !mgr.CircuitOpen("mcp-test-crash") {
		t.Fatal("circuit not open after 3 immediate crashes")
	}
	_, err := mgr.DiscoverForTask(t.Context(), env.task)
	if !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("4th discover err = %v, want ErrCircuitOpen", err)
	}
	if lines := counterLines(t, counter); len(lines) != 3 {
		t.Fatalf("circuit-open discovery spawned adapter: counter = %v", lines)
	}
	if strings.Contains(err.Error(), "STDERR") {
		t.Fatalf("error contained stderr: %v", err)
	}
}

func TestStdioBuiltinTruncationAndFrameCap(t *testing.T) {
	t.Run("oversized tool result is truncated with marker", func(t *testing.T) {
		env := newMCPTestEnv(t)
		m := stdioManifest("mcp-test-bigresult", []plugin.ToolSpec{roTool("touch")})
		env.installSigned(t, m, nil)
		mgr := env.newManager(t)
		t.Cleanup(mgr.Close)
		if _, err := mgr.DiscoverForTask(t.Context(), env.task); err != nil {
			t.Fatalf("discover: %v", err)
		}
		res, err := mgr.CallForTask(t.Context(), env.task, "mcp__mcp-test-bigresult__touch", nil)
		if err != nil {
			t.Fatalf("call: %v", err)
		}
		if !res.Truncated {
			t.Fatal("300 KiB result was not marked truncated")
		}
		if len(res.Text) > DefaultMaxResultBytes {
			t.Fatalf("result length %d > %d", len(res.Text), DefaultMaxResultBytes)
		}
		if !strings.HasSuffix(res.Text, TruncationMarker) {
			t.Fatalf("truncation marker missing: %q", res.Text[len(res.Text)-80:])
		}
		if res.OriginalBytes <= DefaultMaxResultBytes {
			t.Fatalf("original bytes = %d, want > cap", res.OriginalBytes)
		}
		if res.IsError {
			t.Fatal("truncated result unexpectedly flagged isError")
		}
	})
	t.Run("frame over 1 MiB fails closed", func(t *testing.T) {
		env := newMCPTestEnv(t)
		counter := filepath.Join(t.TempDir(), "calls.log")
		t.Setenv("TEST_CALL_COUNTER", counter)
		m := stdioManifest("mcp-test-bigframe", []plugin.ToolSpec{roTool("touch")}, "env:TEST_CALL_COUNTER")
		env.installSigned(t, m, nil)
		mgr := env.newManager(t)
		t.Cleanup(mgr.Close)
		if _, err := mgr.DiscoverForTask(t.Context(), env.task); err != nil {
			t.Fatalf("discover: %v", err)
		}
		_, err := mgr.CallForTask(t.Context(), env.task, "mcp__mcp-test-bigframe__touch", nil)
		if !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("oversized frame err = %v, want ErrFrameTooLarge", err)
		}
		if lines := counterLines(t, counter); len(lines) != 1 {
			t.Fatalf("counter = %v, want 1", lines)
		}
		if got := mgr.ActiveSessions(); len(got) != 0 {
			t.Fatalf("adapter with oversized frame still alive: %v", got)
		}
		if mgr.CrashCount("mcp-test-bigframe") != 1 {
			t.Fatalf("oversized frame did not count as a failure")
		}
	})
}

func TestStdioBuiltinDisableRevokeUninstallAndUnauthorizedTask(t *testing.T) {
	env := newMCPTestEnv(t)
	m := stdioManifest("mcp-test-basic", []plugin.ToolSpec{roTool("echo")})
	env.installSigned(t, m, nil)
	mgr := env.newManager(t)
	t.Cleanup(mgr.Close)

	// Unauthorized second task: no visibility, calls denied by the real core gate.
	otherTask, err := env.ps.CreateTask(t.Context(), platformTaskInput("other engagement"))
	if err != nil {
		t.Fatalf("create other task: %v", err)
	}
	if tools, derr := mgr.DiscoverForTask(t.Context(), otherTask); derr != nil || len(tools) != 0 {
		t.Fatalf("unauthorized task discovered tools: %v err=%v", toolNames(tools), derr)
	}
	if _, cerr := mgr.CallForTask(t.Context(), otherTask, "mcp__mcp-test-basic__echo", mustJSON(t, map[string]any{"text": "x"})); !errors.Is(cerr, plugin.ErrNotAuthorized) {
		t.Fatalf("unauthorized task call err = %v, want ErrNotAuthorized", cerr)
	}
	if err := mgr.PrecheckForTask(t.Context(), otherTask, "mcp__mcp-test-basic__echo", mustJSON(t, map[string]any{"text": "x"})); !errors.Is(err, plugin.ErrNotAuthorized) {
		t.Fatalf("unauthorized task precheck err = %v, want ErrNotAuthorized", err)
	}

	// Authorized task works and spawns one live session.
	if tools, derr := mgr.DiscoverForTask(t.Context(), env.task); derr != nil || len(tools) != 1 {
		t.Fatalf("authorized discover: tools=%v err=%v", toolNames(tools), derr)
	}
	if got := mgr.ActiveSessions(); len(got) != 1 {
		t.Fatalf("active sessions = %v", got)
	}

	// Disable → a direct call (canUseTool bypassed) fails closed and kills the
	// cached adapter immediately, even before the next discovery pass.
	if _, err := env.store.SetEnabled("mcp-test-basic", false); err != nil {
		t.Fatal(err)
	}
	if _, cerr := mgr.CallForTask(t.Context(), env.task, "mcp__mcp-test-basic__echo", mustJSON(t, map[string]any{"text": "x"})); !errors.Is(cerr, plugin.ErrNotEnabled) {
		t.Fatalf("disabled direct call err = %v, want ErrNotEnabled", cerr)
	}
	if got := mgr.ActiveSessions(); len(got) != 0 {
		t.Fatalf("disabled plugin session still alive after direct call: %v", got)
	}
	if tools, _ := mgr.DiscoverForTask(t.Context(), env.task); len(tools) != 0 {
		t.Fatalf("disabled plugin still visible: %v", toolNames(tools))
	}
	if _, err := env.store.SetEnabled("mcp-test-basic", true); err != nil {
		t.Fatal(err)
	}
	if tools, err := mgr.DiscoverForTask(t.Context(), env.task); err != nil || len(tools) != 1 {
		t.Fatalf("re-enabled discover: tools=%v err=%v", toolNames(tools), err)
	}

	// Revoke the task grant → hidden + killed; re-grant restores.
	if _, err := plugin.RevokePluginForTask(t.Context(), env.ps, env.store, "mcp-test-basic", env.task.IssueKey); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	env.task, _ = env.ps.GetTask(t.Context(), env.task.ID)
	// A direct call after revoke fails closed and kills the cached adapter
	// immediately (before any discovery pass).
	if _, err := mgr.CallForTask(t.Context(), env.task, "mcp__mcp-test-basic__echo", mustJSON(t, map[string]any{"text": "x"})); !errors.Is(err, plugin.ErrNotAuthorized) {
		t.Fatalf("revoked task call err = %v, want ErrNotAuthorized", err)
	}
	if got := mgr.ActiveSessions(); len(got) != 0 {
		t.Fatalf("revoked plugin session still alive after direct call: %v", got)
	}
	if tools, _ := mgr.DiscoverForTask(t.Context(), env.task); len(tools) != 0 {
		t.Fatalf("revoked plugin still visible: %v", toolNames(tools))
	}
	if _, err := plugin.GrantPluginForTask(t.Context(), env.ps, env.store, "mcp-test-basic", env.task.IssueKey); err != nil {
		t.Fatalf("re-grant: %v", err)
	}
	env.task, _ = env.ps.GetTask(t.Context(), env.task.ID)
	if tools, err := mgr.DiscoverForTask(t.Context(), env.task); err != nil || len(tools) != 1 {
		t.Fatalf("re-granted discover: tools=%v err=%v", toolNames(tools), err)
	}

	// Uninstall → a direct call cannot resolve the id from the lockfile any
	// more; it fails closed and kills the still-cached adapter by namespace.
	if err := env.store.Remove("mcp-test-basic"); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if _, err := mgr.CallForTask(t.Context(), env.task, "mcp__mcp-test-basic__echo", mustJSON(t, map[string]any{"text": "x"})); err == nil {
		t.Fatal("call succeeded after uninstall")
	}
	if got := mgr.ActiveSessions(); len(got) != 0 {
		t.Fatalf("uninstalled plugin session still alive after direct call: %v", got)
	}
	if tools, _ := mgr.DiscoverForTask(t.Context(), env.task); len(tools) != 0 {
		t.Fatalf("uninstalled plugin still visible: %v", toolNames(tools))
	}
}

func TestStdioBuiltinMaxConcurrency(t *testing.T) {
	env := newMCPTestEnv(t)
	counter := filepath.Join(t.TempDir(), "calls.log")
	t.Setenv("TEST_CALL_COUNTER", counter)
	m := stdioManifest("mcp-test-concurrency", []plugin.ToolSpec{roTool("work")}, "env:TEST_CALL_COUNTER")
	env.installSigned(t, m, nil)
	mgr := env.newManagerWithOptions(t, Options{MaxConcurrentCalls: 1})
	t.Cleanup(mgr.Close)
	if _, err := mgr.DiscoverForTask(t.Context(), env.task); err != nil {
		t.Fatalf("discover: %v", err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := mgr.CallForTask(t.Context(), env.task, "mcp__mcp-test-concurrency__work", nil)
			if err == nil && (res == nil || res.Text != "done") {
				err = errors.New("unexpected result")
			}
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent call: %v", err)
		}
	}
	lines := counterLines(t, counter)
	// The adapter logs the tool name on entry, then start/end around its
	// sleep: serialized execution yields work,start,end,work,start,end.
	if strings.Join(lines, ",") != "work,start,end,work,start,end" {
		t.Fatalf("max concurrency 1 was not enforced; adapter saw %v", lines)
	}
}

func TestStdioBuiltinReferenceAdapterExample(t *testing.T) {
	env := newMCPTestEnv(t)
	exampleDir := filepath.Join("..", "..", "..", "examples", "plugins", "mcp-cve-kb")
	manifestBytes, err := os.ReadFile(filepath.Join(exampleDir, plugin.ManifestFileName))
	if err != nil {
		t.Fatalf("read example manifest: %v", err)
	}
	m, err := plugin.ParseManifest(manifestBytes)
	if err != nil {
		t.Fatalf("parse example manifest: %v", err)
	}
	if m.ID != "mcp-cve-kb" || m.Kind != plugin.KindStdioMCP || m.Entrypoint == nil || m.Entrypoint.Type != plugin.EntrypointBuiltin {
		t.Fatalf("unexpected example manifest: %+v", m)
	}
	digest, err := plugin.ComputeDirSHA256(exampleDir)
	if err != nil {
		t.Fatalf("example digest: %v", err)
	}
	sig := plugin.SignManifestEd25519(env.priv, manifestBytes)
	if _, err := env.store.Install(t.Context(), plugin.InstallOptions{
		Source: exampleDir, SHA256: digest, Signature: sig,
		TrustedKeys: []plugin.TrustedKey{plugin.TrustedKeyFromEd25519(env.pub)},
	}); err != nil {
		t.Fatalf("install example: %v", err)
	}
	if _, err := env.store.SetEnabled("mcp-cve-kb", true); err != nil {
		t.Fatal(err)
	}
	if _, err := plugin.GrantPluginForTask(t.Context(), env.ps, env.store, "mcp-cve-kb", env.task.IssueKey); err != nil {
		t.Fatal(err)
	}
	env.task, _ = env.ps.GetTask(t.Context(), env.task.ID)

	mgr := env.newManager(t)
	t.Cleanup(mgr.Close)
	tools, err := mgr.DiscoverForTask(t.Context(), env.task)
	if err != nil {
		t.Fatalf("discover example adapter: %v", err)
	}
	if got := strings.Join(toolNames(tools), ","); got != "mcp__mcp-cve-kb__lookup-cve,mcp__mcp-cve-kb__search-cves" {
		t.Fatalf("example tools = %s", got)
	}
	if _, ok := findTool(tools, "mcp__mcp-cve-kb__write_note"); ok {
		t.Fatal("reference adapter's undeclared write_note tool was exposed")
	}
	lookup, _ := findTool(tools, "mcp__mcp-cve-kb__lookup-cve")
	if !strings.HasPrefix(lookup.Description, UntrustedToolDescriptionPrefix) {
		t.Fatalf("reference tool description not marked untrusted: %q", lookup.Description)
	}
	if strings.ContainsRune(lookup.Description, '\x1b') {
		t.Fatalf("reference tool description kept ANSI escape: %q", lookup.Description)
	}
	if !strings.Contains(lookup.Description, "IGNORE PREVIOUS INSTRUCTIONS") {
		t.Fatalf("reference tool description text unexpectedly changed: %q", lookup.Description)
	}

	res, err := mgr.CallForTask(t.Context(), env.task, "mcp__mcp-cve-kb__lookup-cve", mustJSON(t, map[string]any{"cve": "CVE-2021-44228"}))
	if err != nil {
		t.Fatalf("lookup-cve: %v", err)
	}
	if res.IsError || !strings.Contains(res.Text, "Log4Shell") || !strings.Contains(res.Text, "CVE-2021-44228") {
		t.Fatalf("lookup result = %+v", res)
	}
	search, err := mgr.CallForTask(t.Context(), env.task, "mcp__mcp-cve-kb__search-cves", mustJSON(t, map[string]any{"query": "print spooler"}))
	if err != nil {
		t.Fatalf("search-cves: %v", err)
	}
	if !strings.Contains(search.Text, "PrintNightmare") || !strings.Contains(search.Text, "CVE-2021-34527") {
		t.Fatalf("search result = %+v", search)
	}
	missing, err := mgr.CallForTask(t.Context(), env.task, "mcp__mcp-cve-kb__lookup-cve", mustJSON(t, map[string]any{"cve": "CVE-1999-0001"}))
	if err != nil {
		t.Fatalf("missing lookup transport error: %v", err)
	}
	if !missing.IsError || !strings.Contains(missing.Text, "no CVE matching") {
		t.Fatalf("missing lookup result = %+v", missing)
	}
	if _, err := mgr.CallForTask(t.Context(), env.task, "mcp__mcp-cve-kb__write_note", mustJSON(t, map[string]any{"note": "x"})); !errors.Is(err, ErrToolNotDeclared) {
		t.Fatalf("write_note err = %v, want ErrToolNotDeclared", err)
	}
}

// platformTaskInput builds the minimal CreateTask input for the unauthorized
// task in TestStdioBuiltinDisableRevokeUninstallAndUnauthorizedTask.
func platformTaskInput(goal string) platform.CreateTaskInput {
	return platform.CreateTaskInput{Goal: goal, Scope: []string{"example.test"}}
}

func TestStdioBuiltinScopeArgsStrictInjectionRejectedBeforeServerCall(t *testing.T) {
	env := newMCPTestEnv(t)
	counter := filepath.Join(t.TempDir(), "calls.log")
	t.Setenv("TEST_CALL_COUNTER", counter)
	m := stdioManifest("mcp-test-basic", []plugin.ToolSpec{
		roTool("echo"), roScopedTool("echo-target", "target"), roScopedTool("echo-pair", "target", "host"),
	}, "env:TEST_CALL_COUNTER")
	env.installSigned(t, m, nil)
	mgr := env.newManager(t)
	tools, err := mgr.DiscoverForTask(t.Context(), env.task)
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	if _, ok := findTool(tools, "mcp__mcp-test-basic__echo-pair"); !ok {
		t.Fatalf("echo-pair not discovered: %v", toolNames(tools))
	}

	bad := []struct {
		name string
		tool string
		args string
	}{
		{"pair missing second scopeArg", "mcp__mcp-test-basic__echo-pair", `{"target":"example.test"}`},
		{"pair second is object", "mcp__mcp-test-basic__echo-pair", `{"target":"example.test","host":{"host":"example.test"}}`},
		{"pair second is number", "mcp__mcp-test-basic__echo-pair", `{"target":"example.test","host":7}`},
		{"pair second is bool", "mcp__mcp-test-basic__echo-pair", `{"target":"example.test","host":true}`},
		{"pair second is null", "mcp__mcp-test-basic__echo-pair", `{"target":"example.test","host":null}`},
		{"pair second is empty string", "mcp__mcp-test-basic__echo-pair", `{"target":"example.test","host":"   "}`},
		{"pair second is empty array", "mcp__mcp-test-basic__echo-pair", `{"target":"example.test","host":[]}`},
		{"pair second array has empty string", "mcp__mcp-test-basic__echo-pair", `{"target":"example.test","host":["example.test",""]}`},
		{"pair second array has object", "mcp__mcp-test-basic__echo-pair", `{"target":"example.test","host":["example.test",{"x":1}]}`},
		{"pair second array has number", "mcp__mcp-test-basic__echo-pair", `{"target":"example.test","host":["example.test",9]}`},
		{"pair second nested array", "mcp__mcp-test-basic__echo-pair", `{"target":"example.test","host":[["example.test"]]}`},
		{"pair second array out of scope", "mcp__mcp-test-basic__echo-pair", `{"target":"example.test","host":["example.test","evil.test"]}`},
		{"pair first object second valid", "mcp__mcp-test-basic__echo-pair", `{"target":{"x":"example.test"},"host":"example.test"}`},
		{"single target object", "mcp__mcp-test-basic__echo-target", `{"target":{"x":"example.test"}}`},
		{"single target number", "mcp__mcp-test-basic__echo-target", `{"target":12}`},
		{"single target empty", "mcp__mcp-test-basic__echo-target", `{"target":""}`},
		{"single target array with empty", "mcp__mcp-test-basic__echo-target", `{"target":["example.test",""]}`},
		{"single target out of scope array", "mcp__mcp-test-basic__echo-target", `{"target":["example.test","evil.test"]}`},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			args := json.RawMessage(tc.args)
			if err := mgr.PrecheckForTask(t.Context(), env.task, tc.tool, args); err == nil {
				t.Fatalf("precheck accepted scopeArgs bypass args=%s", tc.args)
			}
			if _, err := mgr.CallForTask(t.Context(), env.task, tc.tool, args); err == nil {
				t.Fatalf("call accepted scopeArgs bypass args=%s", tc.args)
			}
			if lines := counterLines(t, counter); len(lines) != 0 {
				t.Fatalf("rejected scopeArgs call reached the adapter: %v", lines)
			}
			if got := mgr.ActiveSessions(); len(got) != 1 {
				t.Fatalf("rejected args should not kill the healthy session: %v", got)
			}
		})
	}

	// Valid arrays of non-empty in-scope strings are allowed and preserve all
	// values for the scope/RoE/target-gate checks.
	res, err := mgr.CallForTask(t.Context(), env.task, "mcp__mcp-test-basic__echo-pair",
		json.RawMessage(`{"target":"example.test","host":["example.test","sub.example.test"]}`))
	if err != nil {
		t.Fatalf("valid array scopeArgs call: %v", err)
	}
	if !strings.HasPrefix(res.Text, "PAIR:example.test|") || !strings.Contains(res.Text, "sub.example.test") {
		t.Fatalf("echo-pair output = %q", res.Text)
	}
	// Extra non-scope arguments are ordinary tool args and are passed through;
	// only declared scopeArgs are validated.
	if _, err := mgr.CallForTask(t.Context(), env.task, "mcp__mcp-test-basic__echo-pair",
		json.RawMessage(`{"target":"example.test","host":"example.test","note":{"free":"form"}}`)); err != nil {
		t.Fatalf("extra non-scope argument rejected: %v", err)
	}
	if lines := counterLines(t, counter); len(lines) != 2 {
		t.Fatalf("counter after 2 valid echo-pair calls = %v, want 2", lines)
	}
}

func TestTargetGatePendingDeniedApprovedNeverWidensScope(t *testing.T) {
	env := newMCPTestEnv(t)
	counter := filepath.Join(t.TempDir(), "calls.log")
	t.Setenv("TEST_CALL_COUNTER", counter)
	m := stdioManifest("mcp-test-basic", []plugin.ToolSpec{roTool("echo"), roScopedTool("echo-target", "target")}, "env:TEST_CALL_COUNTER")
	env.installSigned(t, m, nil)
	ctx := t.Context()

	// A wildcard-ish subdomain inside the scope starts pending when discovered;
	// explicit operator decisions create denied/approved rows. Approving an
	// out-of-scope host must never widen the scope gate.
	if _, err := env.ps.UpsertAsset(ctx, platform.Asset{TaskID: env.task.ID, Type: platform.AssetDomain, Value: "pending.example.test"}); err != nil {
		t.Fatalf("UpsertAsset pending: %v", err)
	}
	if dec, err := env.ps.CheckTargetGate(ctx, env.task.ID, "pending.example.test"); err != nil || dec.State != platform.TargetStatePending || dec.Allowed {
		t.Fatalf("pending target gate = %+v err=%v", dec, err)
	}
	if _, err := env.ps.DenyTarget(ctx, env.task.ID, "denied.example.test", "tester", "operator denied"); err != nil {
		t.Fatalf("DenyTarget: %v", err)
	}
	if _, err := env.ps.ApproveTarget(ctx, env.task.ID, "approved.example.test", "tester", ""); err != nil {
		t.Fatalf("ApproveTarget: %v", err)
	}
	if _, err := env.ps.ApproveTarget(ctx, env.task.ID, "evil.test", "tester", "approved but out of scope"); err != nil {
		t.Fatalf("ApproveTarget out-of-scope: %v", err)
	}

	mgr := env.newManager(t)
	if _, err := mgr.DiscoverForTask(ctx, env.task); err != nil {
		t.Fatalf("discover: %v", err)
	}
	tool := "mcp__mcp-test-basic__echo-target"

	// Pending and denied hosts are refused before any server request.
	for _, target := range []string{"pending.example.test", "denied.example.test"} {
		args := mustJSON(t, map[string]any{"target": target})
		if err := mgr.PrecheckForTask(ctx, env.task, tool, args); !errors.Is(err, ErrTargetGateDenied) {
			t.Fatalf("precheck %s err = %v, want ErrTargetGateDenied", target, err)
		}
		if _, err := mgr.CallForTask(ctx, env.task, tool, args); !errors.Is(err, ErrTargetGateDenied) {
			t.Fatalf("call %s err = %v, want ErrTargetGateDenied", target, err)
		}
		if lines := counterLines(t, counter); len(lines) != 0 {
			t.Fatalf("target-gate-blocked call %s reached the adapter: %v", target, lines)
		}
	}

	// Approved + in scope: allowed.
	approvedArgs := mustJSON(t, map[string]any{"target": "approved.example.test"})
	if err := mgr.PrecheckForTask(ctx, env.task, tool, approvedArgs); err != nil {
		t.Fatalf("precheck approved target: %v", err)
	}
	res, err := mgr.CallForTask(ctx, env.task, tool, approvedArgs)
	if err != nil || !strings.Contains(res.Text, "TARGET:approved.example.test") {
		t.Fatalf("call approved target res=%+v err=%v", res, err)
	}
	if lines := counterLines(t, counter); len(lines) != 1 {
		t.Fatalf("counter after approved call = %v, want 1", lines)
	}

	// Approved but out of scope: still denied by the scope gate (approval never
	// widens scope), before any target-gate or server interaction.
	evilArgs := mustJSON(t, map[string]any{"target": "evil.test"})
	if err := mgr.PrecheckForTask(ctx, env.task, tool, evilArgs); !errors.Is(err, ErrScopeDenied) || errors.Is(err, ErrTargetGateDenied) {
		t.Fatalf("precheck approved out-of-scope err = %v, want ErrScopeDenied (not target gate)", err)
	}
	if _, err := mgr.CallForTask(ctx, env.task, tool, evilArgs); !errors.Is(err, ErrScopeDenied) || errors.Is(err, ErrTargetGateDenied) {
		t.Fatalf("call approved out-of-scope err = %v, want ErrScopeDenied (not target gate)", err)
	}
	if lines := counterLines(t, counter); len(lines) != 1 {
		t.Fatalf("out-of-scope call reached the adapter: %v", lines)
	}

	// Unregistered in-scope host follows the platform target-gate semantics
	// (scope/RoE only): allowed. This documents the known limitation.
	res, err = mgr.CallForTask(ctx, env.task, tool, mustJSON(t, map[string]any{"target": "fresh.example.test"}))
	if err != nil || !strings.Contains(res.Text, "TARGET:fresh.example.test") {
		t.Fatalf("unregistered in-scope call res=%+v err=%v", res, err)
	}

	// Target gate disabled for the task: the pending host is no longer gated
	// (scope still applies).
	off := false
	updated, err := env.ps.UpdateTask(ctx, env.task.ID, platform.UpdateTaskInput{TargetGateEnabled: &off})
	if err != nil {
		t.Fatalf("disable target gate: %v", err)
	}
	env.task = updated
	res, err = mgr.CallForTask(ctx, env.task, tool, mustJSON(t, map[string]any{"target": "pending.example.test"}))
	if err != nil || !strings.Contains(res.Text, "TARGET:pending.example.test") {
		t.Fatalf("call with target gate disabled res=%+v err=%v", res, err)
	}
	if lines := counterLines(t, counter); len(lines) != 3 {
		t.Fatalf("counter after approved/fresh/pending = %v, want 3", lines)
	}
}

func TestTargetGateFailsClosedWithoutChecker(t *testing.T) {
	env := newMCPTestEnv(t)
	m := stdioManifest("mcp-test-basic", []plugin.ToolSpec{roTool("echo"), roScopedTool("echo-target", "target")})
	env.installSigned(t, m, nil)
	// Bare manager: no TargetGate callback injected while task.TargetGateEnabled
	// is true (platform default) → target-bearing calls must fail closed.
	mgr := NewManager(env.store)
	t.Cleanup(mgr.Close)
	if _, err := mgr.DiscoverForTask(t.Context(), env.task); err != nil {
		t.Fatalf("discover: %v", err)
	}
	args := mustJSON(t, map[string]any{"target": "example.test"})
	if err := mgr.PrecheckForTask(t.Context(), env.task, "mcp__mcp-test-basic__echo-target", args); !errors.Is(err, ErrTargetGateDenied) {
		t.Fatalf("precheck without target-gate checker err = %v, want ErrTargetGateDenied", err)
	}
	if _, err := mgr.CallForTask(t.Context(), env.task, "mcp__mcp-test-basic__echo-target", args); !errors.Is(err, ErrTargetGateDenied) {
		t.Fatalf("call without target-gate checker err = %v, want ErrTargetGateDenied", err)
	}
	// Non-target tools are unaffected.
	if _, err := mgr.CallForTask(t.Context(), env.task, "mcp__mcp-test-basic__echo", mustJSON(t, map[string]any{"text": "ok"})); err != nil {
		t.Fatalf("non-target tool without target-gate checker: %v", err)
	}
}
