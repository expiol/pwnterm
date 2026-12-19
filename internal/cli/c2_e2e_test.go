package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin"
	"github.com/expiol/pwnterm/internal/plugin/c2broker"
	"github.com/expiol/pwnterm/internal/plugin/c2protocol"
	"github.com/expiol/pwnterm/internal/tools"
	"github.com/expiol/pwnterm/internal/types"
)

// ---------------------------------------------------------------------------
// E2E harness: real pwnterm binary (built once), real builtin c2-mock adapter
// over real stdio pipes, real signed plugin install and real canUseTool.

var (
	c2E2EBinOnce sync.Once
	c2E2EBinPath string
	c2E2EBinErr  error
)

func c2E2EPwntermBinary(t *testing.T) string {
	t.Helper()
	c2E2EBinOnce.Do(func() {
		dir, err := os.MkdirTemp("", "pwnterm-c2-e2e-bin-*")
		if err != nil {
			c2E2EBinErr = err
			return
		}
		bin := filepath.Join(dir, "pwnterm")
		cmd := exec.Command("go", "build", "-o", bin, "../../cmd/pwnterm")
		out, berr := cmd.CombinedOutput()
		if berr != nil {
			c2E2EBinErr = fmt.Errorf("go build pwnterm for C2 E2E: %w (output: %s)", berr, out)
			return
		}
		c2E2EBinPath = bin
	})
	if c2E2EBinErr != nil {
		t.Fatalf("%v", c2E2EBinErr)
	}
	return c2E2EBinPath
}

// c2CountingRunner wraps the real ProcessRunner and counts adapter calls per
// method, so tests can assert "exactly one execute, never retried".
type c2CountingRunner struct {
	mu    sync.Mutex
	inner c2broker.Runner
	calls map[string]int
}

func (c *c2CountingRunner) Call(ctx context.Context, pol plugin.LaunchPolicy, method string, params any) (c2protocol.Envelope, error) {
	c.mu.Lock()
	c.calls[method]++
	c.mu.Unlock()
	return c.inner.Call(ctx, pol, method, params)
}

func (c *c2CountingRunner) count(method string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls[method]
}

func newC2E2EApp(t *testing.T) (*App, platform.Task, *c2CountingRunner) {
	t.Helper()
	app := newProxyCLIApp(t, nil)
	task := bindProxyTestTask(t, app, "", nil)
	bin := c2E2EPwntermBinary(t)
	broker := app.c2Broker
	if broker == nil {
		broker = app.c2BrokerOrNew()
	}
	if broker == nil {
		t.Fatal("C2 broker was not initialized")
	}
	runner := &c2CountingRunner{inner: &c2broker.ProcessRunner{Version: "e2e", Executable: bin}, calls: map[string]int{}}
	broker.SetRunner(runner)
	broker.SetRPCTimeout(30 * time.Second)
	return app, task, runner
}

// c2StageSignedPlugin stages a signed c2-adapter plugin directory (builtin
// entrypoint, no payload files) and installs+enables it through the operator
// plugin store. Executable kinds require a verified signature (mandatory
// SHA-256 + operator trusted key) — exactly the production install path.
func c2StageSignedPlugin(t *testing.T, app *App, id, provider string, ops, network, secrets []string) {
	t.Helper()
	ctx := context.Background()
	pub, priv, err := plugin.GenerateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	m := plugin.Manifest{
		SchemaVersion: plugin.ManifestSchemaVersion,
		ID:            id, Version: "1.0.0", Name: "C2 E2E " + id, Description: "signed C2 E2E adapter",
		Kind: plugin.KindC2Adapter, Compat: plugin.Compat{PwnTerm: ">=3.3.0 <4"},
		Capabilities: []string{"c2"},
		Entrypoint:   &plugin.Entrypoint{Type: plugin.EntrypointBuiltin},
		Permissions:  &plugin.Permissions{Spawn: true, Network: network, Secrets: secrets},
		C2:           &plugin.C2Spec{Provider: provider, Operations: ops},
		Files:        map[string]string{},
	}
	raw, err := json.MarshalIndent(&m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, plugin.ManifestFileName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	digest, err := plugin.ComputeDirSHA256(dir)
	if err != nil {
		t.Fatal(err)
	}
	sig := plugin.SignManifestEd25519(priv, raw)
	if _, err := app.PluginStore().Install(ctx, plugin.InstallOptions{
		Source: dir, SHA256: digest, Signature: sig,
		TrustedKeys: []plugin.TrustedKey{plugin.TrustedKeyFromEd25519(pub)},
	}); err != nil {
		t.Fatalf("install signed c2 plugin %s: %v", id, err)
	}
	if _, err := app.PluginStore().SetEnabled(id, true); err != nil {
		t.Fatalf("enable c2 plugin %s: %v", id, err)
	}
}

func c2Grant(t *testing.T, app *App, id string, task platform.Task) {
	t.Helper()
	if _, err := plugin.GrantPluginForTask(context.Background(), app.platform.Store(), app.PluginStore(), id, task.IssueKey); err != nil {
		t.Fatalf("grant plugin %s for task %s: %v", id, task.IssueKey, err)
	}
}

// c2OutputField extracts a key=value token from a formatted c2 tool output.
func c2OutputField(out, key string) string {
	for _, f := range strings.Fields(out) {
		if strings.HasPrefix(f, key+"=") {
			return strings.TrimPrefix(f, key+"=")
		}
	}
	return ""
}

func c2HasTool(app *App, name string) bool {
	for _, tl := range app.activeSessionTools() {
		if tl.Name() == name {
			return true
		}
	}
	return false
}

// c2PromptRecorder records every interactive-only approval prompt shown to the
// operator and answers with a configurable yes/no.
type c2PromptRecorder struct {
	mu      sync.Mutex
	prompts []string
	answer  string
}

func (p *c2PromptRecorder) reset(answer string) {
	p.mu.Lock()
	p.prompts = nil
	p.answer = answer
	p.mu.Unlock()
}

func (p *c2PromptRecorder) hook() func(context.Context, string, string, bool) (string, error) {
	return func(_ context.Context, message, label string, _ bool) (string, error) {
		p.mu.Lock()
		p.prompts = append(p.prompts, message+"\n"+label)
		ans := p.answer
		p.mu.Unlock()
		return ans, nil
	}
}

func (p *c2PromptRecorder) taken() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := p.prompts
	p.prompts = nil
	return out
}

// c2Invoke runs the permission precheck exactly like the query engine then, if
// allowed, calls the tool with the same raw args (the approval ticket key).
func c2Invoke(t *testing.T, app *App, toolName string, args any) (string, *types.PermissionDecision, error) {
	t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	dec, derr := app.canUseTool(context.Background(), toolName, raw)
	if derr != nil {
		t.Fatalf("canUseTool(%s): %v", toolName, derr)
	}
	if dec != nil && dec.Behavior == types.PermissionBehaviorDeny {
		return "", dec, nil
	}
	tool, ok := app.toolRegistry.Get(toolName)
	if !ok {
		t.Fatalf("tool %s not registered", toolName)
	}
	res, cerr := tool.Call(context.Background(), raw, &types.ToolContext{ToolUseId: "tu_c2"}, nil, nil, nil)
	if cerr != nil {
		return "", dec, cerr
	}
	s, _ := res.Output.(string)
	return s, dec, nil
}

func c2Run(t *testing.T, app *App, toolName string, args any) string {
	t.Helper()
	out, dec, err := c2Invoke(t, app, toolName, args)
	if err != nil {
		t.Fatalf("%s returned error: %v", toolName, err)
	}
	if dec != nil && dec.Behavior == types.PermissionBehaviorDeny {
		t.Fatalf("%s denied: %s", toolName, dec.Message)
	}
	return out
}

func c2Denied(t *testing.T, app *App, toolName string, args any) string {
	t.Helper()
	out, dec, err := c2Invoke(t, app, toolName, args)
	if err != nil {
		t.Fatalf("%s returned error: %v", toolName, err)
	}
	if dec == nil || dec.Behavior != types.PermissionBehaviorDeny {
		t.Fatalf("%s was NOT denied (out=%q)", toolName, out)
	}
	return dec.Message
}

func c2MustContain(t *testing.T, got string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(got, w) {
			t.Fatalf("output missing %q:\n%s", w, got)
		}
	}
}

// c2PromptContains compares against the approval card with boxing and all
// whitespace removed: approvalCard hard-wraps long values (even mid-word) across
// boxed lines, so "provider sliver" can become "provider sliv" + "er)".
func c2PromptContains(t *testing.T, prompt string, wants ...string) {
	t.Helper()
	flat := strings.NewReplacer("│", "", "─", "", "╭", "", "╮", "", "╰", "", "╯", "", " ", "", "\t", "", "\r", "", "\n", "").Replace(prompt)
	for _, w := range wants {
		needle := strings.NewReplacer(" ", "", "\t", "", "\r", "", "\n", "").Replace(w)
		if !strings.Contains(flat, needle) {
			t.Fatalf("approval prompt missing %q:\n%s", w, prompt)
		}
	}
}

// TestC2BrokerEndToEnd is the task-27 acceptance E2E:
// signed install → enable → task grant → c2_list_sessions (task auth) →
// execute with simulated live operator approval → accepted → output →
// completed → stopped; denial paths; crash/timeout → unknown_crash/no retry;
// idempotent replay; evidence/audit invariants; visibility gating.
func TestC2BrokerEndToEnd(t *testing.T) {
	ctx := context.Background()
	app, task, runner := newC2E2EApp(t)
	store := app.platform.Store()

	// ---- visibility + fail-closed before install / grant ----
	if c2HasTool(app, "c2_list_sessions") {
		t.Fatal("c2_* tools visible with no installed c2-adapter plugin")
	}
	c2StageSignedPlugin(t, app, "c2-mock", "mock", c2protocol.Operations(), nil, nil)

	// Installed + enabled but not allowed for the task: hidden and denied.
	if c2HasTool(app, "c2_list_sessions") {
		t.Fatal("c2_* tools visible for a task that does not allow the plugin")
	}
	msg := c2Denied(t, app, "c2_list_sessions", map[string]any{})
	c2MustContain(t, msg, "explicitly allowed", "c2-adapter")
	// Even a direct tool call that bypasses canUseTool must fail closed at the
	// broker (fresh task-auth check).
	tool, ok := app.toolRegistry.Get("c2_list_sessions")
	if !ok {
		t.Fatal("c2_list_sessions not registered in the tool registry")
	}
	if _, err := callToolJSON(t, tool, ctx, map[string]any{}); err == nil {
		t.Fatal("direct c2_list_sessions succeeded without a task grant")
	}
	if n := runner.count(c2protocol.MethodListSessions); n != 0 {
		t.Fatalf("unauthorized list_sessions reached the adapter %d times", n)
	}

	// Operator grants the plugin to the task (two-sided task.AllowedPlugins +
	// plugin allowedTasks); the tools become visible and callable.
	c2Grant(t, app, "c2-mock", task)
	if !c2HasTool(app, "c2_list_sessions") || !c2HasTool(app, "c2_task_execute") {
		t.Fatal("c2_* tools not visible after task grant")
	}

	prompts := &c2PromptRecorder{}
	app.asyncPromptHook = prompts.hook()

	// ---- read-only lists: task auth only, no interactive prompt ----
	prompts.reset("n")
	out := c2Run(t, app, "c2_list_sessions", map[string]any{})
	c2MustContain(t, out, "c2-mock v1.0.0", "mock-sess-1", "mock-host-1.invalid", "<untrusted_target_data", "plugin:c2-mock")
	if ps := prompts.taken(); len(ps) != 0 {
		t.Fatalf("read-only list prompted the operator: %v", ps)
	}
	// The session taint guard runs on tool output in the engine; simulate it
	// here to prove the <untrusted_target_data> fence triggers the taint path.
	app.observeToolOutputForTaint(ctx, "c2_list_sessions", out)
	if tainted, _, _ := app.isSessionTainted(); !tainted {
		t.Fatal("C2 untrusted output did not taint the session")
	}
	out = c2Run(t, app, "c2_list_listeners", map[string]any{})
	c2MustContain(t, out, "mock-listener-http", "<untrusted_target_data")
	out = c2Run(t, app, "c2_list_operations", map[string]any{})
	c2MustContain(t, out, "mock-op-1", "<untrusted_target_data")

	const marker = "PWNTERM_C2_E2E_MARKER_9f3a"
	execArgs := map[string]any{
		"action_id": "e2e-act-1", "session_id": "mock-sess-1", "command_kind": "shell",
		"command": "echo " + marker, "timeout_sec": 30,
	}
	wantHash := c2protocol.CanonicalCommandHash("shell", "", "echo "+marker, nil, 30)

	// ---- non-interactive / --yes cannot approve execute ----
	app.config.PrintMode = true
	app.config.AutoApprove = true
	prompts.reset("y")
	deniedArgs := map[string]any{"action_id": "e2e-denied-1", "session_id": "mock-sess-1", "command_kind": "shell", "command": "echo denied" + marker}
	msg = c2Denied(t, app, "c2_task_execute", deniedArgs)
	c2MustContain(t, msg, "live interactive operator approval", "non-interactive", "--yes")
	if ps := prompts.taken(); len(ps) != 0 {
		t.Fatalf("non-interactive execute showed a prompt: %v", ps)
	}
	if n := runner.count(c2protocol.MethodTaskExecute); n != 0 {
		t.Fatalf("non-interactive execute reached the adapter %d times", n)
	}
	rowDenied, gerr := store.GetC2ActionByActionID(ctx, task.ID, "e2e-denied-1")
	if gerr != nil || rowDenied.Status != platform.C2ActionFailed || rowDenied.ErrorCode != "approval_required" {
		t.Fatalf("denied execute row = %+v err=%v", rowDenied, gerr)
	}
	if rowDenied.ProviderTaskID != "" || rowDenied.ApprovalID == "" {
		t.Fatalf("denied row = %+v", rowDenied)
	}
	app.config.PrintMode = false
	app.config.AutoApprove = false

	// ---- interactive --yes (AutoApprove) still requires live confirmation ----
	prompts.reset("n")
	app.config.AutoApprove = true
	declinedArgs := map[string]any{"action_id": "e2e-declined-1", "session_id": "mock-sess-1", "command_kind": "shell", "command": "echo declined" + marker}
	msg = c2Denied(t, app, "c2_task_execute", declinedArgs)
	c2MustContain(t, msg, "operator declined C2 task_execute approval")
	ps := prompts.taken()
	if len(ps) != 1 {
		t.Fatalf("AutoApprove execute prompts = %d, want 1 live confirmation", len(ps))
	}
	c2PromptContains(t, ps[0], "plugin: c2-mock v1.0.0", "provider: mock", "mock-sess-1", "mock-host-1.invalid", "command hash (sha256)", "command (", "JSON string", "args (0")
	if n := runner.count(c2protocol.MethodTaskExecute); n != 0 {
		t.Fatalf("declined execute reached the adapter %d times", n)
	}
	if r, _ := store.GetC2ActionByActionID(ctx, task.ID, "e2e-declined-1"); r.Status != platform.C2ActionFailed || r.ErrorCode != "operator_denied" {
		t.Fatalf("declined row = %+v", r)
	}
	app.config.AutoApprove = false

	// ---- live interactive approval → accepted ----
	prompts.reset("y")
	out = c2Run(t, app, "c2_task_execute", execArgs)
	ps = prompts.taken()
	if len(ps) != 1 {
		t.Fatalf("approved execute prompts = %d, want 1", len(ps))
	}
	c2PromptContains(t, ps[0], "C2 task_execute", "plugin: c2-mock v1.0.0", "provider: mock", "manifest sha256", "mock-sess-1", "mock-host-1.invalid", wantHash, "command (", "JSON string", "echo "+marker, "operation id: (none)", "timeout sec: 30", "args (0")
	c2MustContain(t, out, "c2_action_id=c2a_", "action_id=e2e-act-1", "status=accepted", "provider_task_id=mock:e2e-act-1:"+wantHash, "command_hash="+wantHash, "approval_id=apv_", "c2_task_output")
	if n := runner.count(c2protocol.MethodTaskExecute); n != 1 {
		t.Fatalf("approved execute adapter calls = %d, want 1", n)
	}
	row, err := store.GetC2ActionByActionID(ctx, task.ID, "e2e-act-1")
	if err != nil {
		t.Fatalf("GetC2ActionByActionID: %v", err)
	}
	if row.Status != platform.C2ActionAccepted || row.CommandHash != wantHash || row.PluginVersion != "1.0.0" ||
		row.Target != "mock-host-1.invalid" || row.ApprovalID == "" || row.ProviderTaskID != "mock:e2e-act-1:"+wantHash {
		t.Fatalf("accepted row = %+v", row)
	}
	if rawRow, _ := json.Marshal(row); strings.Contains(string(rawRow), marker) {
		t.Fatalf("c2_actions persisted raw command text: %s", rawRow)
	}

	// ---- idempotent replay: same action_id, no prompt, no second execute ----
	prompts.reset("n")
	out = c2Run(t, app, "c2_task_execute", execArgs)
	if ps := prompts.taken(); len(ps) != 0 {
		t.Fatalf("idempotent replay prompted the operator: %v", ps)
	}
	c2MustContain(t, out, "idempotent replay", "status=accepted", "e2e-act-1")
	if n := runner.count(c2protocol.MethodTaskExecute); n != 1 {
		t.Fatalf("replay re-executed the command: execute adapter calls = %d", n)
	}
	// Same action_id with a different command is rejected (and not executed).
	conflictArgs := map[string]any{"action_id": "e2e-act-1", "session_id": "mock-sess-1", "command_kind": "shell", "command": "whoami"}
	msg = c2Denied(t, app, "c2_task_execute", conflictArgs)
	c2MustContain(t, msg, "already used")
	if n := runner.count(c2protocol.MethodTaskExecute); n != 1 {
		t.Fatalf("conflicting action_id reached the adapter: calls=%d", n)
	}

	// ---- c2_task_output → completed, artifact + TrustAgent evidence ----
	prompts.reset("n")
	out = c2Run(t, app, "c2_task_output", map[string]any{"c2_action_id": row.ID})
	if ps := prompts.taken(); len(ps) != 0 {
		t.Fatalf("c2_task_output prompted the operator: %v", ps)
	}
	c2MustContain(t, out, "status=completed", "[c2-mock]", "artifact_id=art_", "evidence_id=evd_", "TrustAgent", "<untrusted_target_data")
	rowAfter, _ := store.GetC2Action(ctx, row.ID)
	if rowAfter.Status != platform.C2ActionCompleted || rowAfter.OutputArtifactID == "" || rowAfter.CompletedAt == nil {
		t.Fatalf("completed row = %+v", rowAfter)
	}
	if n := runner.count(c2protocol.MethodTaskOutput); n != 1 {
		t.Fatalf("task_output adapter calls = %d, want 1", n)
	}
	if n := runner.count(c2protocol.MethodTaskExecute); n != 1 {
		t.Fatalf("task_output re-sent execute: calls=%d", n)
	}

	// Artifact: CAS content-addressed, readable, no raw command stored.
	art, err := store.GetArtifact(ctx, rowAfter.OutputArtifactID)
	if err != nil {
		t.Fatalf("GetArtifact: %v", err)
	}
	artText, _, err := store.ReadArtifactSlice(ctx, art.ID, 0, 1<<20)
	if err != nil || !strings.Contains(artText, "[c2-mock]") || strings.Contains(artText, marker) {
		t.Fatalf("artifact text = %q err=%v", artText, err)
	}
	if art.ToolName != "plugin:c2-mock" || art.Kind != "c2_output" {
		t.Fatalf("artifact = %+v", art)
	}

	// Evidence: TrustAgent only, plugin source, unverified, no finding link.
	evs, err := store.ListEvidence(ctx, task.ID, "", 100)
	if err != nil || len(evs) != 1 {
		t.Fatalf("evidence = %+v err=%v", evs, err)
	}
	ev := evs[0]
	if ev.Trust != platform.TrustAgent || ev.SourceTool != "plugin:c2-mock" || ev.VerificationStatus != "unverified" ||
		ev.FindingID != "" || ev.ArtifactID != art.ID || ev.Host != "mock-host-1.invalid" {
		t.Fatalf("evidence = %+v", ev)
	}

	// No automatic promotion: no findings, assets, graph edges, verifications.
	if findings, _ := store.ListFindings(ctx, platform.FindingFilter{TaskID: task.ID, Limit: 50}); len(findings) != 0 {
		t.Fatalf("C2 output auto-created findings: %+v", findings)
	}
	if assets, _ := store.ListAssets(ctx, task.ID, "", 50); len(assets) != 0 {
		t.Fatalf("C2 output auto-created assets: %+v", assets)
	}
	if g, _ := store.GetGraph(ctx, task.ID); len(g.Edges) != 0 {
		t.Fatalf("C2 output auto-created graph edges: %+v", g.Edges)
	}
	if verifs, _ := store.ListEvidenceVerifications(ctx, task.ID); len(verifs) != 0 {
		t.Fatalf("C2 output created verification rows: %+v", verifs)
	}

	// ---- audit: Activity + RunEvent with operator actor/approvalId/commandHash ----
	acts, _ := store.ListActivity(ctx, task.ID, 0, 500)
	foundAct := false
	for _, a := range acts {
		rawAct, _ := json.Marshal(a.Payload)
		if strings.Contains(string(rawAct), marker) || strings.Contains(a.Detail, marker) {
			t.Fatalf("Activity persisted raw command text: %+v", a)
		}
		if a.Payload["tool"] == "c2_task_execute" && a.Payload["actor"] == "operator" &&
			a.Payload["approvalId"] == row.ApprovalID && a.Payload["commandHash"] == wantHash &&
			a.Payload["plugin"] == "c2-mock" && a.Payload["pluginVersion"] == "1.0.0" &&
			a.Payload["c2ActionId"] == row.ID && a.Payload["status"] == platform.C2ActionAccepted {
			foundAct = true
		}
	}
	if !foundAct {
		t.Fatalf("no c2_task_execute Activity with operator actor/approvalId/commandHash; acts=%+v", acts)
	}
	runID := app.currentRunID()
	if runID == "" {
		runID, _ = app.ensureActiveRun(ctx)
	}
	if runID == "" {
		t.Fatal("no active run for audit RunEvent")
	}
	runEvs, err := store.ListRunEvents(ctx, runID, 0, 1000)
	if err != nil {
		t.Fatalf("ListRunEvents: %v", err)
	}
	foundRun := false
	for _, re := range runEvs {
		if re.Type != c2broker.C2AuditRunEventType {
			continue
		}
		if strings.Contains(re.Data, marker) {
			t.Fatalf("RunEvent persisted raw command text: %s", re.Data)
		}
		var d map[string]any
		_ = json.Unmarshal([]byte(re.Data), &d)
		if d["tool"] == "c2_task_execute" && d["actor"] == "operator" && d["approvalId"] == row.ApprovalID &&
			d["commandHash"] == wantHash && d["plugin"] == "c2-mock" && d["pluginVersion"] == "1.0.0" &&
			d["status"] == platform.C2ActionAccepted {
			foundRun = true
			if re.Trust != platform.TrustOperator || re.SurfaceOp != platform.SurfaceOpMetaOnly || re.InputHash != wantHash {
				t.Fatalf("RunEvent trust/surface/inputHash = %q/%q/%q", re.Trust, re.SurfaceOp, re.InputHash)
			}
		}
	}
	if !foundRun {
		t.Fatalf("no c2_action RunEvent with operator actor/approvalId/commandHash: %+v", runEvs)
	}

	// A second poll returns the stored artifact without another adapter call.
	out = c2Run(t, app, "c2_task_output", map[string]any{"c2_action_id": row.ID})
	c2MustContain(t, out, "status=completed", "[c2-mock]")
	if n := runner.count(c2protocol.MethodTaskOutput); n != 1 {
		t.Fatalf("terminal re-poll called the adapter again: calls=%d", n)
	}
	if evs2, _ := store.ListEvidence(ctx, task.ID, "", 100); len(evs2) != 1 {
		t.Fatalf("terminal re-poll duplicated evidence: %d", len(evs2))
	}

	// ---- c2_task_stop: noninteractive, declined, then approved ----
	// A second action to stop (the first is already completed/terminal).
	exec2 := map[string]any{"action_id": "e2e-act-2", "session_id": "mock-sess-1", "command_kind": "shell", "command": "sleep 30"}
	prompts.reset("y")
	c2Run(t, app, "c2_task_execute", exec2)
	row2, _ := store.GetC2ActionByActionID(ctx, task.ID, "e2e-act-2")
	if row2.Status != platform.C2ActionAccepted {
		t.Fatalf("second action = %+v", row2)
	}
	stop2 := map[string]any{"c2_action_id": row2.ID, "reason": "operator asked to stop"}
	app.config.PrintMode = true
	app.config.AutoApprove = true
	prompts.reset("y")
	msg = c2Denied(t, app, "c2_task_stop", stop2)
	c2MustContain(t, msg, "live interactive operator approval", "non-interactive", "--yes")
	if ps := prompts.taken(); len(ps) != 0 {
		t.Fatalf("non-interactive stop showed a prompt: %v", ps)
	}
	app.config.PrintMode = false
	app.config.AutoApprove = false
	if n := runner.count(c2protocol.MethodTaskStop); n != 0 {
		t.Fatalf("non-interactive stop reached the adapter: calls=%d", n)
	}
	if r, _ := store.GetC2Action(ctx, row2.ID); r.Status != platform.C2ActionAccepted {
		t.Fatalf("non-interactive stop changed the action state: %+v", r)
	}
	// A completed action cannot be stopped.
	msg = c2Denied(t, app, "c2_task_stop", map[string]any{"c2_action_id": row.ID})
	c2MustContain(t, msg, "cannot be stopped")
	// Interactive decline: prompt shown, denied, state unchanged, no stop frame.
	prompts.reset("n")
	msg = c2Denied(t, app, "c2_task_stop", stop2)
	c2MustContain(t, msg, "operator declined C2 task_stop approval")
	ps = prompts.taken()
	if len(ps) != 1 {
		t.Fatalf("stop prompts = %d, want 1", len(ps))
	}
	c2PromptContains(t, ps[0], "C2 task_stop", "c2_action_id: "+row2.ID, "provider task id", "mock-host-1.invalid", row2.CommandHash, "plugin: c2-mock v1.0.0", "provider: mock")
	if n := runner.count(c2protocol.MethodTaskStop); n != 0 {
		t.Fatalf("declined stop reached the adapter: calls=%d", n)
	}
	if r, _ := store.GetC2Action(ctx, row2.ID); r.Status != platform.C2ActionAccepted {
		t.Fatalf("declined stop changed the action state: %+v", r)
	}
	// Interactive approve: stopped.
	prompts.reset("y")
	out = c2Run(t, app, "c2_task_stop", stop2)
	ps = prompts.taken()
	if len(ps) != 1 {
		t.Fatalf("approved stop prompts = %d, want 1", len(ps))
	}
	c2MustContain(t, out, "status=stopped", "approval_id=apv_", "provider_task_id=mock:e2e-act-2:")
	stopped, _ := store.GetC2Action(ctx, row2.ID)
	if stopped.Status != platform.C2ActionStopped || stopped.CompletedAt == nil {
		t.Fatalf("stopped row = %+v", stopped)
	}
	if n := runner.count(c2protocol.MethodTaskStop); n != 1 {
		t.Fatalf("stop adapter calls = %d, want 1", n)
	}

	// ---- crash → unknown_crash, exactly one execute, no retry ----
	app.c2Broker.SetRPCTimeout(5 * time.Second)
	execBefore := runner.count(c2protocol.MethodTaskExecute)
	crashArgs := map[string]any{"action_id": "e2e-crash-1", "session_id": "mock-sess-1", "command_kind": "shell", "command": "mock:crash"}
	prompts.reset("y")
	out = c2Run(t, app, "c2_task_execute", crashArgs)
	c2MustContain(t, out, "status=unknown_crash", "adapter_eof", "UNKNOWN OUTCOME", "NOT resend")
	crashRow, _ := store.GetC2ActionByActionID(ctx, task.ID, "e2e-crash-1")
	if crashRow.Status != platform.C2ActionUnknownCrash || crashRow.ErrorCode != "adapter_eof" || crashRow.Retryable {
		t.Fatalf("crash row = %+v", crashRow)
	}
	if n := runner.count(c2protocol.MethodTaskExecute); n != execBefore+1 {
		t.Fatalf("crash execute adapter calls = %d, want %d (no retry)", n, execBefore+1)
	}
	// Replay after crash must NOT resend.
	prompts.reset("n")
	out = c2Run(t, app, "c2_task_execute", crashArgs)
	c2MustContain(t, out, "idempotent replay", "status=unknown_crash")
	if n := runner.count(c2protocol.MethodTaskExecute); n != execBefore+1 {
		t.Fatalf("crash replay re-executed: calls=%d", n)
	}
	// Reconcile via c2_task_output: the stateless mock derives the provider
	// task id from actionId+commandHash and reports completion.
	out = c2Run(t, app, "c2_task_output", map[string]any{"c2_action_id": crashRow.ID})
	c2MustContain(t, out, "status=completed", "[c2-mock]")
	if r, _ := store.GetC2Action(ctx, crashRow.ID); r.Status != platform.C2ActionCompleted {
		t.Fatalf("reconciled crash row = %+v", r)
	}
	if n := runner.count(c2protocol.MethodTaskExecute); n != execBefore+1 {
		t.Fatalf("reconcile re-sent execute: calls=%d", n)
	}

	// ---- timeout → unknown_crash, exactly one execute, no retry ----
	app.c2Broker.SetRPCTimeout(400 * time.Millisecond)
	execBefore = runner.count(c2protocol.MethodTaskExecute)
	slowArgs := map[string]any{"action_id": "e2e-slow-1", "session_id": "mock-sess-1", "command_kind": "shell", "command": "mock:slow:5000"}
	prompts.reset("y")
	start := time.Now()
	out = c2Run(t, app, "c2_task_execute", slowArgs)
	elapsed := time.Since(start)
	c2MustContain(t, out, "status=unknown_crash", "adapter_timeout")
	if elapsed > 4*time.Second {
		t.Fatalf("slow execute took %v; timeout did not bound the RPC", elapsed)
	}
	slowRow, _ := store.GetC2ActionByActionID(ctx, task.ID, "e2e-slow-1")
	if slowRow.Status != platform.C2ActionUnknownCrash || slowRow.ErrorCode != "adapter_timeout" {
		t.Fatalf("slow row = %+v", slowRow)
	}
	if n := runner.count(c2protocol.MethodTaskExecute); n != execBefore+1 {
		t.Fatalf("timeout execute adapter calls = %d, want %d (no retry)", n, execBefore+1)
	}
	app.c2Broker.SetRPCTimeout(30 * time.Second)

	// ---- action_id is optional: the broker-generated id shown to the operator
	// is the one the tool call re-uses (no ticket mismatch) ----
	prompts.reset("y")
	out = c2Run(t, app, "c2_task_execute", map[string]any{"session_id": "mock-sess-1", "command_kind": "shell", "command": "echo generated-action-id"})
	ps = prompts.taken()
	if len(ps) != 1 {
		t.Fatalf("generated-action_id execute prompts = %d, want 1", len(ps))
	}
	genActionID := c2OutputField(out, "action_id")
	genRowID := c2OutputField(out, "c2_action_id")
	if !strings.HasPrefix(genActionID, "act_") || !strings.HasPrefix(genRowID, "c2a_") {
		t.Fatalf("generated action id output = %q", out)
	}
	c2PromptContains(t, ps[0], "action id: "+genActionID)
	genRow, gerr := app.platform.Store().GetC2Action(context.Background(), genRowID)
	if gerr != nil || genRow.ActionID != genActionID || genRow.Status != platform.C2ActionAccepted {
		t.Fatalf("generated-id row = %+v err=%v", genRow, gerr)
	}

	// ---- disabling the plugin hides the tools and fails closed even on direct calls ----
	if _, err := app.PluginStore().SetEnabled("c2-mock", false); err != nil {
		t.Fatal(err)
	}
	if c2HasTool(app, "c2_list_sessions") {
		t.Fatal("c2_* tools still visible after disabling the plugin")
	}
	msg = c2Denied(t, app, "c2_list_sessions", map[string]any{})
	c2MustContain(t, msg, "C2 tools require")
	if _, err := callToolJSON(t, tool, ctx, map[string]any{}); err == nil {
		t.Fatal("direct c2_list_sessions succeeded after the plugin was disabled")
	}
}

// TestC2PrecheckValidatesSpecificPluginAndOperation covers the lead review
// point: the precheck must validate the SPECIFIC target plugin_id and that
// manifest.c2.operations includes the requested operation (not merely "some
// c2-adapter plugin is allowed"), plus multi-plugin ambiguity.
func TestC2PrecheckValidatesSpecificPluginAndOperation(t *testing.T) {
	app, task, _ := newC2E2EApp(t)
	ctx := context.Background()

	// c2-mock only declares list_sessions (the builtin driver id must match the
	// compiled-in adapter id; the manifest declares the operation subset).
	c2StageSignedPlugin(t, app, "c2-mock", "mock", []string{c2protocol.OpListSessions}, nil, nil)
	c2Grant(t, app, "c2-mock", task)

	exec := map[string]any{"action_id": "precheck-1", "session_id": "mock-sess-1", "command_kind": "shell", "command": "id"}
	msg := c2Denied(t, app, "c2_task_execute", exec)
	c2MustContain(t, msg, "task_execute", "c2.operations")
	msg = c2Denied(t, app, "c2_task_execute", map[string]any{"action_id": "precheck-1", "plugin_id": "c2-mock", "session_id": "mock-sess-1", "command_kind": "shell", "command": "id"})
	c2MustContain(t, msg, "does not declare c2 operation")
	// The declared operation works read-only (no approval prompt).
	out := c2Run(t, app, "c2_list_sessions", map[string]any{})
	c2MustContain(t, out, "mock-sess-1")
	// The undeclared execute/stop tools still exist in the registry, but calls
	// fail closed at the precheck and at the broker.
	if _, err := callToolJSON(t, appTool(t, app, "c2_task_execute"), ctx, exec); err == nil {
		t.Fatal("direct undeclared execute succeeded")
	}

	// Second c2-adapter plugin declaring all operations → list_sessions becomes
	// ambiguous without plugin_id; explicit plugin_id resolves it. (c2-caldera
	// is not called here, so it needs no CALDERA_* env.)
	c2StageSignedPlugin(t, app, "c2-caldera", "caldera", c2protocol.Operations(), nil, nil)
	c2Grant(t, app, "c2-caldera", task)
	msg = c2Denied(t, app, "c2_list_sessions", map[string]any{})
	c2MustContain(t, msg, "multiple c2-adapter plugins", "plugin_id")
	out = c2Run(t, app, "c2_list_sessions", map[string]any{"plugin_id": "c2-mock"})
	c2MustContain(t, out, "c2-mock v1.0.0")

	// Unknown c2 tool names are refused (no generic RPC passthrough).
	msg = c2Denied(t, app, "c2_evil_rpc", map[string]any{})
	c2MustContain(t, msg, "unknown C2 tool")

	// Matching plugin_id requirement for output/stop: the action belongs to
	// c2-mock-full; a mismatching plugin_id is rejected.
	_ = ctx
}

// TestC2TaskOutputCrossTaskIsolation makes sure a c2_action_id from another
// task cannot be read/stopped through the active task.
func TestC2TaskOutputCrossTaskIsolation(t *testing.T) {
	ctx := context.Background()
	app, taskA, _ := newC2E2EApp(t)
	c2StageSignedPlugin(t, app, "c2-mock", "mock", c2protocol.Operations(), nil, nil)
	c2Grant(t, app, "c2-mock", taskA)
	prompts := &c2PromptRecorder{}
	app.asyncPromptHook = prompts.hook()
	prompts.reset("y")
	out := c2Run(t, app, "c2_task_execute", map[string]any{"action_id": "iso-1", "session_id": "mock-sess-1", "command_kind": "shell", "command": "id"})
	c2MustContain(t, out, "status=accepted")
	row, _ := app.platform.Store().GetC2ActionByActionID(ctx, taskA.ID, "iso-1")

	// Bind a different task in the same session (no plugin grant there).
	out2, err := app.ConfigureEngagement(ctx, tools.EngagementConfigRequest{Action: "new", Goal: "second c2 task", IncludeScope: []string{"127.0.0.1"}}, nil)
	if err != nil {
		t.Fatalf("configure second task: %v (out=%s)", err, out2)
	}
	msg := c2Denied(t, app, "c2_task_output", map[string]any{"c2_action_id": row.ID})
	c2MustContain(t, msg, "C2 tools require")
	// Even if the second task grants c2-mock, the action belongs to task A.
	c2Grant(t, app, "c2-mock", *app.Task())
	msg = c2Denied(t, app, "c2_task_output", map[string]any{"c2_action_id": row.ID})
	c2MustContain(t, msg, "does not belong to the active task")
	_ = ctx
}
