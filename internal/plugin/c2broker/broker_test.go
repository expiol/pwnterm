package c2broker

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
	"github.com/expiol/pwnterm/internal/plugin/c2protocol"
)

type testHarness struct {
	t       *testing.T
	b       *Broker
	store   *platform.Store
	svc     *platform.Service
	plugins *plugin.Store
	task    platform.Task
	runID   string
	home    string
}

func allOps() []string { return append([]string(nil), c2protocol.Operations()...) }

// newTestHarness installs a signed builtin c2-adapter plugin, enables it, binds
// a task that authorizes it, and builds a Broker with a scripted runner.
func newTestHarness(t *testing.T, pluginID, provider string, ops []string, runner Runner, extraSecrets ...string) *testHarness {
	t.Helper()
	ctx := context.Background()
	home := t.TempDir()
	store, err := platform.Open(filepath.Join(home, "platform.db"))
	if err != nil {
		t.Fatalf("platform.Open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	svc := platform.NewService(store)
	plugins := plugin.NewStore(home)

	pub, priv, err := plugin.GenerateSigningKey()
	if err != nil {
		t.Fatalf("GenerateSigningKey: %v", err)
	}
	dir := t.TempDir()
	m := plugin.Manifest{
		SchemaVersion: plugin.ManifestSchemaVersion,
		ID:            pluginID, Version: "1.0.0", Name: "C2 reference adapter test",
		Kind: plugin.KindC2Adapter, Compat: plugin.Compat{PwnTerm: ">=3.3.0 <4"},
		Capabilities: []string{"c2"}, Entrypoint: &plugin.Entrypoint{Type: plugin.EntrypointBuiltin},
		Permissions: &plugin.Permissions{Spawn: true, Secrets: append([]string{"env:C2_BROKER_TEST_ADAPTER"}, extraSecrets...)},
		C2:          &plugin.C2Spec{Provider: provider, Operations: ops},
		Files:       map[string]string{},
	}
	raw, _ := json.MarshalIndent(&m, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, plugin.ManifestFileName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	digest, err := plugin.ComputeDirSHA256(dir)
	if err != nil {
		t.Fatal(err)
	}
	sig := plugin.SignManifestEd25519(priv, raw)
	if _, err := plugins.Install(ctx, plugin.InstallOptions{
		Source: dir, SHA256: digest, Signature: sig,
		TrustedKeys: []plugin.TrustedKey{plugin.TrustedKeyFromEd25519(pub)},
	}); err != nil {
		t.Fatalf("install signed c2 plugin: %v", err)
	}
	if _, err := plugins.SetEnabled(pluginID, true); err != nil {
		t.Fatalf("enable c2 plugin: %v", err)
	}

	task, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "c2 broker test", Scope: []string{"example.test"}})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	if err := store.SetTaskSession(ctx, task.ID, "sess-test"); err != nil {
		t.Fatalf("SetTaskSession: %v", err)
	}
	if _, err := plugin.GrantPluginForTask(ctx, store, plugins, pluginID, task.IssueKey); err != nil {
		t.Fatalf("GrantPluginForTask: %v", err)
	}
	task, err = store.GetTask(ctx, task.IssueKey)
	if err != nil {
		t.Fatalf("reload task: %v", err)
	}
	run, err := store.CreateRun(ctx, platform.Run{TaskID: task.ID, Kind: platform.RunKindMain, Status: platform.RunStatusRunning})
	if err != nil {
		t.Fatalf("CreateRun: %v", err)
	}
	if runner == nil {
		runner = newScriptedRunner()
	}
	b := New(Options{
		Plugins: plugins, Store: store, Service: svc, SessionID: "sess-test", Version: "3.3.0",
		RunID: func(context.Context) string { return run.ID }, Runner: runner,
		// The task resolver mirrors the App: the execution task is resolved by
		// the host (run scope first, else the bound task), never by looking up
		// session_id in the tasks table.
		TaskResolver: func(ctx context.Context) (*platform.Task, error) {
			tk, gerr := store.GetTask(ctx, task.ID)
			if gerr != nil {
				return nil, gerr
			}
			return &tk, nil
		},
	})
	return &testHarness{t: t, b: b, store: store, svc: svc, plugins: plugins, task: task, runID: run.ID, home: home}
}

// scriptedRunner is a deterministic, in-process stand-in for the adapter
// process. It records every call so tests can assert "exactly one execute".
type scriptedRunner struct {
	mu     sync.Mutex
	calls  []string
	params []any
	handle func(method string, params any) (c2protocol.Envelope, error)
}

func newScriptedRunner() *scriptedRunner {
	r := &scriptedRunner{}
	r.handle = r.defaultHandle
	return r
}

func (r *scriptedRunner) Call(_ context.Context, _ plugin.LaunchPolicy, method string, params any) (c2protocol.Envelope, error) {
	r.mu.Lock()
	r.calls = append(r.calls, method)
	r.params = append(r.params, params)
	h := r.handle
	r.mu.Unlock()
	return h(method, params)
}

func (r *scriptedRunner) count(method string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, c := range r.calls {
		if c == method {
			n++
		}
	}
	return n
}

func (r *scriptedRunner) defaultHandle(method string, params any) (c2protocol.Envelope, error) {
	switch method {
	case c2protocol.MethodListSessions:
		p := params.(c2protocol.ListParams)
		data, _ := json.Marshal(c2protocol.ListSessionsData{Sessions: []c2protocol.Session{
			{ID: "mock-sess-1", Target: "mock-host-1.invalid", Session: "mock-sess-1", Status: "alive", Platform: "linux"},
			{ID: "mock-sess-2", Target: "mock-host-2.invalid", Session: "mock-sess-2", Status: "alive", Platform: "windows"},
		}})
		return c2protocol.Envelope{TaskID: p.PwntermTaskID, ActionID: p.ActionID, Status: c2protocol.StatusOK, Data: data}, nil
	case c2protocol.MethodTaskExecute:
		p := params.(c2protocol.TaskExecuteParams)
		data, _ := json.Marshal(c2protocol.TaskExecuteData{
			ProviderTaskID: "prov-" + p.ActionID, Status: c2protocol.StatusAccepted, AcceptedAt: "2026-01-02T03:04:05Z",
			CommandHash: p.CommandHash, SessionID: p.SessionID, Target: "mock-host-1.invalid",
		})
		return c2protocol.Envelope{TaskID: p.PwntermTaskID, ActionID: p.ActionID, Status: c2protocol.StatusAccepted, AcceptedAt: "2026-01-02T03:04:05Z", Data: data}, nil
	case c2protocol.MethodTaskOutput:
		p := params.(c2protocol.TaskOutputParams)
		data, _ := json.Marshal(c2protocol.TaskOutputData{
			ProviderTaskID: p.ProviderTaskID, Status: c2protocol.StatusCompleted,
			Output: "uid=0(root)\n", CompletedAt: "2026-01-02T03:05:00Z",
		})
		return c2protocol.Envelope{TaskID: p.PwntermTaskID, ActionID: p.ActionID, Status: c2protocol.StatusCompleted, Data: data}, nil
	case c2protocol.MethodTaskStop:
		p := params.(c2protocol.TaskStopParams)
		data, _ := json.Marshal(c2protocol.TaskStopData{ProviderTaskID: p.ProviderTaskID, Status: c2protocol.StatusStopped, StoppedAt: "2026-01-02T03:06:00Z"})
		return c2protocol.Envelope{TaskID: p.PwntermTaskID, ActionID: p.ActionID, Status: c2protocol.StatusStopped, Data: data}, nil
	}
	return c2protocol.Envelope{}, &CallError{Stage: "adapter", Code: "unexpected_method", Message: "unexpected method " + method}
}

func execArgs(extra map[string]any) json.RawMessage {
	m := map[string]any{"session_id": "mock-sess-1", "command_kind": "shell", "command": "id", "timeout_sec": 30}
	for k, v := range extra {
		m[k] = v
	}
	raw, _ := json.Marshal(m)
	return raw
}

func approvalFor(t *testing.T, b *Broker, tool string, raw json.RawMessage) Resolution {
	t.Helper()
	res, err := b.Resolve(context.Background(), tool, raw)
	if err != nil {
		t.Fatalf("Resolve(%s): %v", tool, err)
	}
	b.GrantApproval(res)
	return res
}

func TestExecuteRequiresApprovalAndReplayNeverReexecutes(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, "c2-mock", "mock", allOps(), nil)
	runner := h.b.Runner.(*scriptedRunner)
	raw := execArgs(map[string]any{"action_id": "act-fixed-1"})

	// Without an approval ticket the execute fails closed and never sends.
	if _, err := h.b.Execute(ctx, raw); err == nil || !strings.Contains(err.Error(), "live interactive operator approval") {
		t.Fatalf("execute without approval err = %v", err)
	}
	if runner.count(c2protocol.MethodTaskExecute) != 0 {
		t.Fatalf("unapproved execute reached the adapter %d times", runner.count(c2protocol.MethodTaskExecute))
	}
	if list, _ := h.store.ListC2Actions(ctx, h.task.ID, 10); len(list) != 0 {
		t.Fatalf("unapproved execute persisted c2 actions: %+v", list)
	}

	// Resolve builds the approval plan (specific plugin, operation, session
	// host, canonical command hash) without executing.
	res, err := h.b.Resolve(ctx, ToolTaskExecute, raw)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	wantHash := c2protocol.CanonicalCommandHash("shell", "", "id", nil, 30)
	if res.CommandHash != wantHash || res.SessionID != "mock-sess-1" || res.Target != "mock-host-1.invalid" || res.Policy.PluginID != "c2-mock" {
		t.Fatalf("resolution = %+v", res)
	}
	for _, want := range []string{"plugin: c2-mock v1.0.0", "provider: mock", "session: mock-sess-1", "host: mock-host-1.invalid", wantHash} {
		if !strings.Contains(res.Detail, want) {
			t.Fatalf("approval detail missing %q:\n%s", want, res.Detail)
		}
	}
	if !strings.Contains(res.ApprovalReason, "interactive") || !strings.Contains(res.ApprovalReason, "--yes") {
		t.Fatalf("approval reason = %q", res.ApprovalReason)
	}
	h.b.GrantApproval(res)

	first, err := h.b.Execute(ctx, raw)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if first.Action.Status != platform.C2ActionAccepted || first.ProviderTaskID != "prov-act-fixed-1" || first.ApprovalID != res.ApprovalID {
		t.Fatalf("execute result = %+v", first)
	}
	row, err := h.store.GetC2ActionByActionID(ctx, h.task.ID, "act-fixed-1")
	if err != nil {
		t.Fatalf("GetC2ActionByActionID: %v", err)
	}
	if row.Status != platform.C2ActionAccepted || row.PluginID != "c2-mock" || row.PluginVersion != "1.0.0" || row.Provider != "mock" ||
		row.SessionID != "mock-sess-1" || row.Target != "mock-host-1.invalid" || row.CommandHash != wantHash || row.ApprovalID != res.ApprovalID {
		t.Fatalf("row = %+v", row)
	}
	if runner.count(c2protocol.MethodTaskExecute) != 1 {
		t.Fatalf("execute calls = %d, want 1", runner.count(c2protocol.MethodTaskExecute))
	}

	// Replaying the same action_id returns the existing row; no approval
	// ticket and no second adapter call are needed or allowed.
	replay, err := h.b.Execute(ctx, raw)
	if err != nil {
		t.Fatalf("replay Execute: %v", err)
	}
	if !replay.Replay || replay.Action.ID != row.ID || replay.Action.Status != platform.C2ActionAccepted {
		t.Fatalf("replay = %+v", replay)
	}
	if runner.count(c2protocol.MethodTaskExecute) != 1 {
		t.Fatalf("replay re-executed the adapter: execute calls = %d", runner.count(c2protocol.MethodTaskExecute))
	}
	actions, _ := h.store.ListC2Actions(ctx, h.task.ID, 10)
	if len(actions) != 1 {
		t.Fatalf("replay created extra actions: %+v", actions)
	}

	// Reusing the same action_id with different parameters is rejected.
	diff := execArgs(map[string]any{"action_id": "act-fixed-1", "command": "whoami"})
	if _, err := h.b.Resolve(ctx, ToolTaskExecute, diff); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Fatalf("conflicting replay err = %v", err)
	}

	// A stale/mismatched ticket is rejected. Grant a ticket for one raw call
	// and execute with a different command.
	raw2 := execArgs(map[string]any{"action_id": "act-fixed-2", "command": "whoami"})
	res2, err := h.b.Resolve(ctx, ToolTaskExecute, raw2)
	if err != nil {
		t.Fatalf("Resolve 2: %v", err)
	}
	h.b.GrantApproval(res2)
	raw3 := execArgs(map[string]any{"action_id": "act-fixed-2", "command": "whoami --all"})
	if _, err := h.b.Execute(ctx, raw3); err == nil || !strings.Contains(err.Error(), "approval") {
		t.Fatalf("mismatched ticket accepted: %v", err)
	}
	if runner.count(c2protocol.MethodTaskExecute) != 1 {
		t.Fatalf("mismatched ticket reached adapter: execute calls = %d", runner.count(c2protocol.MethodTaskExecute))
	}
}

func TestExecuteUnknownCrashNeverRetriedThenOutputReconciles(t *testing.T) {
	ctx := context.Background()
	runner := newScriptedRunner()
	h := newTestHarness(t, "c2-mock", "mock", allOps(), runner)
	raw := execArgs(map[string]any{"action_id": "act-crash-1"})

	// First execute: write sent, then EOF (unknown). Output will reconcile.
	runner.handle = func(method string, params any) (c2protocol.Envelope, error) {
		if method == c2protocol.MethodListSessions {
			return newScriptedRunner().defaultHandle(method, params)
		}
		if method == c2protocol.MethodTaskExecute {
			return c2protocol.Envelope{}, &CallError{Stage: "response", Code: "adapter_eof", Message: "adapter closed stdout without answering", Unknown: true}
		}
		return newScriptedRunner().defaultHandle(method, params)
	}
	approvalFor(t, h.b, ToolTaskExecute, raw)
	out, err := h.b.Execute(ctx, raw)
	if err != nil {
		t.Fatalf("Execute crash: %v", err)
	}
	if out.Action.Status != platform.C2ActionUnknownCrash || out.Action.ErrorCode != "adapter_eof" || out.Action.Retryable {
		t.Fatalf("crash outcome = %+v", out.Action)
	}
	if runner.count(c2protocol.MethodTaskExecute) != 1 {
		t.Fatalf("unknown_crash was retried: execute calls = %d", runner.count(c2protocol.MethodTaskExecute))
	}
	row, _ := h.store.GetC2ActionByActionID(ctx, h.task.ID, "act-crash-1")
	if row.Status != platform.C2ActionUnknownCrash || row.ErrorCode != "adapter_eof" || row.Retryable {
		t.Fatalf("crash row = %+v", row)
	}

	// Replaying the same action_id after a crash must NOT resend either.
	replay, err := h.b.Execute(ctx, raw)
	if err != nil || !replay.Replay || replay.Action.Status != platform.C2ActionUnknownCrash {
		t.Fatalf("crash replay = %+v err=%v", replay, err)
	}
	if runner.count(c2protocol.MethodTaskExecute) != 1 {
		t.Fatalf("crash replay re-executed: execute calls = %d", runner.count(c2protocol.MethodTaskExecute))
	}

	// c2_task_output reconciles the unknown_crash by polling the provider
	// (never by resending execute).
	runner.handle = newScriptedRunner().defaultHandle
	oraw, _ := json.Marshal(map[string]any{"c2_action_id": row.ID})
	out2, err := h.b.Output(ctx, oraw)
	if err != nil {
		t.Fatalf("Output reconcile: %v", err)
	}
	if out2.Action.Status != platform.C2ActionCompleted || !strings.Contains(out2.Output, "uid=0(root)") {
		t.Fatalf("reconciled output = %+v", out2)
	}
	if runner.count(c2protocol.MethodTaskExecute) != 1 {
		t.Fatalf("reconcile re-sent execute: calls = %d", runner.count(c2protocol.MethodTaskExecute))
	}
	var polled c2protocol.TaskOutputParams
	for i, c := range runner.calls {
		if c == c2protocol.MethodTaskOutput {
			polled = runner.params[i].(c2protocol.TaskOutputParams)
		}
	}
	if polled.ProviderTaskID != "" || polled.ActionID != "act-crash-1" || polled.CommandHash != row.CommandHash {
		t.Fatalf("reconcile poll params = %+v", polled)
	}
}

func TestExecuteKnownFailureAndExplicitReject(t *testing.T) {
	ctx := context.Background()
	runner := newScriptedRunner()
	h := newTestHarness(t, "c2-mock", "mock", allOps(), runner)
	runner.handle = func(method string, params any) (c2protocol.Envelope, error) {
		if method == c2protocol.MethodTaskExecute {
			return c2protocol.Envelope{}, &CallError{Stage: "adapter", Code: "mock_rejected", Message: "adapter rejected it", Unknown: false}
		}
		return newScriptedRunner().defaultHandle(method, params)
	}
	raw := execArgs(map[string]any{"action_id": "act-rejected-1"})
	approvalFor(t, h.b, ToolTaskExecute, raw)
	out, err := h.b.Execute(ctx, raw)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if out.Action.Status != platform.C2ActionFailed || out.Action.ErrorCode != "mock_rejected" || out.Action.CompletedAt == nil {
		t.Fatalf("rejected outcome = %+v", out.Action)
	}
}

func TestOutputStoresArtifactAndTrustAgentEvidenceWithoutPromotion(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, "c2-mock", "mock", allOps(), nil)
	raw := execArgs(map[string]any{"action_id": "act-evidence-1", "command": "cat /etc/shadow"})
	approvalFor(t, h.b, ToolTaskExecute, raw)
	ex, err := h.b.Execute(ctx, raw)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	row := ex.Action
	if row.Status != platform.C2ActionAccepted {
		t.Fatalf("row status = %q", row.Status)
	}

	oraw, _ := json.Marshal(map[string]any{"c2_action_id": row.ID})
	out, err := h.b.Output(ctx, oraw)
	if err != nil {
		t.Fatalf("Output: %v", err)
	}
	if out.Action.Status != platform.C2ActionCompleted || out.ArtifactID == "" || out.EvidenceID == "" || !out.StatusChanged {
		t.Fatalf("output = %+v", out)
	}
	if out.Action.CommandHash != c2protocol.CanonicalCommandHash("shell", "", "cat /etc/shadow", nil, 30) {
		t.Fatalf("command hash changed: %s", out.Action.CommandHash)
	}

	// Artifact: content-addressed output, re-readable.
	art, err := h.store.GetArtifact(ctx, out.ArtifactID)
	if err != nil {
		t.Fatalf("GetArtifact: %v", err)
	}
	text, _, err := h.store.ReadArtifactSlice(ctx, out.ArtifactID, 0, 1<<20)
	if err != nil || !strings.Contains(text, "uid=0(root)") {
		t.Fatalf("artifact text = %q err=%v", text, err)
	}
	if art.ToolName != "plugin:c2-mock" || art.SHA256 == "" {
		t.Fatalf("artifact = %+v", art)
	}

	// Evidence: TrustAgent, plugin source, unverified, no finding link.
	evs, err := h.store.ListEvidence(ctx, h.task.ID, "", 100)
	if err != nil || len(evs) != 1 {
		t.Fatalf("evidence = %+v err=%v", evs, err)
	}
	ev := evs[0]
	if ev.Trust != platform.TrustAgent {
		t.Fatalf("evidence trust = %q, want agent", ev.Trust)
	}
	if ev.SourceTool != "plugin:c2-mock" || ev.VerificationStatus != "unverified" || ev.FindingID != "" || ev.ArtifactID != out.ArtifactID {
		t.Fatalf("evidence = %+v", ev)
	}
	if ev.Host != "mock-host-1.invalid" {
		t.Fatalf("evidence host = %q", ev.Host)
	}

	// No automatic promotion: no findings, no assets, no graph edges, no
	// deterministic_rule verification rows.
	if findings, _ := h.store.ListFindings(ctx, platform.FindingFilter{TaskID: h.task.ID, Limit: 50}); len(findings) != 0 {
		t.Fatalf("C2 output auto-created findings: %+v", findings)
	}
	if assets, _ := h.store.ListAssets(ctx, h.task.ID, "", 50); len(assets) != 0 {
		t.Fatalf("C2 output auto-created assets: %+v", assets)
	}
	if g, _ := h.store.GetGraph(ctx, h.task.ID); len(g.Edges) != 0 {
		t.Fatalf("C2 output auto-created graph edges: %+v", g.Edges)
	}
	if verifs, _ := h.store.ListEvidenceVerifications(ctx, h.task.ID); len(verifs) != 0 {
		t.Fatalf("C2 output created evidence verification rows: %+v", verifs)
	}

	// Audit: Activity + RunEvent carry operator actor, approval id, command
	// hash, plugin version; neither contains the raw command.
	acts, err := h.store.ListActivity(ctx, h.task.ID, 0, 200)
	if err != nil {
		t.Fatalf("ListActivity: %v", err)
	}
	foundApproval := false
	for _, a := range acts {
		if a.Kind != platform.ActivityTool {
			continue
		}
		payload, _ := json.Marshal(a.Payload)
		if strings.Contains(string(payload), "cat /etc/shadow") || strings.Contains(a.Detail, "cat /etc/shadow") {
			t.Fatalf("activity persisted raw command text: %+v", a)
		}
		if a.Payload["actor"] == "operator" && a.Payload["approvalId"] == row.ApprovalID && a.Payload["commandHash"] == row.CommandHash {
			foundApproval = true
		}
	}
	if !foundApproval {
		t.Fatalf("no Activity row with operator actor/approvalId/commandHash; acts=%+v", acts)
	}
	evsRun, err := h.store.ListRunEvents(ctx, h.runID, 0, 500)
	if err != nil {
		t.Fatalf("ListRunEvents: %v", err)
	}
	foundRun := false
	for _, ev := range evsRun {
		if ev.Type != C2AuditRunEventType {
			continue
		}
		if strings.Contains(ev.Data, "cat /etc/shadow") {
			t.Fatalf("RunEvent persisted raw command text: %s", ev.Data)
		}
		var d map[string]any
		_ = json.Unmarshal([]byte(ev.Data), &d)
		if d["actor"] == "operator" && d["approvalId"] == row.ApprovalID && d["commandHash"] == row.CommandHash && d["plugin"] == "c2-mock" && d["pluginVersion"] == "1.0.0" {
			foundRun = true
			if ev.Trust != platform.TrustOperator || ev.SurfaceOp != platform.SurfaceOpMetaOnly {
				t.Fatalf("RunEvent trust/surface = %q/%q", ev.Trust, ev.SurfaceOp)
			}
		}
	}
	if !foundRun {
		t.Fatalf("no c2_action RunEvent with operator actor/approvalId/commandHash: %+v", evsRun)
	}

	// Second poll returns the stored artifact without another adapter call.
	before := h.b.Runner.(*scriptedRunner).count(c2protocol.MethodTaskOutput)
	out2, err := h.b.Output(ctx, oraw)
	if err != nil || out2.Action.Status != platform.C2ActionCompleted || out2.Output != out.Output {
		t.Fatalf("terminal re-poll = %+v err=%v", out2, err)
	}
	if h.b.Runner.(*scriptedRunner).count(c2protocol.MethodTaskOutput) != before {
		t.Fatalf("terminal re-poll called the adapter again")
	}
	// Evidence must not be duplicated by repeated polls.
	evs2, _ := h.store.ListEvidence(ctx, h.task.ID, "", 100)
	if len(evs2) != 1 {
		t.Fatalf("poll duplicated evidence: %d rows", len(evs2))
	}
}

func TestStopRequiresApprovalAndStops(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, "c2-mock", "mock", allOps(), nil)
	runner := h.b.Runner.(*scriptedRunner)
	raw := execArgs(map[string]any{"action_id": "act-stop-1"})
	approvalFor(t, h.b, ToolTaskExecute, raw)
	ex, err := h.b.Execute(ctx, raw)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	sraw, _ := json.Marshal(map[string]any{"c2_action_id": ex.Action.ID, "reason": "operator asked"})

	// No ticket → fail closed, no stop frame.
	if _, err := h.b.Stop(ctx, sraw); err == nil || !strings.Contains(err.Error(), "live interactive operator approval") {
		t.Fatalf("stop without approval err = %v", err)
	}
	if runner.count(c2protocol.MethodTaskStop) != 0 {
		t.Fatalf("unapproved stop reached the adapter")
	}

	res, err := h.b.Resolve(ctx, ToolTaskStop, sraw)
	if err != nil {
		t.Fatalf("Resolve stop: %v", err)
	}
	for _, want := range []string{"C2 task_stop", "c2_action_id: " + ex.Action.ID, "action status: accepted", ex.Action.CommandHash} {
		if !strings.Contains(res.Detail, want) {
			t.Fatalf("stop approval detail missing %q:\n%s", want, res.Detail)
		}
	}
	h.b.GrantApproval(res)
	stopped, err := h.b.Stop(ctx, sraw)
	if err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if !stopped.Stopped || stopped.Action.Status != platform.C2ActionStopped || stopped.ApprovalID != res.ApprovalID {
		t.Fatalf("stop result = %+v", stopped)
	}
	if runner.count(c2protocol.MethodTaskStop) != 1 {
		t.Fatalf("stop adapter calls = %d, want 1", runner.count(c2protocol.MethodTaskStop))
	}
	// A stopped action can no longer be stopped.
	if _, err := h.b.Resolve(ctx, ToolTaskStop, sraw); err == nil || !strings.Contains(err.Error(), "cannot be stopped") {
		t.Fatalf("stopping a stopped action err = %v", err)
	}
	// The stop audit carries the operator approval id + the action command hash.
	acts, _ := h.store.ListActivity(ctx, h.task.ID, 0, 200)
	found := false
	for _, a := range acts {
		if a.Payload["tool"] == ToolTaskStop && a.Payload["approvalId"] == res.ApprovalID && a.Payload["commandHash"] == ex.Action.CommandHash && a.Payload["actor"] == "operator" {
			found = true
		}
	}
	if !found {
		t.Fatalf("stop audit not found: %+v", acts)
	}
}

func TestTaskAuthorizationAndOperationSubsetFailClosed(t *testing.T) {
	ctx := context.Background()

	// Only list_sessions declared: execute must be denied by c2.operations.
	h := newTestHarness(t, "c2-mock", "mock", []string{c2protocol.OpListSessions}, nil)
	runner := h.b.Runner.(*scriptedRunner)
	if _, err := h.b.Resolve(ctx, ToolTaskExecute, execArgs(nil)); err == nil || !strings.Contains(err.Error(), "does not declare c2 operation") {
		t.Fatalf("undeclared operation err = %v", err)
	}
	if _, err := h.b.Resolve(ctx, ToolTaskExecute, execArgs(map[string]any{"plugin_id": "c2-mock"})); err == nil || !strings.Contains(err.Error(), "does not declare c2 operation") {
		t.Fatalf("explicit undeclared operation err = %v", err)
	}
	if _, err := h.b.ListSessions(ctx, json.RawMessage(`{"plugin_id":"c2-mock"}`)); err != nil {
		t.Fatalf("declared list_sessions: %v", err)
	}
	if runner.count(c2protocol.MethodTaskExecute) != 0 {
		t.Fatalf("undeclared operation reached the adapter")
	}

	// No c2 plugin authorized for the task: every operation fails closed.
	h2 := newTestHarness(t, "c2-mock", "mock", allOps(), nil)
	if _, err := h2.plugins.SetEnabled("c2-mock", false); err != nil {
		t.Fatal(err)
	}
	if _, err := h2.b.ListSessions(ctx, json.RawMessage(`{}`)); err == nil {
		t.Fatal("disabled plugin was usable")
	}
	// Re-enable, then revoke the task grant.
	if _, err := h2.plugins.SetEnabled("c2-mock", true); err != nil {
		t.Fatal(err)
	}
	if _, err := plugin.RevokePluginForTask(ctx, h2.store, h2.plugins, "c2-mock", h2.task.IssueKey); err != nil {
		t.Fatalf("RevokePluginForTask: %v", err)
	}
	if _, err := h2.b.ListSessions(ctx, json.RawMessage(`{}`)); err == nil || !strings.Contains(err.Error(), "no installed, enabled c2-adapter plugin authorized") {
		t.Fatalf("revoked task grant err = %v", err)
	}
	if _, err := h2.b.Resolve(ctx, ToolTaskExecute, execArgs(nil)); err == nil {
		t.Fatal("revoked task grant still allowed execute")
	}
	if h2.b.Runner.(*scriptedRunner).count(c2protocol.MethodTaskExecute) != 0 {
		t.Fatal("revoked plugin reached execute")
	}

	// Asking for a non-c2 plugin id is rejected.
	if _, err := h2.b.Resolve(ctx, ToolListSessions, json.RawMessage(`{"plugin_id":"some-other"}`)); err == nil {
		t.Fatal("unknown plugin_id accepted")
	}
}

func TestMultipleC2PluginsRequireExplicitPluginID(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, "c2-mock", "mock", allOps(), nil)
	// Install + enable + authorize a second c2 plugin.
	pub, priv, _ := plugin.GenerateSigningKey()
	dir := t.TempDir()
	m := plugin.Manifest{
		SchemaVersion: 1, ID: "c2-mock-two", Version: "1.0.0", Name: "second c2 adapter", Kind: plugin.KindC2Adapter,
		Compat: plugin.Compat{PwnTerm: ">=3.3.0 <4"}, Capabilities: []string{"c2"},
		Entrypoint: &plugin.Entrypoint{Type: plugin.EntrypointBuiltin}, Permissions: &plugin.Permissions{Spawn: true},
		C2: &plugin.C2Spec{Provider: "mock", Operations: allOps()}, Files: map[string]string{},
	}
	raw, _ := json.MarshalIndent(&m, "", "  ")
	_ = os.WriteFile(filepath.Join(dir, plugin.ManifestFileName), raw, 0o600)
	digest, _ := plugin.ComputeDirSHA256(dir)
	if _, err := h.plugins.Install(ctx, plugin.InstallOptions{Source: dir, SHA256: digest, Signature: plugin.SignManifestEd25519(priv, raw), TrustedKeys: []plugin.TrustedKey{plugin.TrustedKeyFromEd25519(pub)}}); err != nil {
		t.Fatalf("install second plugin: %v", err)
	}
	if _, err := h.plugins.SetEnabled("c2-mock-two", true); err != nil {
		t.Fatal(err)
	}
	if _, err := plugin.GrantPluginForTask(ctx, h.store, h.plugins, "c2-mock-two", h.task.IssueKey); err != nil {
		t.Fatalf("grant second plugin: %v", err)
	}
	// Snapshot scripts are per-tempdir; the shared scripted runner is fine.
	if _, err := h.b.Resolve(ctx, ToolListSessions, json.RawMessage(`{}`)); err == nil || !strings.Contains(err.Error(), "multiple c2-adapter plugins") {
		t.Fatalf("ambiguous plugin err = %v", err)
	}
	if _, err := h.b.Resolve(ctx, ToolListSessions, json.RawMessage(`{"plugin_id":"c2-mock"}`)); err != nil {
		t.Fatalf("explicit plugin_id: %v", err)
	}
}

func TestConfigChangeBetweenApprovalAndExecuteIsRejected(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, "c2-mock", "mock", allOps(), nil)
	raw := execArgs(map[string]any{"action_id": "act-drift-1"})
	res, err := h.b.Resolve(ctx, ToolTaskExecute, raw)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	h.b.GrantApproval(res)
	// Operator disables the plugin between approval and the tool call.
	if _, err := h.plugins.SetEnabled("c2-mock", false); err != nil {
		t.Fatal(err)
	}
	if _, err := h.b.Execute(ctx, raw); err == nil {
		t.Fatal("execute succeeded after the plugin was disabled")
	}
	// Ticket was consumed by the failed call; re-enabling does not revive it.
	if _, err := h.plugins.SetEnabled("c2-mock", true); err != nil {
		t.Fatal(err)
	}
	if _, err := h.b.Execute(ctx, raw); err == nil || !strings.Contains(err.Error(), "approval") {
		t.Fatalf("consumed ticket revived after re-enable: %v", err)
	}
	if h.b.Runner.(*scriptedRunner).count(c2protocol.MethodTaskExecute) != 0 {
		t.Fatal("drifted execute reached the adapter")
	}
}

// ---------------------------------------------------------------------------
// ProcessRunner: real subprocess, real pipes, clean env

func processRunnerPolicy() plugin.LaunchPolicy {
	return plugin.LaunchPolicy{
		PluginID: "c2-mock", Version: "1.0.0", Kind: plugin.KindC2Adapter, Mode: plugin.LaunchModeBuiltin,
		C2:             &plugin.C2Spec{Provider: "mock", Operations: allOps()},
		BuiltinArgv:    []string{os.Args[0], "__plugin-adapter", "c2-mock"},
		SecretEnvNames: []string{"C2_BROKER_TEST_ADAPTER"},
	}
}

func TestProcessRunnerRealSubprocess(t *testing.T) {
	t.Setenv("C2_BROKER_TEST_ADAPTER", "1")
	// A hostile inherited variable that is NOT declared in the manifest must
	// never reach the adapter's environment.
	t.Setenv("PWNTERM_UNRELATED_SECRET", "must-not-leak")
	r := &ProcessRunner{Version: "3.3.0"}
	ctx := context.Background()

	env, err := r.Call(ctx, processRunnerPolicy(), c2protocol.MethodListSessions, c2protocol.ListParams{PwntermTaskID: "task-1"})
	if err != nil {
		t.Fatalf("list_sessions via real adapter: %v", err)
	}
	if env.Status != c2protocol.StatusOK || env.TaskID != "task-1" || env.Retryable {
		t.Fatalf("envelope = %+v", env)
	}
	var data c2protocol.ListSessionsData
	if err := json.Unmarshal(env.Data, &data); err != nil || len(data.Sessions) != 2 {
		t.Fatalf("sessions = %+v err=%v", data.Sessions, err)
	}

	// AdapterEnv must only contain allowed variables + declared secret names.
	pol := processRunnerPolicy()
	pol.PluginID = "c2-x"
	pol.SecretEnvNames = []string{"C2_BROKER_TEST_ADAPTER"}
	got := AdapterEnv(pol, "/tmp/private-dir")
	joined := strings.Join(got, "\n")
	if strings.Contains(joined, "PWNTERM_UNRELATED_SECRET") || strings.Contains(joined, "must-not-leak") {
		t.Fatalf("undeclared env leaked into adapter env:\n%s", joined)
	}
	for _, want := range []string{"PATH=/usr/bin:/bin", "HOME=/tmp/private-dir", "TMPDIR=/tmp/private-dir", "PWNTERM_C2_PLUGIN_ID=c2-x", "PWNTERM_C2_PROVIDER=mock", "PWNTERM_C2_NETWORK=", "C2_BROKER_TEST_ADAPTER=1"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("adapter env missing %q:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "PWNTERM_HOME") {
		t.Fatalf("adapter env exposes PWNTERM_HOME:\n%s", joined)
	}

	// Crash behaviour: write sent, then EOF → Unknown=true, code adapter_eof.
	params := c2protocol.TaskExecuteParams{
		PwntermTaskID: "task-1", ActionID: "act-crash", SessionID: "mock-sess-1", CommandKind: "shell", Command: "mock:crash",
	}
	params.CommandHash = c2protocol.CanonicalCommandHash(params.CommandKind, params.OperationID, params.Command, params.Args, params.TimeoutSec)
	_, err = r.Call(ctx, processRunnerPolicy(), c2protocol.MethodTaskExecute, params)
	var ce *CallError
	if !errors.As(err, &ce) {
		t.Fatalf("crash err = %v, want *CallError", err)
	}
	if !ce.Unknown || ce.Code != "adapter_eof" {
		t.Fatalf("crash CallError = %+v", ce)
	}

	// Timeout: adapter sleeps, the broker's ctx deadline kills it → Unknown.
	slow := c2protocol.TaskExecuteParams{
		PwntermTaskID: "task-1", ActionID: "act-slow", SessionID: "mock-sess-1", CommandKind: "shell", Command: "mock:slow:5000",
	}
	slow.CommandHash = c2protocol.CanonicalCommandHash(slow.CommandKind, slow.OperationID, slow.Command, slow.Args, slow.TimeoutSec)
	tctx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	_, err = r.Call(tctx, processRunnerPolicy(), c2protocol.MethodTaskExecute, slow)
	ce = nil
	if !errors.As(err, &ce) {
		t.Fatalf("timeout err = %v, want *CallError", err)
	}
	if !ce.Unknown || ce.Code != "adapter_timeout" {
		t.Fatalf("timeout CallError = %+v", ce)
	}

	// Explicit adapter rejection: not unknown, stable code, never retried.
	rej := c2protocol.TaskExecuteParams{
		PwntermTaskID: "task-1", ActionID: "act-rej", SessionID: "mock-sess-1", CommandKind: "shell", Command: "mock:reject",
	}
	rej.CommandHash = c2protocol.CanonicalCommandHash(rej.CommandKind, rej.OperationID, rej.Command, rej.Args, rej.TimeoutSec)
	_, err = r.Call(ctx, processRunnerPolicy(), c2protocol.MethodTaskExecute, rej)
	ce = nil
	if !errors.As(err, &ce) || ce.Unknown || ce.Code != "mock_rejected" {
		t.Fatalf("reject CallError = %+v err=%v", ce, err)
	}

	// Provider mismatch at handshake fails before any operation frame is sent.
	wrong := processRunnerPolicy()
	wrong.C2 = &plugin.C2Spec{Provider: "caldera", Operations: allOps()}
	_, err = r.Call(ctx, wrong, c2protocol.MethodListSessions, c2protocol.ListParams{PwntermTaskID: "task-1"})
	ce = nil
	if !errors.As(err, &ce) || ce.Unknown || ce.Code != "provider_mismatch" {
		t.Fatalf("provider mismatch CallError = %+v err=%v", ce, err)
	}
}

func TestBrokerWithProcessRunnerCountsOneExecuteOnCrash(t *testing.T) {
	t.Setenv("C2_BROKER_TEST_ADAPTER", "1")
	ctx := context.Background()
	real := &ProcessRunner{Version: "3.3.0"}
	counting := &countingRunner{inner: real}
	h := newTestHarness(t, "c2-mock", "mock", allOps(), counting)
	// Use the builtin argv (the test binary) instead of os.Executable().
	// The harness plugin is a real signed builtin c2-mock; BuiltinArgv defaults
	// to the test binary, which TestMain turns into the mock adapter.
	h.b.SetRPCTimeout(5 * time.Second)

	raw := execArgs(map[string]any{"action_id": "act-real-crash", "command": "mock:crash"})
	res, err := h.b.Resolve(ctx, ToolTaskExecute, raw)
	if err != nil {
		t.Fatalf("Resolve 2: %v", err)
	}
	h.b.GrantApproval(res)
	out, err := h.b.Execute(ctx, raw)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if out.Action.Status != platform.C2ActionUnknownCrash || out.Action.ErrorCode != "adapter_eof" {
		t.Fatalf("crash outcome = %+v", out.Action)
	}
	if n := counting.count(c2protocol.MethodTaskExecute); n != 1 {
		t.Fatalf("execute adapter calls = %d, want exactly 1 (no retry)", n)
	}
	// Reconcile via the real memoryless mock: it derives the provider task id
	// from actionId + command hash and reports completed without a resend.
	oraw, _ := json.Marshal(map[string]any{"c2_action_id": out.Action.ID})
	reconciled, err := h.b.Output(ctx, oraw)
	if err != nil {
		t.Fatalf("Output reconcile: %v", err)
	}
	if reconciled.Action.Status != platform.C2ActionCompleted || !strings.Contains(reconciled.Output, "c2-mock") {
		t.Fatalf("reconciled = %+v", reconciled)
	}
	if n := counting.count(c2protocol.MethodTaskExecute); n != 1 {
		t.Fatalf("reconcile re-sent execute: calls = %d", n)
	}

	// A second, slow execute hits the RPC timeout → unknown_crash, one call.
	h.b.SetRPCTimeout(250 * time.Millisecond)
	raw2 := execArgs(map[string]any{"action_id": "act-real-slow", "command": "mock:slow:5000"})
	approvalFor(t, h.b, ToolTaskExecute, raw2)
	out2, err := h.b.Execute(ctx, raw2)
	if err != nil {
		t.Fatalf("Execute slow: %v", err)
	}
	if out2.Action.Status != platform.C2ActionUnknownCrash || out2.Action.ErrorCode != "adapter_timeout" {
		t.Fatalf("timeout outcome = %+v", out2.Action)
	}
	if n := counting.count(c2protocol.MethodTaskExecute); n != 2 {
		t.Fatalf("execute adapter calls after timeout = %d, want 2 total (1 per action, no retry)", n)
	}
}

type countingRunner struct {
	mu    sync.Mutex
	inner Runner
	calls []string
}

func (c *countingRunner) Call(ctx context.Context, pol plugin.LaunchPolicy, method string, params any) (c2protocol.Envelope, error) {
	c.mu.Lock()
	c.calls = append(c.calls, method)
	c.mu.Unlock()
	return c.inner.Call(ctx, pol, method, params)
}

func (c *countingRunner) count(method string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, m := range c.calls {
		if m == method {
			n++
		}
	}
	return n
}
