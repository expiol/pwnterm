package plugin

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/sandbox"
)

func doctorCheck(rep DoctorReport, name string) *Check {
	for i := range rep.Checks {
		if rep.Checks[i].Name == name {
			return &rep.Checks[i]
		}
	}
	return nil
}

func requireCheck(t *testing.T, rep DoctorReport, name string, wantOK bool) Check {
	t.Helper()
	c := doctorCheck(rep, name)
	if c == nil {
		t.Fatalf("doctor report has no %q check (checks: %v)", name, checkNames(rep))
	}
	if c.Skipped {
		t.Fatalf("doctor check %q unexpectedly skipped: %+v", name, *c)
	}
	if c.OK != wantOK {
		t.Fatalf("doctor check %q OK=%v, want %v: %+v", name, c.OK, wantOK, *c)
	}
	return *c
}

func checkNames(rep DoctorReport) []string {
	out := make([]string, 0, len(rep.Checks))
	for _, c := range rep.Checks {
		out = append(out, c.Name)
	}
	return out
}

func TestInspectInstalled(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	ps, task := newPlatformTask(t, home, "inspect mcp")
	if _, err := EnsureAdd(testCtx(), AddOptions{Store: store, Platform: ps, ID: "mcp-cve-kb", TaskRef: task.IssueKey}); err != nil {
		t.Fatalf("EnsureDemo: %v", err)
	}
	refreshed, err := ps.GetTask(testCtx(), task.ID)
	if err != nil {
		t.Fatal(err)
	}

	ins, err := InspectInstalled(store, ps, "mcp-cve-kb", task.IssueKey)
	if err != nil {
		t.Fatalf("InspectInstalled: %v", err)
	}
	if ins.ID != "mcp-cve-kb" || ins.Kind != KindStdioMCP || ins.Version != "1.0.0" || !ins.Bundled {
		t.Fatalf("inspect identity = %+v", ins)
	}
	if !ins.Enabled || !ins.VerifyOK || ins.SignatureStatus != string(SignatureVerified) || ins.SignatureOfficial || ins.SignerKeyID == "" {
		t.Fatalf("inspect signature/verify state = %+v", ins)
	}
	if ins.SandboxRequired || ins.SandboxAvailable {
		t.Fatalf("builtin stdio-mcp should not require sandbox: %+v", ins)
	}
	if !ins.Spawn {
		t.Fatalf("mcp-cve-kb should declare spawn=true: %+v", ins)
	}
	if len(ins.Tools) != 2 {
		t.Fatalf("inspect tools = %+v, want 2", ins.Tools)
	}
	for _, tool := range ins.Tools {
		if !tool.ReadOnly {
			t.Errorf("tool %s readOnly=false", tool.Name)
		}
	}
	if ins.TaskAuthState != "authorized" || ins.TaskID != refreshed.ID {
		t.Fatalf("inspect task auth = %q task=%q", ins.TaskAuthState, ins.TaskID)
	}
	if len(ins.Surfaces) == 0 || !strings.Contains(strings.Join(ins.Surfaces, " "), "mcp__mcp-cve-kb__lookup-cve") {
		t.Fatalf("inspect surfaces = %v", ins.Surfaces)
	}
	text := FormatInspection(ins)
	for _, want := range []string{"Plugin mcp-cve-kb", "description:", "signature: verified", "official=false", "permissions:", "spawn=true", "tools:", "lookup-cve readOnly=true", "task auth: AUTHORIZED", "what's available once authorized:", "mcp__mcp-cve-kb__lookup-cve"} {
		if !strings.Contains(text, want) {
			t.Errorf("inspect text missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "manifestSha256") || strings.Contains(text, "files:") {
		t.Errorf("inspect looks like a raw manifest dump:\n%s", text)
	}

	// Without --task: auth is reported as not checked, not as a pass.
	noTask, err := InspectInstalled(store, nil, "mcp-cve-kb", "")
	if err != nil {
		t.Fatalf("InspectInstalled without task: %v", err)
	}
	if noTask.TaskAuthState != "not-checked" {
		t.Fatalf("task auth without task = %q", noTask.TaskAuthState)
	}
	if !strings.Contains(FormatInspection(noTask), "task auth: not checked") {
		t.Fatalf("no-task inspect text:\n%s", FormatInspection(noTask))
	}

	// Not installed: error points at the embedded demo.
	if _, err := InspectInstalled(store, ps, "c2-sliver", task.IssueKey); err == nil || !strings.Contains(err.Error(), "plugin setup c2-sliver") {
		t.Fatalf("inspect not-installed error = %v, want demo hint", err)
	}
	// Bad task ref: error before reporting auth.
	if _, err := InspectInstalled(store, ps, "mcp-cve-kb", "PWN-404404"); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("inspect bad task error = %v", err)
	}
}

func TestDoctorNotInstalledDemoHint(t *testing.T) {
	store := NewStore(t.TempDir())
	rep, err := Doctor(testCtx(), DoctorOptions{Store: store, ID: "mcp-cve-kb"})
	if err != nil {
		t.Fatalf("Doctor: %v", err)
	}
	if rep.Installed || rep.Usable {
		t.Fatalf("not-installed report says installed=%v usable=%v", rep.Installed, rep.Usable)
	}
	installed := requireCheck(t, rep, "installed", false)
	if !strings.Contains(installed.Detail, "not installed") || !strings.Contains(installed.Next, "pwnterm plugin add mcp-cve-kb") {
		t.Fatalf("installed check = %+v, want add next command", installed)
	}
	if rep.NextCommand != "pwnterm plugin add mcp-cve-kb --task <task-ref>" {
		t.Fatalf("NextCommand = %q", rep.NextCommand)
	}
	text := FormatDoctor(rep)
	if rep.Ready {
		t.Fatal("not-installed report says ready")
	}
	for _, want := range []string{"✗ installed:", "pwnterm plugin add mcp-cve-kb", "Result: NOT READY"} {
		if !strings.Contains(text, want) {
			t.Errorf("doctor text missing %q:\n%s", want, text)
		}
	}
	if !strings.Contains(text, "○ task-authorization: not checked") {
		t.Errorf("doctor text should mark unrun task check as not checked:\n%s", text)
	}
	// With --task the add suggestion carries the task ref.
	repTask, err := Doctor(testCtx(), DoctorOptions{Store: store, ID: "mcp-cve-kb", TaskRef: "PWN-7"})
	if err != nil {
		t.Fatal(err)
	}
	if repTask.NextCommand != "pwnterm plugin add mcp-cve-kb --task PWN-7" {
		t.Fatalf("NextCommand with task = %q", repTask.NextCommand)
	}
	// c2-caldera is a setup-required bundled plugin: the hint is `plugin setup`.
	repSetup, err := Doctor(testCtx(), DoctorOptions{Store: store, ID: "c2-caldera", TaskRef: "PWN-7"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(repSetup.NextCommand, "pwnterm plugin setup c2-caldera --url") || !strings.Contains(repSetup.NextCommand, "--task PWN-7") {
		t.Fatalf("c2-caldera NextCommand = %q, want plugin setup hint", repSetup.NextCommand)
	}
	// c2-mock is hidden/test-only: doctor must not advertise the hidden add
	// command or --test-only flag; the not-installed id gets generic guidance.
	repMock, err := Doctor(testCtx(), DoctorOptions{Store: store, ID: "c2-mock"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(repMock.NextCommand, "--test-only") || strings.Contains(repMock.NextCommand, "plugin add") || strings.Contains(repMock.NextCommand, "plugin setup") {
		t.Fatalf("c2-mock NextCommand advertises hidden test-only add/setup: %q", repMock.NextCommand)
	}
	if repMock.NextCommand != "pwnterm plugin use <dir|zip|.pwnterm-plugin>" {
		t.Fatalf("c2-mock NextCommand = %q, want generic local-package hint", repMock.NextCommand)
	}
	if repMock.Bundled {
		t.Fatalf("c2-mock uninstalled doctor marks it as a bundled catalog entry: %+v", repMock)
	}
	if mockInstalled := requireCheck(t, repMock, "installed", false); strings.Contains(mockInstalled.Detail, "bundled first-party") {
		t.Fatalf("c2-mock not-installed detail advertises bundled plugin: %+v", mockInstalled)
	}
	mockText := FormatDoctor(repMock)
	if strings.Contains(mockText, "--test-only") || strings.Contains(mockText, "plugin add --test-only") {
		t.Fatalf("c2-mock doctor text advertises hidden test-only add:\n%s", mockText)
	}
	// A non-demo id points at plugin use instead.
	repOther, err := Doctor(testCtx(), DoctorOptions{Store: store, ID: "my-custom"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(repOther.NextCommand, "plugin use") {
		t.Fatalf("non-demo NextCommand = %q, want plugin use", repOther.NextCommand)
	}
	// Machine-readable JSON.
	raw, jerr := json.Marshal(rep)
	if jerr != nil {
		t.Fatalf("marshal DoctorReport: %v", jerr)
	}
	var decoded map[string]any
	if uerr := json.Unmarshal(raw, &decoded); uerr != nil {
		t.Fatalf("unmarshal DoctorReport: %v", uerr)
	}
	if decoded["usable"] != false || decoded["installed"] != false {
		t.Fatalf("json report = %v", decoded)
	}
	if _, ok := decoded["checks"]; !ok {
		t.Fatal("json report has no checks")
	}
}

func TestDoctorFlowForContentDemo(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	ps, task := newPlatformTask(t, home, "doctor flow")
	ctx := testCtx()

	// Not installed → demo hint.
	rep, err := Doctor(ctx, DoctorOptions{Store: store, Platform: ps, ID: "mcp-cve-kb", TaskRef: task.IssueKey})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Usable || rep.NextCommand != "pwnterm plugin add mcp-cve-kb --task "+task.IssueKey {
		t.Fatalf("not-installed doctor = usable:%v next:%q", rep.Usable, rep.NextCommand)
	}

	// Install+enable+grant through the demo flow → usable for the task.
	if _, err := EnsureAdd(ctx, AddOptions{Store: store, Platform: ps, ID: "mcp-cve-kb", TaskRef: task.IssueKey}); err != nil {
		t.Fatalf("EnsureDemo: %v", err)
	}
	rep, err = Doctor(ctx, DoctorOptions{Store: store, Platform: ps, ID: "mcp-cve-kb", TaskRef: task.IssueKey})
	if err != nil {
		t.Fatalf("Doctor: %v", err)
	}
	if !rep.Usable {
		t.Fatalf("doctor after demo says not usable:\n%s", FormatDoctor(rep))
	}
	for _, name := range []string{"installed", "verify", "enabled", "task-restriction", "task-authorization", "signature"} {
		requireCheck(t, rep, name, true)
	}
	if sb := doctorCheck(rep, "sandbox"); sb == nil || !sb.Skipped || !strings.Contains(sb.Detail, "not required") {
		t.Fatalf("sandbox check for builtin stdio plugin = %+v, want skipped/not required", sb)
	}
	if ct := doctorCheck(rep, "content"); ct == nil || !ct.Skipped {
		t.Fatalf("content check for stdio-mcp = %+v, want skipped (not a content pack)", ct)
	}
	if rep.NextCommand != "" {
		t.Fatalf("usable doctor still has NextCommand = %q", rep.NextCommand)
	}
	if strings.Contains(FormatDoctor(rep), "✗") {
		t.Fatalf("usable doctor text contains ✗:\n%s", FormatDoctor(rep))
	}

	// Without --task: READY because one task actually authorizes the plugin
	// (never an unconditional USABLE).
	repNoTask, err := Doctor(ctx, DoctorOptions{Store: store, Platform: ps, ID: "mcp-cve-kb"})
	if err != nil {
		t.Fatal(err)
	}
	if !repNoTask.Usable || !repNoTask.Ready {
		t.Fatalf("doctor without task should be READY (one task authorizes it):\n%s", FormatDoctor(repNoTask))
	}
	auth := doctorCheck(repNoTask, "task-authorization")
	if auth == nil || auth.Skipped || !auth.OK || !strings.Contains(auth.Detail, task.IssueKey) {
		t.Fatalf("task-authorization without task = %+v, want OK with authorizing task %s", auth, task.IssueKey)
	}
	if len(repNoTask.AuthorizedTasks) != 1 || repNoTask.AuthorizedTasks[0] != task.IssueKey {
		t.Fatalf("AuthorizedTasks = %v, want [%s]", repNoTask.AuthorizedTasks, task.IssueKey)
	}
	if !strings.Contains(repNoTask.NextCommand, "--task "+task.IssueKey) {
		t.Fatalf("no-task NextCommand = %q, want --task hint for %s", repNoTask.NextCommand, task.IssueKey)
	}
	noTaskText := FormatDoctor(repNoTask)
	if !strings.Contains(noTaskText, "Result: READY") || strings.Contains(noTaskText, "Result: USABLE") {
		t.Fatalf("no-task doctor text should say READY, not USABLE:\n%s", noTaskText)
	}

	// Without --task and without a workspace database: zero tasks can be shown
	// to authorize it => NOT READY (never USABLE).
	repNoDB, err := Doctor(ctx, DoctorOptions{Store: store, ID: "mcp-cve-kb"})
	if err != nil {
		t.Fatal(err)
	}
	if repNoDB.Usable || repNoDB.Ready {
		t.Fatalf("no-task/no-DB doctor reported usable/ready:\n%s", FormatDoctor(repNoDB))
	}
	taNoDB := requireCheck(t, repNoDB, "task-authorization", false)
	if !strings.Contains(taNoDB.Detail, "could not be enumerated") {
		t.Fatalf("no-DB task-authorization detail = %q", taNoDB.Detail)
	}
	if !strings.Contains(FormatDoctor(repNoDB), "Result: NOT READY") {
		t.Fatalf("no-DB doctor text:\n%s", FormatDoctor(repNoDB))
	}

	// Disabled → enabled check fails with a plugin use next command.
	if _, err := store.SetEnabled("mcp-cve-kb", false); err != nil {
		t.Fatal(err)
	}
	rep, _ = Doctor(ctx, DoctorOptions{Store: store, Platform: ps, ID: "mcp-cve-kb", TaskRef: task.IssueKey})
	if rep.Usable {
		t.Fatal("doctor says usable while disabled")
	}
	en := requireCheck(t, rep, "enabled", false)
	if !strings.Contains(en.Next, "pwnterm plugin use mcp-cve-kb") {
		t.Fatalf("enabled failure next = %q", en.Next)
	}
	if rep.NextCommand != en.Next {
		t.Fatalf("NextCommand = %q, want first failure next %q", rep.NextCommand, en.Next)
	}
	if _, err := store.SetEnabled("mcp-cve-kb", true); err != nil {
		t.Fatal(err)
	}

	// Task-side grant revoked → task-authorization fails with plugin use --task.
	if _, err := RevokePluginForTask(ctx, ps, store, "mcp-cve-kb", task.IssueKey); err != nil {
		t.Fatal(err)
	}
	rep, _ = Doctor(ctx, DoctorOptions{Store: store, Platform: ps, ID: "mcp-cve-kb", TaskRef: task.IssueKey})
	if rep.Usable {
		t.Fatal("doctor says usable after task grant revoked")
	}
	ta := requireCheck(t, rep, "task-authorization", false)
	if !strings.Contains(ta.Next, "pwnterm plugin use mcp-cve-kb --task") {
		t.Fatalf("task-authorization failure next = %q", ta.Next)
	}
	if !strings.Contains(ta.Detail, "NOT authorized") {
		t.Fatalf("task-authorization detail = %q", ta.Detail)
	}
	// `plugin use` (re)grants, then doctor is usable again.
	if _, err := UseInstalled(ctx, UseOptions{Store: store, Platform: ps, ID: "mcp-cve-kb", TaskRef: task.IssueKey}); err != nil {
		t.Fatalf("UseInstalled: %v", err)
	}
	rep, _ = Doctor(ctx, DoctorOptions{Store: store, Platform: ps, ID: "mcp-cve-kb", TaskRef: task.IssueKey})
	if !rep.Usable {
		t.Fatalf("doctor after use:\n%s", FormatDoctor(rep))
	}

	// Plugin-side restriction to another task → both restriction and auth fail.
	if _, err := store.SetAllowedTasks("mcp-cve-kb", []string{"PWN-999999"}); err != nil {
		t.Fatal(err)
	}
	rep, _ = Doctor(ctx, DoctorOptions{Store: store, Platform: ps, ID: "mcp-cve-kb", TaskRef: task.IssueKey})
	if rep.Usable {
		t.Fatal("doctor says usable while restricted to another task")
	}
	tr := requireCheck(t, rep, "task-restriction", false)
	if !strings.Contains(tr.Next, "plugin task restrict mcp-cve-kb --clear") {
		t.Fatalf("task-restriction next = %q", tr.Next)
	}
	ta = requireCheck(t, rep, "task-authorization", false)
	if !strings.Contains(ta.Next, "plugin task restrict mcp-cve-kb --clear") {
		t.Fatalf("task-authorization (restricted) next = %q", ta.Next)
	}
	if _, err := store.ClearAllowedTasks("mcp-cve-kb"); err != nil {
		t.Fatal(err)
	}

	// Empty restriction (restricted to NO tasks) is called out explicitly.
	if _, err := store.SetAllowedTasks("mcp-cve-kb", nil); err != nil {
		t.Fatal(err)
	}
	rep, _ = Doctor(ctx, DoctorOptions{Store: store, Platform: ps, ID: "mcp-cve-kb"})
	if rep.Usable {
		t.Fatal("doctor says usable with an empty allowedTasks restriction")
	}
	tr = requireCheck(t, rep, "task-restriction", false)
	if !strings.Contains(tr.Detail, "NO task") {
		t.Fatalf("empty restriction detail = %q", tr.Detail)
	}
	if _, err := store.ClearAllowedTasks("mcp-cve-kb"); err != nil {
		t.Fatal(err)
	}

	// Tampered package → verify fails with remove/reinstall next.
	pkgDir, err := store.PackageDir("mcp-cve-kb", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, ManifestFileName), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, _ = Doctor(ctx, DoctorOptions{Store: store, Platform: ps, ID: "mcp-cve-kb", TaskRef: task.IssueKey})
	if rep.Usable {
		t.Fatal("doctor says usable for a tampered package")
	}
	v := requireCheck(t, rep, "verify", false)
	if !strings.Contains(v.Next, "plugin remove mcp-cve-kb") || !strings.Contains(v.Next, "plugin add mcp-cve-kb") {
		t.Fatalf("verify failure next = %q", v.Next)
	}
}

func TestDoctorTaskValidation(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	ps, task := newPlatformTask(t, home, "doctor bad task")
	if _, err := EnsureAdd(testCtx(), AddOptions{Store: store, Platform: ps, ID: "c2-mock", TaskRef: task.IssueKey, TestOnly: true}); err != nil {
		t.Fatal(err)
	}
	rep, err := Doctor(testCtx(), DoctorOptions{Store: store, Platform: ps, ID: "c2-mock", TaskRef: "PWN-404404"})
	if err != nil {
		t.Fatalf("Doctor returned error for unknown task: %v", err)
	}
	if rep.Usable {
		t.Fatal("doctor says usable for an unknown task")
	}
	ta := requireCheck(t, rep, "task-authorization", false)
	if !strings.Contains(ta.Detail, "not found") {
		t.Fatalf("task-authorization detail = %q, want not found", ta.Detail)
	}
	if !strings.Contains(ta.Next, "pwnterm task") {
		t.Fatalf("task-authorization next = %q, want pwnterm task hint", ta.Next)
	}
	// No platform store + task ref is also a clear failure (not a pass).
	rep2, err := Doctor(testCtx(), DoctorOptions{Store: store, ID: "c2-mock", TaskRef: task.IssueKey})
	if err != nil {
		t.Fatal(err)
	}
	if rep2.Usable {
		t.Fatal("doctor says usable when the task could not be loaded (no platform store)")
	}
	requireCheck(t, rep2, "task-authorization", false)
}

func TestDoctorC2Requirements(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	ps, task := newPlatformTask(t, home, "doctor c2")
	ctx := testCtx()
	// Install signed adapters with the same env contract/network as the bundled
	// c2-caldera/c2-sliver manifests (no plugin-env store) so doctor's env
	// presence checks are driven only by the injected Env lookup.
	installSignedC2ForDoctor(t, store, ps, "c2-caldera", "caldera", []string{"127.0.0.1:8888"}, []string{"env:CALDERA_API_KEY", "env:CALDERA_URL"}, task)
	installSignedC2ForDoctor(t, store, ps, "c2-sliver", "sliver", []string{"127.0.0.1:8080"}, []string{"env:SLIVER_CONFIG", "env:SLIVER_BRIDGE_URL", "env:SLIVER_BRIDGE_TOKEN"}, task)
	emptyEnv := func(string) string { return "" }
	envMap := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}

	// Caldera without CALDERA_API_KEY: not usable, next command exports it.
	rep, err := Doctor(ctx, DoctorOptions{Store: store, Platform: ps, ID: "c2-caldera", TaskRef: task.IssueKey, Env: emptyEnv})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Usable {
		t.Fatalf("caldera without CALDERA_API_KEY reported usable:\n%s", FormatDoctor(rep))
	}
	cfg := requireCheck(t, rep, "c2-config", false)
	if !strings.Contains(cfg.Detail, "CALDERA_API_KEY") || !strings.Contains(cfg.Detail, "not set") || !strings.Contains(cfg.Next, "CALDERA_API_KEY") {
		t.Fatalf("caldera c2-config = %+v", cfg)
	}
	if !strings.Contains(rep.NextCommand, "CALDERA_API_KEY") {
		t.Fatalf("caldera NextCommand = %q", rep.NextCommand)
	}
	requireCheck(t, rep, "c2-network", true)
	ep := requireCheck(t, rep, "c2-endpoint", true)
	if !strings.Contains(ep.Detail, "127.0.0.1:8888") {
		t.Fatalf("caldera default endpoint detail = %q", ep.Detail)
	}
	text := FormatDoctor(rep)
	for _, want := range []string{"✗ c2-config:", "export CALDERA_API_KEY", "Result: NOT USABLE"} {
		if !strings.Contains(text, want) {
			t.Errorf("caldera doctor text missing %q:\n%s", want, text)
		}
	}

	// Key set → usable with default endpoint.
	rep, _ = Doctor(ctx, DoctorOptions{Store: store, Platform: ps, ID: "c2-caldera", TaskRef: task.IssueKey, Env: envMap(map[string]string{"CALDERA_API_KEY": "test-key"})})
	if !rep.Usable {
		t.Fatalf("caldera with key not usable:\n%s", FormatDoctor(rep))
	}
	if strings.Contains(FormatDoctor(rep), "test-key") {
		t.Fatal("doctor leaked the CALDERA_API_KEY value")
	}

	// Endpoint override outside permissions.network is rejected with a hint.
	rep, _ = Doctor(ctx, DoctorOptions{Store: store, Platform: ps, ID: "c2-caldera", TaskRef: task.IssueKey, Env: envMap(map[string]string{"CALDERA_API_KEY": "k", "CALDERA_URL": "http://127.0.0.1:9999"})})
	if rep.Usable {
		t.Fatal("caldera with a non-allowlisted CALDERA_URL reported usable")
	}
	ep = requireCheck(t, rep, "c2-endpoint", false)
	if !strings.Contains(ep.Detail, "not in permissions.network") || !strings.Contains(ep.Next, "CALDERA_URL") {
		t.Fatalf("caldera bad endpoint check = %+v", ep)
	}
	// A non-loopback plain-http URL is rejected at runtime; doctor must reject
	// it too (and never echo the raw env value).
	rep, _ = Doctor(ctx, DoctorOptions{Store: store, Platform: ps, ID: "c2-caldera", TaskRef: task.IssueKey, Env: envMap(map[string]string{"CALDERA_API_KEY": "k", "CALDERA_URL": "http://10.0.0.5:8888"})})
	if rep.Usable {
		t.Fatal("caldera with non-loopback http:// CALDERA_URL reported usable")
	}
	ep = requireCheck(t, rep, "c2-endpoint", false)
	if !strings.Contains(ep.Detail, "https is required") || strings.Contains(ep.Detail+ep.Next, "10.0.0.5") {
		t.Fatalf("caldera non-loopback http endpoint check = %+v, want https-required without echoing the URL", ep)
	}
	rep, _ = Doctor(ctx, DoctorOptions{Store: store, Platform: ps, ID: "c2-caldera", TaskRef: task.IssueKey, Env: envMap(map[string]string{"CALDERA_API_KEY": "k", "CALDERA_URL": "http://127.0.0.1:8888"})})
	if !rep.Usable {
		t.Fatalf("caldera with allowlisted CALDERA_URL not usable:\n%s", FormatDoctor(rep))
	}

	// Sliver without SLIVER_CONFIG: not usable.
	rep, _ = Doctor(ctx, DoctorOptions{Store: store, Platform: ps, ID: "c2-sliver", TaskRef: task.IssueKey, Env: emptyEnv})
	if rep.Usable {
		t.Fatal("sliver without SLIVER_CONFIG reported usable")
	}
	cfg = requireCheck(t, rep, "c2-config", false)
	if !strings.Contains(cfg.Detail, "SLIVER_CONFIG") || !strings.Contains(cfg.Detail, "not set") || !strings.Contains(cfg.Next, "SLIVER_CONFIG") {
		t.Fatalf("sliver c2-config = %+v", cfg)
	}
	// SLIVER_CONFIG pointing at a missing file fails clearly.
	rep, _ = Doctor(ctx, DoctorOptions{Store: store, Platform: ps, ID: "c2-sliver", TaskRef: task.IssueKey, Env: envMap(map[string]string{"SLIVER_CONFIG": filepath.Join(t.TempDir(), "missing.cfg")})})
	cfg = requireCheck(t, rep, "c2-config", false)
	if !strings.Contains(cfg.Detail, "not a readable operator .cfg file") {
		t.Fatalf("sliver missing config detail = %q", cfg.Detail)
	}
	// Corrupt JSON / missing PEM material must fail (not just stat/read).
	cfgPath := filepath.Join(t.TempDir(), "sliver.cfg")
	if err := os.WriteFile(cfgPath, []byte(`{"lhost":"127.0.0.1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, _ = Doctor(ctx, DoctorOptions{Store: store, Platform: ps, ID: "c2-sliver", TaskRef: task.IssueKey, Env: envMap(map[string]string{"SLIVER_CONFIG": cfgPath})})
	cfg = requireCheck(t, rep, "c2-config", false)
	if !strings.Contains(cfg.Detail, "not a valid Sliver operator config") {
		t.Fatalf("corrupt sliver config detail = %q", cfg.Detail)
	}
	// Unreadable (chmod 000) config must fail; the path must not be echoed.
	unreadablePath := filepath.Join(t.TempDir(), "unreadable.cfg")
	if err := os.WriteFile(unreadablePath, []byte(sliverCFGJSON("unreadable-op")), 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(unreadablePath, 0o600) })
	rep, _ = Doctor(ctx, DoctorOptions{Store: store, Platform: ps, ID: "c2-sliver", TaskRef: task.IssueKey, Env: envMap(map[string]string{"SLIVER_CONFIG": unreadablePath})})
	if os.Geteuid() != 0 {
		cfg = requireCheck(t, rep, "c2-config", false)
		if !strings.Contains(cfg.Detail, "not a readable operator .cfg file") || strings.Contains(FormatDoctor(rep), unreadablePath) {
			t.Fatalf("chmod-000 sliver config check = %+v (path must not be echoed)", cfg)
		}
	}
	// Inline JSON in SLIVER_CONFIG is not a file: fail without echoing secrets.
	inlineSecret := `{"operator":"op","lhost":"127.0.0.1","lport":31337,"token":"inline-super-secret","private_key":"-----BEGIN PRIVATE KEY-----inline-super-secret","ca_certificate":"-----BEGIN CERTIFICATE-----","certificate":"-----BEGIN CERTIFICATE-----"}`
	rep, _ = Doctor(ctx, DoctorOptions{Store: store, Platform: ps, ID: "c2-sliver", TaskRef: task.IssueKey, Env: envMap(map[string]string{"SLIVER_CONFIG": inlineSecret})})
	cfg = requireCheck(t, rep, "c2-config", false)
	jsonRep, _ := json.Marshal(rep)
	if strings.Contains(FormatDoctor(rep), "inline-super-secret") || strings.Contains(string(jsonRep), "inline-super-secret") {
		t.Fatalf("doctor leaked inline SLIVER_CONFIG secret:\n%s\n%s", FormatDoctor(rep), jsonRep)
	}
	// Valid Sliver operator config (JSON + PEM fields) → usable.
	if err := os.WriteFile(cfgPath, []byte(sliverCFGJSON("operator")), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, _ = Doctor(ctx, DoctorOptions{Store: store, Platform: ps, ID: "c2-sliver", TaskRef: task.IssueKey, Env: envMap(map[string]string{"SLIVER_CONFIG": cfgPath})})
	if !rep.Usable {
		t.Fatalf("sliver with valid SLIVER_CONFIG not usable:\n%s", FormatDoctor(rep))
	}
	// SLIVER_BRIDGE_URL outside the allowlist fails.
	rep, _ = Doctor(ctx, DoctorOptions{Store: store, Platform: ps, ID: "c2-sliver", TaskRef: task.IssueKey, Env: envMap(map[string]string{"SLIVER_CONFIG": cfgPath, "SLIVER_BRIDGE_URL": "https://evil.example:443"})})
	if rep.Usable {
		t.Fatal("sliver with non-allowlisted SLIVER_BRIDGE_URL reported usable")
	}
	ep = requireCheck(t, rep, "c2-endpoint", false)
	if !strings.Contains(ep.Detail, "not in permissions.network") {
		t.Fatalf("sliver bad endpoint detail = %q", ep.Detail)
	}
	// Optional token is reported as set/unset, never its value.
	rep, _ = Doctor(ctx, DoctorOptions{Store: store, Platform: ps, ID: "c2-sliver", TaskRef: task.IssueKey, Env: envMap(map[string]string{"SLIVER_CONFIG": cfgPath, "SLIVER_BRIDGE_TOKEN": "super-secret-token"})})
	if !rep.Usable {
		t.Fatalf("sliver with token not usable:\n%s", FormatDoctor(rep))
	}
	if strings.Contains(FormatDoctor(rep), "super-secret-token") {
		t.Fatal("doctor leaked the SLIVER_BRIDGE_TOKEN value")
	}

	// c2-mock needs no configuration at all.
	if _, err := EnsureAdd(ctx, AddOptions{Store: store, Platform: ps, ID: "c2-mock", TaskRef: task.IssueKey, TestOnly: true}); err != nil {
		t.Fatal(err)
	}
	rep, _ = Doctor(ctx, DoctorOptions{Store: store, Platform: ps, ID: "c2-mock", TaskRef: task.IssueKey, Env: emptyEnv})
	if !rep.Usable {
		t.Fatalf("c2-mock not usable:\n%s", FormatDoctor(rep))
	}
	requireCheck(t, rep, "c2-config", true)
}

func TestDoctorBinarySandboxRequirement(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	ps, task := newPlatformTask(t, home, "doctor binary")
	ctx := testCtx()

	binData := []byte("#!/bin/sh\necho hi\n")
	m := execManifest("binary-sandbox-ux", KindStdioMCP, Entrypoint{Type: EntrypointBinary, Path: "bin/adapter"})
	m.Files = map[string]string{"bin/adapter": SHA256Bytes(binData)}
	dir, digest, manifestBytes := stagePackage(t, m, map[string][]byte{"bin/adapter": binData})
	pub, priv, err := GenerateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Install(ctx, InstallOptions{Source: dir, SHA256: digest, Signature: SignManifestEd25519(priv, manifestBytes), TrustedKeys: []TrustedKey{TrustedKeyFromEd25519(pub)}}); err != nil {
		t.Fatalf("install binary plugin: %v", err)
	}
	if _, err := store.SetEnabled("binary-sandbox-ux", true); err != nil {
		t.Fatal(err)
	}
	if _, err := GrantPluginForTask(ctx, ps, store, "binary-sandbox-ux", task.IssueKey); err != nil {
		t.Fatal(err)
	}

	// No usable sandbox backend → unusable with an exact next step.
	rep, err := Doctor(ctx, DoctorOptions{
		Store: store, Platform: ps, ID: "binary-sandbox-ux", TaskRef: task.IssueKey,
		SandboxAvailable: func() error { return errors.New("no sandbox backend on this host") },
		SandboxDetect:    func() (sandbox.Info, error) { return sandbox.Info{}, errors.New("unavailable") },
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Usable {
		t.Fatalf("binary plugin reported usable without a sandbox:\n%s", FormatDoctor(rep))
	}
	sb := requireCheck(t, rep, "sandbox", false)
	if !strings.Contains(sb.Detail, "no usable OS sandbox") || !strings.Contains(sb.Next, "never launched unsandboxed") {
		t.Fatalf("sandbox failure check = %+v", sb)
	}
	if !strings.Contains(rep.NextCommand, "sandbox") {
		t.Fatalf("binary NextCommand = %q, want sandbox hint", rep.NextCommand)
	}

	// Usable sandbox → usable, backend reported.
	rep, err = Doctor(ctx, DoctorOptions{
		Store: store, Platform: ps, ID: "binary-sandbox-ux", TaskRef: task.IssueKey,
		SandboxAvailable: func() error { return nil },
		SandboxDetect: func() (sandbox.Info, error) {
			return sandbox.Info{Backend: sandbox.BackendSeatbelt, Path: "/usr/bin/sandbox-exec"}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Usable {
		t.Fatalf("binary plugin not usable with sandbox:\n%s", FormatDoctor(rep))
	}
	sb = requireCheck(t, rep, "sandbox", true)
	if !strings.Contains(sb.Detail, "seatbelt") {
		t.Fatalf("sandbox ok detail = %q", sb.Detail)
	}
	// Signature check for the executable kind is reported as verified.
	sig := requireCheck(t, rep, "signature", true)
	if !strings.Contains(sig.Detail, "official=false") || !strings.Contains(sig.Detail, "ed25519") {
		t.Fatalf("signature check = %+v", sig)
	}
}

func TestDoctorPlaybookAndReportContentKinds(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	ps, task := newPlatformTask(t, home, "doctor content")
	ctx := testCtx()

	if _, err := EnsureAdd(ctx, AddOptions{Store: store, Platform: ps, ID: "playbook-authz-review", TaskRef: task.IssueKey}); err != nil {
		t.Fatal(err)
	}
	rep, err := Doctor(ctx, DoctorOptions{Store: store, Platform: ps, ID: "playbook-authz-review", TaskRef: task.IssueKey})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Usable {
		t.Fatalf("playbook demo not usable:\n%s", FormatDoctor(rep))
	}
	c := requireCheck(t, rep, "content", true)
	if !strings.Contains(c.Detail, "playbook content pack") || !strings.Contains(c.Detail, "plugin:playbook-authz-review") {
		t.Fatalf("playbook content check = %+v", c)
	}
	if doctorCheck(rep, "c2-config") != nil {
		t.Fatal("playbook doctor emitted c2 checks")
	}
	if sb := doctorCheck(rep, "sandbox"); sb == nil || !sb.Skipped || !strings.Contains(sb.Detail, "not required") {
		t.Fatalf("playbook sandbox check = %+v, want skipped", sb)
	}

	if _, err := EnsureAdd(ctx, AddOptions{Store: store, Platform: ps, ID: "report-executive-brief", TaskRef: task.IssueKey}); err != nil {
		t.Fatal(err)
	}
	rep, err = Doctor(ctx, DoctorOptions{Store: store, Platform: ps, ID: "report-executive-brief", TaskRef: task.IssueKey})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Usable {
		t.Fatalf("report demo not usable:\n%s", FormatDoctor(rep))
	}
	c = requireCheck(t, rep, "content", true)
	if !strings.Contains(c.Detail, "report content pack") || !strings.Contains(c.Detail, "plugin render report-executive-brief --task") {
		t.Fatalf("report content check = %+v", c)
	}
	wantNext := "pwnterm plugin render report-executive-brief --task " + task.IssueKey
	if rep.NextCommand != wantNext {
		t.Fatalf("report doctor NextCommand = %q, want %q", rep.NextCommand, wantNext)
	}
}

// sliverCFGJSON returns a structurally valid Sliver operator .cfg JSON document
// (lhost, lport + PEM certificate/private-key material) for doctor tests.
func sliverCFGJSON(operator string) string {
	return `{"operator":"` + operator + `","lhost":"127.0.0.1","lport":31337,"token":"tok","ca_certificate":"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----","private_key":"-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----","certificate":"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"}`
}

// installSignedC2ForDoctor installs+enables+grants a custom signed c2-adapter
// (builtin entrypoint, no payload files) for doctor tests.
func installSignedC2ForDoctor(t *testing.T, store *Store, ps *platform.Store, id, provider string, network, secrets []string, task platform.Task) {
	t.Helper()
	m := Manifest{
		SchemaVersion: ManifestSchemaVersion,
		ID:            id, Version: "1.0.0", Name: "Doctor C2 " + id,
		Description: "custom c2 adapter for doctor tests",
		Kind:        KindC2Adapter, Compat: Compat{PwnTerm: ">=3.3.0 <4"},
		Capabilities: []string{"c2"},
		Entrypoint:   &Entrypoint{Type: EntrypointBuiltin},
		Permissions:  &Permissions{Spawn: true, Network: network, Secrets: secrets},
		C2:           &C2Spec{Provider: provider, Operations: []string{"list_sessions"}},
		Files:        map[string]string{},
	}
	dir, digest, manifestBytes := stagePackage(t, m, nil)
	pub, priv, err := GenerateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Install(testCtx(), InstallOptions{
		Source: dir, SHA256: digest,
		Signature:   SignManifestEd25519(priv, manifestBytes),
		TrustedKeys: []TrustedKey{TrustedKeyFromEd25519(pub)},
	}); err != nil {
		t.Fatalf("install custom c2 %s: %v", id, err)
	}
	if _, err := store.SetEnabled(id, true); err != nil {
		t.Fatal(err)
	}
	if _, err := GrantPluginForTask(testCtx(), ps, store, id, task.IssueKey); err != nil {
		t.Fatal(err)
	}
}

// TestDoctorC2NonLoopbackHTTPSAndRedaction covers the runtime-matching endpoint
// policy and secret redaction:
//   - https is required for non-loopback endpoints (plain http only loopback);
//   - embedded credentials / fragments / invalid URLs fail;
//   - errors and JSON never echo the raw env value (which may carry credentials).
func TestDoctorC2NonLoopbackHTTPSAndRedaction(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	ps, task := newPlatformTask(t, home, "doctor c2 redaction")
	ctx := testCtx()
	const hostPort = "caldera.example.com:8888"
	installSignedC2ForDoctor(t, store, ps, "c2-remote-caldera", "caldera",
		[]string{hostPort}, []string{"env:CALDERA_API_KEY", "env:CALDERA_URL"}, task)
	envMap := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}
	doctor := func(env map[string]string) DoctorReport {
		t.Helper()
		rep, err := Doctor(ctx, DoctorOptions{Store: store, Platform: ps, ID: "c2-remote-caldera", TaskRef: task.IssueKey, Env: envMap(env)})
		if err != nil {
			t.Fatalf("Doctor: %v", err)
		}
		return rep
	}
	assertNoSecret := func(label string, rep DoctorReport, secrets ...string) {
		t.Helper()
		text := FormatDoctor(rep)
		raw, jerr := json.Marshal(rep)
		if jerr != nil {
			t.Fatalf("marshal report: %v", jerr)
		}
		for _, sec := range secrets {
			if strings.Contains(text, sec) || strings.Contains(string(raw), sec) {
				t.Fatalf("%s: doctor output/JSON leaked %q:\n%s\n%s", label, sec, text, raw)
			}
		}
	}

	// https + allowlisted host → usable.
	rep := doctor(map[string]string{"CALDERA_API_KEY": "k", "CALDERA_URL": "https://" + hostPort})
	if !rep.Usable {
		t.Fatalf("caldera non-loopback https not usable:\n%s", FormatDoctor(rep))
	}
	// Non-loopback plain http is rejected at runtime → doctor must reject it.
	rep = doctor(map[string]string{"CALDERA_API_KEY": "k", "CALDERA_URL": "http://" + hostPort})
	if rep.Usable {
		t.Fatalf("non-loopback http C2 URL reported usable:\n%s", FormatDoctor(rep))
	}
	ep := requireCheck(t, rep, "c2-endpoint", false)
	if !strings.Contains(ep.Detail, "https is required") || !strings.Contains(ep.Detail, "non-loopback") {
		t.Fatalf("non-loopback http endpoint detail = %q", ep.Detail)
	}
	if strings.Contains(ep.Detail, "http://"+hostPort) {
		t.Fatalf("endpoint detail echoed the raw env URL: %q", ep.Detail)
	}
	assertNoSecret("non-loopback http", rep, "http://"+hostPort)

	// Embedded credentials in a URL (even https + allowlisted host) fail and
	// the credentials must never appear in output/JSON.
	credURL := "https://user:supersecretpw@" + hostPort + "/api/v2?token=querysecretpw"
	rep = doctor(map[string]string{"CALDERA_API_KEY": "k", "CALDERA_URL": credURL})
	if rep.Usable {
		t.Fatalf("URL with embedded credentials reported usable:\n%s", FormatDoctor(rep))
	}
	ep = requireCheck(t, rep, "c2-endpoint", false)
	if !strings.Contains(ep.Detail, "must not embed credentials") || !strings.Contains(ep.Detail, "value not shown") {
		t.Fatalf("credential URL detail = %q", ep.Detail)
	}
	assertNoSecret("credential URL", rep, "supersecretpw", "querysecretpw", credURL, "user:super")

	// Unparseable URL: report "invalid", never echo the raw value.
	badURL := "http://user:parse-secret-pw@bad host:8888"
	rep = doctor(map[string]string{"CALDERA_API_KEY": "k", "CALDERA_URL": badURL})
	ep = requireCheck(t, rep, "c2-endpoint", false)
	if !strings.Contains(ep.Detail, "not a valid http(s) URL") || !strings.Contains(ep.Detail, "value not shown") {
		t.Fatalf("bad URL detail = %q", ep.Detail)
	}
	assertNoSecret("bad URL", rep, "parse-secret-pw", "bad host", badURL)

	// URL fragment is rejected like the runtime.
	rep = doctor(map[string]string{"CALDERA_API_KEY": "k", "CALDERA_URL": "https://" + hostPort + "/x#frag"})
	ep = requireCheck(t, rep, "c2-endpoint", false)
	if !strings.Contains(ep.Detail, "fragment") {
		t.Fatalf("fragment URL detail = %q", ep.Detail)
	}

	// mock has exactly one c2-network line and no config requirement.
	if _, err := EnsureAdd(ctx, AddOptions{Store: store, Platform: ps, ID: "c2-mock", TaskRef: task.IssueKey, TestOnly: true}); err != nil {
		t.Fatal(err)
	}
	mockRep, merr := Doctor(ctx, DoctorOptions{Store: store, Platform: ps, ID: "c2-mock", TaskRef: task.IssueKey, Env: func(string) string { return "" }})
	if merr != nil {
		t.Fatal(merr)
	}
	if !mockRep.Usable {
		t.Fatalf("c2-mock not usable:\n%s", FormatDoctor(mockRep))
	}
	n := 0
	for _, c := range mockRep.Checks {
		if c.Name == "c2-network" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("mock report has %d c2-network checks, want exactly 1: %v", n, checkNames(mockRep))
	}
}

// TestDoctorLegacyHTTPMCPWithSecretsIsNotGreen: http-mcp has no env/header
// injection. New manifests declaring permissions.secrets are rejected at
// validation; an already-installed legacy manifest with env refs (constructed
// by tampering here) must not make doctor report a false green for
// set/stored values that are never delivered.
func TestDoctorLegacyHTTPMCPWithSecretsIsNotGreen(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	ps, task := newPlatformTask(t, home, "legacy http-mcp secrets")
	ctx := testCtx()
	emptyEnv := func(string) string { return "" }

	m := execManifest("legacy-http-mcp", KindHTTPMCP, Entrypoint{Type: EntrypointHTTP, URL: "https://mcp.example.test/mcp"})
	m.Permissions = &Permissions{Network: []string{"mcp.example.test:443"}}
	dir, digest, manifestBytes := stagePackage(t, m, execFiles())
	pub, priv, kerr := GenerateSigningKey()
	if kerr != nil {
		t.Fatal(kerr)
	}
	if _, ierr := store.Install(ctx, InstallOptions{
		Source: dir, SHA256: digest,
		Signature:   SignManifestEd25519(priv, manifestBytes),
		TrustedKeys: []TrustedKey{TrustedKeyFromEd25519(pub)},
	}); ierr != nil {
		t.Fatalf("install valid http-mcp: %v", ierr)
	}
	if _, serr := store.SetEnabled("legacy-http-mcp", true); serr != nil {
		t.Fatal(serr)
	}
	if _, gerr := GrantPluginForTask(ctx, ps, store, "legacy-http-mcp", task.IssueKey); gerr != nil {
		t.Fatal(gerr)
	}
	// Sanity: a valid http-mcp without secrets is usable (no environment check).
	rep, derr := Doctor(ctx, DoctorOptions{Store: store, Platform: ps, ID: "legacy-http-mcp", TaskRef: task.IssueKey, Env: emptyEnv})
	if derr != nil {
		t.Fatal(derr)
	}
	if !rep.Usable {
		t.Fatalf("valid http-mcp without secrets not usable:\n%s", FormatDoctor(rep))
	}

	// Legacy/tampered manifest: add an env: secret ref without updating the
	// lockfile (current validation would reject this at install time).
	pkgDir, _ := store.PackageDir("legacy-http-mcp", "1.0.0")
	mp := filepath.Join(pkgDir, ManifestFileName)
	raw, rerr := os.ReadFile(mp)
	if rerr != nil {
		t.Fatal(rerr)
	}
	var mm Manifest
	if uerr := json.Unmarshal(raw, &mm); uerr != nil {
		t.Fatal(uerr)
	}
	mm.Permissions.Secrets = []string{"env:API_TOKEN"}
	newRaw, jerr := json.MarshalIndent(&mm, "", "  ")
	if jerr != nil {
		t.Fatal(jerr)
	}
	if werr := os.WriteFile(mp, newRaw, 0o600); werr != nil {
		t.Fatal(werr)
	}
	// A secret value exists in the operator store and in the process env, and
	// the plugin is authorized; none of that may make the plugin look green.
	if _, serr := SetPluginEnvValues(home, "legacy-http-mcp", map[string]string{"API_TOKEN": "legacy-http-secret-value"}); serr != nil {
		t.Fatal(serr)
	}
	envWithToken := func(name string) string {
		if name == "API_TOKEN" {
			return "env-http-secret-value"
		}
		return ""
	}
	rep, derr = Doctor(ctx, DoctorOptions{Store: store, Platform: ps, ID: "legacy-http-mcp", TaskRef: task.IssueKey, Env: envWithToken})
	if derr != nil {
		t.Fatal(derr)
	}
	if rep.Usable || rep.Ready {
		t.Fatalf("legacy http-mcp with permissions.secrets reported usable/ready:\n%s", FormatDoctor(rep))
	}
	envCheck := requireCheck(t, rep, "environment", false)
	for _, want := range []string{"http-mcp", "permissions.secrets", "NOT used"} {
		if !strings.Contains(envCheck.Detail, want) {
			t.Errorf("environment check missing %q: %+v", want, envCheck)
		}
	}
	if !strings.Contains(envCheck.Next, "plugin remove legacy-http-mcp") {
		t.Errorf("environment next = %q, want plugin remove guidance", envCheck.Next)
	}
	txt := FormatDoctor(rep)
	for _, bad := range []string{"Result: USABLE", "set (stored, hidden)", "set (env)", "legacy-http-secret-value", "env-http-secret-value"} {
		if strings.Contains(txt, bad) {
			t.Errorf("legacy http-mcp doctor must not contain %q:\n%s", bad, txt)
		}
	}
	// The validation error is clear and value-free for secret set/list too.
	if _, merr := store.InstalledManifest("legacy-http-mcp"); merr == nil || !strings.Contains(merr.Error(), "http-mcp") || !strings.Contains(merr.Error(), "permissions.secrets") {
		t.Fatalf("InstalledManifest(legacy http-mcp with secrets) = %v, want clear validation error", merr)
	}
}
