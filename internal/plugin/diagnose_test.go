package plugin

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
	if _, err := EnsureDemo(testCtx(), DemoOptions{Store: store, Platform: ps, ID: "mcp-cve-kb", TaskRef: task.IssueKey}); err != nil {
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
	if ins.ID != "mcp-cve-kb" || ins.Kind != KindStdioMCP || ins.Version != "1.0.0" || !ins.IsDemo {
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
	if _, err := InspectInstalled(store, ps, "c2-sliver", task.IssueKey); err == nil || !strings.Contains(err.Error(), "plugin demo c2-sliver") {
		t.Fatalf("inspect not-installed error = %v, want demo hint", err)
	}
	// Bad task ref: error before reporting auth.
	if _, err := InspectInstalled(store, ps, "mcp-cve-kb", "PWN-404404"); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("inspect bad task error = %v", err)
	}
}

func TestDoctorNotInstalledDemoHint(t *testing.T) {
	store := NewStore(t.TempDir())
	rep, err := Doctor(testCtx(), DoctorOptions{Store: store, ID: "c2-mock"})
	if err != nil {
		t.Fatalf("Doctor: %v", err)
	}
	if rep.Installed || rep.Usable {
		t.Fatalf("not-installed report says installed=%v usable=%v", rep.Installed, rep.Usable)
	}
	installed := requireCheck(t, rep, "installed", false)
	if !strings.Contains(installed.Detail, "not installed") || !strings.Contains(installed.Next, "pwnterm plugin demo c2-mock") {
		t.Fatalf("installed check = %+v, want demo next command", installed)
	}
	if rep.NextCommand != "pwnterm plugin demo c2-mock" {
		t.Fatalf("NextCommand = %q", rep.NextCommand)
	}
	text := FormatDoctor(rep)
	for _, want := range []string{"✗ installed:", "pwnterm plugin demo c2-mock", "Result: NOT USABLE"} {
		if !strings.Contains(text, want) {
			t.Errorf("doctor text missing %q:\n%s", want, text)
		}
	}
	if !strings.Contains(text, "○ task-authorization: not checked") {
		t.Errorf("doctor text should mark unrun task check as not checked:\n%s", text)
	}
	// With --task the demo suggestion carries the task ref.
	repTask, err := Doctor(testCtx(), DoctorOptions{Store: store, ID: "c2-mock", TaskRef: "PWN-7"})
	if err != nil {
		t.Fatal(err)
	}
	if repTask.NextCommand != "pwnterm plugin demo c2-mock --task PWN-7" {
		t.Fatalf("NextCommand with task = %q", repTask.NextCommand)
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
	if rep.Usable || rep.NextCommand != "pwnterm plugin demo mcp-cve-kb --task "+task.IssueKey {
		t.Fatalf("not-installed doctor = usable:%v next:%q", rep.Usable, rep.NextCommand)
	}

	// Install+enable+grant through the demo flow → usable for the task.
	if _, err := EnsureDemo(ctx, DemoOptions{Store: store, Platform: ps, ID: "mcp-cve-kb", TaskRef: task.IssueKey}); err != nil {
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

	// Without --task: task-authorization is skipped (not checked), still usable.
	repNoTask, err := Doctor(ctx, DoctorOptions{Store: store, ID: "mcp-cve-kb"})
	if err != nil {
		t.Fatal(err)
	}
	if !repNoTask.Usable {
		t.Fatalf("doctor without task should be usable (task not checked):\n%s", FormatDoctor(repNoTask))
	}
	auth := doctorCheck(repNoTask, "task-authorization")
	if auth == nil || !auth.Skipped || !strings.Contains(auth.Detail, "not checked") {
		t.Fatalf("task-authorization without task = %+v, want skipped/not checked", auth)
	}
	if !strings.Contains(repNoTask.NextCommand, "--task") {
		t.Fatalf("no-task NextCommand = %q, want --task hint", repNoTask.NextCommand)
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
	if !strings.Contains(v.Next, "plugin remove mcp-cve-kb") || !strings.Contains(v.Next, "plugin demo mcp-cve-kb") {
		t.Fatalf("verify failure next = %q", v.Next)
	}
}

func TestDoctorTaskValidation(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	ps, task := newPlatformTask(t, home, "doctor bad task")
	if _, err := EnsureDemo(testCtx(), DemoOptions{Store: store, Platform: ps, ID: "c2-mock", TaskRef: task.IssueKey}); err != nil {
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
	if _, err := EnsureDemo(ctx, DemoOptions{Store: store, Platform: ps, ID: "c2-caldera", TaskRef: task.IssueKey}); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureDemo(ctx, DemoOptions{Store: store, Platform: ps, ID: "c2-sliver", TaskRef: task.IssueKey}); err != nil {
		t.Fatal(err)
	}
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
	if !strings.Contains(cfg.Detail, "CALDERA_API_KEY") || !strings.Contains(cfg.Next, "CALDERA_API_KEY") {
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
	rep, _ = Doctor(ctx, DoctorOptions{Store: store, Platform: ps, ID: "c2-caldera", TaskRef: task.IssueKey, Env: envMap(map[string]string{"CALDERA_API_KEY": "k", "CALDERA_URL": "http://10.0.0.5:8888"})})
	if rep.Usable {
		t.Fatal("caldera with a non-allowlisted CALDERA_URL reported usable")
	}
	ep = requireCheck(t, rep, "c2-endpoint", false)
	if !strings.Contains(ep.Detail, "not in permissions.network") || !strings.Contains(ep.Next, "CALDERA_URL") {
		t.Fatalf("caldera bad endpoint check = %+v", ep)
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
	if !strings.Contains(cfg.Detail, "SLIVER_CONFIG") || !strings.Contains(cfg.Next, "SLIVER_CONFIG") {
		t.Fatalf("sliver c2-config = %+v", cfg)
	}
	// SLIVER_CONFIG pointing at a missing file fails clearly.
	rep, _ = Doctor(ctx, DoctorOptions{Store: store, Platform: ps, ID: "c2-sliver", TaskRef: task.IssueKey, Env: envMap(map[string]string{"SLIVER_CONFIG": filepath.Join(t.TempDir(), "missing.cfg")})})
	cfg = requireCheck(t, rep, "c2-config", false)
	if !strings.Contains(cfg.Detail, "not readable") {
		t.Fatalf("sliver missing config detail = %q", cfg.Detail)
	}
	// Valid readable config (contents are validated by the adapter at launch) → usable.
	cfgPath := filepath.Join(t.TempDir(), "sliver.cfg")
	if err := os.WriteFile(cfgPath, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, _ = Doctor(ctx, DoctorOptions{Store: store, Platform: ps, ID: "c2-sliver", TaskRef: task.IssueKey, Env: envMap(map[string]string{"SLIVER_CONFIG": cfgPath})})
	if !rep.Usable {
		t.Fatalf("sliver with readable SLIVER_CONFIG not usable:\n%s", FormatDoctor(rep))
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
	if _, err := EnsureDemo(ctx, DemoOptions{Store: store, Platform: ps, ID: "c2-mock", TaskRef: task.IssueKey}); err != nil {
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

	if _, err := EnsureDemo(ctx, DemoOptions{Store: store, Platform: ps, ID: "playbook-authz-review", TaskRef: task.IssueKey}); err != nil {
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

	if _, err := EnsureDemo(ctx, DemoOptions{Store: store, Platform: ps, ID: "report-executive-brief", TaskRef: task.IssueKey}); err != nil {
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
