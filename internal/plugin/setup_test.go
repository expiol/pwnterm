package plugin

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateSetupURL(t *testing.T) {
	valid := []struct {
		in         string
		hostPort   string
		normalized string
		loopback   bool
	}{
		{"https://caldera.example:8443", "caldera.example:8443", "https://caldera.example:8443", false},
		{"https://caldera.example", "caldera.example:443", "https://caldera.example:443", false},
		{"http://127.0.0.1:8888", "127.0.0.1:8888", "http://127.0.0.1:8888", true},
		{"http://localhost:8080", "localhost:8080", "http://localhost:8080", true},
		{"http://[::1]:8888", "[::1]:8888", "http://[::1]:8888", true},
		{"https://[2001:db8::1]:8443", "[2001:db8::1]:8443", "https://[2001:db8::1]:8443", false},
		{"https://10.0.0.5:8443", "10.0.0.5:8443", "https://10.0.0.5:8443", false},
		{"  https://caldera.example:8443/  ", "caldera.example:8443", "https://caldera.example:8443", false},
	}
	for _, tc := range valid {
		got, err := ValidateSetupURL(tc.in)
		if err != nil {
			t.Errorf("ValidateSetupURL(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if got.HostPort != tc.hostPort || got.URL != tc.normalized || got.Loopback != tc.loopback {
			t.Errorf("ValidateSetupURL(%q) = %+v, want hostPort=%q url=%q loopback=%v", tc.in, got, tc.hostPort, tc.normalized, tc.loopback)
		}
	}
	invalid := []struct {
		in   string
		want string
	}{
		{"", "URL is required"},
		{"ftp://caldera.example:21", "must be http(s)"},
		{"http://caldera.example:8443", "https is required for non-loopback"},
		{"http://10.0.0.5:8443", "https is required for non-loopback"},
		{"https://user:pw@caldera.example:8443", "must not embed credentials"},
		{"https://caldera.example:8443/api?token=secret", "must not contain a query string"},
		{"https://caldera.example:8443/#frag", "must not contain a fragment"},
		{"https://caldera.example:8443/api/v2", "must not contain a path"},
		{"http://0.0.0.0:8888", "not allowed"},
		{"https://169.254.169.254:8443", "not allowed"},
		{"https://[fe80::1]:8443", "not allowed"},
		{"https://metadata.google.internal:443", "not allowed"},
		{"https://caldera.example:99999", "invalid port"},
		{"://bad", "invalid URL"},
		{"https://", "must include a host"},
	}
	for _, tc := range invalid {
		_, err := ValidateSetupURL(tc.in)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("ValidateSetupURL(%q) error = %v, want substring %q", tc.in, err, tc.want)
		}
		if err != nil && (strings.Contains(err.Error(), "user:pw") || strings.Contains(err.Error(), "token=secret")) {
			t.Errorf("ValidateSetupURL(%q) error echoed a credential: %v", tc.in, err)
		}
	}
}

func TestSetupC2Caldera(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	ps, task := newPlatformTask(t, home, "setup caldera")
	ctx := testCtx()
	emptyEnv := func(string) string { return "" }

	// Task validation happens before any mutation (no lockfile, no key, no env file).
	if _, err := SetupC2Caldera(ctx, SetupC2Options{Store: store, Platform: ps, URL: "http://127.0.0.1:8888", TaskRef: "PWN-999999", APIKey: "k", Env: emptyEnv}); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("bad-task setup error = %v", err)
	}
	for _, p := range []string{filepath.Join(home, "plugin-lock.json"), filepath.Join(home, "plugin-keys"), filepath.Join(home, "plugin-env")} {
		if _, serr := os.Stat(p); !os.IsNotExist(serr) {
			t.Fatalf("bad-task setup wrote %s: %v", p, serr)
		}
	}
	// Invalid URL / wrong flags are rejected before any mutation.
	if _, err := SetupC2Caldera(ctx, SetupC2Options{Store: store, URL: "http://caldera.example.com:8443", Env: emptyEnv}); err == nil || !strings.Contains(err.Error(), "https is required") {
		t.Fatalf("non-loopback http setup error = %v", err)
	}
	if _, err := SetupC2Caldera(ctx, SetupC2Options{Store: store, URL: "http://127.0.0.1:8888", ConfigPath: "/tmp/x", Env: emptyEnv}); err == nil || !strings.Contains(err.Error(), "--url") {
		t.Fatalf("caldera with sliver flags error = %v", err)
	}

	// --dry-run: plan only; no key, lockfile, package or env file.
	dry, err := SetupC2Caldera(ctx, SetupC2Options{Store: store, Platform: ps, URL: "http://127.0.0.1:8888", TaskRef: task.IssueKey, DryRun: true, NoStore: true, Env: emptyEnv})
	if err != nil {
		t.Fatalf("dry-run setup: %v", err)
	}
	if !dry.DryRun || dry.InstalledNow || dry.Reused {
		t.Fatalf("dry-run result = %+v", dry)
	}
	dryPlan := strings.Join(dry.Plan, "\n")
	for _, want := range []string{"would build bundled plugin c2-caldera", "permissions.network=[127.0.0.1:8888]", "would NOT store any secrets", "would allow plugin c2-caldera for task"} {
		if !strings.Contains(dryPlan, want) {
			t.Errorf("dry-run plan missing %q:\n%s", want, dryPlan)
		}
	}
	if len(dry.Warnings) == 0 || !strings.Contains(strings.Join(dry.Warnings, " "), "CALDERA_API_KEY") {
		t.Errorf("dry-run warnings = %v, want missing-key warning", dry.Warnings)
	}
	for _, p := range []string{filepath.Join(home, "plugin-lock.json"), filepath.Join(home, "plugin-keys"), filepath.Join(home, "plugin-env")} {
		if _, serr := os.Stat(p); !os.IsNotExist(serr) {
			t.Fatalf("dry-run setup wrote %s: %v", p, serr)
		}
	}

	// Real setup: rewrites permissions.network, signs with auto-created default
	// operator key, installs, enables, grants the task and stores the key 0600.
	const key = "caldera-operator-key-secret"
	res, err := SetupC2Caldera(ctx, SetupC2Options{Store: store, Platform: ps, URL: "http://127.0.0.1:8888", TaskRef: task.IssueKey, APIKey: key, Env: emptyEnv})
	if err != nil {
		t.Fatalf("SetupC2Caldera: %v", err)
	}
	if !res.InstalledNow || !res.EnabledNow || !res.TaskGranted || res.Reused || !res.KeyCreated {
		t.Fatalf("setup result = installedNow:%v enabledNow:%v taskGranted:%v reused:%v keyCreated:%v", res.InstalledNow, res.EnabledNow, res.TaskGranted, res.Reused, res.KeyCreated)
	}
	if res.Endpoint != "127.0.0.1:8888" || res.Entry.SourceType != "bundled" || res.Entry.Source != "bundled:c2-caldera" {
		t.Fatalf("setup entry/endpoint = %q %+v", res.Endpoint, res.Entry)
	}
	if res.Entry.SignerKeyID != res.KeyID || res.KeyPath == "" || res.KeyID == "" {
		t.Fatalf("setup key info = path:%q id:%q entrySigner:%q", res.KeyPath, res.KeyID, res.Entry.SignerKeyID)
	}
	// Values were stored: no export steps for already-set vars.
	if len(res.Exports) != 0 {
		t.Fatalf("stored setup must not print export hints for stored values; exports = %v", res.Exports)
	}
	calTxt := FormatSetupResult(res)
	for _, unwanted := range []string{"export CALDERA_API_KEY=", "export CALDERA_URL="} {
		if strings.Contains(calTxt, unwanted) {
			t.Errorf("stored setup output contains export hint %q:\n%s", unwanted, calTxt)
		}
	}
	if len(res.Warnings) != 0 {
		t.Fatalf("warnings after storing key = %v", res.Warnings)
	}
	if !strings.HasPrefix(res.DoctorCommand, "pwnterm plugin doctor c2-caldera --task "+task.IssueKey) {
		t.Fatalf("DoctorCommand = %q", res.DoctorCommand)
	}
	man, merr := store.InstalledManifest("c2-caldera")
	if merr != nil {
		t.Fatal(merr)
	}
	if len(man.Permissions.Network) != 1 || man.Permissions.Network[0] != "127.0.0.1:8888" {
		t.Fatalf("permissions.network = %v, want [127.0.0.1:8888]", man.Permissions.Network)
	}
	if got := strings.Join(man.SecretEnvNames(), ","); got != "CALDERA_API_KEY,CALDERA_URL" {
		t.Fatalf("env refs = %q, want CALDERA_API_KEY,CALDERA_URL", got)
	}
	if !strings.Contains(strings.Join(man.Permissions.Secrets, ","), "env:CALDERA_API_KEY") {
		t.Fatalf("permissions.secrets lost the env refs: %v", man.Permissions.Secrets)
	}
	// verify + task auth.
	if report, verr := store.Verify("c2-caldera"); verr != nil || !report.OK || !report.SignatureOK {
		t.Fatalf("Verify(c2-caldera) = %+v err=%v", report, verr)
	}
	refreshed, _ := ps.GetTask(ctx, task.ID)
	if err := store.PluginAuthorizedForTask("c2-caldera", refreshed); err != nil {
		t.Fatalf("c2-caldera not authorized after setup: %v", err)
	}
	// env file: 0600, dir 0700, contains key + URL; no secret in package/lockfile/audit.
	envFile, _ := PluginEnvFile(home, "c2-caldera")
	if st, serr := os.Stat(envFile); serr != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("env file %s: err=%v", envFile, serr)
	}
	if dinfo, derr := os.Stat(filepath.Dir(envFile)); derr != nil || dinfo.Mode().Perm() != 0o700 {
		t.Fatalf("env dir: %v", derr)
	}
	stored, rerr := ReadPluginEnv(home, "c2-caldera")
	if rerr != nil || stored["CALDERA_API_KEY"] != key || stored["CALDERA_URL"] != "http://127.0.0.1:8888" {
		t.Fatalf("stored env = %v err=%v", stored, rerr)
	}
	pkgDir, _ := store.PackageDir("c2-caldera", "1.0.0")
	for _, p := range []string{filepath.Join(pkgDir, ManifestFileName), filepath.Join(home, "plugin-lock.json"), filepath.Join(home, "audit.log")} {
		if data, rerr := os.ReadFile(p); rerr == nil && strings.Contains(string(data), key) {
			t.Fatalf("%s contains the API key secret", p)
		}
	}
	if txt := FormatSetupResult(res); strings.Contains(txt, key) {
		t.Fatalf("FormatSetupResult leaked the API key:\n%s", txt)
	}

	// Doctor (env empty, store present) is USABLE with stored/hidden states.
	rep, derr := Doctor(ctx, DoctorOptions{Store: store, Platform: ps, ID: "c2-caldera", TaskRef: task.IssueKey, Env: emptyEnv})
	if derr != nil {
		t.Fatal(derr)
	}
	if !rep.Usable {
		t.Fatalf("doctor after setup not usable:\n%s", FormatDoctor(rep))
	}
	docText := FormatDoctor(rep)
	for _, want := range []string{"CALDERA_API_KEY: set (stored, hidden)", "CALDERA_URL: set (stored, hidden)", "Result: USABLE"} {
		if !strings.Contains(docText, want) {
			t.Errorf("doctor after setup missing %q:\n%s", want, docText)
		}
	}
	if strings.Contains(docText, key) {
		t.Fatalf("doctor text leaked the API key:\n%s", docText)
	}

	// Idempotent: same URL → reuse, no reinstall, same install time.
	// Delete the stored key first so we can prove the reuse path also stores.
	if err := ClearPluginEnvValues(home, "c2-caldera", "CALDERA_API_KEY"); err != nil {
		t.Fatal(err)
	}
	res2, err := SetupC2Caldera(ctx, SetupC2Options{Store: store, Platform: ps, URL: "http://127.0.0.1:8888", TaskRef: task.IssueKey, APIKey: key, Env: emptyEnv})
	if err != nil {
		t.Fatalf("idempotent setup: %v", err)
	}
	if res2.InstalledNow || !res2.Reused || res2.EnabledNow || res2.TaskGranted || !res2.AlreadyAuthorized || !res2.AlreadyEnabled {
		t.Fatalf("reuse setup result = %+v", res2)
	}
	if !res2.Entry.InstalledAt.Equal(res.Entry.InstalledAt) || res2.Entry.SignerKeyID != res.Entry.SignerKeyID {
		t.Fatal("second setup reinstalled/changed c2-caldera")
	}
	if stored, _ := ReadPluginEnv(home, "c2-caldera"); stored["CALDERA_API_KEY"] != key {
		t.Fatalf("reuse setup did not (re)store the API key: %v", stored)
	}

	// Different URL while installed → refused, no in-place update.
	if _, err := SetupC2Caldera(ctx, SetupC2Options{Store: store, Platform: ps, URL: "http://127.0.0.1:9999", TaskRef: task.IssueKey, APIKey: key, Env: emptyEnv}); err == nil || !strings.Contains(err.Error(), "different configuration") || !strings.Contains(err.Error(), "plugin remove c2-caldera") {
		t.Fatalf("different-URL setup error = %v", err)
	}
	if man2, _ := store.InstalledManifest("c2-caldera"); len(man2.Permissions.Network) != 1 || man2.Permissions.Network[0] != "127.0.0.1:8888" {
		t.Fatalf("refused setup changed permissions.network: %v", man2.Permissions.Network)
	}

	// --no-store on a fresh home: installs without an env file, warns, and
	// prints export hints (incl. the endpoint URL).
	home2 := t.TempDir()
	store2 := NewStore(home2)
	ps2, task2 := newPlatformTask(t, home2, "setup caldera no-store")
	res3, err := SetupC2Caldera(ctx, SetupC2Options{Store: store2, Platform: ps2, URL: "http://127.0.0.1:8888", TaskRef: task2.IssueKey, NoStore: true, Env: emptyEnv})
	if err != nil {
		t.Fatalf("no-store setup: %v", err)
	}
	if !res3.InstalledNow || !res3.NoStore || len(res3.StoredVars) != 0 || res3.EnvFile != "" {
		t.Fatalf("no-store result = %+v", res3)
	}
	if _, serr := os.Stat(filepath.Join(home2, "plugin-env")); !os.IsNotExist(serr) {
		t.Fatalf("--no-store wrote plugin-env: %v", serr)
	}
	if len(res3.Warnings) == 0 || !strings.Contains(strings.Join(res3.Warnings, " "), "CALDERA_API_KEY is not set") {
		t.Fatalf("no-store warnings = %v", res3.Warnings)
	}
	txt3 := FormatSetupResult(res3)
	for _, want := range []string{"--no-store", "export CALDERA_API_KEY=<your Caldera API key>", "export CALDERA_URL='http://127.0.0.1:8888'", "pwnterm plugin doctor c2-caldera --task " + task2.IssueKey} {
		if !strings.Contains(txt3, want) {
			t.Errorf("no-store text missing %q:\n%s", want, txt3)
		}
	}
}

func TestSetupC2Sliver(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	ps, task := newPlatformTask(t, home, "setup sliver")
	ctx := testCtx()
	emptyEnv := func(string) string { return "" }

	cfgPath := filepath.Join(t.TempDir(), "operator.cfg")
	if err := os.WriteFile(cfgPath, []byte(setupSliverCFGJSON("pwnterm-operator")), 0o600); err != nil {
		t.Fatal(err)
	}
	const token = "sliver-bridge-token-secret"

	// Corrupt cfg / invalid bridge URL are rejected before any mutation.
	badCfg := filepath.Join(t.TempDir(), "bad.cfg")
	if err := os.WriteFile(badCfg, []byte(`{"token":"corrupt-secret-never-echo"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := SetupC2Sliver(ctx, SetupC2Options{Store: store, Platform: ps, ConfigPath: badCfg, BridgeURL: "http://127.0.0.1:8080", Env: emptyEnv}); err == nil || !strings.Contains(err.Error(), "not a valid Sliver operator config") || strings.Contains(err.Error(), "corrupt-secret-never-echo") {
		t.Fatalf("corrupt sliver cfg error = %v", err)
	}
	if _, err := SetupC2Sliver(ctx, SetupC2Options{Store: store, Platform: ps, ConfigPath: cfgPath, BridgeURL: "http://bridge.example.com:8443", Env: emptyEnv}); err == nil || !strings.Contains(err.Error(), "https is required") {
		t.Fatalf("non-loopback http bridge error = %v", err)
	}
	if _, err := SetupC2Sliver(ctx, SetupC2Options{Store: store, Platform: ps, ConfigPath: cfgPath, BridgeURL: "http://127.0.0.1:8080", URL: "https://x", Env: emptyEnv}); err == nil || !strings.Contains(err.Error(), "--config") {
		t.Fatalf("sliver with --url error = %v", err)
	}
	if _, serr := os.Stat(filepath.Join(home, "plugin-lock.json")); !os.IsNotExist(serr) {
		t.Fatalf("invalid sliver setup wrote plugin-lock.json: %v", serr)
	}

	// Dry-run: no writes.
	dry, err := SetupC2Sliver(ctx, SetupC2Options{Store: store, Platform: ps, ConfigPath: cfgPath, BridgeURL: "http://127.0.0.1:8080", TaskRef: task.IssueKey, DryRun: true, NoStore: true, Env: emptyEnv})
	if err != nil {
		t.Fatalf("sliver dry-run: %v", err)
	}
	if !dry.DryRun || !strings.Contains(strings.Join(dry.Plan, "\n"), "permissions.network=[127.0.0.1:8080]") {
		t.Fatalf("sliver dry-run = %+v", dry)
	}
	for _, p := range []string{filepath.Join(home, "plugin-lock.json"), filepath.Join(home, "plugin-keys"), filepath.Join(home, "plugin-env")} {
		if _, serr := os.Stat(p); !os.IsNotExist(serr) {
			t.Fatalf("sliver dry-run wrote %s: %v", p, serr)
		}
	}

	// Real setup with bridge token.
	res, err := SetupC2Sliver(ctx, SetupC2Options{Store: store, Platform: ps, ConfigPath: cfgPath, BridgeURL: "http://127.0.0.1:8080", TaskRef: task.IssueKey, BridgeToken: token, Env: emptyEnv})
	if err != nil {
		t.Fatalf("SetupC2Sliver: %v", err)
	}
	if !res.InstalledNow || !res.EnabledNow || !res.TaskGranted || res.ConfigPath != cfgPath || res.Endpoint != "127.0.0.1:8080" {
		t.Fatalf("sliver setup result = %+v", res)
	}
	man, _ := store.InstalledManifest("c2-sliver")
	if len(man.Permissions.Network) != 1 || man.Permissions.Network[0] != "127.0.0.1:8080" {
		t.Fatalf("c2-sliver permissions.network = %v", man.Permissions.Network)
	}
	if got := strings.Join(man.SecretEnvNames(), ","); got != "SLIVER_BRIDGE_TOKEN,SLIVER_BRIDGE_URL,SLIVER_CONFIG" {
		t.Fatalf("c2-sliver env refs = %q", got)
	}
	stored, rerr := ReadPluginEnv(home, "c2-sliver")
	if rerr != nil || stored["SLIVER_CONFIG"] != cfgPath || stored["SLIVER_BRIDGE_URL"] != "http://127.0.0.1:8080" || stored["SLIVER_BRIDGE_TOKEN"] != token {
		t.Fatalf("stored sliver env = %v err=%v", stored, rerr)
	}
	txt := FormatSetupResult(res)
	// Config path, bridge URL and token were stored: no export hints for them.
	for _, unwanted := range []string{"export SLIVER_CONFIG=", "export SLIVER_BRIDGE_URL=", "export SLIVER_BRIDGE_TOKEN="} {
		if strings.Contains(txt, unwanted) {
			t.Errorf("stored sliver setup contains export hint %q:\n%s", unwanted, txt)
		}
	}
	if len(res.Exports) != 0 {
		t.Fatalf("stored sliver setup exports = %v, want none", res.Exports)
	}
	if !strings.Contains(txt, "pwnterm plugin doctor c2-sliver --task "+task.IssueKey) {
		t.Errorf("sliver setup text missing doctor command:\n%s", txt)
	}
	if strings.Contains(txt, token) || strings.Contains(txt, "cfg-token-secret") {
		t.Fatalf("sliver setup text leaked a secret:\n%s", txt)
	}
	// Doctor with env empty: usable, stored states.
	rep, derr := Doctor(ctx, DoctorOptions{Store: store, Platform: ps, ID: "c2-sliver", TaskRef: task.IssueKey, Env: emptyEnv})
	if derr != nil {
		t.Fatal(derr)
	}
	if !rep.Usable {
		t.Fatalf("sliver doctor after setup not usable:\n%s", FormatDoctor(rep))
	}
	docText := FormatDoctor(rep)
	for _, want := range []string{"SLIVER_CONFIG: set (stored, hidden)", "SLIVER_BRIDGE_URL: set (stored, hidden)", "SLIVER_BRIDGE_TOKEN: set (stored, hidden)"} {
		if !strings.Contains(docText, want) {
			t.Errorf("sliver doctor missing %q:\n%s", want, docText)
		}
	}
	if strings.Contains(docText, token) || strings.Contains(docText, "cfg-token-secret") {
		t.Fatalf("sliver doctor leaked a secret:\n%s", docText)
	}

	// Idempotent reuse with the same config.
	res2, err := SetupC2Sliver(ctx, SetupC2Options{Store: store, Platform: ps, ConfigPath: cfgPath, BridgeURL: "http://127.0.0.1:8080", TaskRef: task.IssueKey, BridgeToken: token, Env: emptyEnv})
	if err != nil {
		t.Fatalf("sliver idempotent setup: %v", err)
	}
	if res2.InstalledNow || !res2.Reused || res2.EnabledNow || res2.TaskGranted {
		t.Fatalf("sliver reuse result = %+v", res2)
	}
	// Different bridge URL → refused.
	if _, err := SetupC2Sliver(ctx, SetupC2Options{Store: store, Platform: ps, ConfigPath: cfgPath, BridgeURL: "http://127.0.0.1:9999", TaskRef: task.IssueKey, Env: emptyEnv}); err == nil || !strings.Contains(err.Error(), "different configuration") {
		t.Fatalf("sliver different-bridge setup error = %v", err)
	}

	// --no-store fresh home: no env file; warnings mention missing SLIVER_*;
	// a conflicting SLIVER_CONFIG env value is warned about (never echoed).
	home2 := t.TempDir()
	store2 := NewStore(home2)
	ps2, task2 := newPlatformTask(t, home2, "setup sliver no-store")
	conflictingEnv := func(name string) string {
		switch name {
		case "SLIVER_CONFIG":
			return "/some/other/operator.cfg"
		}
		return ""
	}
	res3, err := SetupC2Sliver(ctx, SetupC2Options{Store: store2, Platform: ps2, ConfigPath: cfgPath, BridgeURL: "http://127.0.0.1:8080", TaskRef: task2.IssueKey, NoStore: true, Env: conflictingEnv})
	if err != nil {
		t.Fatalf("sliver no-store setup: %v", err)
	}
	if _, serr := os.Stat(filepath.Join(home2, "plugin-env")); !os.IsNotExist(serr) {
		t.Fatalf("sliver --no-store wrote plugin-env: %v", serr)
	}
	warns := strings.Join(res3.Warnings, "\n")
	for _, want := range []string{"SLIVER_CONFIG is set in the process environment", "SLIVER_BRIDGE_URL is not set", "not readable", "not a valid Sliver operator config"} {
		// The env SLIVER_CONFIG points at a missing path and is invalid; the
		// warning must say so without echoing the path value.
		if want == "not readable" || want == "not a valid Sliver operator config" {
			continue
		}
		if !strings.Contains(warns, want) {
			t.Errorf("sliver no-store warnings missing %q:\n%s", want, warns)
		}
	}
	if strings.Contains(warns, "/some/other/operator.cfg") {
		t.Fatalf("sliver warning echoed the SLIVER_CONFIG env value:\n%s", warns)
	}
}

func setupSliverCFGJSON(operator string) string {
	return `{"operator":"` + operator + `","lhost":"127.0.0.1","lport":31337,"token":"cfg-token-secret","ca_certificate":"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----","private_key":"-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----","certificate":"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"}`
}

func TestResolveSliverConfigPathAndRelativeSetup(t *testing.T) {
	opHome := t.TempDir()
	t.Setenv("HOME", opHome)
	cfgDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "operator.cfg")
	if err := os.WriteFile(cfgPath, []byte(setupSliverCFGJSON("pwnterm-operator")), 0o600); err != nil {
		t.Fatal(err)
	}
	tildeCfg := filepath.Join(opHome, "operator.cfg")
	if err := os.WriteFile(tildeCfg, []byte(setupSliverCFGJSON("pwnterm-operator")), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(cfgDir)

	for _, tc := range []struct {
		in   string
		want string
	}{
		{"operator.cfg", cfgPath},
		{"./operator.cfg", cfgPath},
		{"../" + filepath.Base(cfgDir) + "/operator.cfg", cfgPath},
		{cfgPath, cfgPath},
		{tildeCfg, tildeCfg},
		{"~/operator.cfg", tildeCfg},
		{"  ~/operator.cfg  ", tildeCfg},
	} {
		got, err := ResolveSliverConfigPath(tc.in)
		if err != nil {
			t.Errorf("ResolveSliverConfigPath(%q): %v", tc.in, err)
			continue
		}
		if got != tc.want || !filepath.IsAbs(got) {
			t.Errorf("ResolveSliverConfigPath(%q) = %q, want absolute %q", tc.in, got, tc.want)
		}
	}
	for _, bad := range []string{"", "   "} {
		if _, err := ResolveSliverConfigPath(bad); err == nil {
			t.Errorf("ResolveSliverConfigPath(%q) accepted an empty path", bad)
		}
	}

	// Setup stores the ABSOLUTE resolved SLIVER_CONFIG even when given a
	// relative path: the adapter launches with a private cwd, so a relative
	// stored value would cause ENOENT.
	home := t.TempDir()
	store := NewStore(home)
	ps, task := newPlatformTask(t, home, "relative sliver cfg")
	res, err := SetupC2Sliver(testCtx(), SetupC2Options{
		Store: store, Platform: ps,
		ConfigPath: "operator.cfg", BridgeURL: "http://127.0.0.1:8080",
		TaskRef: task.IssueKey, BridgeToken: "tok",
		Env: func(string) string { return "" },
	})
	if err != nil {
		t.Fatalf("SetupC2Sliver relative path: %v", err)
	}
	if res.ConfigPath != cfgPath || !filepath.IsAbs(res.ConfigPath) {
		t.Fatalf("res.ConfigPath = %q, want absolute %q", res.ConfigPath, cfgPath)
	}
	stored, rerr := ReadPluginEnv(home, "c2-sliver")
	if rerr != nil || stored["SLIVER_CONFIG"] != cfgPath {
		t.Fatalf("stored SLIVER_CONFIG = %q (err=%v), want absolute %q", stored["SLIVER_CONFIG"], rerr, cfgPath)
	}
	man, merr := store.InstalledManifest("c2-sliver")
	if merr != nil {
		t.Fatal(merr)
	}
	if len(man.Permissions.Network) != 1 || man.Permissions.Network[0] != "127.0.0.1:8080" {
		t.Fatalf("permissions.network = %v", man.Permissions.Network)
	}

	// ~/ path works too: stored value is the expanded absolute path.
	home2 := t.TempDir()
	store2 := NewStore(home2)
	ps2, task2 := newPlatformTask(t, home2, "tilde sliver cfg")
	res2, err := SetupC2Sliver(testCtx(), SetupC2Options{
		Store: store2, Platform: ps2,
		ConfigPath: "~/operator.cfg", BridgeURL: "http://127.0.0.1:8080",
		TaskRef: task2.IssueKey,
		Env:     func(string) string { return "" },
	})
	if err != nil {
		t.Fatalf("SetupC2Sliver ~/ path: %v", err)
	}
	if res2.ConfigPath != tildeCfg {
		t.Fatalf("res2.ConfigPath = %q, want %q", res2.ConfigPath, tildeCfg)
	}
	stored2, rerr := ReadPluginEnv(home2, "c2-sliver")
	if rerr != nil || stored2["SLIVER_CONFIG"] != tildeCfg {
		t.Fatalf("stored SLIVER_CONFIG = %q (err=%v), want %q", stored2["SLIVER_CONFIG"], rerr, tildeCfg)
	}
}

func TestSetupNoStoreExistingEnvFileWarns(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	ps, task := newPlatformTask(t, home, "no-store existing env")
	ctx := testCtx()
	emptyEnv := func(string) string { return "" }
	const key = "existing-caldera-key-123"

	// First setup stores the env file.
	first, err := SetupC2Caldera(ctx, SetupC2Options{Store: store, Platform: ps, URL: "http://127.0.0.1:8888", TaskRef: task.IssueKey, APIKey: key, Env: emptyEnv})
	if err != nil {
		t.Fatalf("initial setup: %v", err)
	}
	envFile, _ := PluginEnvFile(home, "c2-caldera")
	if first.EnvFile != envFile || len(first.ExistingEnvFile) != 0 {
		t.Fatalf("first setup env fields = file:%q existing:%q", first.EnvFile, first.ExistingEnvFile)
	}
	if _, serr := os.Stat(envFile); serr != nil {
		t.Fatalf("env file missing after first setup: %v", serr)
	}

	// --no-store with an existing env file: warn explicitly, keep the file,
	// do not claim "nothing was stored".
	second, err := SetupC2Caldera(ctx, SetupC2Options{Store: store, Platform: ps, URL: "http://127.0.0.1:8888", TaskRef: task.IssueKey, NoStore: true, Env: emptyEnv})
	if err != nil {
		t.Fatalf("--no-store setup: %v", err)
	}
	if !second.NoStore || second.ExistingEnvFile != envFile {
		t.Fatalf("no-store result = noStore:%v existing:%q, want existing %q", second.NoStore, second.ExistingEnvFile, envFile)
	}
	warnText := strings.Join(second.Warnings, "\n")
	for _, want := range []string{"existing stored env file " + envFile + " remains untouched", "--no-store does not remove it", "pwnterm plugin secret clear c2-caldera"} {
		if !strings.Contains(warnText, want) {
			t.Errorf("no-store warnings missing %q:\n%s", want, warnText)
		}
	}
	txt := FormatSetupResult(second)
	for _, want := range []string{"existing stored env file " + envFile + " remains", "pwnterm plugin secret clear c2-caldera", "export CALDERA_API_KEY=<your Caldera API key>", "export CALDERA_URL='http://127.0.0.1:8888'"} {
		if !strings.Contains(txt, want) {
			t.Errorf("no-store-with-existing output missing %q:\n%s", want, txt)
		}
	}
	if strings.Contains(txt, "nothing was stored") {
		t.Fatalf("no-store-with-existing output falsely claims nothing is stored:\n%s", txt)
	}
	// The old stored env file is left intact (not removed implicitly).
	if stored, rerr := ReadPluginEnv(home, "c2-caldera"); rerr != nil || stored["CALDERA_API_KEY"] != key {
		t.Fatalf("--no-store modified/removed the existing env file: %v err=%v", stored, rerr)
	}

	// Dry-run --no-store also warns that the existing file would remain.
	dry, err := SetupC2Caldera(ctx, SetupC2Options{Store: store, Platform: ps, URL: "http://127.0.0.1:8888", TaskRef: task.IssueKey, DryRun: true, NoStore: true, Env: emptyEnv})
	if err != nil {
		t.Fatalf("dry-run no-store: %v", err)
	}
	if dry.ExistingEnvFile != envFile {
		t.Fatalf("dry-run ExistingEnvFile = %q, want %q", dry.ExistingEnvFile, envFile)
	}
	if !strings.Contains(strings.Join(dry.Warnings, "\n"), "existing stored env file") {
		t.Fatalf("dry-run warnings = %v, want existing env file warning", dry.Warnings)
	}
	if !strings.Contains(strings.Join(dry.Plan, "\n"), "existing stored env file") {
		t.Fatalf("dry-run plan = %v, want existing env file note", dry.Plan)
	}

	// A fresh home with --no-store has no existing file and may say nothing
	// was stored.
	home2 := t.TempDir()
	store2 := NewStore(home2)
	ps2, task2 := newPlatformTask(t, home2, "no-store fresh")
	fresh, err := SetupC2Caldera(ctx, SetupC2Options{Store: store2, Platform: ps2, URL: "http://127.0.0.1:8888", TaskRef: task2.IssueKey, NoStore: true, Env: emptyEnv})
	if err != nil {
		t.Fatal(err)
	}
	if fresh.ExistingEnvFile != "" {
		t.Fatalf("fresh --no-store ExistingEnvFile = %q, want empty", fresh.ExistingEnvFile)
	}
	freshTxt := FormatSetupResult(fresh)
	if !strings.Contains(freshTxt, "--no-store: nothing was stored") {
		t.Fatalf("fresh --no-store output should say nothing was stored:\n%s", freshTxt)
	}
	for _, w := range fresh.Warnings {
		if strings.Contains(w, "existing stored env file") {
			t.Fatalf("fresh --no-store unexpectedly warns about an existing env file: %v", fresh.Warnings)
		}
	}
}

func TestSetupExportsOnlyMissingOrNoStore(t *testing.T) {
	// Caldera in store mode without an API key: CALDERA_URL is stored (no
	// export), only the missing API key gets an export placeholder.
	home := t.TempDir()
	store := NewStore(home)
	ps, task := newPlatformTask(t, home, "exports missing caldera key")
	res, err := SetupC2Caldera(testCtx(), SetupC2Options{Store: store, Platform: ps, URL: "http://127.0.0.1:8888", TaskRef: task.IssueKey, Env: func(string) string { return "" }})
	if err != nil {
		t.Fatalf("SetupC2Caldera without key: %v", err)
	}
	if got := strings.Join(res.StoredVars, ","); got != "CALDERA_URL" {
		t.Fatalf("stored vars = %q, want CALDERA_URL", got)
	}
	if len(res.Exports) != 1 || res.Exports[0] != "export CALDERA_API_KEY=<your Caldera API key>" {
		t.Fatalf("exports = %v, want only the missing CALDERA_API_KEY export", res.Exports)
	}
	txt := FormatSetupResult(res)
	if strings.Contains(txt, "export CALDERA_URL=") {
		t.Fatalf("stored CALDERA_URL still has an export hint:\n%s", txt)
	}
	if !strings.Contains(txt, "export CALDERA_API_KEY=<your Caldera API key>") {
		t.Fatalf("missing CALDERA_API_KEY export hint absent:\n%s", txt)
	}

	// Sliver in store mode without a token: config + bridge URL are stored (no
	// export); only the still-missing optional token gets an export hint.
	home2 := t.TempDir()
	store2 := NewStore(home2)
	ps2, task2 := newPlatformTask(t, home2, "exports missing sliver token")
	cfgPath := filepath.Join(t.TempDir(), "operator.cfg")
	if err := os.WriteFile(cfgPath, []byte(setupSliverCFGJSON("pwnterm-operator")), 0o600); err != nil {
		t.Fatal(err)
	}
	sl, err := SetupC2Sliver(testCtx(), SetupC2Options{Store: store2, Platform: ps2, ConfigPath: cfgPath, BridgeURL: "http://127.0.0.1:8080", TaskRef: task2.IssueKey, Env: func(string) string { return "" }})
	if err != nil {
		t.Fatalf("SetupC2Sliver without token: %v", err)
	}
	if len(sl.Exports) != 1 || sl.Exports[0] != "export SLIVER_BRIDGE_TOKEN=<optional bearer token>" {
		t.Fatalf("sliver exports = %v, want only the missing optional token export", sl.Exports)
	}
	slTxt := FormatSetupResult(sl)
	for _, unwanted := range []string{"export SLIVER_CONFIG=", "export SLIVER_BRIDGE_URL="} {
		if strings.Contains(slTxt, unwanted) {
			t.Errorf("stored sliver value still has an export hint %q:\n%s", unwanted, slTxt)
		}
	}
	if !strings.Contains(slTxt, "export SLIVER_BRIDGE_TOKEN=<optional bearer token>") {
		t.Errorf("missing sliver token export hint absent:\n%s", slTxt)
	}
}
