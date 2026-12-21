package plugin

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPluginEnvStoreRoundTripPermissionsAndClear(t *testing.T) {
	home := t.TempDir()
	path, err := SetPluginEnvValues(home, "c2-caldera", map[string]string{
		"CALDERA_API_KEY": "super-secret-value",
		"CALDERA_URL":     "https://caldera.example:8443",
	})
	if err != nil {
		t.Fatalf("SetPluginEnvValues: %v", err)
	}
	wantPath := filepath.Join(home, "plugin-env", "c2-caldera.env")
	if path != wantPath {
		t.Fatalf("env path = %q, want %q", path, wantPath)
	}
	if info, serr := os.Stat(path); serr != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("env file mode = %v err=%v, want 0600", info.Mode().Perm(), serr)
	}
	if dinfo, derr := os.Stat(filepath.Dir(path)); derr != nil || dinfo.Mode().Perm() != 0o700 {
		t.Fatalf("env dir mode = %v err=%v, want 0700", dinfo.Mode().Perm(), derr)
	}
	// No leftover temp files (atomic write cleanup).
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 || entries[0].Name() != "c2-caldera.env" {
		t.Fatalf("plugin-env dir entries = %v, want only c2-caldera.env", entries)
	}
	got, err := ReadPluginEnv(home, "c2-caldera")
	if err != nil {
		t.Fatalf("ReadPluginEnv: %v", err)
	}
	if got["CALDERA_API_KEY"] != "super-secret-value" || got["CALDERA_URL"] != "https://caldera.example:8443" {
		t.Fatalf("round trip = %v", got)
	}
	// Merge: existing values are preserved, empty value deletes.
	if _, err := SetPluginEnvValues(home, "c2-caldera", map[string]string{"SLIVER_BRIDGE_TOKEN": "tok", "CALDERA_URL": ""}); err != nil {
		t.Fatal(err)
	}
	got, _ = ReadPluginEnv(home, "c2-caldera")
	if got["CALDERA_API_KEY"] != "super-secret-value" || got["SLIVER_BRIDGE_TOKEN"] != "tok" {
		t.Fatalf("merged env = %v", got)
	}
	if _, ok := got["CALDERA_URL"]; ok {
		t.Fatalf("empty value did not delete CALDERA_URL: %v", got)
	}
	// Clear one, then clear all (empty name and zero names both mean all).
	if err := ClearPluginEnvValues(home, "c2-caldera", "SLIVER_BRIDGE_TOKEN"); err != nil {
		t.Fatal(err)
	}
	if got, _ = ReadPluginEnv(home, "c2-caldera"); len(got) != 1 || got["CALDERA_API_KEY"] != "super-secret-value" {
		t.Fatalf("after clear one = %v", got)
	}
	if err := ClearPluginEnvValues(home, "c2-caldera", ""); err != nil {
		t.Fatal(err)
	}
	if _, serr := os.Stat(path); !os.IsNotExist(serr) {
		t.Fatalf("clear-all (empty name) left the env file: %v", serr)
	}
	// Idempotent clear of missing file.
	if err := ClearPluginEnvValues(home, "c2-caldera"); err != nil {
		t.Fatalf("clear missing: %v", err)
	}
	// A new store writes a fresh file again.
	if _, err := SetPluginEnvValues(home, "c2-caldera", map[string]string{"CALDERA_API_KEY": "again"}); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPluginEnv(home, "c2-caldera"); err != nil {
		t.Fatal(err)
	}
}

func TestPluginEnvStoreValidationAndSymlinkSafety(t *testing.T) {
	home := t.TempDir()
	// Invalid env names / multiline values are rejected and never echoed.
	for _, name := range []string{"", "1BAD", "bad-name", "bad name", "PATH\n", "A;rm"} {
		if _, err := SetPluginEnvValues(home, "c2-caldera", map[string]string{name: "x"}); err == nil {
			t.Errorf("SetPluginEnvValues accepted invalid env name %q", name)
		}
	}
	for _, value := range []string{"line1\nline2", "a\rb", "nul\x00byte"} {
		err := error(nil)
		_, err = SetPluginEnvValues(home, "c2-caldera", map[string]string{"CALDERA_API_KEY": value})
		if err == nil || !strings.Contains(err.Error(), "newline/NUL") {
			t.Errorf("SetPluginEnvValues accepted multiline value %q: err=%v", value, err)
		}
		if err != nil && strings.Contains(err.Error(), value) {
			t.Errorf("error echoed the secret value: %v", err)
		}
	}

	// Insecure permissions are refused (fail closed) and the error has no value.
	path, _ := PluginEnvFile(home, "c2-caldera")
	if _, err := SetPluginEnvValues(home, "c2-caldera", map[string]string{"CALDERA_API_KEY": "perm-secret-123"}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPluginEnv(home, "c2-caldera"); err == nil || !strings.Contains(err.Error(), "insecure permissions") || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("ReadPluginEnv insecure perms error = %v", err)
	} else if strings.Contains(err.Error(), "perm-secret-123") {
		t.Fatalf("permission error echoed a value: %v", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}

	// Malformed file: error names the line/key, never the value.
	if err := os.WriteFile(path, []byte("GOOD_KEY=ok\nTHIS_IS_NOT_VALID_SECRET_LINE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPluginEnv(home, "c2-caldera"); err == nil || !strings.Contains(err.Error(), "line 2") || strings.Contains(err.Error(), "THIS_IS_NOT_VALID_SECRET_LINE") {
		t.Fatalf("malformed env error = %v", err)
	}
	if err := os.WriteFile(path, []byte("A=1\nA=2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPluginEnv(home, "c2-caldera"); err == nil || !strings.Contains(err.Error(), "duplicate variable A") {
		t.Fatalf("duplicate env error = %v", err)
	}
	// Comments/blank lines are ignored; '#' after '=' is part of the value.
	if err := os.WriteFile(path, []byte("# comment\n\nCALDERA_API_KEY=abc#def\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadPluginEnv(home, "c2-caldera"); err != nil || got["CALDERA_API_KEY"] != "abc#def" {
		t.Fatalf("comment parse = %v err=%v", got, err)
	}

	// Symlink env file is refused (and never followed).
	victim := filepath.Join(t.TempDir(), "victim.txt")
	if err := os.WriteFile(victim, []byte("CALDERA_API_KEY=stolen-from-victim\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, path); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPluginEnv(home, "c2-caldera"); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("symlink env error = %v", err)
	}
	// Writes also fail closed over a symlink: the link and its target are left
	// untouched (no write through the symlink).
	if _, err := SetPluginEnvValues(home, "c2-caldera", map[string]string{"CALDERA_API_KEY": "new"}); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("SetPluginEnvValues over symlink error = %v, want symlink refusal", err)
	}
	if data, _ := os.ReadFile(victim); string(data) != "CALDERA_API_KEY=stolen-from-victim\n" {
		t.Fatalf("SetPluginEnvValues wrote through the symlink: %q", data)
	}
	if info, lerr := os.Lstat(path); lerr != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink was unexpectedly replaced: %v err=%v", info.Mode(), lerr)
	}

	// A symlinked plugin-env directory is refused for writes.
	home2 := t.TempDir()
	realDir := t.TempDir()
	if err := os.Symlink(realDir, filepath.Join(home2, "plugin-env")); err != nil {
		t.Fatal(err)
	}
	if _, err := SetPluginEnvValues(home2, "c2-caldera", map[string]string{"CALDERA_API_KEY": "x"}); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("symlinked plugin-env dir write error = %v", err)
	}
	// Invalid plugin ids never produce a path.
	if _, err := PluginEnvFile(home, "../escape"); err == nil {
		t.Fatal("PluginEnvFile accepted a traversal id")
	}
}

func TestResolvePluginSecretEnvPrecedenceAndDeclaredOnly(t *testing.T) {
	home := t.TempDir()
	if _, err := SetPluginEnvValues(home, "c2-caldera", map[string]string{
		"CALDERA_API_KEY": "stored-key",
		"CALDERA_URL":     "http://127.0.0.1:8888",
		"UNDECLARED_VAR":  "must-not-be-injected",
	}); err != nil {
		t.Fatal(err)
	}
	envMap := map[string]string{"CALDERA_API_KEY": "env-key", "UNDECLARED_VAR": "env-undeclared"}
	lookup := func(name string) (string, bool) {
		v, ok := envMap[name]
		return v, ok
	}
	// ONLY the declared names passed in are read/resolved; env wins over stored.
	got, err := ResolveAdapterSecretEnv(home, "c2-caldera", []string{"CALDERA_API_KEY", "CALDERA_URL", "MISSING_VAR", "CALDERA_API_KEY"}, lookup)
	if err != nil {
		t.Fatalf("ResolveAdapterSecretEnv: %v", err)
	}
	want := []string{"CALDERA_API_KEY=env-key", "CALDERA_URL=http://127.0.0.1:8888"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("resolved = %v, want %v", got, want)
	}
	for _, kv := range got {
		if strings.Contains(kv, "UNDECLARED_VAR") || strings.Contains(kv, "must-not-be-injected") {
			t.Fatalf("undeclared variable was injected: %v", got)
		}
	}

	// States: env > stored > missing.
	states, err := PluginSecretStates(home, "c2-caldera", []string{"CALDERA_API_KEY", "CALDERA_URL", "MISSING_VAR"}, lookup)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]string{}
	for _, st := range states {
		byName[st.Name] = st.State
	}
	if byName["CALDERA_API_KEY"] != "set (env)" || byName["CALDERA_URL"] != "set (stored, hidden)" || byName["MISSING_VAR"] != "not set" {
		t.Fatalf("secret states = %v", byName)
	}
	// ResolvePluginSecret reports source + never returns unrelated keys.
	val, src, err := ResolvePluginSecret(home, "c2-caldera", "CALDERA_URL", lookup)
	if err != nil || val != "http://127.0.0.1:8888" || src != SecretSourceStored {
		t.Fatalf("ResolvePluginSecret stored = %q %q err=%v", val, src, err)
	}
	if _, _, err := ResolvePluginSecret(home, "c2-caldera", "UNDECLARED_VAR", lookup); err != nil {
		t.Fatalf("explicit lookup of another var should still resolve only that name: %v", err)
	}

	// Malformed store fails closed (error, no values) instead of silently
	// skipping stored secrets.
	path, _ := PluginEnvFile(home, "c2-caldera")
	if err := os.WriteFile(path, []byte("NOT A VALID LINE stored-secret-xyz\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveAdapterSecretEnv(home, "c2-caldera", []string{"CALDERA_API_KEY"}, lookup); err == nil || strings.Contains(err.Error(), "stored-secret-xyz") {
		t.Fatalf("malformed store ResolveAdapterSecretEnv error = %v", err)
	}
	if _, err := ResolveAdapterSecretEnv(home, "c2-caldera", []string{"CALDERA_API_KEY"}, nil); err == nil {
		t.Fatal("ResolveAdapterSecretEnv with nil lookup accepted a malformed store")
	}
}

func TestStoreRemoveCleansPluginEnv(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	entry := installPlaybook(t, store, "env-clean-playbook")
	if _, err := SetPluginEnvValues(home, "env-clean-playbook", map[string]string{"SOME_DECLARED_VAR": "value"}); err != nil {
		t.Fatal(err)
	}
	path, _ := PluginEnvFile(home, "env-clean-playbook")
	if _, serr := os.Stat(path); serr != nil {
		t.Fatalf("env file not created: %v", serr)
	}
	if err := store.Remove(entry.ID); err != nil {
		t.Fatalf("Store.Remove: %v", err)
	}
	if _, serr := os.Stat(path); !os.IsNotExist(serr) {
		t.Fatalf("Store.Remove left the plugin-env file behind: %v", serr)
	}
	// Removing an id with no env file is fine.
	if err := RemovePluginEnv(home, "none-such"); err != nil {
		t.Fatalf("RemovePluginEnv missing: %v", err)
	}
}

func TestPluginEnvFileErrorsAreValueFree(t *testing.T) {
	// A value-bearing error from a big/malformed file must never include the
	// secret value; only keys/line numbers/paths.
	home := t.TempDir()
	path, _ := PluginEnvFile(home, "c2-caldera")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	const secret = "TOP-SECRET-VALUE-9f8e7d"
	if err := os.WriteFile(path, []byte("CALDERA_API_KEY="+secret+"\nBAD-NAME=leak\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPluginEnv(home, "c2-caldera"); err == nil || strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "leak") {
		t.Fatalf("ReadPluginEnv error = %v", err)
	}
}

func TestPluginEnvParentDirSafety(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, PluginEnvDirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "c2-caldera.env")
	if err := os.WriteFile(path, []byte("CALDERA_API_KEY=parent-dir-secret-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Happy path: 0700 dir + 0600 file.
	if got, err := ReadPluginEnv(home, "c2-caldera"); err != nil || got["CALDERA_API_KEY"] != "parent-dir-secret-value" {
		t.Fatalf("ReadPluginEnv baseline = %v err=%v", got, err)
	}

	// Parent dir with group/other bits must be rejected by ReadPluginEnv (same
	// rule as the write path), and the error must not echo secret values.
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPluginEnv(home, "c2-caldera"); err == nil || !strings.Contains(err.Error(), "plugin env directory") || !strings.Contains(err.Error(), "insecure permissions") || !strings.Contains(err.Error(), "chmod 700") {
		t.Fatalf("ReadPluginEnv with 0755 plugin-env dir error = %v", err)
	} else if strings.Contains(err.Error(), "parent-dir-secret-value") {
		t.Fatalf("parent dir permission error echoed a value: %v", err)
	}
	// The write path refuses the insecure parent too (no silent chmod fix).
	if _, err := SetPluginEnvValues(home, "c2-caldera", map[string]string{"CALDERA_API_KEY": "new"}); err == nil || !strings.Contains(err.Error(), "insecure permissions") {
		t.Fatalf("SetPluginEnvValues with 0755 plugin-env dir error = %v", err)
	}
	// Clear-all and Remove also refuse to operate through an insecure dir.
	if err := ClearPluginEnvValues(home, "c2-caldera"); err == nil || !strings.Contains(err.Error(), "insecure permissions") {
		t.Fatalf("ClearPluginEnvValues with 0755 plugin-env dir error = %v", err)
	}
	if err := RemovePluginEnv(home, "c2-caldera"); err == nil || !strings.Contains(err.Error(), "insecure permissions") {
		t.Fatalf("RemovePluginEnv with 0755 plugin-env dir error = %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPluginEnv(home, "c2-caldera"); err != nil {
		t.Fatalf("ReadPluginEnv after chmod 700: %v", err)
	}

	// Parent dir is a symlink: rejected, even if target is 0700 and the file
	// looks valid.
	home2 := t.TempDir()
	target := t.TempDir()
	if err := os.Chmod(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "c2-caldera.env"), []byte("CALDERA_API_KEY=symlink-target-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(home2, PluginEnvDirName)); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPluginEnv(home2, "c2-caldera"); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("ReadPluginEnv with symlinked plugin-env dir error = %v", err)
	} else if strings.Contains(err.Error(), "symlink-target-secret") {
		t.Fatalf("symlink parent error echoed a value: %v", err)
	}
	if _, err := SetPluginEnvValues(home2, "c2-caldera", map[string]string{"CALDERA_API_KEY": "new"}); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("SetPluginEnvValues with symlinked plugin-env dir error = %v", err)
	}

	// Parent path exists but is a regular file.
	home3 := t.TempDir()
	if err := os.WriteFile(filepath.Join(home3, PluginEnvDirName), []byte("not a dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPluginEnv(home3, "c2-caldera"); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("ReadPluginEnv with file as plugin-env dir error = %v", err)
	}

	// Missing plugin-env dir is fine (nothing stored).
	if got, err := ReadPluginEnv(t.TempDir(), "c2-caldera"); err != nil || len(got) != 0 {
		t.Fatalf("ReadPluginEnv missing dir = %v err=%v, want empty+nil", got, err)
	}
}
