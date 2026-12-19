package mcplauncher

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/plugin"
)

// TestBuildLaunchEnvWithHomeInjectsStoredSecretsForDeclaredRefsOnly covers the
// stdio MCP launcher side of the operator plugin-env secret store: declared
// env refs only, process env precedence, stored fallback, hermetic helper
// without store, and fail-closed on a malformed/insecure store.
func TestBuildLaunchEnvWithHomeInjectsStoredSecretsForDeclaredRefsOnly(t *testing.T) {
	home := t.TempDir()
	if _, err := plugin.SetPluginEnvValues(home, "mcp-cve-kb", map[string]string{
		"DECLARED_TOKEN":  "stored-token-value",
		"UNDECLARED_VAR":  "stored-undeclared-value",
		"DECLARED_ABSENT": "",
	}); err != nil {
		t.Fatalf("SetPluginEnvValues: %v", err)
	}
	policy := plugin.LaunchPolicy{
		PluginID: "mcp-cve-kb",
		Permissions: plugin.Permissions{
			Secrets: []string{"env:DECLARED_TOKEN", "env:DECLARED_ABSENT"},
		},
	}
	envMap := map[string]string{"DECLARED_TOKEN": "env-token-value", "UNDECLARED_VAR": "env-undeclared-value"}
	lookup := func(name string) (string, bool) {
		v, ok := envMap[name]
		return v, ok
	}
	env, err := buildLaunchEnvWithHome(policy, "/private/home", "/private/tmp", home, lookup)
	if err != nil {
		t.Fatalf("buildLaunchEnvWithHome: %v", err)
	}
	joined := "\n" + strings.Join(env, "\n") + "\n"
	if !strings.Contains(joined, "\nDECLARED_TOKEN=env-token-value\n") {
		t.Fatalf("process env did not win for DECLARED_TOKEN:\n%s", joined)
	}
	for _, leak := range []string{"UNDECLARED_VAR", "stored-undeclared-value", "env-undeclared-value"} {
		if strings.Contains(joined, leak) {
			t.Fatalf("undeclared variable %q injected:\n%s", leak, joined)
		}
	}

	// Stored fallback when the process env has no value.
	empty := func(string) (string, bool) { return "", false }
	env2, err := buildLaunchEnvWithHome(policy, "/private/home", "/private/tmp", home, empty)
	if err != nil {
		t.Fatalf("buildLaunchEnvWithHome (stored): %v", err)
	}
	joined2 := "\n" + strings.Join(env2, "\n") + "\n"
	if !strings.Contains(joined2, "\nDECLARED_TOKEN=stored-token-value\n") {
		t.Fatalf("stored DECLARED_TOKEN not injected:\n%s", joined2)
	}
	if strings.Contains(joined2, "UNDECLARED_VAR") {
		t.Fatalf("undeclared stored variable injected:\n%s", joined2)
	}
	// The hermetic buildLaunchEnv helper (no PwnTerm home) never reads the store.
	envHermetic, err := buildLaunchEnv(policy, "/private/home", "/private/tmp", empty)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(envHermetic, "\n"), "stored-token-value") {
		t.Fatalf("buildLaunchEnv (no store) injected a stored value:\n%v", envHermetic)
	}

	// Malformed store → fail closed, error does not include values.
	envPath := filepath.Join(home, "plugin-env", "mcp-cve-kb.env")
	if err := os.WriteFile(envPath, []byte("NOT A VALID LINE stored-leak-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = buildLaunchEnvWithHome(policy, "/private/home", "/private/tmp", home, empty)
	if err == nil || !errors.Is(err, ErrLaunchDenied) || strings.Contains(err.Error(), "stored-leak-value") {
		t.Fatalf("malformed store error = %v, want ErrLaunchDenied without values", err)
	}
	// Insecure permissions → fail closed.
	if err := os.WriteFile(envPath, []byte("DECLARED_TOKEN=stored-token-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(envPath, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = buildLaunchEnvWithHome(policy, "/private/home", "/private/tmp", home, empty)
	if err == nil || !errors.Is(err, ErrLaunchDenied) || !strings.Contains(err.Error(), "insecure permissions") {
		t.Fatalf("insecure store error = %v", err)
	}
}
