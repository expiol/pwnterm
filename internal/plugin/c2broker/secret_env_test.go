package c2broker

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/plugin"
)

// TestAdapterEnvWithHomeInjectsStoredSecretsForDeclaredRefsOnly covers the C2
// launcher side of the operator plugin-env secret store: only manifest-declared
// env refs are considered, process env wins over stored, fallback to stored
// works with an empty process env, and a malformed/insecure store fails the
// launch closed without echoing values.
func TestAdapterEnvWithHomeInjectsStoredSecretsForDeclaredRefsOnly(t *testing.T) {
	home := t.TempDir()
	if _, err := plugin.SetPluginEnvValues(home, "c2-caldera", map[string]string{
		"CALDERA_API_KEY": "stored-caldera-key",
		"CALDERA_URL":     "http://127.0.0.1:8888",
		"UNDECLARED_VAR":  "stored-undeclared",
	}); err != nil {
		t.Fatalf("SetPluginEnvValues: %v", err)
	}
	pol := plugin.LaunchPolicy{
		PluginID:       "c2-caldera",
		Network:        []string{"127.0.0.1:8888"},
		SecretEnvNames: []string{"CALDERA_API_KEY", "CALDERA_URL"},
		C2:             &plugin.C2Spec{Provider: "caldera"},
	}
	t.Setenv("CALDERA_API_KEY", "env-caldera-key")
	t.Setenv("CALDERA_URL", "")
	t.Setenv("UNDECLARED_VAR", "env-undeclared")

	env, err := AdapterEnvWithHome(pol, "/tmp/private-dir", home)
	if err != nil {
		t.Fatalf("AdapterEnvWithHome: %v", err)
	}
	joined := "\n" + strings.Join(env, "\n") + "\n"
	if !strings.Contains(joined, "\nCALDERA_API_KEY=env-caldera-key\n") {
		t.Fatalf("process env did not win for CALDERA_API_KEY:\n%s", joined)
	}
	if !strings.Contains(joined, "\nCALDERA_URL=http://127.0.0.1:8888\n") {
		t.Fatalf("stored CALDERA_URL not injected when env is empty:\n%s", joined)
	}
	for _, leak := range []string{"UNDECLARED_VAR", "stored-undeclared", "env-undeclared"} {
		if strings.Contains(joined, leak) {
			t.Fatalf("undeclared variable %q was injected:\n%s", leak, joined)
		}
	}
	// The hermetic AdapterEnv helper (no store) sees only the process env key.
	envOnly := "\n" + strings.Join(AdapterEnv(pol, "/tmp/private-dir"), "\n") + "\n"
	if !strings.Contains(envOnly, "\nCALDERA_API_KEY=env-caldera-key\n") {
		t.Fatalf("AdapterEnv (env only) missing the process env key:\n%s", envOnly)
	}
	if strings.Contains(envOnly, "CALDERA_URL=") || strings.Contains(envOnly, "stored-caldera-key") {
		t.Fatalf("AdapterEnv (no store) unexpectedly injected a stored value:\n%s", envOnly)
	}

	// Empty process env → both values come from the store.
	t.Setenv("CALDERA_API_KEY", "")
	env2, err := AdapterEnvWithHome(pol, "/tmp/private-dir", home)
	if err != nil {
		t.Fatal(err)
	}
	joined2 := "\n" + strings.Join(env2, "\n") + "\n"
	if !strings.Contains(joined2, "\nCALDERA_API_KEY=stored-caldera-key\n") || !strings.Contains(joined2, "\nCALDERA_URL=http://127.0.0.1:8888\n") {
		t.Fatalf("stored fallback not injected:\n%s", joined2)
	}

	// Malformed store → fail closed (error) and no secret value in the error.
	envPath := filepath.Join(home, "plugin-env", "c2-caldera.env")
	if err := os.WriteFile(envPath, []byte("NOT A VALID LINE stored-leak-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := AdapterEnvWithHome(pol, "/tmp/private-dir", home); err == nil || strings.Contains(err.Error(), "stored-leak-value") {
		t.Fatalf("malformed store AdapterEnvWithHome error = %v", err)
	}
	// Insecure permissions also fail closed.
	if err := os.WriteFile(envPath, []byte("CALDERA_API_KEY=stored-caldera-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(envPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := AdapterEnvWithHome(pol, "/tmp/private-dir", home); err == nil || !strings.Contains(err.Error(), "insecure permissions") {
		t.Fatalf("insecure store AdapterEnvWithHome error = %v", err)
	}
}
