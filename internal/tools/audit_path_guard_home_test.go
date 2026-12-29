package tools

import (
	"os/user"
	"path/filepath"
	"testing"
)

func TestCheckBlockedOperatorPathUsesAccountHomeWhenHOMEUnset(t *testing.T) {
	t.Setenv("PWNTERM_HOME", "")
	t.Setenv("HOME", "")

	current, err := user.Current()
	if err != nil || current.HomeDir == "" {
		t.Skip("account home directory is unavailable")
	}
	if err := checkBlockedOperatorPath(filepath.Join(current.HomeDir, ".ssh", "id_rsa")); err == nil {
		t.Fatal("expected account-home .ssh path to be blocked when HOME is unset")
	}
}
