package utils

import (
	"os/user"
	"path/filepath"
	"testing"
)

func TestValidatePathUsesAccountHomeWhenHOMEUnset(t *testing.T) {
	t.Setenv("HOME", "")
	current, err := user.Current()
	if err != nil || current.HomeDir == "" {
		t.Skip("account home directory is unavailable")
	}
	pm := &PermissionManager{}
	path := filepath.Join(current.HomeDir, ".cache", "pwnterm-validate-home-test")
	if err := pm.ValidatePath(path); err != nil {
		t.Fatalf("ValidatePath(%q) = %v, want account-home path allowed", path, err)
	}
}
