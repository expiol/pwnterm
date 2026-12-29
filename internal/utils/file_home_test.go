package utils

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestExpandPathUsesAccountHomeWhenHOMEUnset(t *testing.T) {
	t.Setenv("HOME", "")
	got := ExpandPath("~/pwnterm-home-test")
	if !filepath.IsAbs(got) {
		t.Fatalf("ExpandPath returned non-absolute path %q with HOME unset", got)
	}
	if strings.HasPrefix(got, "~") {
		t.Fatalf("ExpandPath did not expand ~ with HOME unset: %q", got)
	}
}
