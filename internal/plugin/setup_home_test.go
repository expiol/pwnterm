package plugin

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveSliverConfigPathUsesAccountHomeWhenHOMEUnset(t *testing.T) {
	t.Setenv("HOME", "")
	got, err := ResolveSliverConfigPathIn("", "~/sliver-home-test.cfg", false)
	if err != nil {
		t.Fatalf("ResolveSliverConfigPathIn: %v", err)
	}
	if !filepath.IsAbs(got) || strings.HasPrefix(got, "~") {
		t.Fatalf("expected an absolute expanded path, got %q", got)
	}
	if filepath.Base(got) != "sliver-home-test.cfg" {
		t.Fatalf("unexpected base name in %q", got)
	}
}
