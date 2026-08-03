package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"autopentest-go/internal/types"
)

func TestBashFindsToolsInstalledInUserGoBin(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Bash is not the Windows command tool")
	}

	home := t.TempDir()
	goBin := filepath.Join(home, "go", "bin")
	if err := os.MkdirAll(goBin, 0o755); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}
	probe := filepath.Join(goBin, "autopentest-path-probe")
	if err := os.WriteFile(probe, []byte("#!/bin/sh\nprintf user-go-bin"), 0o755); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	packageBin := filepath.Join(home, "package-bin")
	if err := os.MkdirAll(packageBin, 0o755); err != nil {
		t.Fatalf("MkdirAll() package bin error = %v", err)
	}
	if err := os.WriteFile(
		filepath.Join(packageBin, "autopentest-path-probe"),
		[]byte("#!/bin/sh\nprintf unrelated-package-command"),
		0o755,
	); err != nil {
		t.Fatalf("WriteFile() competing command error = %v", err)
	}

	t.Setenv("HOME", home)
	t.Setenv("PATH", packageBin+":/usr/bin:/bin")
	t.Setenv("SHELL", "/bin/sh")

	result, err := NewBashTool().Call(
		context.Background(),
		json.RawMessage(`{"command":"autopentest-path-probe"}`),
		&types.ToolContext{ToolUseId: "bash-path"},
		nil,
		nil,
		nil,
	)
	if err != nil {
		t.Fatalf("Bash.Call() error = %v", err)
	}
	if result == nil || result.Error != nil || result.Output != "user-go-bin" {
		t.Fatalf("Bash.Call() result = %#v, want user Go bin command output", result)
	}
}

func TestBashDescriptionMatchesDiagnosticAndMultilineBehavior(t *testing.T) {
	description, err := NewBashTool().Description(context.Background(), nil, types.ToolOptions{})
	if err != nil {
		t.Fatalf("Description() error = %v", err)
	}
	for _, want := range []string{
		"preserve stderr",
		"head -c",
		"Newlines may be used",
	} {
		if !strings.Contains(description, want) {
			t.Fatalf("description missing %q: %s", want, description)
		}
	}
	if strings.Contains(description, "DO NOT use newlines") {
		t.Fatalf("description still rejects supported multiline commands: %s", description)
	}
}
