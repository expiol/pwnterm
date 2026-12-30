package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/types"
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
	probe := filepath.Join(goBin, "pwnterm-path-probe")
	if err := os.WriteFile(probe, []byte("#!/bin/sh\nprintf user-go-bin"), 0o755); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	t.Setenv("HOME", home)
	t.Setenv("PATH", "/usr/bin:/bin")
	t.Setenv("SHELL", "/bin/sh")

	result, err := NewBashTool().Call(
		context.Background(),
		json.RawMessage(`{"command":"pwnterm-path-probe"}`),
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

func TestCommandEnvironmentPreservesConfiguredPathPrecedence(t *testing.T) {
	home := t.TempDir()
	configuredBin := filepath.Join(home, "configured-bin")
	t.Setenv("HOME", home)

	env := commandEnvironment([]string{"PATH=" + configuredBin + ":/usr/bin:/bin"})
	var gotPath string
	for _, entry := range env {
		if strings.HasPrefix(entry, "PATH=") {
			gotPath = strings.TrimPrefix(entry, "PATH=")
			break
		}
	}
	parts := filepath.SplitList(gotPath)
	if len(parts) == 0 || parts[0] != configuredBin {
		t.Fatalf("PATH = %q, want configured path %q first", gotPath, configuredBin)
	}
}

func TestCommandEnvironmentUsesManagedScratchpad(t *testing.T) {
	appHome := filepath.Join(t.TempDir(), "pwnterm-home")
	t.Setenv("PWNTERM_HOME", appHome)

	env := commandEnvironment([]string{
		"PATH=/usr/bin:/bin",
		"TMPDIR=/tmp",
		"TMP=/tmp",
		"TEMP=/tmp",
	})
	want := filepath.Join(filepath.Dir(appHome), "pwnterm-home-scratchpad")
	for _, name := range []string{"PWNTERM_SCRATCHPAD", "TMPDIR", "TMP", "TEMP"} {
		if got := environmentValue(env, name); got != want {
			t.Fatalf("%s = %q, want %q", name, got, want)
		}
	}
	if info, err := os.Stat(want); err != nil || !info.IsDir() {
		t.Fatalf("managed scratchpad was not created: info=%v err=%v", info, err)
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
		// HTTPS subprocess traffic is an opaque CONNECT tunnel and is not
		// captured in the task traffic/evidence table; the description must
		// point evidence-bearing probes at the native HTTP tools.
		"opaque CONNECT tunnel",
		"not recorded as request/response traffic or evidence",
		"http_request or raw_http_request",
	} {
		if !strings.Contains(description, want) {
			t.Fatalf("description missing %q: %s", want, description)
		}
	}
	if strings.Contains(description, "DO NOT use newlines") {
		t.Fatalf("description still rejects supported multiline commands: %s", description)
	}
}

func TestBashFailureExplainsSuppressedStderr(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Bash is not the Windows command tool")
	}

	for _, command := range []string{
		"pwnterm-command-that-does-not-exist 2>/dev/null",
		"pwnterm-command-that-does-not-exist 2>/dev/null; false",
	} {
		args, err := json.Marshal(map[string]string{"command": command})
		if err != nil {
			t.Fatalf("Marshal() error = %v", err)
		}
		result, err := NewBashTool().Call(
			context.Background(),
			args,
			&types.ToolContext{ToolUseId: "bash-stderr"},
			nil,
			nil,
			nil,
		)
		if err != nil {
			t.Fatalf("Bash.Call() error = %v", err)
		}
		if result == nil || result.Error == nil {
			t.Fatalf("Bash.Call() result = %#v, want command error", result)
		}
		if !strings.Contains(result.Error.Error(), "retry without stderr suppression") {
			t.Fatalf("Bash.Call() error = %q, want stderr recovery hint for %q", result.Error, command)
		}
	}
}
