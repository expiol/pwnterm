package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/sandbox"
	"github.com/expiol/pwnterm/internal/types"
)

func TestBashSandboxRequiredRunsCommand(t *testing.T) {
	if err := sandbox.Available(); err != nil {
		t.Skipf("OS sandbox unavailable: %v", err)
	}
	tool := NewBashTool()
	tool.SetBashSandboxMode("required")
	res, err := tool.Call(context.Background(), json.RawMessage(`{"command":"echo PWNTERM_SANDBOX_OK","timeout":10000}`), &types.ToolContext{Options: types.ToolOptions{Cwd: t.TempDir()}}, nil, nil, nil)
	if err != nil {
		t.Fatalf("Bash sandbox Call: %v", err)
	}
	if res.Error != nil {
		t.Fatalf("Bash sandbox error: %v", res.Error)
	}
	if out := fmt.Sprint(res.Output); !strings.Contains(out, "PWNTERM_SANDBOX_OK") {
		t.Fatalf("Bash sandbox output = %q", out)
	}
}

func TestBashSandboxAllowsUserGoBin(t *testing.T) {
	if err := sandbox.Available(); err != nil {
		t.Skipf("OS sandbox unavailable: %v", err)
	}
	home := t.TempDir()
	goBin := filepath.Join(home, "go", "bin")
	if err := os.MkdirAll(goBin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(goBin, "pwnterm-sandbox-probe"), []byte("#!/bin/sh\nprintf sandbox-go-bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("PATH", "/usr/bin:/bin")
	t.Setenv("SHELL", "/bin/sh")
	tool := NewBashTool()
	tool.SetBashSandboxMode("required")
	res, err := tool.Call(context.Background(), json.RawMessage(`{"command":"pwnterm-sandbox-probe","timeout":10000}`), &types.ToolContext{ToolUseId: "bash-sandbox-go-bin"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("Bash sandbox Call: %v", err)
	}
	if res.Error != nil {
		t.Fatalf("Bash sandbox error: %v", res.Error)
	}
	if out := fmt.Sprint(res.Output); !strings.Contains(out, "sandbox-go-bin") {
		t.Fatalf("Bash sandbox output = %q", out)
	}
}
