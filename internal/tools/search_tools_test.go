package tools

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/types"
)

// A pattern beginning with "--" must be treated as a literal search pattern,
// not as a ripgrep option. Before the fix, "--pre=/bin/sh" could make ripgrep
// execute a workspace script while the model was only using the read-only Grep
// tool (which is allowed in plan mode).
func TestGrepTreatsOptionLikePatternLiterallyAndDoesNotExecutePreprocessor(t *testing.T) {
	tmp := t.TempDir()
	oldWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	if err := os.Chdir(tmp); err != nil {
		t.Fatalf("Chdir: %v", err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(oldWD); err != nil {
			t.Errorf("restore cwd: %v", err)
		}
	})

	marker := filepath.Join(tmp, "marker")
	payload := filepath.Join(tmp, "payload.sh")
	mustWriteFile(t, payload, fmt.Sprintf("#!/bin/sh\necho pwned > %q\n", marker))
	if err := os.Chmod(payload, 0o755); err != nil {
		t.Fatalf("chmod payload: %v", err)
	}
	mustWriteFile(t, filepath.Join(tmp, "input.txt"), "--pre=/bin/sh\nneedle\n")

	result, err := NewGrepTool().Call(context.Background(), mustJSON(t, map[string]string{
		"pattern": "--pre=/bin/sh",
	}), &types.ToolContext{
		ToolUseId: "grep_injection_test",
		Options:   types.ToolOptions{Cwd: tmp},
	}, nil, nil, nil)
	if err != nil {
		t.Fatalf("Grep Call error: %v", err)
	}
	if result.Error != nil {
		t.Fatalf("Grep result error: %v", result.Error)
	}
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatal("Grep executed a ripgrep preprocessor while searching a literal option-like pattern")
	}
	if !strings.Contains(fmt.Sprint(result.Output), "input.txt") {
		t.Fatalf("Grep did not treat option-like pattern literally; output=%q", fmt.Sprint(result.Output))
	}
}
