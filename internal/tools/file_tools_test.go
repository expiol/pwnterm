package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/types"
)

func callTool(t *testing.T, tool types.Tool, input any) *types.ToolResult {
	t.Helper()
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatalf("marshal input: %v", err)
	}
	res, err := tool.Call(context.Background(), raw, &types.ToolContext{ToolUseId: "t1"}, nil, nil, func(any) {})
	if err != nil {
		t.Fatalf("%s Call err: %v", tool.Name(), err)
	}
	return res
}

func TestCappedBufferStopsAtLimit(t *testing.T) {
	buf := &cappedBuffer{limit: 10}
	n, err := buf.Write([]byte("0123456789ABCDEF"))
	if err != nil {
		t.Fatalf("Write err: %v", err)
	}
	if n != 16 {
		t.Fatalf("Write reported %d, want 16 (full length so process is not blocked)", n)
	}
	if got := string(buf.Bytes()); got != "01234BCDEF" {
		t.Fatalf("buffered %q, want first and last 5 bytes", got)
	}
	// Further writes roll the diagnostic tail while still reporting full length.
	if n, _ := buf.Write([]byte("more")); n != 4 {
		t.Fatalf("second Write reported %d, want 4", n)
	}
	if got := string(buf.Bytes()); got != "01234Fmore" {
		t.Fatalf("buffered %q after second write, want updated tail", got)
	}
}

func TestBashFailureCapturePreservesDiagnosticTailBeyondBufferLimit(t *testing.T) {
	command := fmt.Sprintf(
		`python3 -c 'import sys; sys.stdout.write("A" * %d); sys.stderr.write("\nTAIL-DIAGNOSTIC\n"); raise SystemExit(1)'`,
		maxCommandOutputBytes+1024,
	)
	result := callTool(t, NewBashTool(), map[string]any{"command": command})
	if result.Error == nil {
		t.Fatal("Bash command succeeded, want non-zero exit")
	}
	output, _ := result.Output.(string)
	if !strings.HasPrefix(output, "AAAA") || !strings.Contains(output, "TAIL-DIAGNOSTIC") {
		t.Fatalf("captured output lost head or diagnostic tail: head=%q tail=%q", output[:min(20, len(output))], output[max(0, len(output)-80):])
	}
}

func TestWriteFileAtomicReplacesContent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "atomic.txt")
	if err := os.WriteFile(path, []byte("old"), 0644); err != nil {
		t.Fatalf("seed file: %v", err)
	}
	if err := writeFileAtomic(path, []byte("new content"), 0644); err != nil {
		t.Fatalf("writeFileAtomic: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if string(data) != "new content" {
		t.Fatalf("content = %q, want %q", string(data), "new content")
	}
	// No leftover temp files in the directory.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Fatalf("leftover temp file: %s", e.Name())
		}
	}
}

func TestFileEditRejectsOversizeFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "big.bin")
	// One byte over the read cap.
	big := make([]byte, constants.MaxFileSizeToRead+1)
	if err := os.WriteFile(path, big, 0644); err != nil {
		t.Fatalf("seed big file: %v", err)
	}
	res := callTool(t, NewFileEditTool(), map[string]any{
		"file_path":  path,
		"old_string": "a",
		"new_string": "b",
	})
	if res.Error == nil {
		t.Fatal("edit of oversize file succeeded, want error")
	}
	if !strings.Contains(res.Error.Error(), "too large") {
		t.Fatalf("edit error = %v, want 'too large'", res.Error)
	}
}

func TestFileWriteReadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "note.txt")

	writeRes := callTool(t, NewFileWriteTool(), map[string]any{
		"file_path": path,
		"contents":  "line one\nline two\n",
	})
	if writeRes.Error != nil {
		t.Fatalf("write error: %v", writeRes.Error)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if string(data) != "line one\nline two\n" {
		t.Fatalf("file contents = %q", string(data))
	}

	readRes := callTool(t, NewFileReadTool(), map[string]any{"target_file": path})
	if readRes.Error != nil {
		t.Fatalf("read error: %v", readRes.Error)
	}
	out, _ := readRes.Output.(string)
	if !strings.Contains(out, "line one") || !strings.Contains(out, "1|") {
		t.Fatalf("read output missing numbered content: %q", out)
	}
}

func TestFileEditReplacesUniqueString(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f.txt")
	if err := os.WriteFile(path, []byte("alpha beta gamma"), 0644); err != nil {
		t.Fatal(err)
	}

	res := callTool(t, NewFileEditTool(), map[string]any{
		"file_path":  path,
		"old_string": "beta",
		"new_string": "BETA",
	})
	if res.Error != nil {
		t.Fatalf("edit error: %v", res.Error)
	}
	data, _ := os.ReadFile(path)
	if string(data) != "alpha BETA gamma" {
		t.Fatalf("after edit = %q", string(data))
	}
}

func TestFileEditFailsOnAmbiguousMatch(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f.txt")
	if err := os.WriteFile(path, []byte("x x x"), 0644); err != nil {
		t.Fatal(err)
	}
	res := callTool(t, NewFileEditTool(), map[string]any{
		"file_path":  path,
		"old_string": "x",
		"new_string": "y",
	})
	if res.Error == nil {
		t.Fatal("expected error for ambiguous (multi-match) edit without replace_all")
	}
}

func TestMultiEditAppliesSequentialEdits(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f.txt")
	if err := os.WriteFile(path, []byte("one two three"), 0644); err != nil {
		t.Fatal(err)
	}
	res := callTool(t, NewMultiEditTool(), map[string]any{
		"file_path": path,
		"edits": []map[string]any{
			{"old_string": "one", "new_string": "1"},
			{"old_string": "three", "new_string": "3"},
		},
	})
	if res.Error != nil {
		t.Fatalf("multiedit error: %v", res.Error)
	}
	data, _ := os.ReadFile(path)
	if string(data) != "1 two 3" {
		t.Fatalf("after multiedit = %q", string(data))
	}
}

func TestGlobToolFindsFiles(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a.go", "b.go", "c.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	res := callTool(t, NewGlobTool(), map[string]any{
		"pattern":          "*.go",
		"target_directory": dir,
	})
	if res.Error != nil {
		t.Fatalf("glob error: %v", res.Error)
	}
	out, _ := res.Output.(string)
	if !strings.Contains(out, "a.go") || !strings.Contains(out, "b.go") || strings.Contains(out, "c.txt") {
		t.Fatalf("glob output = %q, want only .go files", out)
	}
}

func TestTodoWriteToolTracksItems(t *testing.T) {
	todo := NewTodoWriteTool()
	res := callTool(t, todo, map[string]any{
		"todos": []map[string]any{
			{"id": "1", "content": "first", "status": "in_progress"},
			{"id": "2", "content": "second", "status": "pending"},
		},
	})
	if res.Error != nil {
		t.Fatalf("todo error: %v", res.Error)
	}
	if len(todo.GetTodos()) != 2 {
		t.Fatalf("GetTodos len = %d, want 2", len(todo.GetTodos()))
	}
}
