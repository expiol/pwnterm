package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"autopentest-go/internal/constants"
	"autopentest-go/internal/types"
)

func TestNewToolRegistryExposesOnlyLiveDefaultTools(t *testing.T) {
	registry := NewToolRegistry()

	got := make(map[string]int)
	for _, tool := range registry.List() {
		got[tool.Name()]++
	}

	for _, want := range []string{
		"Read",
		"Write",
		"Edit",
		"Glob",
		"Grep",
		"Bash",
		"WebFetch",
		"TodoWrite",
		"MultiEdit",
		"LSP",
		"Skill",
		"PowerShell",
		"ToolSearch",
		"TaskGet",
	} {
		if got[want] != 1 {
			t.Fatalf("tool %q count = %d, want 1", want, got[want])
		}
	}

	for _, removed := range []string{
		"WebSearch",
		"Task",
		"TaskOutput",
		"AgentOutputTool",
		"BashOutputTool",
		"TaskList",
		"TaskStop",
		"TaskUpdate",
		"ListMcpResources",
		"ReadMcpResource",
		"NotebookEdit",
		"Config",
	} {
		if got[removed] != 0 {
			t.Fatalf("tool %q count = %d, want 0", removed, got[removed])
		}
	}
}

func TestGlobToolSupportsDoublestarPatterns(t *testing.T) {
	tmp := t.TempDir()
	mustWriteFile(t, filepath.Join(tmp, "main.go"), "package main\n")
	mustWriteFile(t, filepath.Join(tmp, "internal", "tools", "tools.go"), "package tools\n")
	mustWriteFile(t, filepath.Join(tmp, "internal", "tools", "notes.txt"), "notes\n")

	tool := NewGlobTool()
	ctx := &types.ToolContext{ToolUseId: "glob_1"}
	result, err := tool.Call(context.Background(), mustJSON(t, map[string]string{
		"pattern":          "**/*.go",
		"target_directory": tmp,
	}), ctx, nil, nil, nil)
	if err != nil {
		t.Fatalf("Glob Call error: %v", err)
	}
	if result.Error != nil {
		t.Fatalf("Glob result error: %v", result.Error)
	}

	lines := nonEmptyLines(fmt.Sprint(result.Output))
	want := []string{
		filepath.Join(tmp, "internal", "tools", "tools.go"),
		filepath.Join(tmp, "main.go"),
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("glob output = %#v, want %#v", lines, want)
	}
}

func TestGlobToolRecursesSimplePatterns(t *testing.T) {
	tmp := t.TempDir()
	mustWriteFile(t, filepath.Join(tmp, "root.go"), "package root\n")
	mustWriteFile(t, filepath.Join(tmp, "deep", "nested.go"), "package deep\n")

	tool := NewGlobTool()
	result, err := tool.Call(context.Background(), mustJSON(t, map[string]string{
		"pattern":          "*.go",
		"target_directory": tmp,
	}), &types.ToolContext{ToolUseId: "glob_1"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("Glob Call error: %v", err)
	}
	lines := nonEmptyLines(fmt.Sprint(result.Output))
	if len(lines) != 2 {
		t.Fatalf("glob matched %d files, want 2: %#v", len(lines), lines)
	}
}

func TestGlobToolDefaultsToToolContextCwd(t *testing.T) {
	processCwd := t.TempDir()
	workspaceCwd := t.TempDir()
	mustWriteFile(t, filepath.Join(processCwd, "SECURITY-process.md"), "wrong root\n")
	want := filepath.Join(workspaceCwd, "SECURITY-workspace.md")
	mustWriteFile(t, want, "workspace root\n")

	originalCwd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	if err := os.Chdir(processCwd); err != nil {
		t.Fatalf("Chdir(%q): %v", processCwd, err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(originalCwd); err != nil {
			t.Errorf("restore cwd: %v", err)
		}
	})

	result, err := NewGlobTool().Call(context.Background(), mustJSON(t, map[string]string{
		"pattern": "SECURITY*",
	}), &types.ToolContext{
		ToolUseId: "glob_1",
		Options:   types.ToolOptions{Cwd: workspaceCwd},
	}, nil, nil, nil)
	if err != nil {
		t.Fatalf("Glob Call error: %v", err)
	}
	if result.Error != nil {
		t.Fatalf("Glob result error: %v", result.Error)
	}
	if got := strings.TrimSpace(fmt.Sprint(result.Output)); got != want {
		t.Fatalf("glob output = %q, want workspace match %q", got, want)
	}
}

func TestGlobToolResolvesRelativeTargetDirectoryFromToolContextCwd(t *testing.T) {
	processCwd := t.TempDir()
	workspaceCwd := t.TempDir()
	mustWriteFile(t, filepath.Join(processCwd, "docs", "SECURITY-process.md"), "wrong root\n")
	want := filepath.Join(workspaceCwd, "docs", "SECURITY-workspace.md")
	mustWriteFile(t, want, "workspace root\n")

	originalCwd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	if err := os.Chdir(processCwd); err != nil {
		t.Fatalf("Chdir(%q): %v", processCwd, err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(originalCwd); err != nil {
			t.Errorf("restore cwd: %v", err)
		}
	})

	result, err := NewGlobTool().Call(context.Background(), mustJSON(t, map[string]string{
		"pattern":          "SECURITY*",
		"target_directory": "docs",
	}), &types.ToolContext{
		ToolUseId: "glob_1",
		Options:   types.ToolOptions{Cwd: workspaceCwd},
	}, nil, nil, nil)
	if err != nil {
		t.Fatalf("Glob Call error: %v", err)
	}
	if result.Error != nil {
		t.Fatalf("Glob result error: %v", result.Error)
	}
	if got := strings.TrimSpace(fmt.Sprint(result.Output)); got != want {
		t.Fatalf("glob output = %q, want workspace match %q", got, want)
	}
}

func TestGrepToolReportsCorrectTruncatedLineCount(t *testing.T) {
	tmp := t.TempDir()
	var content strings.Builder
	for i := 0; i < constants.MaxGrepOutputLines+3; i++ {
		fmt.Fprintf(&content, "needle %d\n", i)
	}
	mustWriteFile(t, filepath.Join(tmp, "matches.txt"), content.String())

	tool := NewGrepTool()
	result, err := tool.Call(context.Background(), mustJSON(t, map[string]string{
		"pattern": "needle",
		"path":    tmp,
	}), &types.ToolContext{ToolUseId: "grep_1"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("Grep Call error: %v", err)
	}
	output := fmt.Sprint(result.Output)
	want := "... (truncated, 3 more lines)"
	if !strings.Contains(output, want) {
		t.Fatalf("grep output missing %q\n%s", want, output)
	}
}

func TestWebFetchToolKeepsHTTPAndClosesBody(t *testing.T) {
	// httptest binds to loopback, which the SSRF policy blocks by default; this
	// test exercises plain-HTTP handling, so allow local targets explicitly.
	t.Setenv("AUTOPENTEST_WEBFETCH_ALLOW_LOCAL", "1")
	var sawHTTP bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawHTTP = r.TLS == nil
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "plain http response")
	}))
	defer server.Close()

	tool := NewWebFetchTool()
	result, err := tool.Call(context.Background(), mustJSON(t, map[string][]string{
		"urls": {server.URL},
	}), &types.ToolContext{ToolUseId: "web_1"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("WebFetch Call error: %v", err)
	}
	if result.Error != nil {
		t.Fatalf("WebFetch result error: %v", result.Error)
	}
	output := fmt.Sprint(result.Output)
	if !strings.Contains(output, "plain http response") {
		t.Fatalf("web fetch output = %q, want HTTP response body", output)
	}
	if !sawHTTP {
		t.Fatal("server did not receive a plain HTTP request")
	}
}

func TestWebFetchToolClosesResponseBody(t *testing.T) {
	closed := false
	tool := NewWebFetchTool()
	tool.client = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"text/plain"}},
				Body:       &closeTrackingBody{reader: strings.NewReader("ok"), closed: &closed},
				Request:    req,
			}, nil
		}),
	}

	result, err := tool.Call(context.Background(), mustJSON(t, map[string][]string{
		"urls": {"http://example.test"},
	}), &types.ToolContext{ToolUseId: "web_1"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("WebFetch Call error: %v", err)
	}
	if result.Error != nil {
		t.Fatalf("WebFetch result error: %v", result.Error)
	}
	if !closed {
		t.Fatal("response body was not closed")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type closeTrackingBody struct {
	reader io.Reader
	closed *bool
}

func (b *closeTrackingBody) Read(p []byte) (int, error) {
	return b.reader.Read(p)
}

func (b *closeTrackingBody) Close() error {
	*b.closed = true
	return nil
}

func mustWriteFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func mustJSON(t *testing.T, value any) json.RawMessage {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal json: %v", err)
	}
	return data
}

func nonEmptyLines(value string) []string {
	raw := strings.Split(strings.TrimSpace(value), "\n")
	lines := raw[:0]
	for _, line := range raw {
		if strings.TrimSpace(line) != "" {
			lines = append(lines, line)
		}
	}
	return lines
}
