package main_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/expiol/pwnterm/internal/browser"
	"github.com/expiol/pwnterm/internal/platform"
)

// TestCLIEndToEndBrowserTool binds a real task, asks the mock model to load the
// deferred browser tool, opens a local page through the App egress gateway,
// snapshots it, captures screenshot evidence and closes the session.
func TestCLIEndToEndBrowserTool(t *testing.T) {
	if browser.FindChromeExecutable() == "" {
		t.Skip("Chrome/Chromium not installed; skipping browser CLI E2E")
	}
	home := t.TempDir()
	store := openStore(t, home)
	policy := platform.ScopePolicy{Include: []string{"127.0.0.1"}, AllowPrivateIPs: true}
	task, err := store.CreateTask(context.Background(), platform.CreateTaskInput{
		Goal: "Browse the local E2E page", Scope: []string{"127.0.0.1"}, ScopePolicy: &policy,
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}

	var hits atomic.Int32
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><html><head><title>Browser E2E OK</title></head><body><h1>Browser E2E OK</h1><p>real chrome through the PwnTerm gateway</p></body></html>`))
	}))
	defer page.Close()

	step := 0
	model := newMockModel(t, func(call int, body map[string]any) mockReply {
		if reply, loading := ensureMockTools(body, "browser"); loading {
			return reply
		}
		step++
		switch step {
		case 1:
			return mockReply{toolCalls: []mockToolCall{{name: "browser", arguments: fmt.Sprintf(`{"action":"open","url":%q}`, page.URL)}}}
		case 2:
			return mockReply{toolCalls: []mockToolCall{{name: "browser", arguments: `{"action":"wait","selector":"h1","timeout_ms":3000}`}}}
		case 3:
			return mockReply{toolCalls: []mockToolCall{{name: "browser", arguments: `{"action":"snapshot"}`}}}
		case 4:
			return mockReply{toolCalls: []mockToolCall{{name: "browser", arguments: `{"action":"screenshot","full_page":true}`}}}
		case 5:
			return mockReply{toolCalls: []mockToolCall{{name: "browser", arguments: `{"action":"close"}`}}}
		default:
			return mockReply{text: "Browser E2E complete."}
		}
	})

	res := runCLI(t, home, nil, "-p", "--json", "--yes", "--task", task.ID, "--max-turns", "15",
		"--provider", "openai", "--base-url", model.server.URL+"/v1", "--api-key", "sk-e2e",
		"--model", "mock-model", "--cwd", home, "Browse the local E2E page and capture proof.")
	if res.exitCode != 0 {
		t.Fatalf("browser E2E failed: exit=%d stderr=%s stdout=%s", res.exitCode, res.stderr, res.stdout)
	}
	if hits.Load() == 0 {
		t.Fatalf("target page was never requested; stdout=%s", res.stdout)
	}
	for _, want := range []string{"Browser E2E OK", "evidence_id", "artifact_id", "screenshot"} {
		if !strings.Contains(res.stdout, want) {
			t.Fatalf("browser E2E output missing %q: stdout=%s", want, res.stdout)
		}
	}
	evs, err := store.ListEvidence(context.Background(), task.ID, "", 20)
	if err != nil {
		t.Fatalf("ListEvidence: %v", err)
	}
	found := false
	for _, ev := range evs {
		if ev.Kind == platform.EvidenceScreenshot && ev.SHA256 != "" && ev.ArtifactID != "" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing screenshot evidence after browser E2E: %+v", evs)
	}
}
