package tools

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/browser"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
)

func TestBrowserToolOpenSnapshotScreenshotAndEvidence(t *testing.T) {
	chrome := browser.FindChromeExecutable()
	if chrome == "" {
		t.Skip("Chrome/Chromium not installed; skipping browser tool test")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><html><head><title>Browser Tool OK</title></head><body><h1>Tool Hello</h1><div style="height:2000px"></div><script>localStorage.setItem("browser_test_key","hello"); sessionStorage.setItem("session_key","v"); document.cookie="client_cookie=abc; path=/";</script></body></html>`))
	}))
	defer srv.Close()

	ctx := context.Background()
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open platform: %v", err)
	}
	defer store.Close()
	svc := platform.NewService(store)
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "browser tool test"})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	mgr := browser.NewManager(browser.Config{
		ChromePath: chrome, Headless: true,
		UserDataDir: filepath.Join(t.TempDir(), "profile"),
		Timeout:     60 * time.Second,
	})
	defer func() { _ = mgr.CloseAll() }()
	tool := NewBrowserTool(mgr, svc, func() string { return task.ID }, "sess-browser-tool")

	call := func(args map[string]any) map[string]any {
		t.Helper()
		raw, err := json.Marshal(args)
		if err != nil {
			t.Fatalf("marshal args: %v", err)
		}
		res, err := tool.Call(ctx, raw, &types.ToolContext{ToolUseId: "tu_browser"}, nil, nil, nil)
		if err != nil {
			t.Fatalf("browser tool %v: %v", args["action"], err)
		}
		if res.Error != nil {
			t.Fatalf("browser tool %v error: %v; output=%v", args["action"], res.Error, res.Output)
		}
		var out map[string]any
		if err := json.Unmarshal([]byte(res.Output.(string)), &out); err != nil {
			t.Fatalf("decode browser output %v: %v", res.Output, err)
		}
		return out
	}

	opened := call(map[string]any{"action": "open", "url": srv.URL + "/"})
	sessionID, _ := opened["session_id"].(string)
	if sessionID == "" {
		t.Fatalf("open result = %v", opened)
	}
	snap := call(map[string]any{"action": "snapshot", "session_id": sessionID})
	if snap["title"] != "Browser Tool OK" || !strings.Contains(snap["text"].(string), "Tool Hello") {
		t.Fatalf("snapshot = %v", snap)
	}
	if ax, _ := snap["ax_text"].(string); !strings.Contains(ax, "Tool Hello") {
		t.Fatalf("snapshot accessibility tree = %q", ax)
	}
	waited := call(map[string]any{"action": "wait", "session_id": sessionID, "selector": "h1", "timeout_ms": 2000})
	if waited["status"] != "visible" {
		t.Fatalf("wait result = %v", waited)
	}
	dom := call(map[string]any{"action": "dom", "session_id": sessionID})
	if html, _ := dom["html"].(string); !strings.Contains(html, "<h1>Tool Hello</h1>") {
		t.Fatalf("dom result = %v", dom)
	}
	storage := call(map[string]any{"action": "storage", "session_id": sessionID})
	stdump, _ := json.Marshal(storage)
	for _, want := range []string{"browser_test_key", "hello", "session_key", "client_cookie"} {
		if !strings.Contains(string(stdump), want) {
			t.Fatalf("storage missing %q: %v", want, storage)
		}
	}
	scrolled := call(map[string]any{"action": "scroll", "session_id": sessionID, "delta_y": 500})
	if scrolled["status"] != "scrolled" {
		t.Fatalf("scroll result = %v", scrolled)
	}
	shot := call(map[string]any{"action": "screenshot", "session_id": sessionID, "full_page": true})
	if shot["evidence_id"] == "" || shot["artifact_id"] == "" || shot["sha256"] == "" {
		t.Fatalf("screenshot not persisted as evidence: %v", shot)
	}
	evs, err := store.ListEvidence(ctx, task.ID, "", 10)
	if err != nil {
		t.Fatalf("ListEvidence: %v", err)
	}
	found := false
	for _, ev := range evs {
		if ev.Kind == platform.EvidenceScreenshot && ev.ArtifactID == shot["artifact_id"] && ev.SHA256 == shot["sha256"] {
			found = true
		}
	}
	if !found {
		t.Fatalf("screenshot evidence missing: %+v", evs)
	}
	art, err := store.GetArtifact(ctx, shot["artifact_id"].(string))
	if err != nil || art.ByteSize == 0 {
		t.Fatalf("screenshot artifact = %+v err=%v", art, err)
	}

	if _, err := mgr.TakeControl(sessionID, "operator", time.Minute); err != nil {
		t.Fatalf("TakeControl: %v", err)
	}
	takeoverRaw, _ := json.Marshal(map[string]any{"action": "snapshot", "session_id": sessionID})
	takeoverRes, takeoverErr := tool.Call(ctx, takeoverRaw, &types.ToolContext{ToolUseId: "tu_browser_takeover"}, nil, nil, nil)
	if takeoverErr == nil && (takeoverRes == nil || takeoverRes.Error == nil) {
		t.Fatalf("agent snapshot during operator takeover unexpectedly succeeded: %+v", takeoverRes)
	}
	if takeoverRes != nil {
		if out, _ := takeoverRes.Output.(string); !strings.Contains(out, "operator takeover") {
			t.Fatalf("takeover block output = %v", takeoverRes.Output)
		}
	}
	if !mgr.ReleaseControl(sessionID) {
		t.Fatal("ReleaseControl reported no active lease")
	}

	closed := call(map[string]any{"action": "close", "session_id": sessionID})
	if closed["status"] != "closed" {
		t.Fatalf("close = %v", closed)
	}
	raw, _ := json.Marshal(map[string]any{"action": "snapshot", "session_id": sessionID})
	res, err := tool.Call(ctx, raw, &types.ToolContext{ToolUseId: "tu_browser2"}, nil, nil, nil)
	if err == nil && res.Error == nil {
		t.Fatalf("snapshot after close unexpectedly succeeded: %+v", res)
	}
}
