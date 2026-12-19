package tools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/browser"
	"github.com/expiol/pwnterm/internal/fleet"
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

func callBrowserTool(t *testing.T, tool *BrowserTool, args map[string]any) (*types.ToolResult, error) {
	t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatalf("marshal args %v: %v", args, err)
	}
	return tool.Call(context.Background(), raw, &types.ToolContext{ToolUseId: "tu_browser"}, nil, nil, nil)
}

func callBrowserToolOK(t *testing.T, tool *BrowserTool, args map[string]any) map[string]any {
	t.Helper()
	res, err := callBrowserTool(t, tool, args)
	if err != nil {
		t.Fatalf("browser tool %v: %v", args["action"], err)
	}
	if res == nil || res.Error != nil {
		t.Fatalf("browser tool %v error: %v; output=%v", args["action"], res, res.Output)
	}
	out, ok := res.Output.(string)
	if !ok {
		t.Fatalf("browser tool %v output type = %T", args["action"], res.Output)
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("decode browser output %v: %v", res.Output, err)
	}
	return decoded
}

func callBrowserToolFail(t *testing.T, tool *BrowserTool, args map[string]any) string {
	t.Helper()
	res, err := callBrowserTool(t, tool, args)
	if err != nil {
		t.Fatalf("browser tool %v returned transport error: %v", args["action"], err)
	}
	if res == nil || res.Error == nil {
		t.Fatalf("browser tool %v unexpectedly succeeded: %+v", args["action"], res)
	}
	out, _ := res.Output.(string)
	return out
}

// waitBrowserToolTitle polls snapshot until the active tab has loaded want.
func waitBrowserToolTitle(t *testing.T, tool *BrowserTool, args map[string]any, want string) map[string]any {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var last map[string]any
	for {
		last = callBrowserToolOK(t, tool, args)
		if last["title"] == want {
			return last
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for active tab title %q; last snapshot=%v", want, last)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func toolCookiesByName(out map[string]any) map[string]map[string]any {
	byName := make(map[string]map[string]any)
	list, _ := out["cookies"].([]any)
	for _, item := range list {
		if m, ok := item.(map[string]any); ok {
			if name, _ := m["name"].(string); name != "" {
				byName[name] = m
			}
		}
	}
	return byName
}

func TestBrowserToolMultiTab(t *testing.T) {
	chrome := browser.FindChromeExecutable()
	if chrome == "" {
		t.Skip("Chrome/Chromium not installed; skipping browser tool multi-tab test")
	}
	pages := map[string][2]string{
		"/one":   {"Tool Tab One", "TOOL-ONE"},
		"/two":   {"Tool Tab Two", "TOOL-TWO"},
		"/three": {"Tool Tab Three", "TOOL-THREE"},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := pages[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html><html><head><title>%s</title></head><body><h1>%s</h1><div style="height:300px">tab</div></body></html>`, p[0], p[1])
	}))
	defer srv.Close()

	mgr := browser.NewManager(browser.Config{
		ChromePath: chrome, Headless: true,
		UserDataDir: filepath.Join(t.TempDir(), "profile"),
		Timeout:     60 * time.Second,
	})
	defer func() { _ = mgr.CloseAll() }()
	tool := NewBrowserTool(mgr, nil, nil, "sess-browser-tool")

	opened := callBrowserToolOK(t, tool, map[string]any{"action": "open", "url": srv.URL + "/one"})
	sessionID, _ := opened["session_id"].(string)
	if sessionID == "" || opened["tab_id"] != "tab-1" {
		t.Fatalf("open result = %v", opened)
	}
	snap := waitBrowserToolTitle(t, tool, map[string]any{"action": "snapshot", "session_id": sessionID}, "Tool Tab One")
	if snap["tab_id"] != "tab-1" || !strings.Contains(snap["text"].(string), "TOOL-ONE") {
		t.Fatalf("tab-1 snapshot = %v", snap)
	}

	tabs := callBrowserToolOK(t, tool, map[string]any{"action": "tabs", "session_id": sessionID})
	if tabs["active_tab_id"] != "tab-1" {
		t.Fatalf("tabs active_tab_id = %v", tabs["active_tab_id"])
	}
	tabList, _ := tabs["tabs"].([]any)
	if len(tabList) != 1 {
		t.Fatalf("initial tabs = %v", tabs)
	}
	firstTab, _ := tabList[0].(map[string]any)
	if firstTab["tab_id"] != "tab-1" || firstTab["active"] != true || firstTab["url"] != srv.URL+"/one" || firstTab["title"] != "Tool Tab One" {
		t.Fatalf("initial tab-1 = %v", firstTab)
	}

	// new_tab opens, navigates and activates a second tab.
	newTab := callBrowserToolOK(t, tool, map[string]any{"action": "new_tab", "session_id": sessionID, "url": srv.URL + "/two"})
	if newTab["status"] != "opened" || newTab["tab_id"] != "tab-2" || newTab["active_tab_id"] != "tab-2" {
		t.Fatalf("new_tab result = %v", newTab)
	}
	snap = waitBrowserToolTitle(t, tool, map[string]any{"action": "snapshot", "session_id": sessionID}, "Tool Tab Two")
	if snap["tab_id"] != "tab-2" || !strings.Contains(snap["text"].(string), "TOOL-TWO") {
		t.Fatalf("active snapshot after new_tab = %v", snap)
	}
	tabs = callBrowserToolOK(t, tool, map[string]any{"action": "tabs", "session_id": sessionID})
	if tabs["active_tab_id"] != "tab-2" {
		t.Fatalf("tabs active_tab_id after new_tab = %v", tabs["active_tab_id"])
	}
	if tabList, _ := tabs["tabs"].([]any); len(tabList) != 2 {
		t.Fatalf("tabs after new_tab = %v", tabs)
	}

	// switching changes which tab snapshot, navigate and screenshot target.
	switched := callBrowserToolOK(t, tool, map[string]any{"action": "switch_tab", "session_id": sessionID, "tab_id": "tab-1"})
	if switched["status"] != "switched" || switched["active_tab_id"] != "tab-1" {
		t.Fatalf("switch_tab result = %v", switched)
	}
	snap = waitBrowserToolTitle(t, tool, map[string]any{"action": "snapshot", "session_id": sessionID}, "Tool Tab One")
	if snap["tab_id"] != "tab-1" {
		t.Fatalf("snapshot after switch_tab = %v", snap)
	}
	shot := callBrowserToolOK(t, tool, map[string]any{"action": "screenshot", "session_id": sessionID})
	if shot["tab_id"] != "tab-1" || shot["screenshot_path"] == "" {
		t.Fatalf("screenshot after switch_tab = %v", shot)
	}

	switched = callBrowserToolOK(t, tool, map[string]any{"action": "switch_tab", "session_id": sessionID, "tab_id": "tab-2"})
	if switched["active_tab_id"] != "tab-2" {
		t.Fatalf("switch back to tab-2 = %v", switched)
	}
	nav := callBrowserToolOK(t, tool, map[string]any{"action": "navigate", "session_id": sessionID, "url": srv.URL + "/three"})
	if nav["tab_id"] != "tab-2" || nav["status"] != "navigated" {
		t.Fatalf("navigate on active tab-2 = %v", nav)
	}
	snap = waitBrowserToolTitle(t, tool, map[string]any{"action": "snapshot", "session_id": sessionID}, "Tool Tab Three")
	if snap["tab_id"] != "tab-2" {
		t.Fatalf("snapshot after navigate = %v", snap)
	}
	tabs = callBrowserToolOK(t, tool, map[string]any{"action": "tabs", "session_id": sessionID})
	tabList, _ = tabs["tabs"].([]any)
	if len(tabList) != 2 {
		t.Fatalf("tabs after navigate = %v", tabs)
	}
	byID := map[string]map[string]any{}
	for _, item := range tabList {
		if m, ok := item.(map[string]any); ok {
			byID[m["tab_id"].(string)] = m
		}
	}
	if byID["tab-1"]["url"] != srv.URL+"/one" || byID["tab-1"]["title"] != "Tool Tab One" || byID["tab-1"]["active"] != false {
		t.Fatalf("tab-1 after tab-2 navigate = %v", byID["tab-1"])
	}
	if byID["tab-2"]["url"] != srv.URL+"/three" || byID["tab-2"]["title"] != "Tool Tab Three" || byID["tab-2"]["active"] != true {
		t.Fatalf("tab-2 after navigate = %v", byID["tab-2"])
	}

	// closing the active tab falls back to the remaining tab.
	closedTab := callBrowserToolOK(t, tool, map[string]any{"action": "close_tab", "session_id": sessionID, "tab_id": "tab-2"})
	if closedTab["status"] != "closed" || closedTab["tab_id"] != "tab-2" || closedTab["active_tab_id"] != "tab-1" {
		t.Fatalf("close_tab tab-2 = %v", closedTab)
	}
	snap = waitBrowserToolTitle(t, tool, map[string]any{"action": "snapshot", "session_id": sessionID}, "Tool Tab One")
	if snap["tab_id"] != "tab-1" {
		t.Fatalf("snapshot after closing active tab = %v", snap)
	}

	// the last tab is protected with a clear error.
	lastErr := callBrowserToolFail(t, tool, map[string]any{"action": "close_tab", "session_id": sessionID, "tab_id": "tab-1"})
	if !strings.Contains(lastErr, "last browser tab") || !strings.Contains(lastErr, "action=close") {
		t.Fatalf("closing last tab error = %q", lastErr)
	}
	tabs = callBrowserToolOK(t, tool, map[string]any{"action": "tabs", "session_id": sessionID})
	if tabList, _ := tabs["tabs"].([]any); len(tabList) != 1 {
		t.Fatalf("tabs after refused last-tab close = %v", tabs)
	}

	// required/unknown tab ids.
	for _, action := range []string{"switch_tab", "close_tab"} {
		out := callBrowserToolFail(t, tool, map[string]any{"action": action, "session_id": sessionID})
		if !strings.Contains(out, "requires tab_id") {
			t.Fatalf("%s without tab_id error = %q", action, out)
		}
		out = callBrowserToolFail(t, tool, map[string]any{"action": action, "session_id": sessionID, "tab_id": "tab-999"})
		if !strings.Contains(out, "not found") {
			t.Fatalf("%s unknown tab error = %q", action, out)
		}
	}

	// new_tab without url creates a blank tab with the next stable id.
	blankTab := callBrowserToolOK(t, tool, map[string]any{"action": "new_tab", "session_id": sessionID})
	if blankTab["tab_id"] != "tab-3" || blankTab["active_tab_id"] != "tab-3" {
		t.Fatalf("blank new_tab = %v", blankTab)
	}
	blank := callBrowserToolOK(t, tool, map[string]any{"action": "snapshot", "session_id": sessionID})
	if blank["tab_id"] != "tab-3" || blank["url"] != "about:blank" {
		t.Fatalf("blank tab snapshot = %v", blank)
	}

	if closed := callBrowserToolOK(t, tool, map[string]any{"action": "close", "session_id": sessionID}); closed["status"] != "closed" {
		t.Fatalf("close session = %v", closed)
	}
}

func TestBrowserToolCookies(t *testing.T) {
	chrome := browser.FindChromeExecutable()
	if chrome == "" {
		t.Skip("Chrome/Chromium not installed; skipping browser tool cookie test")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/set" {
			http.NotFound(w, r)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "tool_sid", Value: "tool-secret", Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode})
		http.SetCookie(w, &http.Cookie{Name: "tool_visible", Value: "tool-visible-value", Path: "/"})
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><html><head><title>Tool Cookie Page</title></head><body><h1>cookies</h1></body></html>`))
	}))
	defer srv.Close()

	mgr := browser.NewManager(browser.Config{
		ChromePath: chrome, Headless: true,
		UserDataDir: filepath.Join(t.TempDir(), "profile"),
		Timeout:     60 * time.Second,
	})
	defer func() { _ = mgr.CloseAll() }()
	tool := NewBrowserTool(mgr, nil, nil, "sess-browser-tool")

	opened := callBrowserToolOK(t, tool, map[string]any{"action": "open", "url": srv.URL + "/set"})
	sessionID, _ := opened["session_id"].(string)
	waitBrowserToolTitle(t, tool, map[string]any{"action": "snapshot", "session_id": sessionID}, "Tool Cookie Page")

	listed := callBrowserToolOK(t, tool, map[string]any{"action": "cookies", "session_id": sessionID})
	byName := toolCookiesByName(listed)
	sid, ok := byName["tool_sid"]
	if !ok {
		t.Fatalf("HttpOnly cookie tool_sid missing from cookies action: %v", listed)
	}
	if sid["value"] != "tool-secret" || sid["httpOnly"] != true || sid["domain"] != "127.0.0.1" || sid["path"] != "/" || sid["sameSite"] != "Lax" {
		t.Fatalf("tool_sid = %v", sid)
	}
	if _, ok := byName["tool_visible"]; !ok {
		t.Fatalf("tool_visible missing from cookies action: %v", listed)
	}
	if listed["total"] != float64(len(byName)) || listed["count"] != float64(len(byName)) || listed["truncated"] != false {
		t.Fatalf("cookies counts = %v", listed)
	}

	// cookie_set adds an HttpOnly cookie; its value is not echoed in the result.
	setRes, err := callBrowserTool(t, tool, map[string]any{
		"action": "cookie_set", "session_id": sessionID,
		"name": "tool_added", "value": "tool-added-secret",
		"url": srv.URL + "/", "path": "/", "http_only": true, "secure": false, "same_site": "Strict",
	})
	if err != nil || setRes == nil || setRes.Error != nil {
		t.Fatalf("cookie_set failed: res=%+v err=%v", setRes, err)
	}
	setOut, _ := setRes.Output.(string)
	if strings.Contains(setOut, "tool-added-secret") {
		t.Fatalf("cookie_set result echoed the cookie value: %s", setOut)
	}
	var setDecoded map[string]any
	if err := json.Unmarshal([]byte(setOut), &setDecoded); err != nil || setDecoded["status"] != "set" || setDecoded["name"] != "tool_added" {
		t.Fatalf("cookie_set result = %s (err=%v)", setOut, err)
	}

	byName = toolCookiesByName(callBrowserToolOK(t, tool, map[string]any{"action": "cookies", "session_id": sessionID}))
	added, ok := byName["tool_added"]
	if !ok {
		t.Fatalf("tool_added missing after cookie_set: %v", byName)
	}
	if added["value"] != "tool-added-secret" || added["httpOnly"] != true || added["sameSite"] != "Strict" || added["domain"] != "127.0.0.1" || added["path"] != "/" {
		t.Fatalf("tool_added = %v", added)
	}

	// cookie_delete removes the named cookie only.
	deleted := callBrowserToolOK(t, tool, map[string]any{"action": "cookie_delete", "session_id": sessionID, "name": "tool_added", "url": srv.URL + "/"})
	if deleted["status"] != "deleted" || deleted["name"] != "tool_added" {
		t.Fatalf("cookie_delete = %v", deleted)
	}
	byName = toolCookiesByName(callBrowserToolOK(t, tool, map[string]any{"action": "cookies", "session_id": sessionID}))
	if _, ok := byName["tool_added"]; ok {
		t.Fatalf("tool_added still listed after cookie_delete: %v", byName)
	}
	if _, ok := byName["tool_sid"]; !ok {
		t.Fatalf("cookie_delete removed unrelated tool_sid: %v", byName)
	}

	// domain/path deletion works without a url.
	deleted = callBrowserToolOK(t, tool, map[string]any{"action": "cookie_delete", "session_id": sessionID, "name": "tool_sid", "domain": "127.0.0.1", "path": "/"})
	if deleted["status"] != "deleted" {
		t.Fatalf("cookie_delete by domain = %v", deleted)
	}
	byName = toolCookiesByName(callBrowserToolOK(t, tool, map[string]any{"action": "cookies", "session_id": sessionID}))
	if _, ok := byName["tool_sid"]; ok {
		t.Fatalf("tool_sid still listed after domain/path delete: %v", byName)
	}

	// invalid input is rejected without returning the cookie value.
	badOut := callBrowserToolFail(t, tool, map[string]any{
		"action": "cookie_set", "session_id": sessionID,
		"name": "bad name", "value": "never-echo-this-secret", "url": srv.URL + "/",
	})
	if strings.Contains(badOut, "never-echo-this-secret") || !strings.Contains(badOut, "cookie name") {
		t.Fatalf("invalid cookie_set error = %q", badOut)
	}
	badOut = callBrowserToolFail(t, tool, map[string]any{"action": "cookie_delete", "session_id": sessionID, "name": "tool_sid"})
	if !strings.Contains(badOut, "url or domain") {
		t.Fatalf("cookie_delete without url/domain error = %q", badOut)
	}

	callBrowserToolOK(t, tool, map[string]any{"action": "close", "session_id": sessionID})
}

func TestBrowserToolNewActionSchemaReadOnlyAndValidation(t *testing.T) {
	// A manager with an unusable Chrome path proves that validation and
	// read-only classification never launch a browser.
	mgr := browser.NewManager(browser.Config{ChromePath: filepath.Join(t.TempDir(), "no-such-chrome")})
	tool := NewBrowserTool(mgr, nil, nil, "sess-browser-tool")

	schema := tool.InputSchema()
	enum, ok := schema.Properties["action"]["enum"].([]string)
	if !ok {
		t.Fatalf("action schema enum = %T %v", schema.Properties["action"]["enum"], schema.Properties["action"]["enum"])
	}
	hasAction := map[string]bool{}
	for _, a := range enum {
		hasAction[a] = true
	}
	for _, want := range []string{"tabs", "new_tab", "switch_tab", "close_tab", "cookies", "cookie_set", "cookie_delete", "open", "navigate", "snapshot", "storage", "close"} {
		if !hasAction[want] {
			t.Errorf("action enum missing %q: %v", want, enum)
		}
	}
	for _, prop := range []string{"tab_id", "name", "value", "domain", "path", "http_only", "secure", "same_site", "url", "session_id"} {
		if _, ok := schema.Properties[prop]; !ok {
			t.Errorf("input schema missing property %q", prop)
		}
	}

	readOnlyCases := map[string]bool{
		"tabs": true, "cookies": true, "snapshot": true, "list": true, "storage": true,
		"new_tab": false, "switch_tab": false, "close_tab": false, "cookie_set": false, "cookie_delete": false, "navigate": false,
	}
	for action, want := range readOnlyCases {
		raw, _ := json.Marshal(map[string]any{"action": action})
		if got := tool.IsReadOnly(raw); got != want {
			t.Errorf("IsReadOnly(%s) = %v, want %v", action, got, want)
		}
	}

	// cookie_set / cookie_delete validate before resolving or launching a session.
	const secret = "never-echo-this-secret"
	out := callBrowserToolFail(t, tool, map[string]any{"action": "cookie_set", "name": "bad name", "value": secret, "url": "https://a.test/"})
	if !strings.Contains(out, "cookie name") || strings.Contains(out, secret) {
		t.Fatalf("cookie_set invalid name error = %q", out)
	}
	out = callBrowserToolFail(t, tool, map[string]any{"action": "cookie_set", "name": "sid", "value": "ok\n" + secret, "url": "https://a.test/"})
	if !strings.Contains(out, "invalid characters") || strings.Contains(out, secret) {
		t.Fatalf("cookie_set invalid value error = %q", out)
	}
	out = callBrowserToolFail(t, tool, map[string]any{"action": "cookie_set", "name": "sid", "value": "v", "url": "https://a.test/", "same_site": "None"})
	if !strings.Contains(out, "secure=true") {
		t.Fatalf("cookie_set SameSite=None without secure error = %q", out)
	}
	out = callBrowserToolFail(t, tool, map[string]any{"action": "cookie_set", "name": "sid", "value": "v", "path": "/"})
	if !strings.Contains(out, "url or domain") {
		t.Fatalf("cookie_set without url/domain error = %q", out)
	}
	out = callBrowserToolFail(t, tool, map[string]any{"action": "cookie_set", "name": "sid", "value": secret, "url": "ftp://a.test/"})
	if !strings.Contains(out, "http or https") || strings.Contains(out, secret) {
		t.Fatalf("cookie_set bad url error = %q", out)
	}
	out = callBrowserToolFail(t, tool, map[string]any{"action": "cookie_delete", "name": "sid"})
	if !strings.Contains(out, "url or domain") {
		t.Fatalf("cookie_delete without url/domain error = %q", out)
	}
	out = callBrowserToolFail(t, tool, map[string]any{"action": "cookie_delete", "name": "", "url": "https://a.test/"})
	if !strings.Contains(out, "cookie name") {
		t.Fatalf("cookie_delete empty name error = %q", out)
	}

	// tab actions require a session / tab id and never launch Chrome here.
	for _, action := range []string{"switch_tab", "close_tab"} {
		out = callBrowserToolFail(t, tool, map[string]any{"action": action})
		if !strings.Contains(out, "requires tab_id") {
			t.Fatalf("%s without tab_id error = %q", action, out)
		}
	}
	for _, action := range []string{"tabs", "new_tab", "cookies"} {
		out = callBrowserToolFail(t, tool, map[string]any{"action": action})
		if !strings.Contains(out, "no active browser session") {
			t.Fatalf("%s without a session error = %q", action, out)
		}
	}
	if got := mgr.List(); len(got) != 0 {
		t.Fatalf("validation-only calls launched a browser session: %+v", got)
	}
}

// =============================================================================
// Remote Fleet browser routing tests (stub fleet; no Chrome required)
// =============================================================================

type stubBrowserFleet struct {
	fleet.FleetExecutor // embedded nil; only BrowserExecutor methods are used

	mu            sync.Mutex
	openNodes     []string
	openReqs      []fleet.RemoteBrowserOpenRequest
	actionNodes   []string
	actionReqs    []fleet.RemoteBrowserActionRequest
	closeNodes    []string
	closeReqs     []fleet.RemoteBrowserCloseRequest
	screenshotPNG []byte
	openErr       error
	nextOpen      int
}

func (s *stubBrowserFleet) BrowserOpenOnNode(_ context.Context, nodeRef, viaRef string, req fleet.RemoteBrowserOpenRequest) (fleet.RemoteBrowserResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.openNodes = append(s.openNodes, nodeRef)
	s.openReqs = append(s.openReqs, req)
	if s.openErr != nil {
		return fleet.RemoteBrowserResult{}, s.openErr
	}
	s.nextOpen++
	sid := fmt.Sprintf("br_remote_%d", s.nextOpen)
	openPayload := map[string]any{
		"session_id": sid, "status": "opened", "url": req.URL, "tab_id": "tab-1",
	}
	// Echo the effective profile/headed state like the real drone does, so
	// tests can assert the coordinator records the acknowledged values.
	if req.Profile != "" {
		openPayload["profile"] = req.Profile
	}
	if req.Headless != nil {
		openPayload["headed"] = !*req.Headless
	}
	payload, _ := json.Marshal(openPayload)
	return fleet.RemoteBrowserResult{
		RuntimeID: "rt_worker", ViaRuntimeID: req.ViaRuntimeID, SessionID: sid, Payload: payload,
	}, nil
}

func (s *stubBrowserFleet) BrowserActionOnNode(_ context.Context, nodeRef string, req fleet.RemoteBrowserActionRequest) (fleet.RemoteBrowserResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.actionNodes = append(s.actionNodes, nodeRef)
	s.actionReqs = append(s.actionReqs, req)
	var payload map[string]any
	switch req.Action {
	case "snapshot":
		payload = map[string]any{
			"session_id": req.SessionID, "tab_id": "tab-1", "url": "http://target.test/", "title": "Remote Title",
			"text": "Remote Hello", "ax_text": "- heading \"Remote Hello\"", "ax_nodes": 1,
		}
	case "screenshot":
		payload = map[string]any{
			"session_id": req.SessionID, "tab_id": "tab-1", "url": "http://target.test/", "title": "Remote Title",
			"bytes": len(s.screenshotPNG), "full_page": req.FullPage, "screenshot": s.screenshotPNG,
		}
	case "evaluate":
		payload = map[string]any{"session_id": req.SessionID, "result": req.Expression}
	default:
		payload = map[string]any{"session_id": req.SessionID, "status": req.Action + "ed"}
	}
	raw, _ := json.Marshal(payload)
	return fleet.RemoteBrowserResult{RuntimeID: "rt_worker", SessionID: req.SessionID, Payload: raw}, nil
}

func (s *stubBrowserFleet) BrowserCloseOnNode(_ context.Context, nodeRef string, req fleet.RemoteBrowserCloseRequest) (fleet.RemoteBrowserResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeNodes = append(s.closeNodes, nodeRef)
	s.closeReqs = append(s.closeReqs, req)
	payload, _ := json.Marshal(map[string]any{"session_id": req.SessionID, "status": "closed"})
	return fleet.RemoteBrowserResult{RuntimeID: "rt_worker", SessionID: req.SessionID, Payload: payload}, nil
}

// stubPlainFleet satisfies FleetExecutor without implementing BrowserExecutor.
type stubPlainFleet struct{ fleet.FleetExecutor }

func TestBrowserToolRemoteRoutingWithStubFleet(t *testing.T) {
	mgr := browser.NewManager(browser.Config{ChromePath: filepath.Join(t.TempDir(), "no-such-chrome")})
	stub := &stubBrowserFleet{}
	tool := NewBrowserTool(mgr, nil, func() string { return "task-remote" }, "sess-browser-tool")
	tool.SetFleet(stub, "", "")

	opened := callBrowserToolOK(t, tool, map[string]any{
		"action": "open", "node": "@worker-a", "via": "relay-1", "url": "http://target.test/",
	})
	if opened["session_id"] != "br_remote_1" || opened["remote"] != true || opened["node"] != "@worker-a" ||
		opened["via"] != "relay-1" || opened["runtime_id"] != "rt_worker" || opened["tab_id"] != "tab-1" {
		t.Fatalf("remote open result = %v", opened)
	}
	if len(stub.openReqs) != 1 || stub.openNodes[0] != "@worker-a" {
		t.Fatalf("open RPC = nodes=%v reqs=%+v", stub.openNodes, stub.openReqs)
	}
	if got := stub.openReqs[0]; got.TaskID != "task-remote" || got.URL != "http://target.test/" || got.ViaRuntimeID != "relay-1" {
		t.Fatalf("open request = %+v", got)
	}
	if got := mgr.List(); len(got) != 0 {
		t.Fatalf("remote open launched a local session: %+v", got)
	}

	// Follow-up action with no session_id/node targets the active remote session.
	snap := callBrowserToolOK(t, tool, map[string]any{"action": "snapshot"})
	if snap["title"] != "Remote Title" || snap["text"] != "Remote Hello" || snap["remote"] != true || snap["node"] != "@worker-a" {
		t.Fatalf("remote snapshot = %v", snap)
	}
	if len(stub.actionReqs) != 1 || stub.actionReqs[0].SessionID != "br_remote_1" ||
		stub.actionReqs[0].Action != "snapshot" || stub.actionReqs[0].TaskID != "task-remote" ||
		stub.actionNodes[0] != "@worker-a" {
		t.Fatalf("snapshot RPC = nodes=%v reqs=%+v", stub.actionNodes, stub.actionReqs)
	}

	// Explicit session_id routes without node/via and forwards action fields.
	callBrowserToolOK(t, tool, map[string]any{"action": "navigate", "session_id": "br_remote_1", "url": "http://target.test/next"})
	last := stub.actionReqs[len(stub.actionReqs)-1]
	if last.Action != "navigate" || last.URL != "http://target.test/next" || last.SessionID != "br_remote_1" {
		t.Fatalf("navigate RPC = %+v", last)
	}
	ev := callBrowserToolOK(t, tool, map[string]any{"action": "evaluate", "session_id": "br_remote_1", "expression": "1+2"})
	if ev["result"] != "1+2" {
		t.Fatalf("remote evaluate = %v", ev)
	}

	// list keeps local sessions and adds remote descriptors.
	list := callBrowserToolOK(t, tool, map[string]any{"action": "list"})
	if ids, _ := list["sessions"].([]any); len(ids) != 0 {
		t.Fatalf("list local sessions = %v", list["sessions"])
	}
	if list["active_session_id"] != "br_remote_1" {
		t.Fatalf("list active_session_id = %v", list["active_session_id"])
	}
	remotes, _ := list["remote_sessions"].([]any)
	if len(remotes) != 1 {
		t.Fatalf("list remote_sessions = %v", list["remote_sessions"])
	}
	entry, _ := remotes[0].(map[string]any)
	if entry["session_id"] != "br_remote_1" || entry["node"] != "@worker-a" || entry["via"] != "relay-1" ||
		entry["runtime_id"] != "rt_worker" || entry["active"] != true {
		t.Fatalf("remote session descriptor = %v", entry)
	}

	// open with a mapped session id reuses it without another open RPC.
	reopened := callBrowserToolOK(t, tool, map[string]any{"action": "open", "session_id": "br_remote_1"})
	if reopened["session_id"] != "br_remote_1" || reopened["status"] != "opened" {
		t.Fatalf("reopen = %v", reopened)
	}
	if len(stub.openReqs) != 1 {
		t.Fatalf("reopen started a new session; open calls=%d", len(stub.openReqs))
	}

	// A conflicting node on an explicit remote session id fails closed.
	out := callBrowserToolFail(t, tool, map[string]any{"action": "snapshot", "session_id": "br_remote_1", "node": "@other-node"})
	if !strings.Contains(out, "belongs to node") {
		t.Fatalf("conflicting node error = %q", out)
	}

	closed := callBrowserToolOK(t, tool, map[string]any{"action": "close"})
	if closed["status"] != "closed" || closed["remote"] != true || closed["session_id"] != "br_remote_1" {
		t.Fatalf("remote close = %v", closed)
	}
	if len(stub.closeReqs) != 1 || stub.closeReqs[0].TaskID != "task-remote" ||
		stub.closeReqs[0].SessionID != "br_remote_1" || stub.closeNodes[0] != "@worker-a" {
		t.Fatalf("close RPC = nodes=%v reqs=%+v", stub.closeNodes, stub.closeReqs)
	}
	list = callBrowserToolOK(t, tool, map[string]any{"action": "list"})
	if _, ok := list["remote_sessions"]; ok {
		t.Fatalf("remote_sessions still listed after close: %v", list)
	}
	if list["active_session_id"] != "" {
		t.Fatalf("active_session_id after close = %v", list["active_session_id"])
	}
	if got := mgr.List(); len(got) != 0 {
		t.Fatalf("remote routing launched a local session: %+v", got)
	}
}

func TestBrowserToolRemotePinnedNodeAndScreenshotEvidence(t *testing.T) {
	ctx := context.Background()
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open platform: %v", err)
	}
	defer store.Close()
	svc := platform.NewService(store)
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "remote browser screenshot test"})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	png := []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4}
	stub := &stubBrowserFleet{screenshotPNG: png}
	mgr := browser.NewManager(browser.Config{ChromePath: filepath.Join(t.TempDir(), "no-such-chrome")})
	tool := NewBrowserTool(mgr, svc, func() string { return task.ID }, "sess-browser-remote")
	// Pinned node/via mirror a node-pinned sub-agent worker.
	tool.SetFleet(stub, "worker-pinned", "relay-pinned")

	opened := callBrowserToolOK(t, tool, map[string]any{"action": "open", "url": "http://target.test/"})
	if opened["remote"] != true || opened["node"] != "worker-pinned" || opened["via"] != "relay-pinned" {
		t.Fatalf("pinned open = %v", opened)
	}
	if len(stub.openNodes) != 1 || stub.openNodes[0] != "worker-pinned" || stub.openReqs[0].ViaRuntimeID != "relay-pinned" {
		t.Fatalf("pinned open RPC = nodes=%v reqs=%+v", stub.openNodes, stub.openReqs)
	}

	shot := callBrowserToolOK(t, tool, map[string]any{"action": "screenshot", "full_page": true})
	if shot["remote"] != true || shot["node"] != "worker-pinned" || shot["via"] != "relay-pinned" ||
		shot["runtime_id"] != "rt_worker" {
		t.Fatalf("remote screenshot metadata = %v", shot)
	}
	sum := sha256.Sum256(png)
	wantSHA := hex.EncodeToString(sum[:])
	if shot["sha256"] != wantSHA || shot["evidence_id"] == "" || shot["artifact_id"] == "" {
		t.Fatalf("remote screenshot not persisted as evidence: %v (want sha %s)", shot, wantSHA)
	}
	if stub.actionReqs[len(stub.actionReqs)-1].FullPage != true {
		t.Fatalf("screenshot RPC did not forward full_page: %+v", stub.actionReqs[len(stub.actionReqs)-1])
	}
	art, err := store.GetArtifact(ctx, shot["artifact_id"].(string))
	if err != nil || art.ByteSize != int64(len(png)) {
		t.Fatalf("screenshot artifact = %+v err=%v", art, err)
	}
	evs, err := store.ListEvidence(ctx, task.ID, "", 10)
	if err != nil {
		t.Fatalf("ListEvidence: %v", err)
	}
	found := false
	for _, ev := range evs {
		if ev.Kind == platform.EvidenceScreenshot && ev.ArtifactID == shot["artifact_id"] && ev.SHA256 == wantSHA {
			found = true
		}
	}
	if !found {
		t.Fatalf("remote screenshot evidence missing: %+v", evs)
	}
}

func TestBrowserToolRemoteOpenStartsFreshSession(t *testing.T) {
	mgr := browser.NewManager(browser.Config{ChromePath: filepath.Join(t.TempDir(), "no-such-chrome")})
	stub := &stubBrowserFleet{}
	tool := NewBrowserTool(mgr, nil, func() string { return "task-1" }, "sess-browser-tool")
	tool.SetFleet(stub, "", "")

	first := callBrowserToolOK(t, tool, map[string]any{"action": "open", "node": "worker-a"})
	// Local open starts a fresh session when no session_id is supplied, even if
	// another session is active; remote open mirrors that.
	second := callBrowserToolOK(t, tool, map[string]any{"action": "open", "node": "worker-a"})
	if first["session_id"] == second["session_id"] || second["session_id"] != "br_remote_2" {
		t.Fatalf("second open reused the active session: first=%v second=%v", first, second)
	}
	if len(stub.openReqs) != 2 {
		t.Fatalf("open calls = %d, want 2", len(stub.openReqs))
	}
	listed := callBrowserToolOK(t, tool, map[string]any{"action": "list"})
	if remotes, _ := listed["remote_sessions"].([]any); len(remotes) != 2 {
		t.Fatalf("remote_sessions after two opens = %v", listed["remote_sessions"])
	}
	if listed["active_session_id"] != "br_remote_2" {
		t.Fatalf("active_session_id = %v, want br_remote_2", listed["active_session_id"])
	}
	// Explicitly naming a mapped session still reuses it.
	third := callBrowserToolOK(t, tool, map[string]any{"action": "open", "session_id": "br_remote_1"})
	if third["session_id"] != "br_remote_1" || len(stub.openReqs) != 2 {
		t.Fatalf("explicit reopen = %v open calls=%d", third, len(stub.openReqs))
	}
	after := callBrowserToolOK(t, tool, map[string]any{"action": "list"})
	if after["active_session_id"] != "br_remote_1" {
		t.Fatalf("active_session_id after explicit reopen = %v", after["active_session_id"])
	}
	// open without node/session_id is a local open even while a remote session
	// is active (local open always starts a fresh session); it must not reuse
	// or replace the remote session. This manager has no usable Chrome, so the
	// local launch fails without touching the fleet.
	out := callBrowserToolFail(t, tool, map[string]any{"action": "open"})
	if !strings.Contains(out, "launch browser") || len(stub.openReqs) != 2 {
		t.Fatalf("local open while remote active = %q, remote opens=%d", out, len(stub.openReqs))
	}
	after = callBrowserToolOK(t, tool, map[string]any{"action": "list"})
	if after["active_session_id"] != "br_remote_1" {
		t.Fatalf("local open failure changed active remote session: %v", after)
	}
}

func TestBrowserToolRemoteValidationAndFailClosed(t *testing.T) {
	noChrome := filepath.Join(t.TempDir(), "no-such-chrome")
	mgr := browser.NewManager(browser.Config{ChromePath: noChrome})

	// node/via are additive schema fields; remote observation actions keep
	// their read-only classification.
	schema := NewBrowserTool(mgr, nil, nil, "sess-browser-tool").InputSchema()
	for _, prop := range []string{"node", "via"} {
		if _, ok := schema.Properties[prop]; !ok {
			t.Fatalf("browser input schema missing remote field %q", prop)
		}
	}
	if raw, _ := json.Marshal(map[string]any{"action": "snapshot", "node": "worker-a"}); !NewBrowserTool(mgr, nil, nil, "sess-browser-tool").IsReadOnly(raw) {
		t.Fatal("remote snapshot should be classified read-only")
	}

	// No fleet bridge: explicit node must fail closed, never launch locally.
	tool := NewBrowserTool(mgr, nil, func() string { return "task-1" }, "sess-browser-tool")
	out := callBrowserToolFail(t, tool, map[string]any{"action": "open", "node": "worker-a", "url": "http://target.test/"})
	if !strings.Contains(out, "no fleet bridge") {
		t.Fatalf("no-fleet remote open error = %q", out)
	}

	// Fleet backend without BrowserExecutor: fail closed with a clear message.
	plain := NewBrowserTool(mgr, nil, func() string { return "task-1" }, "sess-browser-tool")
	plain.SetFleet(&stubPlainFleet{}, "", "")
	out = callBrowserToolFail(t, plain, map[string]any{"action": "open", "node": "worker-a"})
	if !strings.Contains(out, "does not support remote browser") {
		t.Fatalf("unsupported-fleet remote open error = %q", out)
	}

	stub := &stubBrowserFleet{}
	tool = NewBrowserTool(mgr, nil, func() string { return "task-1" }, "sess-browser-tool")
	tool.SetFleet(stub, "", "")
	// via without node is rejected before any RPC.
	out = callBrowserToolFail(t, tool, map[string]any{"action": "snapshot", "via": "relay-1"})
	if !strings.Contains(out, "via requires node") {
		t.Fatalf("via-without-node error = %q", out)
	}
	if len(stub.actionReqs) != 0 || len(stub.openReqs) != 0 {
		t.Fatalf("invalid via request reached the fleet: open=%v action=%v", stub.openReqs, stub.actionReqs)
	}

	// Remote sessions require an active task.
	noTask := NewBrowserTool(mgr, nil, func() string { return "" }, "sess-browser-tool")
	noTask.SetFleet(stub, "", "")
	out = callBrowserToolFail(t, noTask, map[string]any{"action": "open", "node": "worker-a"})
	if !strings.Contains(out, "requires an active task") {
		t.Fatalf("no-task remote open error = %q", out)
	}
	if len(stub.openReqs) != 0 {
		t.Fatalf("no-task remote open reached the fleet: %+v", stub.openReqs)
	}

	// Actions with a node but no session cannot silently fall back to local.
	out = callBrowserToolFail(t, tool, map[string]any{"action": "snapshot", "node": "worker-a"})
	if !strings.Contains(out, "no active remote browser session") {
		t.Fatalf("remote snapshot without session error = %q", out)
	}
	out = callBrowserToolFail(t, tool, map[string]any{"action": "close", "node": "worker-a"})
	if !strings.Contains(out, "no active browser session to close") {
		t.Fatalf("remote close without session error = %q", out)
	}

	// navigate with a node and no session auto-opens remotely (local parity).
	nav := callBrowserToolOK(t, tool, map[string]any{"action": "navigate", "node": "worker-a", "url": "http://target.test/"})
	if nav["session_id"] != "br_remote_1" || nav["remote"] != true {
		t.Fatalf("remote navigate auto-open = %v", nav)
	}
	if len(stub.openReqs) != 1 || stub.openReqs[0].TaskID != "task-1" {
		t.Fatalf("navigate auto-open RPC = %+v", stub.openReqs)
	}
	last := stub.actionReqs[len(stub.actionReqs)-1]
	if last.Action != "navigate" || last.SessionID != "br_remote_1" || last.URL != "http://target.test/" {
		t.Fatalf("navigate auto-open action = %+v", last)
	}
	if got := mgr.List(); len(got) != 0 {
		t.Fatalf("validation/remote paths launched a local session: %+v", got)
	}
}
