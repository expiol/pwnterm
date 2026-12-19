package tools

import (
	"context"
	"encoding/json"
	"fmt"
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
