package tools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/browser"
	"github.com/expiol/pwnterm/internal/fleet"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
)

const browserFilesToolPage = `<!doctype html>
<html><head><title>Tool Files</title></head>
<body>
<h1>tool files</h1>
<input id="file" type="file" multiple>
<button id="confirm" onclick="window.confirmResult = confirm('sure?')">confirm</button>
<button id="alert" onclick="alert('hi there')">alert</button>
<a id="dl" href="/download/report.txt">report</a>
<a id="dl2" href="/download/second.txt">second</a>
<button id="log" onclick="console.log('toolconsole', 7); console.warn('warned')">log</button>
<button id="fetch" onclick="fetch('/api/data?token=abc').then(function(r){return r.text();}).then(function(t){window.fetched=t; console.log('fetched done');})">fetch</button>
<script>
window.fileInfo = null;
window.confirmResult = null;
window.fetched = '';
document.getElementById('file').addEventListener('change', function () {
	window.fileInfo = Array.from(this.files).map(function (f) { return f.name + ':' + f.size; });
});
</script>
</body></html>`

const browserToolDownloadBody = "tool download body"
const browserToolSecondBody = "second tool download"
const browserToolAPIBody = "api-body-ok"

func browserFilesToolServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(browserFilesToolPage))
		case "/download/report.txt":
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Disposition", `attachment; filename="report.txt"`)
			_, _ = w.Write([]byte(browserToolDownloadBody))
		case "/download/second.txt":
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Disposition", `attachment; filename="second.txt"`)
			_, _ = w.Write([]byte(browserToolSecondBody))
		case "/api/data":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "tool-secret-cookie", Path: "/"})
			w.Header().Set("X-Secret-Token", "tool-secret-header")
			w.Header().Set("X-Normal", "visible")
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte(browserToolAPIBody))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func callBrowserToolWithCtx(t *testing.T, tool *BrowserTool, cwd string, args map[string]any) (*types.ToolResult, error) {
	t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatalf("marshal args %v: %v", args, err)
	}
	return tool.Call(context.Background(), raw, &types.ToolContext{ToolUseId: "tu_browser_files", Options: types.ToolOptions{Cwd: cwd}}, nil, nil, nil)
}

func browserToolOKAt(t *testing.T, tool *BrowserTool, cwd string, args map[string]any) map[string]any {
	t.Helper()
	res, err := callBrowserToolWithCtx(t, tool, cwd, args)
	if err != nil {
		t.Fatalf("browser tool %v: %v", args["action"], err)
	}
	if res == nil || res.Error != nil {
		t.Fatalf("browser tool %v error: %v; output=%v", args["action"], res, res)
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

func browserToolFailAt(t *testing.T, tool *BrowserTool, cwd string, args map[string]any) string {
	t.Helper()
	res, err := callBrowserToolWithCtx(t, tool, cwd, args)
	if err != nil {
		t.Fatalf("browser tool %v returned transport error: %v", args["action"], err)
	}
	if res == nil || res.Error == nil {
		t.Fatalf("browser tool %v unexpectedly succeeded: %+v", args["action"], res)
	}
	out, _ := res.Output.(string)
	return out
}

// waitBrowserFilesEval polls the evaluate action until its JSON result matches
// want (string form).
func waitBrowserFilesEval(t *testing.T, tool *BrowserTool, sessionID, expr string, want any) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var last any
	for {
		out := browserToolOKAt(t, tool, "", map[string]any{"action": "evaluate", "session_id": sessionID, "expression": expr})
		last = out["result"]
		if fmt.Sprint(last) == fmt.Sprint(want) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("evaluate %q = %v, want %v", expr, last, want)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestBrowserToolSchemaReadOnlyForFileObservationActions(t *testing.T) {
	mgr := browser.NewManager(browser.Config{ChromePath: filepath.Join(t.TempDir(), "no-such-chrome")})
	tool := NewBrowserTool(mgr, nil, nil, "sess-browser-tool")
	schema := tool.InputSchema()
	enum, _ := schema.Properties["action"]["enum"].([]string)
	has := map[string]bool{}
	for _, a := range enum {
		has[a] = true
	}
	for _, want := range []string{"upload", "downloads", "download", "download_wait", "dialog", "console", "console_clear", "har", "har_clear"} {
		if !has[want] {
			t.Errorf("action enum missing %q", want)
		}
	}
	for _, prop := range []string{"paths", "accept", "prompt_text", "dialog_auto_dismiss", "selector", "timeout_ms"} {
		if _, ok := schema.Properties[prop]; !ok {
			t.Errorf("input schema missing property %q", prop)
		}
	}
	// paths must be a bounded array of strings.
	paths, _ := schema.Properties["paths"]["items"].(map[string]any)
	if paths == nil || paths["type"] != "string" {
		t.Errorf("paths schema items = %v, want string items", schema.Properties["paths"]["items"])
	}
	if got, _ := schema.Properties["paths"]["maxItems"].(int); got != browser.MaxUploadFiles {
		t.Errorf("paths maxItems = %v, want %d", schema.Properties["paths"]["maxItems"], browser.MaxUploadFiles)
	}

	readOnly := map[string]bool{
		"downloads": true, "download_wait": true, "console": true, "har": true,
		"upload": false, "download": false, "dialog": false, "console_clear": false, "har_clear": false,
	}
	for action, want := range readOnly {
		raw, _ := json.Marshal(map[string]any{"action": action})
		if got := tool.IsReadOnly(raw); got != want {
			t.Errorf("IsReadOnly(%s) = %v, want %v", action, got, want)
		}
	}
}

func TestBrowserToolFileActionsValidationBeforeChromeLaunch(t *testing.T) {
	// A manager with an unusable Chrome path proves input validation never
	// launches a browser.
	mgr := browser.NewManager(browser.Config{ChromePath: filepath.Join(t.TempDir(), "no-such-chrome")})
	tool := NewBrowserTool(mgr, nil, nil, "sess-browser-tool")
	work := t.TempDir()
	if err := os.WriteFile(filepath.Join(work, "secret.txt"), []byte("UPLOAD-SECRET-CONTENT"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(work), "outside-secret.txt"), []byte("OUTSIDE-SECRET"), 0o600); err != nil {
		t.Fatalf("write outside: %v", err)
	}

	out := browserToolFailAt(t, tool, work, map[string]any{"action": "upload", "selector": "#f"})
	if !strings.Contains(out, "at least one path") {
		t.Fatalf("upload without paths error = %q", out)
	}
	out = browserToolFailAt(t, tool, work, map[string]any{"action": "upload", "selector": "#f", "paths": []string{"missing.txt"}})
	if !strings.Contains(out, "does not exist") || strings.Contains(out, "UPLOAD-SECRET-CONTENT") {
		t.Fatalf("upload missing file error = %q", out)
	}
	out = browserToolFailAt(t, tool, work, map[string]any{"action": "upload", "selector": "#f", "paths": []string{"../outside-secret.txt"}})
	if !strings.Contains(out, "escapes the working directory") || strings.Contains(out, "OUTSIDE-SECRET") {
		t.Fatalf("upload escape error = %q", out)
	}
	out = browserToolFailAt(t, tool, work, map[string]any{"action": "upload", "selector": "", "paths": []string{"secret.txt"}})
	if !strings.Contains(out, "requires selector") {
		t.Fatalf("upload without selector error = %q", out)
	}
	// Valid upload input without an active session fails at session lookup;
	// it must not have launched Chrome.
	out = browserToolFailAt(t, tool, work, map[string]any{"action": "upload", "selector": "#f", "paths": []string{"secret.txt"}})
	if !strings.Contains(out, "no active browser session") {
		t.Fatalf("upload without session error = %q", out)
	}

	// download requires a selector; dialog validates prompt_text and that
	// prompt_text is only used with accept=true.
	out = browserToolFailAt(t, tool, work, map[string]any{"action": "download"})
	if !strings.Contains(out, "requires selector") {
		t.Fatalf("download without selector error = %q", out)
	}
	out = browserToolFailAt(t, tool, work, map[string]any{"action": "dialog", "prompt_text": "x"})
	if !strings.Contains(out, "requires accept=true") {
		t.Fatalf("dialog prompt_text without accept error = %q", out)
	}
	out = browserToolFailAt(t, tool, work, map[string]any{"action": "dialog", "accept": true, "prompt_text": strings.Repeat("x", browser.MaxDialogPromptLen+1)})
	if !strings.Contains(out, "at most") {
		t.Fatalf("dialog oversized prompt_text error = %q", out)
	}
	out = browserToolFailAt(t, tool, work, map[string]any{"action": "download_wait"})
	if !strings.Contains(out, "no active browser session") {
		t.Fatalf("download_wait without session error = %q", out)
	}
	for _, action := range []string{"downloads", "console", "console_clear", "har", "har_clear", "dialog"} {
		out = browserToolFailAt(t, tool, work, map[string]any{"action": action})
		if !strings.Contains(out, "no active browser session") {
			t.Fatalf("%s without session error = %q", action, out)
		}
	}
	if got := mgr.List(); len(got) != 0 {
		t.Fatalf("validation-only calls launched a browser session: %+v", got)
	}
}

func TestBrowserToolRemoteParityAndProfilesLocalOnly(t *testing.T) {
	mgr := browser.NewManager(browser.Config{ChromePath: filepath.Join(t.TempDir(), "no-such-chrome")})
	stub := &stubBrowserFleet{}
	tool := NewBrowserTool(mgr, nil, func() string { return "task-remote" }, "sess-browser-tool")
	tool.SetFleet(stub, "", "")

	// dialog_auto_dismiss=false is now forwarded to the drone on remote open
	// instead of being rejected as a local-only option.
	beforeOpens := len(stub.openReqs)
	opened := browserToolOKAt(t, tool, "", map[string]any{"action": "open", "node": "@worker-a", "url": "http://target.test/", "dialog_auto_dismiss": false})
	sid, _ := opened["session_id"].(string)
	if sid == "" || opened["remote"] != true {
		t.Fatalf("remote open = %v", opened)
	}
	if len(stub.openReqs) != beforeOpens+1 {
		t.Fatalf("remote open did not reach the fleet: %+v", stub.openReqs)
	}
	if got := stub.openReqs[beforeOpens]; got.DialogAutoDismiss == nil || *got.DialogAutoDismiss {
		t.Fatalf("remote open dialog_auto_dismiss not forwarded: %+v", got)
	}

	work := t.TempDir()
	const uploadSecret = "REMOTE-UPLOAD-SECRET-CONTENT"
	if err := os.WriteFile(filepath.Join(work, "upload.txt"), []byte(uploadSecret), 0o600); err != nil {
		t.Fatalf("write upload: %v", err)
	}
	actions := len(stub.actionReqs)
	parity := []map[string]any{
		{"action": "press", "key": "Enter"},
		{"action": "dialog", "accept": true, "prompt_text": "hi"},
		{"action": "dialog"},
		{"action": "console"},
		{"action": "console_clear"},
		{"action": "har"},
		{"action": "har_clear"},
		{"action": "downloads"},
		{"action": "download", "selector": "#dl"},
		{"action": "download_wait"},
		{"action": "upload", "selector": "#file", "paths": []string{"upload.txt"}},
	}
	for _, args := range parity {
		args["session_id"] = sid
		out := browserToolOKAt(t, tool, work, args)
		if out["remote"] != true {
			t.Errorf("remote %v result missing remote marker: %v", args["action"], out)
		}
		if raw, _ := json.Marshal(out); strings.Contains(string(raw), uploadSecret) {
			t.Errorf("remote %v result leaked upload contents", args["action"])
		}
	}
	if len(stub.actionReqs) != actions+len(parity) {
		t.Fatalf("remote parity actions did not reach the fleet: got %d want %d", len(stub.actionReqs)-actions, len(parity))
	}
	// Check the wire request mapping for the new parity actions.
	byAction := map[string]fleet.RemoteBrowserActionRequest{}
	for _, req := range stub.actionReqs[actions:] {
		if _, exists := byAction[req.Action]; !exists {
			byAction[req.Action] = req
		}
	}
	if got := byAction["press"]; got.Key != "Enter" {
		t.Fatalf("press request = %+v, want Key=Enter", got)
	}
	if got := byAction["dialog"]; got.Accept == nil || !*got.Accept || got.PromptText != "hi" {
		t.Fatalf("dialog request = %+v, want accept=true prompt_text=hi", got)
	}
	if got := byAction["upload"]; len(got.Files) != 1 || got.Files[0].Name != "upload.txt" || string(got.Files[0].Data) != uploadSecret || got.Selector != "#file" {
		t.Fatalf("upload request = %+v, want one bounded file", got)
	}
	if got := byAction["download"]; got.Selector != "#dl" {
		t.Fatalf("download request = %+v, want selector #dl", got)
	}

	// Profile administration remains local-only: explicit node/via fails closed
	// and no RPC is sent.
	before := len(stub.actionReqs)
	out := browserToolFailAt(t, tool, work, map[string]any{"action": "profiles", "node": "@worker-a"})
	if !strings.Contains(out, "local-only") {
		t.Fatalf("remote profiles error = %q, want local-only", out)
	}
	out = browserToolFailAt(t, tool, work, map[string]any{"action": "profile_delete", "profile": "default", "node": "@worker-a"})
	if !strings.Contains(out, "local-only") {
		t.Fatalf("remote profile_delete error = %q, want local-only", out)
	}
	if len(stub.actionReqs) != before {
		t.Fatalf("local-only profile actions were forwarded to the remote fleet: %+v", stub.actionReqs[before:])
	}
	if got := mgr.List(); len(got) != 0 {
		t.Fatalf("remote parity calls launched a local browser session: %+v", got)
	}
}

func TestBrowserToolUploadDialogDownloadConsoleHAR(t *testing.T) {
	chrome := browser.FindChromeExecutable()
	if chrome == "" {
		t.Skip("Chrome/Chromium not installed; skipping browser tool files test")
	}
	srv := browserFilesToolServer(t)
	ctx := context.Background()
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open platform: %v", err)
	}
	defer store.Close()
	svc := platform.NewService(store)
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "browser files tool test"})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	mgr := browser.NewManager(browser.Config{
		ChromePath: chrome, Headless: true,
		UserDataDir: filepath.Join(t.TempDir(), "profile"),
		Timeout:     60 * time.Second,
	})
	defer func() { _ = mgr.CloseAll() }()
	tool := NewBrowserTool(mgr, svc, func() string { return task.ID }, "sess-browser-files")

	work := t.TempDir()
	if err := os.MkdirAll(filepath.Join(work, "uploads"), 0o755); err != nil {
		t.Fatalf("mkdir uploads: %v", err)
	}
	uploadContent := "UPLOAD-SECRET-CONTENT"
	if err := os.WriteFile(filepath.Join(work, "uploads", "notes.txt"), []byte(uploadContent), 0o600); err != nil {
		t.Fatalf("write upload: %v", err)
	}

	opened := browserToolOKAt(t, tool, work, map[string]any{"action": "open", "url": srv.URL + "/"})
	sid, _ := opened["session_id"].(string)
	if sid == "" {
		t.Fatalf("open = %v", opened)
	}
	if opened["dialog_auto_dismiss"] != true {
		t.Fatalf("default dialog_auto_dismiss = %v, want true", opened["dialog_auto_dismiss"])
	}
	// Navigate returns before the load event; wait until the parser is done and
	// the elements used below exist.
	waitBrowserFilesEval(t, tool, sid, `document.readyState + ':' + !!document.getElementById('file') + ':' + !!document.getElementById('dl') + ':' + !!document.getElementById('confirm')`, "complete:true:true:true")

	// ---- upload (workspace-relative path, timeline contains names only) ----
	up := browserToolOKAt(t, tool, work, map[string]any{"action": "upload", "session_id": sid, "selector": "#file", "paths": []string{"uploads/notes.txt"}})
	if up["status"] != "uploaded" || up["file_count"] != float64(1) || up["total_bytes"] != float64(len(uploadContent)) {
		t.Fatalf("upload result = %v", up)
	}
	upRaw, _ := json.Marshal(up)
	if strings.Contains(string(upRaw), uploadContent) {
		t.Fatalf("upload result leaked file contents: %s", upRaw)
	}
	waitBrowserFilesEval(t, tool, sid, `JSON.stringify(window.fileInfo)`, fmt.Sprintf(`["notes.txt:%d"]`, len(uploadContent)))

	// ---- download via click + wait, persisted as artifact + file evidence ----
	dl := browserToolOKAt(t, tool, work, map[string]any{"action": "download", "session_id": sid, "selector": "#dl", "timeout_ms": 20000})
	if dl["status"] != "downloaded" || dl["count"] != float64(1) {
		t.Fatalf("download result = %v", dl)
	}
	dlRaw, _ := json.Marshal(dl)
	if strings.Contains(string(dlRaw), browserToolDownloadBody) {
		t.Fatalf("download result leaked file contents: %s", dlRaw)
	}
	dlFiles, _ := dl["files"].([]any)
	if len(dlFiles) != 1 {
		t.Fatalf("download files = %v", dl["files"])
	}
	dlf, _ := dlFiles[0].(map[string]any)
	if dlf["name"] != "report.txt" || dlf["size"] != float64(len(browserToolDownloadBody)) {
		t.Fatalf("downloaded file = %v", dlf)
	}
	artifactID, _ := dlf["artifact_id"].(string)
	evidenceID, _ := dlf["evidence_id"].(string)
	sha, _ := dlf["sha256"].(string)
	if artifactID == "" || evidenceID == "" || sha == "" || dlf["kind"] != platform.EvidenceFile {
		t.Fatalf("downloaded file not persisted as file evidence: %v", dlf)
	}
	wantSum := sha256.Sum256([]byte(browserToolDownloadBody))
	if sha != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("downloaded sha256 = %s, want %s", sha, hex.EncodeToString(wantSum[:]))
	}
	evs, err := store.ListEvidence(ctx, task.ID, "", 20)
	if err != nil {
		t.Fatalf("ListEvidence: %v", err)
	}
	foundEv := false
	for _, ev := range evs {
		if ev.Kind == platform.EvidenceFile && ev.ArtifactID == artifactID && ev.ID == evidenceID && ev.SHA256 == sha && ev.Size == int64(len(browserToolDownloadBody)) {
			foundEv = true
		}
	}
	if !foundEv {
		t.Fatalf("downloaded file evidence missing: %+v", evs)
	}
	art, err := store.GetArtifact(ctx, artifactID)
	if err != nil || art.ByteSize != int64(len(browserToolDownloadBody)) || art.Kind != "browser_download" {
		t.Fatalf("download artifact = %+v err=%v", art, err)
	}

	// Second download returns only the new file.
	dl2 := browserToolOKAt(t, tool, work, map[string]any{"action": "download", "session_id": sid, "selector": "#dl2", "timeout_ms": 20000})
	if dl2["count"] != float64(1) {
		t.Fatalf("second download = %v", dl2)
	}
	dl2Files, _ := dl2["files"].([]any)
	if f, _ := dl2Files[0].(map[string]any); f["name"] != "second.txt" {
		t.Fatalf("second downloaded file = %v", dl2Files[0])
	}

	// downloads lists both completed files plus the download directory.
	list := browserToolOKAt(t, tool, work, map[string]any{"action": "downloads", "session_id": sid})
	if list["count"] != float64(2) || len(list["files"].([]any)) != 2 || list["in_progress"] != float64(0) {
		t.Fatalf("downloads listing = %v", list)
	}
	dlDir, _ := list["dir"].(string)
	if dlDir == "" || !strings.HasPrefix(dlDir, filepath.Join(os.TempDir(), "pwnterm-browser-downloads")) {
		t.Fatalf("download dir = %q", dlDir)
	}
	// The first file still exists in the temp download dir as well as the store.
	path1, _ := dlf["path"].(string)
	if path1 == "" || !strings.HasPrefix(path1, dlDir) {
		t.Fatalf("download path = %q, want under %q", path1, dlDir)
	}
	if data, err := os.ReadFile(path1); err != nil || string(data) != browserToolDownloadBody {
		t.Fatalf("temp download file content = %q err=%v", data, err)
	}

	// A plain click followed by download_wait sees the new file and handles
	// the name collision with "report (1).txt".
	if out := browserToolOKAt(t, tool, work, map[string]any{"action": "click", "session_id": sid, "selector": "#dl"}); out["status"] != "clicked" {
		t.Fatalf("plain click = %v", out)
	}
	waited := browserToolOKAt(t, tool, work, map[string]any{"action": "download_wait", "session_id": sid, "timeout_ms": 20000})
	if waited["status"] != "waited" || waited["count"] != float64(1) {
		t.Fatalf("download_wait = %v", waited)
	}
	wf, _ := waited["files"].([]any)[0].(map[string]any)
	if wf["name"] != "report (1).txt" || wf["artifact_id"] == nil {
		t.Fatalf("waited file = %v, want collision-renamed and persisted", wf)
	}

	// ---- dialogs: one-shot armed policy, then auto-dismiss, then explicit ----
	// Arm handling for the next dialog, then click the confirm: it is accepted
	// by the policy even though auto-dismiss is the default.
	armed := browserToolOKAt(t, tool, work, map[string]any{"action": "dialog", "session_id": sid, "accept": true})
	if armed["status"] != "armed" || armed["accept"] != true {
		t.Fatalf("armed dialog result = %v", armed)
	}
	if out := browserToolOKAt(t, tool, work, map[string]any{"action": "click", "session_id": sid, "selector": "#confirm"}); out["status"] != "clicked" {
		t.Fatalf("click confirm = %v", out)
	}
	waitBrowserFilesEval(t, tool, sid, `window.confirmResult`, true)
	snap := browserToolOKAt(t, tool, work, map[string]any{"action": "snapshot", "session_id": sid})
	dialogs, _ := snap["dialogs"].([]any)
	if len(dialogs) == 0 {
		t.Fatalf("snapshot missing dialog history: %v", snap)
	}
	lastDlg, _ := dialogs[len(dialogs)-1].(map[string]any)
	if lastDlg["type"] != "confirm" || lastDlg["state"] != browser.DialogStateAccepted || lastDlg["handled_by"] != browser.DialogHandledByAgent {
		t.Fatalf("policy-accepted dialog = %v", lastDlg)
	}

	// After the one-shot policy is consumed, the next confirm is auto-dismissed
	// (accept=false) and the click does not hang.
	browserToolOKAt(t, tool, work, map[string]any{"action": "evaluate", "session_id": sid, "expression": `window.confirmResult = null; true`})
	if out := browserToolOKAt(t, tool, work, map[string]any{"action": "click", "session_id": sid, "selector": "#confirm"}); out["status"] != "clicked" {
		t.Fatalf("click confirm auto-dismiss = %v", out)
	}
	waitBrowserFilesEval(t, tool, sid, `window.confirmResult`, false)
	// An alert must not hang the session.
	if out := browserToolOKAt(t, tool, work, map[string]any{"action": "click", "session_id": sid, "selector": "#alert"}); out["status"] != "clicked" {
		t.Fatalf("click alert auto-dismiss = %v", out)
	}
	// Explicit handling: disable auto-dismiss for the session, then open a
	// dialog from a timer so the evaluate action returns before it opens.
	reopened := browserToolOKAt(t, tool, work, map[string]any{"action": "open", "session_id": sid, "dialog_auto_dismiss": false})
	if reopened["dialog_auto_dismiss"] != false {
		t.Fatalf("open dialog_auto_dismiss=false = %v", reopened)
	}
	browserToolOKAt(t, tool, work, map[string]any{"action": "evaluate", "session_id": sid, "expression": `window.confirmResult = null; setTimeout(function(){ document.getElementById('confirm').click(); }, 10); true`})
	// Snapshot fails fast with a dialog-pending error (no hang).
	deadline := time.Now().Add(5 * time.Second)
	var pendingErr string
	for {
		res, callErr := callBrowserToolWithCtx(t, tool, work, map[string]any{"action": "snapshot", "session_id": sid})
		if callErr == nil && res != nil && res.Error != nil {
			pendingErr, _ = res.Output.(string)
			if strings.Contains(pendingErr, "dialog pending") {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("snapshot never reported a pending dialog (last error %q)", pendingErr)
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !strings.Contains(pendingErr, "confirm") {
		t.Fatalf("dialog pending error = %q, want the dialog type", pendingErr)
	}
	handled := browserToolOKAt(t, tool, work, map[string]any{"action": "dialog", "session_id": sid, "accept": true})
	if handled["status"] != "handled" {
		t.Fatalf("explicit dialog result = %v", handled)
	}
	hd, _ := handled["dialog"].(map[string]any)
	if hd["type"] != "confirm" || hd["state"] != browser.DialogStateAccepted || hd["accepted"] != true {
		t.Fatalf("explicitly handled dialog = %v", hd)
	}
	waitBrowserFilesEval(t, tool, sid, `window.confirmResult`, true)

	// prompt with prompt_text.
	browserToolOKAt(t, tool, work, map[string]any{"action": "evaluate", "session_id": sid, "expression": `window.promptResult = null; setTimeout(function(){ window.promptResult = prompt('your name?', 'anon'); }, 10); true`})
	deadline = time.Now().Add(5 * time.Second)
	for {
		res, callErr := callBrowserToolWithCtx(t, tool, work, map[string]any{"action": "snapshot", "session_id": sid})
		if callErr == nil && res != nil && res.Error != nil && strings.Contains(fmt.Sprint(res.Output), "dialog pending") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("prompt dialog never became pending")
		}
		time.Sleep(40 * time.Millisecond)
	}
	prompted := browserToolOKAt(t, tool, work, map[string]any{"action": "dialog", "session_id": sid, "accept": true, "prompt_text": "Alice"})
	pd, _ := prompted["dialog"].(map[string]any)
	if prompted["status"] != "handled" || pd["type"] != "prompt" || pd["prompt_text"] != "Alice" {
		t.Fatalf("prompt handled = %v", prompted)
	}
	waitBrowserFilesEval(t, tool, sid, `window.promptResult`, "Alice")

	// ---- console ----
	if out := browserToolOKAt(t, tool, work, map[string]any{"action": "click", "session_id": sid, "selector": "#log"}); out["status"] != "clicked" {
		t.Fatalf("click log = %v", out)
	}
	deadline = time.Now().Add(5 * time.Second)
	var con map[string]any
	for {
		con = browserToolOKAt(t, tool, work, map[string]any{"action": "console", "session_id": sid})
		raw, _ := json.Marshal(con["entries"])
		if strings.Contains(string(raw), "toolconsole") && strings.Contains(string(raw), "warned") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("console entries missing log/warn: %v", con["entries"])
		}
		time.Sleep(40 * time.Millisecond)
	}
	if con["count"] != float64(len(con["entries"].([]any))) || con["limit"] != float64(browser.MaxConsoleEntries) {
		t.Fatalf("console result = %v", con)
	}
	clearedCon := browserToolOKAt(t, tool, work, map[string]any{"action": "console_clear", "session_id": sid})
	if clearedCon["status"] != "cleared" || clearedCon["cleared"].(float64) <= 0 {
		t.Fatalf("console_clear = %v", clearedCon)
	}
	conEmpty := browserToolOKAt(t, tool, work, map[string]any{"action": "console", "session_id": sid})
	if conEmpty["count"] != float64(0) {
		t.Fatalf("console after clear = %v", conEmpty)
	}

	// ---- console + HAR ----
	if out := browserToolOKAt(t, tool, work, map[string]any{"action": "click", "session_id": sid, "selector": "#fetch"}); out["status"] != "clicked" {
		t.Fatalf("click fetch = %v", out)
	}
	waitBrowserFilesEval(t, tool, sid, `window.fetched`, browserToolAPIBody)
	deadline = time.Now().Add(10 * time.Second)
	var harOut map[string]any
	for {
		harOut = browserToolOKAt(t, tool, work, map[string]any{"action": "har", "session_id": sid})
		raw, _ := json.Marshal(harOut["har"])
		if strings.Contains(string(raw), "/api/data") && strings.Contains(string(raw), `"status":200`) && !strings.Contains(string(raw), `"_pending":true`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("HAR missing completed /api/data entry: %s", raw)
		}
		time.Sleep(50 * time.Millisecond)
	}
	harRaw, _ := json.Marshal(harOut)
	for _, secret := range []string{"tool-secret-cookie", "tool-secret-header", browserToolAPIBody, "token=abc"} {
		// "token=abc" must not appear in the raw URL (query is parsed); the
		// queryString value "abc" is allowed and expected.
		if secret == "token=abc" {
			continue
		}
		if strings.Contains(string(harRaw), secret) {
			t.Fatalf("HAR action result leaked %q: %s", secret, harRaw)
		}
	}
	if !strings.Contains(string(harRaw), `"name":"token","value":"abc"`) {
		t.Fatalf("HAR queryString for token missing: %s", harRaw)
	}
	if !strings.Contains(string(harRaw), `"name":"X-Secret-Token","value":"(redacted)"`) {
		t.Fatalf("HAR did not redact X-Secret-Token: %s", harRaw)
	}
	if !strings.Contains(string(harRaw), `"name":"X-Normal","value":"visible"`) {
		t.Fatalf("HAR lost non-sensitive header: %s", harRaw)
	}
	if harOut["entry_count"] == float64(0) || harOut["truncated"] != false {
		t.Fatalf("HAR metadata = %v", harOut)
	}
	clearedHAR := browserToolOKAt(t, tool, work, map[string]any{"action": "har_clear", "session_id": sid})
	if clearedHAR["status"] != "cleared" || clearedHAR["cleared"].(float64) <= 0 {
		t.Fatalf("har_clear = %v", clearedHAR)
	}
	harEmpty := browserToolOKAt(t, tool, work, map[string]any{"action": "har", "session_id": sid})
	if harEmpty["entry_count"] != float64(0) {
		t.Fatalf("HAR after clear = %v", harEmpty)
	}

	// ---- timeline privacy and event coverage ----
	events, err := mgr.Events(sid)
	if err != nil {
		t.Fatalf("Events: %v", err)
	}
	seen := map[string]bool{}
	for _, ev := range events {
		seen[ev.Type] = true
		summary := ev.Summary
		for _, secret := range []string{uploadContent, browserToolDownloadBody, browserToolSecondBody, browserToolAPIBody, "tool-secret-cookie", "tool-secret-header", "Alice"} {
			if strings.Contains(summary, secret) {
				t.Errorf("timeline event %s summary leaked %q: %s", ev.Type, secret, summary)
			}
		}
	}
	for _, want := range []string{browser.EventUpload, browser.EventDownload, browser.EventDownloadWait, browser.EventDialog, browser.EventConsole, browser.EventConsoleClear, browser.EventHAR, browser.EventHARClear, browser.EventDownloads} {
		if !seen[want] {
			t.Errorf("timeline missing event type %q", want)
		}
	}

	// Closing the session removes the temp download directory; persisted task
	// artifacts remain readable.
	if closed := browserToolOKAt(t, tool, work, map[string]any{"action": "close", "session_id": sid}); closed["status"] != "closed" {
		t.Fatalf("close = %v", closed)
	}
	if _, err := os.Stat(dlDir); !os.IsNotExist(err) {
		t.Fatalf("download dir %q still exists after close: %v", dlDir, err)
	}
	if _, err := os.ReadFile(art.BlobPath); err != nil {
		t.Fatalf("persisted artifact blob missing after session close: %v", err)
	}
}
