package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/browser"
	"github.com/expiol/pwnterm/internal/fleet"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/tools"
	"github.com/expiol/pwnterm/internal/types"
)

const remoteParityPage = `<!doctype html><html><head><title>Remote Parity OK</title></head><body style="padding-top:120px">
<h1>Remote Parity</h1>
<input id="visible" style="position:absolute;left:20px;top:20px;width:220px;height:30px" />
<input id="hidden" style="display:none" />
<button id="button" onclick="window.clicked=(window.clicked||0)+1">Click</button>
<button id="confirm" onclick="window.confirmResult = confirm('proceed?')">confirm</button>
<button id="prompt" onclick="window.promptResult = prompt('your name?', 'anon')">prompt</button>
<button id="log" onclick="console.log('parity-console', 7); console.warn('parity-warn')">log</button>
<button id="fetch" onclick="fetch('/api/data?token=abc').then(function(r){return r.text();}).then(function(t){window.fetched=t; console.log('parity fetched done');})">fetch</button>
<a id="dl" href="/download/report.txt">report</a>
<a id="dl2" href="/download/second.txt">second</a>
<input id="file" type="file" multiple>
<p id="out">waiting</p>
<script>
window.fileInfo = null;
document.getElementById('file').addEventListener('change', function () {
	window.fileInfo = Array.from(this.files).map(function (f) { return f.name + ':' + f.size; });
});
</script>
</body></html>`

const (
	parityDownloadBody  = "remote download body"
	paritySecondBody    = "second remote download"
	parityAPIBody       = "parity-api-body"
	parityCookieSecret  = "parity-cookie-secret"
	parityHeaderSecret  = "parity-header-secret"
	parityUploadSecret  = "PARITY-UPLOAD-SECRET"
	parityUploadName    = "parity-upload.txt"
	parityTypeSecretOne = "typed-secret-one"
	parityTypeSecretTwo = "typed-secret-two"
	parityPromptText    = "Alice-Prompt-Secret"
)

// TestRemoteBrowserActionParityE2E exercises the remote browser action parity
// added on top of the basic remote actions against a real in-process drone and
// real Chrome: snapshot elements, type with omitted/hidden selector fallback,
// press, dialog (pending + explicit accept/prompt + auto-dismiss override),
// console/console_clear, har/har_clear (redaction), bounded upload and bounded
// download with coordinator artifact/evidence persistence, downloads listing,
// and timeline privacy.
func TestRemoteBrowserActionParityE2E(t *testing.T) {
	if browser.FindChromeExecutable() == "" {
		t.Skip("Chrome/Chromium not installed; skipping remote browser parity E2E")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	pageSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, remoteParityPage)
		case "/download/report.txt":
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Disposition", `attachment; filename="report.txt"`)
			_, _ = io.WriteString(w, parityDownloadBody)
		case "/download/second.txt":
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Disposition", `attachment; filename="second.txt"`)
			_, _ = io.WriteString(w, paritySecondBody)
		case "/api/data":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: parityCookieSecret, Path: "/"})
			w.Header().Set("X-Secret-Token", parityHeaderSecret)
			w.Header().Set("X-Normal", "visible")
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, parityAPIBody)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(pageSrv.Close)
	parsedTarget, err := url.Parse(pageSrv.URL)
	if err != nil {
		t.Fatalf("parse target: %v", err)
	}

	srv, store, _, _ := newFleetServer(t)
	task := createTaskWithRoE(t, store, []string{parsedTarget.Host})
	srv.fleetMgr.SyncTaskRoE(ctx, task.ID)
	wireDroneNode(t, srv, "rt_worker", "worker-a", "worker")
	waitOnline(t, srv, "rt_worker")
	srv.fleetMgr.SyncTaskRoE(ctx, task.ID)

	mgr := browser.NewManager(browser.Config{ChromePath: filepath.Join(t.TempDir(), "no-local-chrome")})
	tool := tools.NewBrowserTool(mgr, platform.NewService(store), func() string { return task.ID }, "sess-remote-parity")
	tool.SetFleet(srv.Fleet(), "", "")

	callCwd := func(args map[string]any, cwd string) (*types.ToolResult, error) {
		t.Helper()
		raw, err := json.Marshal(args)
		if err != nil {
			t.Fatalf("marshal args: %v", err)
		}
		return tool.Call(ctx, raw, &types.ToolContext{ToolUseId: "tu_remote_parity", Options: types.ToolOptions{Cwd: cwd}}, nil, nil, nil)
	}
	call := func(args map[string]any) map[string]any {
		t.Helper()
		res, err := callCwd(args, "")
		if err != nil {
			t.Fatalf("remote browser %v transport error: %v", args["action"], err)
		}
		if res == nil || res.Error != nil {
			t.Fatalf("remote browser %v error: %v; output=%v", args["action"], res, res.Output)
		}
		out, _ := res.Output.(string)
		var decoded map[string]any
		if err := json.Unmarshal([]byte(out), &decoded); err != nil {
			t.Fatalf("decode remote browser %v output %q: %v", args["action"], out, err)
		}
		return decoded
	}
	callFail := func(args map[string]any) string {
		t.Helper()
		res, err := callCwd(args, "")
		if err != nil {
			t.Fatalf("remote browser %v transport error: %v", args["action"], err)
		}
		if res == nil || res.Error == nil {
			t.Fatalf("remote browser %v unexpectedly succeeded: %+v", args["action"], res)
		}
		out, _ := res.Output.(string)
		return out
	}
	callFailCwd := func(args map[string]any, cwd string) string {
		t.Helper()
		res, err := callCwd(args, cwd)
		if err != nil {
			t.Fatalf("remote browser %v transport error: %v", args["action"], err)
		}
		if res == nil || res.Error == nil {
			t.Fatalf("remote browser %v unexpectedly succeeded: %+v", args["action"], res)
		}
		out, _ := res.Output.(string)
		return out
	}
	waitTitle := func(sid, want string) map[string]any {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		var last map[string]any
		for {
			last = call(map[string]any{"action": "snapshot", "session_id": sid})
			if last["title"] == want {
				return last
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for title %q; last snapshot=%v", want, last)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	eval := func(sid, expr string) any {
		t.Helper()
		return call(map[string]any{"action": "evaluate", "session_id": sid, "expression": expr})["result"]
	}
	waitEval := func(sid, expr string, want any) {
		t.Helper()
		deadline := time.Now().Add(8 * time.Second)
		var last any
		for {
			last = eval(sid, expr)
			if fmt.Sprint(last) == fmt.Sprint(want) {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s = %v; last=%v", expr, want, last)
			}
			time.Sleep(40 * time.Millisecond)
		}
	}
	// snapshotAttempt tolerates an early success while polling for a dialog that
	// a setTimeout click is about to open; it returns (output, failed).
	snapshotAttempt := func(sid string) (string, bool) {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{"action": "snapshot", "session_id": sid})
		res, err := tool.Call(ctx, raw, &types.ToolContext{ToolUseId: "tu_remote_parity_snap"}, nil, nil, nil)
		if err != nil {
			t.Fatalf("remote snapshot transport error: %v", err)
		}
		if res == nil {
			return "", false
		}
		if res.Error != nil {
			out, _ := res.Output.(string)
			return out, true
		}
		return "", false
	}
	waitSnapshotError := func(sid, want string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		var last string
		for {
			out, failed := snapshotAttempt(sid)
			if failed {
				last = out
				if strings.Contains(out, want) {
					return
				}
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for snapshot error containing %q; last=%q", want, last)
			}
			time.Sleep(40 * time.Millisecond)
		}
	}

	// ---- open with dialog_auto_dismiss=false (previously rejected) -----------
	opened := call(map[string]any{"action": "open", "node": "worker-a", "url": pageSrv.URL + "/", "dialog_auto_dismiss": false})
	sid, _ := opened["session_id"].(string)
	if sid == "" || opened["remote"] != true || opened["dialog_auto_dismiss"] != false {
		t.Fatalf("remote open with dialog_auto_dismiss=false = %v", opened)
	}
	snap := waitTitle(sid, "Remote Parity OK")

	// ---- snapshot carries visible interactive elements with selectors --------
	elements, _ := snap["elements"].([]any)
	if len(elements) == 0 {
		t.Fatalf("remote snapshot has no elements: %v", snap)
	}
	var visibleSel, buttonSel string
	for _, raw := range elements {
		el, _ := raw.(map[string]any)
		sel, _ := el["selector"].(string)
		if el["id"] == "visible" {
			visibleSel = sel
			if el["editable"] != true {
				t.Fatalf("snapshot element #visible not marked editable: %v", el)
			}
		}
		if el["id"] == "button" {
			buttonSel = sel
		}
		if el["id"] == "hidden" {
			t.Fatalf("hidden input leaked into snapshot elements: %v", el)
		}
	}
	if visibleSel == "" || buttonSel == "" {
		t.Fatalf("snapshot elements missing #visible/#button selectors: %v", elements)
	}

	// ---- type with omitted selector: first visible editable fallback ----------
	typ1 := call(map[string]any{"action": "type", "session_id": sid, "text": parityTypeSecretOne})
	if typ1["status"] != "typed" || typ1["fallback"] != true || typ1["chars"] != float64(len(parityTypeSecretOne)) {
		t.Fatalf("type without selector = %v", typ1)
	}
	waitEval(sid, `document.getElementById('visible').value`, parityTypeSecretOne)

	// ---- type with hidden-only selector falls back to the first visible editable
	typ2 := call(map[string]any{"action": "type", "session_id": sid, "selector": "#hidden", "text": parityTypeSecretTwo})
	if typ2["status"] != "typed" || typ2["fallback"] != true {
		t.Fatalf("type with hidden selector = %v", typ2)
	}
	waitEval(sid, `document.getElementById('visible').value`, parityTypeSecretOne+parityTypeSecretTwo)

	// ---- explicit visible selector: no fallback --------------------------------
	typ3 := call(map[string]any{"action": "type", "session_id": sid, "selector": "#visible", "text": "!"})
	if typ3["status"] != "typed" || typ3["fallback"] != nil || typ3["used_selector"] != "#visible" {
		t.Fatalf("type explicit selector = %v", typ3)
	}
	waitEval(sid, `document.getElementById('visible').value`, parityTypeSecretOne+parityTypeSecretTwo+"!")

	// ---- press: Backspace removes the last character; aliases work ------------
	pressed := call(map[string]any{"action": "press", "session_id": sid, "key": "Backspace"})
	if pressed["status"] != "pressed" || pressed["key"] != "Backspace" {
		t.Fatalf("remote press = %v", pressed)
	}
	waitEval(sid, `document.getElementById('visible').value`, parityTypeSecretOne+parityTypeSecretTwo)
	pressedAlias := call(map[string]any{"action": "press", "session_id": sid, "key": "backspace"})
	if pressedAlias["status"] != "pressed" {
		t.Fatalf("remote press alias = %v", pressedAlias)
	}
	// The alias is case-insensitive; it removes one more char.
	waitEval(sid, `document.getElementById('visible').value`, parityTypeSecretOne+parityTypeSecretTwo[:len(parityTypeSecretTwo)-1])

	// ---- click ------------------------------------------------------------------
	clicked := call(map[string]any{"action": "click", "session_id": sid, "selector": "#button"})
	if clicked["status"] != "clicked" {
		t.Fatalf("remote click = %v", clicked)
	}
	waitEval(sid, `window.clicked`, 1)

	// ---- dialog: dialog_auto_dismiss=false leaves a pending confirm ------------
	call(map[string]any{"action": "evaluate", "session_id": sid, "expression": `(() => { setTimeout(function(){ document.getElementById('confirm').click(); }, 30); return true; })()`})
	waitSnapshotError(sid, "dialog pending")
	if out := callFail(map[string]any{"action": "click", "session_id": sid, "selector": "#button"}); !strings.Contains(out, "dialog pending") {
		t.Fatalf("page action with pending dialog = %q, want dialog pending", out)
	}
	dlg := call(map[string]any{"action": "dialog", "session_id": sid, "accept": true})
	if dlg["status"] != "handled" || dlg["accept"] != true {
		t.Fatalf("remote dialog confirm = %v", dlg)
	}
	handled, _ := dlg["dialog"].(map[string]any)
	if handled["type"] != "confirm" || handled["accepted"] != true || handled["handled_by"] != browser.DialogHandledByAgent {
		t.Fatalf("handled remote confirm = %v", handled)
	}
	waitEval(sid, `window.confirmResult`, true)

	// ---- dialog: prompt with prompt_text ----------------------------------------
	call(map[string]any{"action": "evaluate", "session_id": sid, "expression": `(() => { setTimeout(function(){ document.getElementById('prompt').click(); }, 30); return true; })()`})
	waitSnapshotError(sid, "dialog pending")
	// prompt_text without accept=true is rejected before reaching the drone.
	if out := callFail(map[string]any{"action": "dialog", "session_id": sid, "prompt_text": "x"}); !strings.Contains(out, "requires accept=true") {
		t.Fatalf("dialog prompt_text without accept = %q", out)
	}
	promptDlg := call(map[string]any{"action": "dialog", "session_id": sid, "accept": true, "prompt_text": parityPromptText})
	if promptDlg["status"] != "handled" {
		t.Fatalf("remote prompt dialog = %v", promptDlg)
	}
	pd, _ := promptDlg["dialog"].(map[string]any)
	if pd["type"] != "prompt" || pd["prompt_text"] != parityPromptText || pd["accepted"] != true {
		t.Fatalf("handled remote prompt = %v", pd)
	}
	waitEval(sid, `window.promptResult`, parityPromptText)

	// ---- open on an existing session flips dialog auto-dismiss back on --------
	reopened := call(map[string]any{"action": "open", "session_id": sid, "dialog_auto_dismiss": true})
	if reopened["status"] != "opened" || reopened["dialog_auto_dismiss"] != true {
		t.Fatalf("remote reopen with dialog_auto_dismiss=true = %v", reopened)
	}
	call(map[string]any{"action": "evaluate", "session_id": sid, "expression": `window.confirmResult = null; true`})
	call(map[string]any{"action": "click", "session_id": sid, "selector": "#confirm"})
	waitEval(sid, `window.confirmResult`, false)
	snap = call(map[string]any{"action": "snapshot", "session_id": sid})
	dialogs, _ := snap["dialogs"].([]any)
	if len(dialogs) < 3 {
		t.Fatalf("remote snapshot dialog history = %v", snap["dialogs"])
	}
	lastDlg, _ := dialogs[len(dialogs)-1].(map[string]any)
	if lastDlg["type"] != "confirm" || lastDlg["state"] != browser.DialogStateAutoDismissed {
		t.Fatalf("auto-dismissed remote dialog = %v", lastDlg)
	}

	// ---- console + console_clear ------------------------------------------------
	call(map[string]any{"action": "click", "session_id": sid, "selector": "#log"})
	deadline := time.Now().Add(5 * time.Second)
	var con map[string]any
	for {
		con = call(map[string]any{"action": "console", "session_id": sid})
		conRaw, _ := json.Marshal(con)
		// Wait for the two entries emitted by #log. A browser "Failed to load
		// resource ... favicon.ico" log entry can arrive first and is not a
		// failure of this assertion; require both expected markers instead of
		// breaking on the first count>0 (race under coverage).
		if strings.Contains(string(conRaw), "parity-console") && strings.Contains(string(conRaw), "parity-warn") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("remote console entries missing parity-console/parity-warn: %s", conRaw)
		}
		time.Sleep(50 * time.Millisecond)
	}
	conClear := call(map[string]any{"action": "console_clear", "session_id": sid})
	if conClear["status"] != "cleared" || fmt.Sprint(conClear["cleared"]) == "0" {
		t.Fatalf("remote console_clear = %v", conClear)
	}
	if after := call(map[string]any{"action": "console", "session_id": sid}); fmt.Sprint(after["count"]) != "0" {
		t.Fatalf("remote console after clear = %v", after)
	}

	// ---- HAR: captures the fetch, redacts cookie/secret header values ----------
	call(map[string]any{"action": "click", "session_id": sid, "selector": "#fetch"})
	waitEval(sid, `window.fetched`, parityAPIBody)
	deadline = time.Now().Add(5 * time.Second)
	var har map[string]any
	for {
		har = call(map[string]any{"action": "har", "session_id": sid})
		if raw, _ := json.Marshal(har); strings.Contains(string(raw), "/api/data") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("remote HAR never captured /api/data: %v", har)
		}
		time.Sleep(50 * time.Millisecond)
	}
	harRaw, _ := json.Marshal(har)
	harText := string(harRaw)
	if !strings.Contains(harText, "/api/data") || !strings.Contains(harText, `"X-Normal"`) {
		t.Fatalf("remote HAR entries missing request/visible header: %s", harText)
	}
	if strings.Contains(harText, parityCookieSecret) || strings.Contains(harText, parityHeaderSecret) {
		t.Fatalf("remote HAR leaked a secret header/cookie value: %s", harText)
	}
	if !strings.Contains(harText, "(redacted)") {
		t.Fatalf("remote HAR did not mark redacted headers: %s", harText)
	}
	// HAR bodies are not captured.
	if strings.Contains(harText, parityAPIBody) {
		t.Fatalf("remote HAR leaked a response body: %s", harText)
	}
	harClear := call(map[string]any{"action": "har_clear", "session_id": sid})
	if harClear["status"] != "cleared" || fmt.Sprint(harClear["cleared"]) == "0" {
		t.Fatalf("remote har_clear = %v", harClear)
	}
	if after := call(map[string]any{"action": "har", "session_id": sid}); fmt.Sprint(after["entry_count"]) != "0" {
		t.Fatalf("remote HAR after clear = %v", after)
	}

	// ---- upload: bounded bytes transferred; page sees name/size, no contents ---
	work := t.TempDir()
	if err := os.WriteFile(filepath.Join(work, parityUploadName), []byte(parityUploadSecret), 0o600); err != nil {
		t.Fatalf("write upload: %v", err)
	}
	upRes, err := callCwd(map[string]any{"action": "upload", "session_id": sid, "selector": "#file", "paths": []string{parityUploadName}}, work)
	if err != nil || upRes == nil || upRes.Error != nil {
		t.Fatalf("remote upload failed: res=%+v err=%v", upRes, err)
	}
	var up map[string]any
	if err := json.Unmarshal([]byte(fmt.Sprint(upRes.Output)), &up); err != nil {
		t.Fatalf("decode remote upload: %v", err)
	}
	if up["status"] != "uploaded" || up["file_count"] != float64(1) || up["total_bytes"] != float64(len(parityUploadSecret)) {
		t.Fatalf("remote upload = %v", up)
	}
	upRaw, _ := json.Marshal(up)
	if strings.Contains(string(upRaw), parityUploadSecret) {
		t.Fatalf("remote upload result leaked contents: %s", upRaw)
	}
	if upFiles, _ := up["files"].([]any); len(upFiles) != 1 {
		t.Fatalf("remote upload files = %v", up["files"])
	} else if f, _ := upFiles[0].(map[string]any); f["name"] != parityUploadName || f["size"] != float64(len(parityUploadSecret)) || f["path"] != nil {
		t.Fatalf("remote upload file metadata = %v", f)
	}
	waitEval(sid, `JSON.stringify(window.fileInfo)`, fmt.Sprintf(`["%s:%d"]`, parityUploadName, len(parityUploadSecret)))

	// Upload over the remote transfer cap fails explicitly and does not send.
	bigName := "too-big.bin"
	if err := os.WriteFile(filepath.Join(work, bigName), make([]byte, fleet.MaxRemoteBrowserTransferBytes+1), 0o600); err != nil {
		t.Fatalf("write big upload: %v", err)
	}
	if out := callFailCwd(map[string]any{"action": "upload", "session_id": sid, "selector": "#file", "paths": []string{bigName}}, work); !strings.Contains(out, "remote transfer limit") {
		t.Fatalf("over-cap remote upload error = %q, want remote transfer limit", out)
	}
	// The local upload escape validation still applies to remote uploads.
	outside := filepath.Join(filepath.Dir(work), "outside-parity.txt")
	if err := os.WriteFile(outside, []byte("OUTSIDE"), 0o600); err != nil {
		t.Fatalf("write outside: %v", err)
	}
	if out := callFailCwd(map[string]any{"action": "upload", "session_id": sid, "selector": "#file", "paths": []string{"../outside-parity.txt"}}, work); !strings.Contains(out, "escapes the working directory") {
		t.Fatalf("remote upload traversal error = %q", out)
	}

	// ---- downloads: bounded transfer back + coordinator artifacts/evidence -----
	dl := call(map[string]any{"action": "download", "session_id": sid, "selector": "#dl", "timeout_ms": 20000})
	if dl["status"] != "downloaded" || dl["count"] != float64(1) || dl["total_bytes"] != float64(len(parityDownloadBody)) {
		t.Fatalf("remote download = %v", dl)
	}
	dlRaw, _ := json.Marshal(dl)
	if strings.Contains(string(dlRaw), parityDownloadBody) {
		t.Fatalf("remote download result leaked contents: %s", dlRaw)
	}
	dlFiles, _ := dl["files"].([]any)
	if len(dlFiles) != 1 {
		t.Fatalf("remote download files = %v", dl["files"])
	}
	dlf, _ := dlFiles[0].(map[string]any)
	wantSum := sha256.Sum256([]byte(parityDownloadBody))
	if dlf["name"] != "report.txt" || dlf["sha256"] != hex.EncodeToString(wantSum[:]) ||
		dlf["artifact_id"] == nil || dlf["evidence_id"] == nil || dlf["kind"] != platform.EvidenceFile || dlf["path"] != nil {
		t.Fatalf("remote downloaded file = %v", dlf)
	}
	art, err := store.GetArtifact(ctx, fmt.Sprint(dlf["artifact_id"]))
	if err != nil || art.ByteSize != int64(len(parityDownloadBody)) || art.Kind != "browser_download" {
		t.Fatalf("remote download artifact = %+v err=%v", art, err)
	}
	evs, err := store.ListEvidence(ctx, task.ID, "", 50)
	if err != nil {
		t.Fatalf("ListEvidence: %v", err)
	}
	foundEv := false
	for _, ev := range evs {
		if ev.ID == fmt.Sprint(dlf["evidence_id"]) && ev.ArtifactID == fmt.Sprint(dlf["artifact_id"]) &&
			ev.Kind == platform.EvidenceFile && ev.SHA256 == hex.EncodeToString(wantSum[:]) && ev.Size == int64(len(parityDownloadBody)) {
			foundEv = true
		}
	}
	if !foundEv {
		t.Fatalf("remote download file evidence missing: %+v", evs)
	}

	dl2 := call(map[string]any{"action": "download", "session_id": sid, "selector": "#dl2", "timeout_ms": 20000})
	if dl2["count"] != float64(1) {
		t.Fatalf("second remote download = %v", dl2)
	}
	if f, _ := dl2["files"].([]any)[0].(map[string]any); f["name"] != "second.txt" {
		t.Fatalf("second remote downloaded file = %v", dl2["files"])
	}

	// downloads lists both completed files without exposing drone paths.
	list := call(map[string]any{"action": "downloads", "session_id": sid})
	if list["count"] != float64(2) || list["in_progress"] != float64(0) || list["dir"] != nil {
		t.Fatalf("remote downloads listing = %v", list)
	}
	for _, raw := range list["files"].([]any) {
		f, _ := raw.(map[string]any)
		if f["path"] != nil || f["name"] == "" || f["size"] == nil {
			t.Fatalf("remote downloads file metadata = %v", f)
		}
	}
	// Plain click + download_wait transfers the newly completed file.
	call(map[string]any{"action": "click", "session_id": sid, "selector": "#dl"})
	waited := call(map[string]any{"action": "download_wait", "session_id": sid, "timeout_ms": 20000})
	if waited["status"] != "waited" || waited["count"] != float64(1) {
		t.Fatalf("remote download_wait = %v", waited)
	}
	if wf, _ := waited["files"].([]any)[0].(map[string]any); wf["name"] != "report (1).txt" || wf["artifact_id"] == nil {
		t.Fatalf("remote waited file = %v (want collision-renamed + persisted)", wf)
	}

	// ---- timeline: every successful remote action is recorded, safely ----------
	events, err := mgr.Events(sid)
	if err != nil {
		t.Fatalf("mgr.Events(%s): %v", sid, err)
	}
	seen := map[string]bool{}
	for _, ev := range events {
		seen[ev.Type] = true
	}
	for _, typ := range []string{
		browser.EventOpen, browser.EventSnapshot, browser.EventClick, browser.EventTypeText,
		browser.EventKeyPress, browser.EventDialog, browser.EventConsole, browser.EventConsoleClear,
		browser.EventHAR, browser.EventHARClear, browser.EventUpload, browser.EventDownloads,
		browser.EventDownload, browser.EventDownloadWait, browser.EventEvaluate,
	} {
		if !seen[typ] {
			t.Errorf("remote parity timeline missing event type %q", typ)
		}
	}
	eventsRaw, _ := json.Marshal(events)
	eventsText := string(eventsRaw)
	for _, secret := range []string{
		parityTypeSecretOne, parityTypeSecretTwo, parityPromptText, parityUploadSecret,
		parityDownloadBody, paritySecondBody, parityCookieSecret, parityHeaderSecret, parityAPIBody,
	} {
		if strings.Contains(eventsText, secret) {
			t.Errorf("remote parity timeline leaked secret/content %q: %s", secret, eventsText)
		}
	}
	// Summaries are bounded and single-line.
	for _, ev := range events {
		if ev.Summary == "" || strings.Contains(ev.Summary, "\n") || len(ev.Summary) > browser.MaxEventSummaryLen+3 {
			t.Fatalf("malformed remote parity event summary: %+v", ev)
		}
	}
	// Download events carry artifact/evidence refs (never contents).
	sawDownloadRef := false
	for _, ev := range events {
		if ev.Type == browser.EventDownload && ev.ArtifactID != "" && ev.EvidenceID != "" && ev.SHA256 != "" {
			sawDownloadRef = true
		}
	}
	if !sawDownloadRef {
		t.Fatalf("remote download event missing artifact/evidence refs: %+v", events)
	}

	closed := call(map[string]any{"action": "close", "session_id": sid})
	if closed["status"] != "closed" || closed["remote"] != true {
		t.Fatalf("remote parity close = %v", closed)
	}
	if got := mgr.List(); len(got) != 0 {
		t.Fatalf("remote parity E2E launched a local browser: %+v", got)
	}
}
