package daemon

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/browser"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/tools"
	"github.com/expiol/pwnterm/internal/types"
)

const (
	remoteTrafficPage = `<!doctype html><html><head><title>Remote Traffic OK</title></head><body>
<h1>Remote Traffic</h1>
<button id="echo" style="display:block;width:120px;height:30px" onclick="fetch('/echo?token=TRAFFIC-ECHO-URL-SECRET', {method:'POST', headers:{'X-Probe':'TRAFFIC-PROBE-HEADER'}, body:'TRAFFIC-REQUEST-SECRET-BODY'}).then(function(r){return r.text();}).then(function(t){window.echoDone=t;})">echo</button>
<button id="delayed" style="display:block;width:120px;height:30px" onclick="setTimeout(function(){fetch('/delayed?token=TRAFFIC-DELAYED-URL-SECRET').then(function(r){return r.text();}).then(function(t){window.delayedDone=t;});}, 600)">delayed</button>
</body></html>`

	remoteTrafficEchoBody         = "echo:TRAFFIC-REQUEST-SECRET-BODY"
	remoteTrafficDelayedBody      = "delayed-response-body"
	remoteTrafficProbeHeader      = "TRAFFIC-PROBE-HEADER"
	remoteTrafficCookieSecret     = "TRAFFIC-COOKIE-SECRET"
	remoteTrafficRespHeaderSecret = "TRAFFIC-RESPONSE-HEADER-SECRET"
)

// TestRemoteBrowserTrafficToCoordinatorStoreE2E proves that allowed traffic
// captured by a remote browser session's drone-side egress gateway reaches the
// coordinator's platform TrafficStore with task/runtime identity, bodies and
// headers, and that the final close reply flushes traffic captured after the
// previous action. It also verifies that out-of-scope requests are never
// recorded, that batches are not duplicated across actions, and that the
// timeline/annotation summaries stay free of traffic content and secrets.
func TestRemoteBrowserTrafficToCoordinatorStoreE2E(t *testing.T) {
	if browser.FindChromeExecutable() == "" {
		t.Skip("Chrome/Chromium not installed; skipping remote browser traffic E2E")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	pageSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/", "/second", "/last":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("X-Page-Marker", "remote-traffic-page")
			_, _ = io.WriteString(w, remoteTrafficPage)
		case "/echo":
			body, _ := io.ReadAll(r.Body)
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: remoteTrafficCookieSecret, Path: "/"})
			w.Header().Set("X-Auth-Token", remoteTrafficRespHeaderSecret)
			w.Header().Set("X-Response-Marker", "remote-traffic-echo")
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, "echo:"+string(body))
		case "/delayed":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, remoteTrafficDelayedBody)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(pageSrv.Close)
	parsedTarget, err := url.Parse(pageSrv.URL)
	if err != nil {
		t.Fatalf("parse target: %v", err)
	}
	// A second hostname on the same listener is outside the task's authorized
	// include scope (the RoE only includes 127.0.0.1:port).
	blockedURL := strings.Replace(pageSrv.URL, "127.0.0.1", "localhost", 1) + "/second"

	srv, store, _, _ := newFleetServer(t)
	task := createTaskWithRoE(t, store, []string{parsedTarget.Host})
	srv.fleetMgr.SyncTaskRoE(ctx, task.ID)
	wireDroneNode(t, srv, "rt_worker", "worker-a", "worker")
	waitOnline(t, srv, "rt_worker")
	srv.fleetMgr.SyncTaskRoE(ctx, task.ID)

	mgr := browser.NewManager(browser.Config{ChromePath: filepath.Join(t.TempDir(), "no-local-chrome")})
	tool := tools.NewBrowserTool(mgr, platform.NewService(store), func() string { return task.ID }, "sess-remote-traffic")
	tool.SetFleet(srv.Fleet(), "", "")

	call := func(args map[string]any) map[string]any {
		t.Helper()
		raw, err := json.Marshal(args)
		if err != nil {
			t.Fatalf("marshal args: %v", err)
		}
		res, err := tool.Call(ctx, raw, &types.ToolContext{ToolUseId: "tu_remote_traffic"}, nil, nil, nil)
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

	listTraffic := func() []platform.Traffic {
		t.Helper()
		list, err := store.ListTraffic(ctx, platform.TrafficFilter{TaskID: task.ID, Limit: 500})
		if err != nil {
			t.Fatalf("ListTraffic: %v", err)
		}
		return list
	}
	pathOf := func(raw string) string {
		u, perr := url.Parse(raw)
		if perr != nil {
			return ""
		}
		return u.Path
	}
	recordsForPath := func(path string) []platform.Traffic {
		var out []platform.Traffic
		for _, tr := range listTraffic() {
			if pathOf(tr.URL) == path {
				out = append(out, tr)
			}
		}
		return out
	}
	waitTraffic := func(path string) platform.Traffic {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for {
			recs := recordsForPath(path)
			if len(recs) > 0 {
				return recs[0]
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for traffic for path %q; stored=%+v", path, listTraffic())
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	waitSnapshotURL := func(sid, wantSuffix string) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		var last map[string]any
		for {
			last = call(map[string]any{"action": "snapshot", "session_id": sid})
			if u, _ := last["url"].(string); strings.HasSuffix(u, wantSuffix) {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for snapshot url suffix %q; last=%v", wantSuffix, last)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	eval := func(sid, expression string) any {
		t.Helper()
		return call(map[string]any{"action": "evaluate", "session_id": sid, "expression": expression})["result"]
	}

	// --- open: the initial navigation's allowed exchange is captured ----------
	opened := call(map[string]any{"action": "open", "node": "worker-a", "url": pageSrv.URL + "/"})
	sid, _ := opened["session_id"].(string)
	if sid == "" || opened["remote"] != true || opened["runtime_id"] != "rt_worker" {
		t.Fatalf("remote open result = %v", opened)
	}
	if got, _ := opened["traffic_recorded"].(float64); got < 1 {
		t.Fatalf("remote open did not report persisted traffic: %v", opened)
	}
	waitSnapshotURL(sid, "/")

	pageTr := waitTraffic("/")
	if pageTr.TaskID != task.ID || pageTr.RuntimeID != "rt_worker" || pageTr.ViaRuntimeID != "" {
		t.Fatalf("page traffic identity = task %q runtime %q via %q", pageTr.TaskID, pageTr.RuntimeID, pageTr.ViaRuntimeID)
	}
	if pageTr.Source != "remote_browser" {
		t.Fatalf("page traffic source = %q, want remote_browser", pageTr.Source)
	}
	if pageTr.Method != http.MethodGet || pageTr.StatusCode != http.StatusOK || pageTr.Host != parsedTarget.Host {
		t.Fatalf("page traffic = method %q status %d host %q", pageTr.Method, pageTr.StatusCode, pageTr.Host)
	}
	if !strings.Contains(pageTr.ResponseBody, "Remote Traffic") {
		t.Fatalf("page traffic response body = %q", pageTr.ResponseBody)
	}
	if !strings.Contains(pageTr.RequestHeaders, "User-Agent:") {
		t.Fatalf("page traffic request headers = %q (want User-Agent)", pageTr.RequestHeaders)
	}
	if !strings.Contains(pageTr.ResponseHeaders, "X-Page-Marker: remote-traffic-page") || !strings.Contains(pageTr.ResponseHeaders, "Content-Type: text/html") {
		t.Fatalf("page traffic response headers = %q", pageTr.ResponseHeaders)
	}
	if pageTr.CreatedAt.IsZero() {
		t.Fatalf("page traffic missing createdAt")
	}
	openPageCount := len(recordsForPath("/"))
	if openPageCount != 1 {
		t.Fatalf("expected exactly 1 stored record for / after open, got %d: %+v", openPageCount, recordsForPath("/"))
	}

	// --- click #echo: a POST exchange with headers/body/secret redaction ------
	clicked := call(map[string]any{"action": "click", "session_id": sid, "selector": "#echo"})
	if clicked["status"] != "clicked" {
		t.Fatalf("click #echo = %v", clicked)
	}
	deadline := time.Now().Add(10 * time.Second)
	var echoResult string
	for {
		echoResult, _ = eval(sid, "window.echoDone || ''").(string)
		if echoResult == remoteTrafficEchoBody {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for echo fetch; got %q", echoResult)
		}
		time.Sleep(100 * time.Millisecond)
	}
	echoTr := waitTraffic("/echo")
	if echoTr.Method != http.MethodPost || echoTr.StatusCode != http.StatusOK {
		t.Fatalf("echo traffic = method %q status %d", echoTr.Method, echoTr.StatusCode)
	}
	if echoTr.RequestBody != "TRAFFIC-REQUEST-SECRET-BODY" || echoTr.ResponseBody != remoteTrafficEchoBody {
		t.Fatalf("echo traffic bodies = req %q resp %q", echoTr.RequestBody, echoTr.ResponseBody)
	}
	if !strings.Contains(echoTr.RequestHeaders, "X-Probe: "+remoteTrafficProbeHeader) {
		t.Fatalf("echo traffic request headers = %q", echoTr.RequestHeaders)
	}
	if !strings.Contains(echoTr.ResponseHeaders, "X-Response-Marker: remote-traffic-echo") {
		t.Fatalf("echo traffic response headers = %q", echoTr.ResponseHeaders)
	}
	// Query secrets and sensitive response headers are redacted by AddTraffic.
	if !strings.Contains(echoTr.URL, "token=REDACTED") {
		t.Fatalf("echo traffic URL query was not redacted: %q", echoTr.URL)
	}
	if strings.Contains(echoTr.URL, "TRAFFIC-ECHO-URL-SECRET") {
		t.Fatalf("echo traffic URL leaked query secret: %q", echoTr.URL)
	}
	if strings.Contains(echoTr.ResponseHeaders, remoteTrafficRespHeaderSecret) || strings.Contains(echoTr.ResponseHeaders, remoteTrafficCookieSecret) {
		t.Fatalf("echo traffic response headers leaked secret: %q", echoTr.ResponseHeaders)
	}
	if !strings.Contains(echoTr.ResponseHeaders, "X-Auth-Token: <redacted>") || !strings.Contains(echoTr.ResponseHeaders, "sid=<redacted>") {
		t.Fatalf("echo traffic response headers missing redaction markers: %q", echoTr.ResponseHeaders)
	}
	if got := len(recordsForPath("/echo")); got != 1 {
		t.Fatalf("expected exactly 1 stored /echo record after click+evaluate, got %d", got)
	}
	if got := len(recordsForPath("/")); got != openPageCount {
		t.Fatalf("page traffic duplicated after later actions: %d -> %d", openPageCount, got)
	}

	// --- navigate /second: captured once and not duplicated -------------------
	call(map[string]any{"action": "navigate", "session_id": sid, "url": pageSrv.URL + "/second"})
	waitSnapshotURL(sid, "/second")
	secondTr := waitTraffic("/second")
	if secondTr.StatusCode != http.StatusOK || secondTr.Host != parsedTarget.Host || secondTr.Source != "remote_browser" {
		t.Fatalf("/second traffic = %+v", secondTr)
	}
	if !strings.Contains(secondTr.ResponseBody, "Remote Traffic") {
		t.Fatalf("/second response body = %q", secondTr.ResponseBody)
	}

	// --- out-of-scope navigation: denied by the drone gateway, never stored ----
	beforeDenied := len(listTraffic())
	call(map[string]any{"action": "navigate", "session_id": sid, "url": blockedURL})
	waitScopeDenied(t, tool, ctx, sid)
	time.Sleep(300 * time.Millisecond)
	for _, tr := range listTraffic() {
		if strings.Contains(tr.URL, "localhost") || strings.Contains(tr.Host, "localhost") || tr.StatusCode == http.StatusForbidden {
			t.Fatalf("out-of-scope/denied request was persisted as traffic: %+v", tr)
		}
	}
	afterDenied := len(listTraffic())
	if afterDenied != beforeDenied {
		t.Fatalf("denied navigation changed traffic count: %d -> %d", beforeDenied, afterDenied)
	}
	if got := len(recordsForPath("/second")); got != 1 {
		t.Fatalf("expected /second stored once, got %d", got)
	}

	// --- last page + delayed fetch: flushed by the final close reply -----------
	call(map[string]any{"action": "navigate", "session_id": sid, "url": pageSrv.URL + "/last"})
	waitSnapshotURL(sid, "/last")
	lastTr := waitTraffic("/last")
	if lastTr.StatusCode != http.StatusOK || !strings.Contains(lastTr.ResponseBody, "Remote Traffic") {
		t.Fatalf("/last traffic = %+v", lastTr)
	}
	// The button's fetch fires 600ms after the click handler runs (well after
	// the fast click reply has returned); sleep long enough for it to complete
	// and sit only in the drone session buffer.
	call(map[string]any{"action": "click", "session_id": sid, "selector": "#delayed"})
	time.Sleep(2 * time.Second)
	if got := len(recordsForPath("/delayed")); got != 0 {
		t.Fatalf("/delayed traffic was already persisted before close (%d records); expected the final close batch to carry it", got)
	}

	// --- timeline stays content-free: secret/body content never copied --------
	// Read the timeline before close: remoteRemove discards the session's events.
	events, err := mgr.Events(sid)
	if err != nil {
		t.Fatalf("mgr.Events(%s): %v", sid, err)
	}
	eventsRaw, _ := json.Marshal(events)
	eventsText := string(eventsRaw)
	for _, secret := range []string{
		"TRAFFIC-REQUEST-SECRET-BODY", remoteTrafficProbeHeader, "TRAFFIC-ECHO-URL-SECRET",
		"TRAFFIC-DELAYED-URL-SECRET", remoteTrafficCookieSecret, remoteTrafficRespHeaderSecret,
		remoteTrafficDelayedBody,
	} {
		if strings.Contains(eventsText, secret) {
			t.Fatalf("remote traffic timeline leaked content/secret %q: %s", secret, eventsText)
		}
	}

	closed := call(map[string]any{"action": "close", "session_id": sid})
	if closed["status"] != "closed" || closed["remote"] != true {
		t.Fatalf("close = %v", closed)
	}
	if got, _ := closed["traffic_recorded"].(float64); got < 1 {
		t.Fatalf("close reply did not report the final flushed traffic batch: %v", closed)
	}
	delayedTr := waitTraffic("/delayed")
	if delayedTr.Method != http.MethodGet || delayedTr.StatusCode != http.StatusOK {
		t.Fatalf("delayed traffic = method %q status %d", delayedTr.Method, delayedTr.StatusCode)
	}
	if delayedTr.ResponseBody != remoteTrafficDelayedBody {
		t.Fatalf("delayed traffic response body = %q", delayedTr.ResponseBody)
	}
	if !strings.Contains(delayedTr.URL, "token=REDACTED") || strings.Contains(delayedTr.URL, "TRAFFIC-DELAYED-URL-SECRET") {
		t.Fatalf("delayed traffic URL was not redacted: %q", delayedTr.URL)
	}
	if delayedTr.TaskID != task.ID || delayedTr.RuntimeID != "rt_worker" || delayedTr.Source != "remote_browser" {
		t.Fatalf("delayed traffic identity = %+v", delayedTr)
	}
	if got := len(recordsForPath("/delayed")); got != 1 {
		t.Fatalf("expected exactly 1 /delayed record after close, got %d", got)
	}

	// --- no duplicates across actions + every record pinned to task/runtime ----
	all := listTraffic()
	for _, tr := range all {
		if tr.TaskID != task.ID {
			t.Fatalf("traffic stored under wrong task: %+v", tr)
		}
		if tr.Source != "remote_browser" || tr.RuntimeID != "rt_worker" || tr.ViaRuntimeID != "" {
			t.Fatalf("traffic identity/source wrong: %+v", tr)
		}
		if strings.Contains(tr.URL, "localhost") || strings.Contains(tr.Host, "localhost") {
			t.Fatalf("out-of-scope traffic stored: %+v", tr)
		}
	}
	for _, path := range []string{"/", "/echo", "/second", "/last", "/delayed"} {
		if got := len(recordsForPath(path)); got != 1 {
			t.Fatalf("traffic path %q stored %d times, want exactly 1 (duplicate or lost across actions)", path, got)
		}
	}

	if got := mgr.List(); len(got) != 0 {
		t.Fatalf("remote traffic E2E launched a local browser session: %+v", got)
	}
}
