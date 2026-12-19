package daemon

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
)

func TestBrowserOperatorTakeoverAndInput(t *testing.T) {
	chrome := browser.FindChromeExecutable()
	if chrome == "" {
		t.Skip("Chrome/Chromium not installed; skipping operator takeover test")
	}
	const page = `<!doctype html><html><head><title>Takeover OK</title></head><body>
<button id="btn" onclick="document.getElementById('status').textContent='clicked'" style="position:absolute;left:20px;top:20px;width:140px;height:40px">Click me</button>
<input id="name" style="position:absolute;left:20px;top:100px;width:220px;height:30px" />
<p id="status">waiting</p>
<script>document.getElementById('name').addEventListener('keydown', function(e){ if(e.key==='Enter'){ document.getElementById('status').textContent += '|enter:'+this.value; } });</script>
</body></html>`
	pageSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(page))
	}))
	defer pageSrv.Close()

	mgr := browser.NewManager(browser.Config{
		ChromePath: chrome, Headless: true,
		UserDataDir: filepath.Join(t.TempDir(), "chrome-profile"), Timeout: 60 * time.Second,
	})
	defer func() { _ = mgr.CloseAll() }()
	sess, err := mgr.Launch(context.Background())
	if err != nil {
		t.Fatalf("launch browser: %v", err)
	}
	if err := sess.Navigate(pageSrv.URL + "/"); err != nil {
		t.Fatalf("navigate: %v", err)
	}
	if _, err := sess.Snapshot(); err != nil {
		t.Fatalf("snapshot: %v", err)
	}

	srv, _, client, tok := newHardeningServer(t, func(cfg *Config) { cfg.Browser = mgr })
	base := srv.URL()
	headers := map[string]string{
		"Authorization": "Bearer " + tok,
		"Content-Type":  "application/json",
	}
	inputPath := "/api/v1/browser/sessions/" + sess.ID + "/input"
	controlPath := "/api/v1/browser/sessions/" + sess.ID + "/control"

	// Operator input must be refused before an explicit takeover lease exists.
	resp, body := doJSON(t, client, http.MethodPost, base+inputPath, `{"type":"text","text":"x"}`, headers)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("input before takeover = %d (%s), want 409", resp.StatusCode, body)
	}

	resp, body = doJSON(t, client, http.MethodPost, base+controlPath, `{"action":"take","ttl_seconds":60}`, headers)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("take control = %d (%s), want 200", resp.StatusCode, body)
	}
	var taken struct {
		Control   string `json:"control"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := json.Unmarshal([]byte(body), &taken); err != nil || taken.Control != "operator" || taken.ExpiresAt == "" {
		t.Fatalf("take control payload = %q err=%v", body, err)
	}

	// List metadata advertises the active operator lease.
	resp, body = doJSON(t, client, http.MethodGet, base+"/api/v1/browser/sessions", "", map[string]string{"Authorization": "Bearer " + tok})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list = %d (%s)", resp.StatusCode, body)
	}
	sessions := decodeBrowserSessions(t, body)
	if len(sessions) != 1 || sessions[0].Control != "operator" || sessions[0].ControlUntil == "" {
		t.Fatalf("session control list = %+v", sessions)
	}

	pointAt := func(selector string) (float64, float64) {
		t.Helper()
		var pos struct {
			X float64 `json:"x"`
			Y float64 `json:"y"`
		}
		expr := fmt.Sprintf(`(() => { const el = document.querySelector(%q); if (!el) return {x:0,y:0}; const r = el.getBoundingClientRect(); return {x:(r.left+r.width/2)/window.innerWidth, y:(r.top+r.height/2)/window.innerHeight}; })()`, selector)
		if err := sess.Evaluate(expr, &pos); err != nil {
			t.Fatalf("measure %s: %v", selector, err)
		}
		return pos.X, pos.Y
	}
	postInput := func(in map[string]any) {
		t.Helper()
		raw, _ := json.Marshal(in)
		resp, body := doJSON(t, client, http.MethodPost, base+inputPath, string(raw), headers)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("input %v = %d (%s), want 200", in, resp.StatusCode, body)
		}
	}
	waitStatus := func(want string) string {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		var status string
		for time.Now().Before(deadline) {
			if err := sess.Evaluate(`document.getElementById('status').innerText`, &status); err != nil {
				t.Fatalf("read status: %v", err)
			}
			if strings.Contains(status, want) {
				return status
			}
			time.Sleep(25 * time.Millisecond)
		}
		return status
	}

	x, y := pointAt("#btn")
	postInput(map[string]any{"type": "click", "x": x, "y": y})
	if status := waitStatus("clicked"); !strings.Contains(status, "clicked") {
		t.Fatalf("normalized click did not activate button: status=%q", status)
	}

	x, y = pointAt("#name")
	postInput(map[string]any{"type": "click", "x": x, "y": y})
	postInput(map[string]any{"type": "text", "text": "operator-name"})
	postInput(map[string]any{"type": "key", "key": "Enter"})
	if status := waitStatus("enter:operator-name"); !strings.Contains(status, "enter:operator-name") {
		t.Fatalf("typed input/key did not reach page: status=%q", status)
	}

	// Invalid normalized coordinates are rejected without touching the page.
	resp, body = doJSON(t, client, http.MethodPost, base+inputPath, `{"type":"click","x":2,"y":0.5}`, headers)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid click coords = %d (%s), want 400", resp.StatusCode, body)
	}

	resp, body = doJSON(t, client, http.MethodPost, base+controlPath, `{"action":"release"}`, headers)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"control":"agent"`) {
		t.Fatalf("release control = %d (%s)", resp.StatusCode, body)
	}
	resp, body = doJSON(t, client, http.MethodPost, base+inputPath, `{"type":"text","text":"x"}`, headers)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("input after release = %d (%s), want 409", resp.StatusCode, body)
	}
}
