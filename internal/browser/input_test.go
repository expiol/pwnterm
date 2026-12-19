package browser

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSessionClickAtTypeTextAndPressKey(t *testing.T) {
	chrome := FindChromeExecutable()
	if chrome == "" {
		t.Skip("Chrome/Chromium not installed; skipping browser input test")
	}
	const page = `<!doctype html><html><head><title>Input Test</title></head><body>
<button id="btn" onclick="document.getElementById('status').textContent='clicked'" style="position:absolute;left:20px;top:20px;width:120px;height:40px">Click</button>
<input id="name" style="position:absolute;left:20px;top:100px;width:200px;height:30px" />
<p id="status">waiting</p>
<script>document.getElementById('name').addEventListener('keydown', function(e){ if(e.key==='Enter'){ document.getElementById('status').textContent += '|enter:'+this.value; } });</script>
</body></html>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(page))
	}))
	defer srv.Close()
	mgr := NewManager(Config{ChromePath: chrome, Headless: true, UserDataDir: filepath.Join(t.TempDir(), "profile"), Timeout: 60 * time.Second})
	defer func() { _ = mgr.CloseAll() }()
	sess, err := mgr.Launch(context.Background())
	if err != nil {
		t.Fatalf("Launch: %v", err)
	}
	if err := sess.Navigate(srv.URL + "/"); err != nil {
		t.Fatalf("Navigate: %v", err)
	}
	// Center of the button (left 20 + width 120/2, top 20 + height 40/2).
	if err := sess.ClickAt(80, 40); err != nil {
		t.Fatalf("ClickAt: %v", err)
	}
	var status string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if err := sess.Evaluate(`document.getElementById('status').innerText`, &status); err != nil {
			t.Fatalf("Evaluate status: %v", err)
		}
		if status == "clicked" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if status != "clicked" {
		t.Fatalf("ClickAt did not click the button; status = %q", status)
	}
	if err := sess.ClickAt(80, 115); err != nil { // input center
		t.Fatalf("ClickAt input: %v", err)
	}
	if err := sess.TypeText("secret-name"); err != nil {
		t.Fatalf("TypeText: %v", err)
	}
	if err := sess.PressKey("Enter"); err != nil {
		t.Fatalf("PressKey: %v", err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if err := sess.Evaluate(`document.getElementById('status').innerText`, &status); err != nil {
			t.Fatalf("Evaluate status2: %v", err)
		}
		if strings.Contains(status, "enter:") {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !strings.Contains(status, "enter:secret-name") {
		t.Fatalf("typed input status = %q, want enter:secret-name", status)
	}
	if err := sess.PressKey("NotAKey"); err == nil {
		t.Fatal("PressKey(NotAKey) unexpectedly succeeded")
	}
}
