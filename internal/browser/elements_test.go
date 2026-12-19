package browser

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestVisibleElementsAndHiddenSelectorFallback(t *testing.T) {
	const page = `<!doctype html><html><body style="margin:0">
<input id="kw" style="display:none" aria-label="legacy search">
<input id="chat-textarea" placeholder="search here" style="width:300px;height:30px">
<button id="chat-submit-button" style="width:120px;height:40px" onclick="document.body.dataset.clicked='yes'">Search</button>
<script>
window.__keys = [];
document.addEventListener('keydown', e => { window.__keys.push(e.key); });
</script>
</body></html>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(page))
	}))
	defer srv.Close()

	mgr := NewManager(Config{Headless: true})
	sess, err := mgr.Launch(context.Background())
	if err != nil {
		t.Fatalf("Launch: %v", err)
	}
	defer sess.Close()
	if err := sess.Navigate(srv.URL + "/"); err != nil {
		t.Fatalf("Navigate: %v", err)
	}

	// Snapshot exposes visible controls with usable selectors; the hidden legacy
	// #kw is not offered as an interactive target.
	snap, err := sess.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	bySel := map[string]ElementHint{}
	for _, el := range snap.Elements {
		bySel[el.Selector] = el
	}
	if _, ok := bySel["#chat-textarea"]; !ok {
		t.Fatalf("snapshot elements missing #chat-textarea: %+v", snap.Elements)
	}
	if _, ok := bySel["#chat-submit-button"]; !ok {
		t.Fatalf("snapshot elements missing #chat-submit-button: %+v", snap.Elements)
	}
	if _, ok := bySel["#kw"]; ok {
		t.Fatalf("hidden #kw must not be in visible elements: %+v", snap.Elements)
	}

	// Hidden-only selectors fail fast instead of blocking chromedp forever.
	start := time.Now()
	err = sess.ClickSelector("#kw")
	if err == nil || !strings.Contains(err.Error(), "none is visible") {
		t.Fatalf("ClickSelector hidden #kw error = %v, want none-is-visible", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("hidden selector took %s, want bounded fast failure", elapsed)
	}

	// Typing with a stale hidden selector falls back to the first visible
	// editable field and reports fallback=true; the actual value lands in the
	// visible textarea.
	fallback, err := sess.TypeSelectorWithFallback("#kw", "111")
	if err != nil {
		t.Fatalf("TypeSelectorWithFallback hidden selector: %v", err)
	}
	if !fallback {
		t.Fatal("expected fallback=true for hidden-only #kw")
	}
	var value string
	if err := sess.Evaluate(`document.querySelector('#chat-textarea').value`, &value); err != nil {
		t.Fatalf("read value: %v", err)
	}
	if value != "111" {
		t.Fatalf("visible textarea value = %q, want 111", value)
	}

	// Explicit visible selectors and omitted selectors both focus correctly.
	if fallback, err := sess.TypeSelectorWithFallback("#chat-textarea", " more"); err != nil || fallback {
		t.Fatalf("TypeSelectorWithFallback visible selector fallback=%v err=%v", fallback, err)
	}
	if err := sess.Evaluate(`document.querySelector('#chat-textarea').value`, &value); err != nil || value != "111 more" {
		t.Fatalf("after visible type value=%q err=%v, want '111 more'", value, err)
	}
	if err := sess.ClickSelector("#chat-submit-button"); err != nil {
		t.Fatalf("ClickSelector visible button: %v", err)
	}
	var clicked string
	_ = sess.Evaluate(`document.body.dataset.clicked || ''`, &clicked)
	if clicked != "yes" {
		t.Fatalf("visible button click did not fire; dataset.clicked=%q", clicked)
	}

	// press sends special keys to the focused field.
	if _, err := sess.TypeSelectorWithFallback("#chat-textarea", "!"); err != nil {
		t.Fatalf("focus before press: %v", err)
	}
	if err := sess.PressKey("Enter"); err != nil {
		t.Fatalf("PressKey Enter: %v", err)
	}
	var keys string
	_ = sess.Evaluate(`window.__keys.join(',')`, &keys)
	if !strings.Contains(keys, "Enter") {
		t.Fatalf("Enter keydown not observed: %q", keys)
	}
}
