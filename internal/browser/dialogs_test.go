package browser

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const dialogTestPage = `<!doctype html>
<html><head><title>Dialog Test</title></head>
<body>
<h1>dialogs</h1>
<button id="confirm" onclick="window.confirmResult = confirm('proceed?')">confirm</button>
<button id="alert" onclick="window.alertResult = (alert('hello alert'), 'alerted')">alert</button>
<button id="prompt" onclick="window.promptResult = prompt('your name?', 'anon')">prompt</button>
</body></html>`

func dialogTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(dialogTestPage))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func launchDialogTestSession(t *testing.T) (*Session, string) {
	t.Helper()
	chrome := requireBrowserChrome(t)
	srv := dialogTestServer(t)
	mgr := NewManager(browserTestConfig(t, chrome))
	t.Cleanup(func() { _ = mgr.CloseAll() })
	sess, err := mgr.Launch(context.Background())
	if err != nil {
		t.Fatalf("Launch: %v", err)
	}
	if err := sess.Navigate(srv.URL + "/"); err != nil {
		t.Fatalf("Navigate: %v", err)
	}
	waitBrowserEval(t, sess, `document.readyState + ':' + !!document.getElementById('confirm')`, "complete:true", 5*time.Second)
	return sess, srv.URL + "/"
}

// waitBrowserEval polls a page expression until its string form equals want.
func waitBrowserEval(t *testing.T, sess *Session, expr string, want any, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last any
	var lastErr error
	for {
		if err := sess.Evaluate(expr, &last); err != nil {
			lastErr = err
		} else if fmt.Sprint(last) == fmt.Sprint(want) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("expression %s = %v (err=%v), want %v after %s", expr, last, lastErr, want, timeout)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func TestSessionDialogsAutoDismissByDefault(t *testing.T) {
	sess, _ := launchDialogTestSession(t)
	if !sess.DialogAutoDismiss() {
		t.Fatal("new sessions must auto-dismiss dialogs by default")
	}

	// confirm() is auto-dismissed (accept=false), so the click must return and
	// the page must see the falsy result instead of hanging on the dialog.
	if err := sess.ClickSelector("#confirm"); err != nil {
		t.Fatalf("ClickSelector #confirm with auto-dismiss: %v", err)
	}
	waitBrowserEval(t, sess, `window.confirmResult`, false, 5*time.Second)

	// An alert() must not stall later actions.
	if err := sess.ClickSelector("#alert"); err != nil {
		t.Fatalf("ClickSelector #alert with auto-dismiss: %v", err)
	}
	waitBrowserEval(t, sess, `window.alertResult`, "alerted", 5*time.Second)

	snap, err := sess.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot after auto-dismissed dialogs: %v", err)
	}
	if snap.Title != "Dialog Test" {
		t.Fatalf("snapshot title = %q", snap.Title)
	}

	// The dismissed dialogs stay in the bounded history and snapshot payload.
	hist := sess.Dialogs()
	if len(hist) < 2 {
		t.Fatalf("dialog history = %+v, want at least confirm and alert", hist)
	}
	seenConfirm, seenAlert := false, false
	for _, d := range hist {
		switch d.Type {
		case "confirm":
			seenConfirm = true
			if d.State != DialogStateAutoDismissed || d.Accepted || d.HandledBy != DialogHandledByAuto {
				t.Errorf("confirm dialog = %+v, want auto_dismissed/accepted=false/auto", d)
			}
			if d.Message != "proceed?" {
				t.Errorf("confirm dialog message = %q", d.Message)
			}
		case "alert":
			seenAlert = true
			if d.State != DialogStateAutoDismissed || d.Accepted {
				t.Errorf("alert dialog = %+v, want auto_dismissed", d)
			}
		}
	}
	if !seenConfirm || !seenAlert {
		t.Fatalf("dialog history missing confirm/alert: %+v", hist)
	}
	if pd := sess.PendingDialog(); pd != nil {
		t.Fatalf("PendingDialog after auto-dismiss = %+v, want nil", pd)
	}

	// No dialog is pending: explicit handling must fail cleanly instead of
	// hanging or pretending to have handled a dialog.
	if _, err := sess.HandleDialog(true, ""); !errors.Is(err, ErrNoOpenDialog) {
		t.Fatalf("HandleDialog with no open dialog error = %v, want ErrNoOpenDialog", err)
	}
}

// triggerDialogClick schedules a real click with setTimeout so the triggering
// Evaluate returns before the dialog opens. A synchronous selector click waits
// inside Input.dispatchMouseEvent until the dialog is handled, which would
// deadlock an agent that wants to handle the pending dialog explicitly.
func triggerDialogClick(t *testing.T, sess *Session, selector string) {
	t.Helper()
	expr := fmt.Sprintf(`setTimeout(function(){ var el = document.querySelector(%q); if (el) el.click(); }, 10); true`, selector)
	var ok any
	if err := sess.Evaluate(expr, &ok); err != nil {
		t.Fatalf("schedule click on %q: %v", selector, err)
	}
}

func TestSessionDialogsExplicitHandleWhenAutoDismissDisabled(t *testing.T) {
	sess, _ := launchDialogTestSession(t)
	sess.SetDialogAutoDismiss(false)
	if sess.DialogAutoDismiss() {
		t.Fatal("DialogAutoDismiss still true after disabling")
	}

	// With auto-dismiss disabled the dialog stays pending.

	triggerDialogClick(t, sess, "#confirm")
	pending := waitPendingDialog(t, sess, "confirm")
	if pending.State != DialogStatePending || pending.Message != "proceed?" {
		t.Fatalf("pending confirm dialog = %+v", pending)
	}

	// A page action must fail fast with ErrDialogPending rather than hang on
	// the open dialog, and the error must name the pending dialog.
	snapDone := make(chan error, 1)
	go func() {
		_, err := sess.Snapshot()
		snapDone <- err
	}()
	select {
	case err := <-snapDone:
		if !errors.Is(err, ErrDialogPending) {
			t.Fatalf("Snapshot with pending dialog error = %v, want ErrDialogPending", err)
		}
		if !strings.Contains(err.Error(), "confirm") || !strings.Contains(err.Error(), "proceed?") {
			t.Fatalf("ErrDialogPending message = %v, want dialog type and message", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Snapshot hung on a pending JavaScript dialog")
	}

	// Bad prompt_text for a non-prompt dialog must fail without consuming it.
	if _, err := sess.HandleDialog(true, "nope"); err == nil || !strings.Contains(err.Error(), "prompt_text") {
		t.Fatalf("HandleDialog prompt_text on confirm error = %v, want prompt_text error", err)
	}
	if pd := sess.PendingDialog(); pd == nil {
		t.Fatal("confirm dialog was consumed by an invalid prompt_text call")
	}

	// Accept the confirm explicitly.
	dlg, err := sess.HandleDialog(true, "")
	if err != nil {
		t.Fatalf("HandleDialog accept: %v", err)
	}
	if dlg.State != DialogStateAccepted || !dlg.Accepted || dlg.HandledBy != DialogHandledByAgent || dlg.Type != "confirm" {
		t.Fatalf("handled confirm = %+v, want accepted/agent", dlg)
	}
	waitBrowserEval(t, sess, `window.confirmResult`, true, 5*time.Second)
	if pd := sess.PendingDialog(); pd != nil {
		t.Fatalf("PendingDialog after accept = %+v, want nil", pd)
	}
	// Page actions work again.
	triggerDialogClick(t, sess, "#alert")
	waitPendingDialog(t, sess, "alert")
	if _, err := sess.HandleDialog(false, ""); err != nil {
		t.Fatalf("HandleDialog dismiss alert: %v", err)
	}
	waitBrowserEval(t, sess, `window.alertResult`, "alerted", 5*time.Second)

	// prompt: dismiss first (null), then accept with explicit text.
	triggerDialogClick(t, sess, "#prompt")
	pd := waitPendingDialog(t, sess, "prompt")
	if pd.DefaultPrompt != "anon" {
		t.Fatalf("prompt default_prompt = %q, want anon", pd.DefaultPrompt)
	}
	if _, err := sess.HandleDialog(false, ""); err != nil {
		t.Fatalf("HandleDialog dismiss prompt: %v", err)
	}
	waitBrowserEval(t, sess, `window.promptResult === null`, true, 5*time.Second)
	triggerDialogClick(t, sess, "#prompt")
	waitPendingDialog(t, sess, "prompt")
	dlg, err = sess.HandleDialog(true, "Alice")
	if err != nil {
		t.Fatalf("HandleDialog accept prompt: %v", err)
	}
	if dlg.State != DialogStateAccepted || dlg.PromptText != "Alice" {
		t.Fatalf("accepted prompt dialog = %+v", dlg)
	}
	waitBrowserEval(t, sess, `window.promptResult`, "Alice", 5*time.Second)

	// Oversized prompt_text is rejected before touching a dialog.
	triggerDialogClick(t, sess, "#confirm")
	waitPendingDialog(t, sess, "confirm")
	big := strings.Repeat("x", MaxDialogPromptLen+1)
	if _, err := sess.HandleDialog(true, big); err == nil {
		t.Fatal("HandleDialog accepted oversized prompt_text")
	}
	if pd := sess.PendingDialog(); pd == nil {
		t.Fatal("confirm dialog was consumed by an oversized prompt_text call")
	}
	if _, err := sess.HandleDialog(true, ""); err != nil {
		t.Fatalf("HandleDialog confirm retry: %v", err)
	}
	waitBrowserEval(t, sess, `window.confirmResult`, true, 5*time.Second)
}

func TestSessionDialogPolicyArmsNextDialog(t *testing.T) {
	sess, _ := launchDialogTestSession(t)

	// No dialog is open: Dialog arms a one-shot policy for the next dialog.
	out, err := sess.Dialog(true, "")
	if err != nil {
		t.Fatalf("Dialog arm accept: %v", err)
	}
	if out.Status != DialogOutcomeArmed || !out.Accept || out.Dialog != nil {
		t.Fatalf("armed outcome = %+v", out)
	}
	// A selector click is safe now: the listener handles the dialog while the
	// click command is waiting, and the page sees accept=true.
	if err := sess.ClickSelector("#confirm"); err != nil {
		t.Fatalf("ClickSelector #confirm with armed accept: %v", err)
	}
	waitBrowserEval(t, sess, `window.confirmResult`, true, 5*time.Second)
	hist := sess.Dialogs()
	last := hist[len(hist)-1]
	if last.Type != "confirm" || last.State != DialogStateAccepted || !last.Accepted || last.HandledBy != DialogHandledByAgent {
		t.Fatalf("confirm handled via policy = %+v, want accepted/agent", last)
	}

	// The policy is one-shot: the next confirm reverts to auto-dismiss (false).
	if err := sess.ClickSelector("#confirm"); err != nil {
		t.Fatalf("ClickSelector #confirm second time: %v", err)
	}
	waitBrowserEval(t, sess, `window.confirmResult`, false, 5*time.Second)
	hist = sess.Dialogs()
	last = hist[len(hist)-1]
	if last.State != DialogStateAutoDismissed || last.Accepted {
		t.Fatalf("second confirm = %+v, want auto_dismissed", last)
	}

	// Prompt policy: accept with explicit text and return it to the page.
	out, err = sess.Dialog(true, "Alice")
	if err != nil || out.Status != DialogOutcomeArmed || !out.PromptTextSet {
		t.Fatalf("Dialog arm prompt = %+v err=%v", out, err)
	}
	if err := sess.ClickSelector("#prompt"); err != nil {
		t.Fatalf("ClickSelector #prompt with armed prompt text: %v", err)
	}
	waitBrowserEval(t, sess, `window.promptResult`, "Alice", 5*time.Second)
	hist = sess.Dialogs()
	last = hist[len(hist)-1]
	if last.Type != "prompt" || last.State != DialogStateAccepted || last.PromptText != "Alice" || last.HandledBy != DialogHandledByAgent {
		t.Fatalf("prompt handled via policy = %+v, want accepted with Alice", last)
	}

	// Dismiss policy (accept=false) for the next alert.
	out, err = sess.Dialog(false, "")
	if err != nil || out.Status != DialogOutcomeArmed || out.Accept {
		t.Fatalf("Dialog arm dismiss = %+v err=%v", out, err)
	}
	if err := sess.ClickSelector("#alert"); err != nil {
		t.Fatalf("ClickSelector #alert with armed dismiss: %v", err)
	}
	waitBrowserEval(t, sess, `window.alertResult`, "alerted", 5*time.Second)
	hist = sess.Dialogs()
	last = hist[len(hist)-1]
	if last.Type != "alert" || last.State != DialogStateDismissed || last.Accepted || last.HandledBy != DialogHandledByAgent {
		t.Fatalf("alert handled via dismiss policy = %+v, want dismissed/agent", last)
	}
}

func waitPendingDialog(t *testing.T, sess *Session, typ string) *DialogInfo {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if d := sess.PendingDialog(); d != nil && d.Type == typ {
			return d
		}
		if time.Now().After(deadline) {
			t.Fatalf("no pending %s dialog observed; history=%+v", typ, sess.Dialogs())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestSessionDialogsAutoDismissPerTab(t *testing.T) {
	sess, _ := launchDialogTestSession(t)
	// Open a dialog with auto-dismiss disabled so it stays pending, then switch
	// tabs: the pending dialog blocks only its own tab.
	sess.SetDialogAutoDismiss(false)
	triggerDialogClick(t, sess, "#confirm")
	waitPendingDialog(t, sess, "confirm")
	if _, err := sess.NewTab(""); err != nil {
		t.Fatalf("NewTab while dialog pending on tab-1: %v", err)
	}
	var sum any
	if err := sess.Evaluate(`1+1`, &sum); err != nil {
		t.Fatalf("Evaluate on the new active tab while tab-1 has a pending dialog: %v", err)
	}
	if err := sess.SwitchTab("tab-1"); err != nil {
		t.Fatalf("SwitchTab back: %v", err)
	}
	if _, err := sess.Snapshot(); !errors.Is(err, ErrDialogPending) {
		t.Fatalf("Snapshot on the dialog tab error = %v, want ErrDialogPending", err)
	}
	if _, err := sess.HandleDialog(true, ""); err != nil {
		t.Fatalf("HandleDialog on dialog tab: %v", err)
	}
	waitBrowserEval(t, sess, `window.confirmResult`, true, 5*time.Second)

	// Closing a tab with a pending dialog must not leave it pending, and must
	// not block the close.
	later, err := sess.HandleDialog(false, "")
	_ = later
	if err == nil {
		t.Fatal("HandleDialog unexpectedly succeeded after the dialog was resolved")
	}
	triggerDialogClick(t, sess, "#confirm")
	waitPendingDialog(t, sess, "confirm")
	if _, err := sess.NewTab(""); err != nil {
		t.Fatalf("NewTab second time: %v", err)
	}
	if err := sess.CloseTab("tab-1"); err != nil {
		t.Fatalf("CloseTab with pending dialog: %v", err)
	}
	if pd := sess.PendingDialog(); pd != nil {
		t.Fatalf("pending dialog on active tab after closing dialog tab: %+v", pd)
	}
	closed := 0
	for _, d := range sess.Dialogs() {
		if d.TabID == "tab-1" && d.State == DialogStateClosed {
			closed++
		}
	}
	if closed == 0 {
		t.Fatalf("dialog history did not mark the closed tab's dialog closed: %+v", sess.Dialogs())
	}
}
