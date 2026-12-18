package runtime

import (
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestPTYInteractiveShellResizeCtrlCAndCleanup(t *testing.T) {
	m := NewSessionManager(nil)
	ctx := context.Background()
	baselineGoroutines := runtime.NumGoroutine()

	info, err := m.OpenSession(ctx, OpenOptions{
		TaskID:      "task-pty",
		Name:        "interactive",
		Command:     "/bin/sh",
		Backend:     BackendPTY,
		Rows:        24,
		Cols:        80,
		TargetScope: "local",
	})
	if err != nil {
		t.Fatalf("open pty: %v", err)
	}
	if info.Backend != string(BackendPTY) && info.Backend != string(BackendPipe) {
		t.Fatalf("unexpected backend %q", info.Backend)
	}
	if info.Backend == string(BackendPipe) {
		t.Skip("pty not supported on this host")
	}

	// Wait for initial shell prompt/output to settle.
	_, _ = m.Read(ctx, "task-pty", info.ID, 0, 8, 100*time.Millisecond)

	res1, err := m.Send(ctx, "task-pty", info.ID, "echo PTY_HELLO", true, 500*time.Millisecond, 16)
	if err != nil {
		t.Fatalf("send echo: %v", err)
	}
	if !strings.Contains(res1.Text, "PTY_HELLO") {
		t.Fatalf("pty output = %q, want PTY_HELLO", res1.Text)
	}

	res2, err := m.Send(ctx, "task-pty", info.ID, "export PTY_VAR=42", true, 250*time.Millisecond, 16)
	if err != nil {
		t.Fatalf("send export: %v", err)
	}
	_ = res2
	res3, err := m.Send(ctx, "task-pty", info.ID, "echo VAL:$PTY_VAR", true, 400*time.Millisecond, 16)
	if err != nil {
		t.Fatalf("send state: %v", err)
	}
	if !strings.Contains(res3.Text, "VAL:42") {
		t.Fatalf("pty state output = %q, want VAL:42", res3.Text)
	}

	// Resize changes terminal geometry and signals SIGWINCH.
	if err := m.Resize("task-pty", info.ID, 40, 120); err != nil {
		t.Fatalf("resize: %v", err)
	}
	resSize, err := m.Send(ctx, "task-pty", info.ID, "stty size", true, 500*time.Millisecond, 16)
	if err != nil {
		t.Fatalf("send stty size: %v", err)
	}
	if !strings.Contains(strings.ReplaceAll(resSize.Text, "\r", "\n"), "40 120") {
		t.Fatalf("stty size output = %q, want 40 120", resSize.Text)
	}

	// Ctrl-C interrupts a foreground sleep without killing the shell.
	if _, err := m.Send(ctx, "task-pty", info.ID, "sleep 30", true, 180*time.Millisecond, 16); err != nil {
		t.Fatalf("send sleep: %v", err)
	}
	if _, err := m.Send(ctx, "task-pty", info.ID, "\x03", false, 350*time.Millisecond, 16); err != nil {
		t.Fatalf("send ctrl-c: %v", err)
	}
	resAfterCtrlC, err := m.Send(ctx, "task-pty", info.ID, "echo AFTER_CTRL_C", true, 400*time.Millisecond, 16)
	if err != nil {
		t.Fatalf("send after ctrl-c: %v", err)
	}
	if !strings.Contains(resAfterCtrlC.Text, "AFTER_CTRL_C") {
		t.Fatalf("shell did not survive ctrl-c: %q", resAfterCtrlC.Text)
	}

	pid := info.PID
	if err := m.Close("task-pty", info.ID); err != nil {
		t.Fatalf("close pty: %v", err)
	}
	if pid > 0 {
		waitForProcessDeath(t, pid, 2*time.Second)
	}
	m.CloseAll()
	time.Sleep(250 * time.Millisecond)
	after := runtime.NumGoroutine()
	if after > baselineGoroutines+3 {
		t.Fatalf("goroutine leak after pty close: before=%d after=%d", baselineGoroutines, after)
	}
}

func TestPTYResizeAfterExitReturnsExited(t *testing.T) {
	caps := DetectCapabilities()
	m := NewSessionManager(nil)
	defer m.CloseAll()
	ctx := context.Background()
	info, err := m.OpenSession(ctx, OpenOptions{
		TaskID:  "task-pty-exit",
		Command: "/bin/sh -c 'exit 0'",
		Backend: BackendPTY,
	})
	if err != nil {
		t.Fatalf("open pty: %v", err)
	}
	if !caps.PTY {
		t.Skip("pty unsupported")
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		snap := sessionByID(m.List("task-pty-exit"), info.ID)
		if snap != nil && !snap.Running {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("pty session did not exit: %+v", snap)
		}
		time.Sleep(25 * time.Millisecond)
	}
	err = m.Resize("task-pty-exit", info.ID, 30, 90)
	if !errors.Is(err, ErrSessionExited) {
		t.Fatalf("resize after exit err = %v, want ErrSessionExited", err)
	}
}

func TestListenerCallbackBecomesReadableSession(t *testing.T) {
	fp := newFakePersistence()
	m := NewSessionManager(nil)
	m.SetPersistence(fp)
	defer m.CloseAll()
	ctx := context.Background()

	linfo, err := m.OpenListener(ctx, OpenListenerOptions{
		TaskID:   "task-listener",
		RunID:    "run-1",
		Protocol: "tcp",
		BindAddr: "127.0.0.1:0",
		Purpose:  "reverse shell test",
	})
	if err != nil {
		t.Fatalf("open listener: %v", err)
	}
	if linfo.Port <= 0 || !strings.HasPrefix(linfo.BindAddr, "127.0.0.1:") {
		t.Fatalf("unexpected listener addr: %+v", linfo)
	}

	conn, err := net.DialTimeout("tcp", linfo.BindAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial listener: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("HELLO_FROM_TARGET\n")); err != nil {
		t.Fatalf("write client: %v", err)
	}

	var sess SessionInfo
	deadline := time.Now().Add(3 * time.Second)
	for {
		list := m.List("task-listener")
		if len(list) > 0 {
			sess = list[0]
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("listener did not create a session for accepted connection")
		}
		time.Sleep(20 * time.Millisecond)
	}
	readRes, err := m.Read(ctx, "task-listener", sess.ID, 0, 16, 1500*time.Millisecond)
	if err != nil {
		t.Fatalf("read accepted session: %v", err)
	}
	if !strings.Contains(readRes.Text, "HELLO_FROM_TARGET") {
		t.Fatalf("accepted session text = %q, want HELLO_FROM_TARGET", readRes.Text)
	}

	if _, err := m.Send(ctx, "task-listener", sess.ID, "PONG_FROM_OPERATOR\n", false, 200*time.Millisecond, 16); err != nil {
		t.Fatalf("send accepted session: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("read client pong: %v", err)
	}
	if !strings.Contains(string(buf[:n]), "PONG_FROM_OPERATOR") {
		t.Fatalf("client received %q, want PONG_FROM_OPERATOR", string(buf[:n]))
	}

	// Listener metadata records connection event and session id, persisted too.
	linfos := m.ListListeners("task-listener")
	if len(linfos) != 1 || linfos[0].Status != "connected" || linfos[0].SessionID != sess.ID {
		t.Fatalf("listener after connection = %+v", linfos)
	}
	foundConnEvent := false
	for _, ev := range linfos[0].Events {
		if ev.Type == "connection" && ev.SessionID == sess.ID && ev.RemoteAddr != "" {
			foundConnEvent = true
		}
	}
	if !foundConnEvent {
		t.Fatalf("listener events missing connection event: %+v", linfos[0].Events)
	}
	fp.mu.Lock()
	lrec := fp.listeners[linfo.ID]
	fp.mu.Unlock()
	if lrec.SessionID != sess.ID || lrec.Status != "connected" || lrec.EventsJSON == "" {
		t.Fatalf("persisted listener record = %+v", lrec)
	}

	// Cross-task close is rejected and does not close task-listener's listener.
	if err := m.CloseListener("other-task", linfo.ID); err == nil {
		t.Fatal("cross-task CloseListener succeeded")
	}
	if list := m.ListListeners("other-task"); len(list) != 0 {
		t.Fatalf("other task saw listener: %+v", list)
	}
	if err := m.CloseListener("task-listener", linfo.ID); err != nil {
		t.Fatalf("close listener: %v", err)
	}
	if list := m.ListListeners("task-listener"); len(list) != 0 {
		t.Fatalf("listener still listed after close: %+v", list)
	}
	if _, err := m.Send(ctx, "task-listener", sess.ID, "x", true, 50*time.Millisecond, 4); err == nil {
		t.Fatal("session accepted by closed listener still writable")
	}
	fp.mu.Lock()
	lrec = fp.listeners[linfo.ID]
	fp.mu.Unlock()
	if lrec.Status != "closed" || lrec.ClosedAt.IsZero() {
		t.Fatalf("closed listener record = %+v", lrec)
	}
}

func TestTmuxFallbackWithoutTmux(t *testing.T) {
	t.Setenv("PWNTERM_DISABLE_TMUX", "1")
	m := NewSessionManager(nil)
	defer m.CloseAll()
	ctx := context.Background()
	caps := m.Capabilities()
	if caps.Tmux {
		t.Fatalf("capabilities reported tmux while disabled: %+v", caps)
	}
	info, err := m.OpenSession(ctx, OpenOptions{
		TaskID:  "task-fallback",
		Name:    "fallback",
		Command: "/bin/sh",
		Backend: BackendTmux,
	})
	if err != nil {
		t.Fatalf("open tmux-fallback: %v", err)
	}
	if info.Backend == string(BackendTmux) {
		t.Fatalf("session used tmux despite unavailable capability: %+v", info)
	}
	if caps.PTY && info.Backend != string(BackendPTY) {
		t.Fatalf("fallback backend = %q, want pty", info.Backend)
	}
	if !caps.PTY && info.Backend != string(BackendPipe) {
		t.Fatalf("fallback backend = %q, want pipe", info.Backend)
	}
}

func TestTmuxReattachAcrossManagers(t *testing.T) {
	t.Setenv("PWNTERM_TMUX_SOCKET_DIR", t.TempDir())
	caps := DetectCapabilities()
	if !caps.Tmux {
		t.Skipf("tmux unavailable on host: %+v", caps)
	}
	t.Cleanup(func() {
		_, _ = runTmux("kill-server")
	})
	fp := newFakePersistence()
	ctx := context.Background()
	m1 := NewSessionManager(nil)
	m1.SetPersistence(fp)
	info, err := m1.OpenSession(ctx, OpenOptions{
		TaskID:     "task-tmux",
		OwnerRunID: "run1",
		Name:       "tmux-shell",
		Command:    "/bin/sh",
		Backend:    BackendTmux,
	})
	if err != nil {
		t.Fatalf("open tmux: %v", err)
	}
	if info.Backend != string(BackendTmux) || info.TmuxSession == "" || !strings.HasPrefix(info.TmuxSession, "pwnterm-") {
		t.Fatalf("unexpected tmux info: %+v", info)
	}

	res1, err := m1.Send(ctx, "task-tmux", info.ID, "echo TMUX_ONE", true, 900*time.Millisecond, 32)
	if err != nil {
		t.Fatalf("send tmux one: %v", err)
	}
	if !strings.Contains(res1.Text, "TMUX_ONE") {
		t.Fatalf("tmux output = %q, want TMUX_ONE", res1.Text)
	}
	if _, err := m1.Send(ctx, "task-tmux", info.ID, "export TMUX_STATE=77", true, 600*time.Millisecond, 32); err != nil {
		t.Fatalf("send tmux export: %v", err)
	}
	_ = m1.Resize("task-tmux", info.ID, 30, 100)

	// Simulate daemon/CLI shutdown: CloseAll detaches tmux without killing it.
	m1.CloseAll()
	sock := tmuxSocketPath()
	if !tmuxHasSession(sock, info.TmuxSession) {
		t.Fatalf("tmux session %s was killed by CloseAll instead of detached", info.TmuxSession)
	}

	// A fresh manager process reconciles persisted state and reattaches.
	m2 := NewSessionManager(nil)
	m2.SetPersistence(fp)
	defer m2.CloseAll()
	if err := m2.Reconcile(ctx); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	snap := sessionByID(m2.List("task-tmux"), info.ID)
	if snap == nil || !snap.Running || snap.Backend != string(BackendTmux) {
		t.Fatalf("reattached session missing/not running: %+v", snap)
	}
	// Historical transcript remains readable from persistence after reattach.
	history, err := m2.Read(ctx, "task-tmux", info.ID, 0, 128, 0)
	if err != nil {
		t.Fatalf("read history after reconcile: %v", err)
	}
	if !strings.Contains(history.Text, "TMUX_ONE") {
		t.Fatalf("reattached historical text = %q, want TMUX_ONE", history.Text)
	}

	// The same shell process is still alive and preserves state.
	res2, err := m2.Send(ctx, "task-tmux", info.ID, "echo STATE:$TMUX_STATE", true, 900*time.Millisecond, 32)
	if err != nil {
		t.Fatalf("send after reconcile: %v", err)
	}
	if !strings.Contains(res2.Text, "STATE:77") {
		t.Fatalf("reattached shell output = %q, want STATE:77", res2.Text)
	}
	if res2.Cursor <= history.Cursor && res2.Cursor == 0 {
		t.Fatalf("cursor did not advance after reattach: %+v", res2)
	}

	// Explicit Close terminates the tmux session.
	if err := m2.Close("task-tmux", info.ID); err != nil {
		t.Fatalf("close tmux: %v", err)
	}
	if tmuxHasSession(sock, info.TmuxSession) {
		t.Fatalf("tmux session %s still alive after Close", info.TmuxSession)
	}
	recs, _ := fp.ListSessionRecords(ctx, "task-tmux")
	if len(recs) != 1 || recs[0].Status != SessionStatusClosed {
		t.Fatalf("tmux session record after close = %+v", recs)
	}
}
