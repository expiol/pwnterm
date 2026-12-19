package drone

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/expiol/pwnterm/internal/fleet"
	"github.com/expiol/pwnterm/internal/platform"
)

// handleCommand dispatches a Coordinator command and replies with ack{result}.
func (d *Drone) handleCommand(ctx context.Context, f frame) error {
	if f.Command == nil {
		return fmt.Errorf("missing command")
	}
	cmd := f.Command
	result, err := d.execAction(ctx, cmd)
	ack := frame{Type: "ack", ReqID: f.ReqID}
	if err != nil {
		ack.AckOK = false
		ack.AckErr = err.Error()
	} else {
		ack.AckOK = true
		if result != nil {
			raw, merr := json.Marshal(result)
			if merr != nil {
				ack.AckOK = false
				ack.AckErr = merr.Error()
			} else {
				ack.Result = raw
			}
		}
	}
	return d.send(ack)
}

func (d *Drone) execAction(ctx context.Context, cmd *command) (any, error) {
	switch cmd.Action {
	case "probe_profile":
		n := d.node()
		return n, nil
	case "exec":
		return d.exec(ctx, cmd.Payload)
	case "http_request":
		return d.httpRequest(ctx, cmd.Payload)
	case "session_open":
		return d.sessionOpen(ctx, cmd.Payload)
	case "session_send":
		return d.sessionSend(ctx, cmd.Payload)
	case "session_read":
		return d.sessionRead(ctx, cmd.Payload)
	case "session_resize":
		return d.sessionResize(ctx, cmd.Payload)
	case "session_close":
		return d.sessionClose(ctx, cmd.Payload)
	case "listener_open":
		return d.listenerOpen(ctx, cmd.Payload)
	case "listener_list":
		return d.listenerList(ctx, cmd.Payload)
	case "listener_close":
		return d.listenerClose(ctx, cmd.Payload)
	case "browser_open":
		return d.browserOpen(ctx, cmd.Payload)
	case "browser_action":
		return d.browserAction(ctx, cmd.Payload)
	case "browser_close":
		return d.browserClose(ctx, cmd.Payload)
	default:
		return nil, fmt.Errorf("unsupported drone command %q", cmd.Action)
	}
}

func decodePayload[T any](raw json.RawMessage, out *T) error {
	if len(raw) == 0 {
		return fmt.Errorf("missing payload")
	}
	return json.Unmarshal(raw, out)
}

// =============================================================================
// exec
// =============================================================================

func (d *Drone) exec(ctx context.Context, payload json.RawMessage) (fleet.RemoteExecResult, error) {
	var req fleet.RemoteExecRequest
	if err := decodePayload(payload, &req); err != nil {
		return fleet.RemoteExecResult{}, err
	}
	if strings.TrimSpace(req.Command) == "" {
		return fleet.RemoteExecResult{}, fmt.Errorf("exec command is required")
	}

	var proxy *tunnelProxy
	env := append(os.Environ(), reqEnv(req.Env)...)
	if strings.TrimSpace(req.ViaRuntimeID) != "" {
		p, err := d.startTunnelProxy(req.ViaRuntimeID, req.TaskID, req.RoEHash)
		if err != nil {
			return fleet.RemoteExecResult{}, fmt.Errorf("start tunnel proxy: %w", err)
		}
		defer p.Close()
		proxy = p
		env = injectProxyEnv(env, p.Addr())
	}

	cmd := shellCommand(ctx, req.Command)
	if req.Cwd != "" {
		cmd.Dir = req.Cwd
	}
	cmd.Env = env

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fleet.RemoteExecResult{}, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return fleet.RemoteExecResult{}, err
	}
	start := time.Now()
	if err := cmd.Start(); err != nil {
		return fleet.RemoteExecResult{}, err
	}

	var buf bytes.Buffer
	var mu sync.Mutex
	stream := func(channel string, data []byte, eof bool) {
		if len(data) > 0 {
			mu.Lock()
			buf.Write(data)
			mu.Unlock()
		}
		if req.StreamID != "" {
			_ = d.sendStreamData(req.StreamID, channel, data, eof)
		}
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); forwardStream(stdout, "stdout", stream) }()
	go func() { defer wg.Done(); forwardStream(stderr, "stderr", stream) }()

	// Wait for pipe readers to finish BEFORE cmd.Wait(), per os/exec.StdoutPipe contract.
	pipesDone := make(chan struct{})
	go func() {
		wg.Wait()
		close(pipesDone)
	}()

	timedOut := false
	if req.TimeoutMS > 0 {
		timer := time.NewTimer(time.Duration(req.TimeoutMS) * time.Millisecond)
		select {
		case <-pipesDone:
			timer.Stop()
		case <-timer.C:
			timedOut = true
			_ = cmd.Process.Kill()
			<-pipesDone
		}
	} else {
		<-pipesDone
	}
	_ = cmd.Wait()
	mu.Lock()
	output := buf.String()
	mu.Unlock()

	exitCode := 0
	if cmd.ProcessState != nil {
		exitCode = cmd.ProcessState.ExitCode()
	}
	if req.StreamID != "" {
		_ = d.sendStreamData(req.StreamID, "", nil, true)
	}
	_ = proxy
	return fleet.RemoteExecResult{
		RuntimeID:    d.cfg.ID,
		ViaRuntimeID: req.ViaRuntimeID,
		Output:       output,
		ExitCode:     exitCode,
		DurationMS:   time.Since(start).Milliseconds(),
		TimedOut:     timedOut,
	}, nil
}

func forwardStream(r io.Reader, channel string, emit func(channel string, data []byte, eof bool)) {
	buf := make([]byte, 32*1024)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			chunk := append([]byte(nil), buf[:n]...)
			emit(channel, chunk, false)
		}
		if err != nil {
			return
		}
	}
}

func shellCommand(ctx context.Context, command string) *exec.Cmd {
	if runtime.GOOS == "windows" {
		return exec.CommandContext(ctx, "cmd", "/c", command)
	}
	return exec.CommandContext(ctx, "sh", "-c", command)
}

func reqEnv(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k, v := range m {
		out = append(out, k+"="+v)
	}
	return out
}

func injectProxyEnv(env []string, addr string) []string {
	httpURL := "http://" + addr
	overrides := map[string]string{
		"HTTP_PROXY":  httpURL,
		"http_proxy":  httpURL,
		"HTTPS_PROXY": httpURL,
		"https_proxy": httpURL,
		"ALL_PROXY":   "socks5h://" + addr,
		"all_proxy":   "socks5h://" + addr,
		"NO_PROXY":    "",
		"no_proxy":    "",
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(env))
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		if v, ok := overrides[k]; ok {
			out = append(out, k+"="+v)
			seen[k] = true
		} else {
			out = append(out, kv)
		}
	}
	for k, v := range overrides {
		if !seen[k] {
			out = append(out, k+"="+v)
		}
	}
	return out
}

// =============================================================================
// http_request
// =============================================================================

func (d *Drone) httpRequest(ctx context.Context, payload json.RawMessage) (fleet.RemoteHTTPResponse, error) {
	var req fleet.RemoteHTTPRequest
	if err := decodePayload(payload, &req); err != nil {
		return fleet.RemoteHTTPResponse{}, err
	}
	if err := d.verifyRoE(req.TaskID, req.RoEHash); err != nil {
		return fleet.RemoteHTTPResponse{}, err
	}
	u, err := url.Parse(req.URL)
	if err != nil {
		return fleet.RemoteHTTPResponse{}, fmt.Errorf("parse url: %w", err)
	}
	host := u.Host
	if !strings.Contains(host, ":") {
		if u.Scheme == "https" {
			host = net.JoinHostPort(u.Hostname(), "443")
		} else {
			host = net.JoinHostPort(u.Hostname(), "80")
		}
	}

	var dial func(ctx context.Context, network, addr string) (net.Conn, error)
	if strings.TrimSpace(req.ViaRuntimeID) != "" {
		via := strings.TrimSpace(req.ViaRuntimeID)
		dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return d.openRelayStream(ctx, via, host, req.TaskID, req.RoEHash)
		}
	} else {
		dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, _, err := d.egress.DialScoped(withTaskScope(ctx, req.TaskID), req.URL, host)
			return conn, err
		}
	}

	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	var body io.Reader
	if req.Body != "" {
		body = strings.NewReader(req.Body)
	}
	maxBytes := req.MaxBytes
	if maxBytes <= 0 {
		maxBytes = 1 << 20
	}
	timeout := req.TimeoutSec
	if timeout <= 0 {
		timeout = 15
	}
	rctx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
	defer cancel()

	httpReq, err := http.NewRequestWithContext(rctx, method, req.URL, body)
	if err != nil {
		return fleet.RemoteHTTPResponse{}, err
	}
	for k, v := range req.Headers {
		httpReq.Header.Set(k, v)
	}
	start := time.Now()
	client := &http.Client{
		Transport: &http.Transport{
			DialContext:           dial,
			ForceAttemptHTTP2:     false,
			MaxIdleConns:          1,
			IdleConnTimeout:       5 * time.Second,
			ResponseHeaderTimeout: time.Duration(timeout) * time.Second,
		},
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if !req.FollowRedirects {
				return http.ErrUseLastResponse
			}
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects")
			}
			return nil
		},
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return fleet.RemoteHTTPResponse{}, err
	}
	defer resp.Body.Close()
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, int64(maxBytes)+1))
	truncated := len(bodyBytes) > maxBytes
	if truncated {
		bodyBytes = bodyBytes[:maxBytes]
	}

	rh := map[string]string{}
	for k, v := range resp.Header {
		if len(v) > 0 {
			rh[k] = v[0]
		}
	}
	dur := time.Since(start).Milliseconds()

	tr := platform.Traffic{
		TaskID:          req.TaskID,
		Method:          method,
		URL:             req.URL,
		Host:            u.Hostname(),
		Path:            u.RequestURI(),
		StatusCode:      resp.StatusCode,
		RequestHeaders:  formatHeaders(httpReq.Header),
		ResponseHeaders: formatHeaders(resp.Header),
		ResponseBody:    string(bodyBytes),
		DurationMS:      dur,
		Source:          "drone",
		RuntimeID:       d.cfg.ID,
		ViaRuntimeID:    req.ViaRuntimeID,
		CreatedAt:       time.Now(),
	}
	// The coordinator that issued this synchronous RPC persists the canonical
	// traffic record with the real Host and credential redaction. Emitting the
	// same exchange as a sync_delta here creates a duplicate traffic row.

	return fleet.RemoteHTTPResponse{
		RuntimeID:       d.cfg.ID,
		ViaRuntimeID:    req.ViaRuntimeID,
		StatusCode:      resp.StatusCode,
		Status:          resp.Status,
		ResponseHeaders: rh,
		RawReqHeaders:   tr.RequestHeaders,
		RawRespHeaders:  tr.ResponseHeaders,
		Body:            string(bodyBytes),
		Truncated:       truncated,
		DurationMS:      dur,
	}, nil
}

func formatHeaders(h http.Header) string {
	var b strings.Builder
	for k, vs := range h {
		for _, v := range vs {
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteString("\r\n")
		}
	}
	return b.String()
}

func (d *Drone) emitDelta(delta fleet.SyncDeltaPayload) {
	_ = d.send(frame{Type: "sync_delta", SyncDelta: &delta})
}

// =============================================================================
// Sessions (local pipe subprocess sessions)
// =============================================================================

type session struct {
	id       string
	taskID   string
	backend  string
	name     string
	command  string
	cmd      *exec.Cmd
	stdin    io.WriteCloser
	mu       sync.Mutex
	out      bytes.Buffer
	seq      int64
	chunks   []platform.StoredSessionChunk
	closed   bool
	exitCode int
	started  time.Time
}

func (d *Drone) sessionOpen(ctx context.Context, payload json.RawMessage) (fleet.RemoteSessionResult, error) {
	var req fleet.RemoteSessionOpenRequest
	if err := decodePayload(payload, &req); err != nil {
		return fleet.RemoteSessionResult{}, err
	}
	id := "ses_" + randHex(12)
	s := &session{
		id:      id,
		taskID:  req.TaskID,
		backend: req.Backend,
		name:    req.Name,
		command: req.Command,
		started: time.Now(),
	}
	if s.backend == "" {
		s.backend = "pipe"
	}
	cmd := shellCommand(ctx, req.Command)
	if req.Purpose != "" {
		_ = req.Purpose
	}
	setProcessGroup(cmd)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return fleet.RemoteSessionResult{}, err
	}
	cmd.Stdout = &sessionWriter{s: s}
	cmd.Stderr = &sessionWriter{s: s}
	if err := cmd.Start(); err != nil {
		return fleet.RemoteSessionResult{}, err
	}
	s.cmd = cmd
	s.stdin = stdin

	d.sessMu.Lock()
	d.sessions[id] = s
	d.sessMu.Unlock()

	go func() {
		_ = cmd.Wait()
		s.mu.Lock()
		s.closed = true
		if cmd.ProcessState != nil {
			s.exitCode = cmd.ProcessState.ExitCode()
		}
		s.mu.Unlock()
	}()

	return fleet.RemoteSessionResult{
		RuntimeID: d.cfg.ID,
		Session: platform.StoredSession{
			ID:        id,
			TaskID:    req.TaskID,
			Backend:   s.backend,
			Name:      req.Name,
			Purpose:   req.Purpose,
			Command:   req.Command,
			Status:    "running",
			RuntimeID: d.cfg.ID,
			CreatedAt: s.started,
			LastSeen:  time.Now(),
		},
	}, nil
}

type sessionWriter struct {
	s *session
}

func (w *sessionWriter) Write(p []byte) (int, error) {
	w.s.mu.Lock()
	w.s.out.Write(p)
	w.s.seq++
	chunk := platform.StoredSessionChunk{
		SessionID:    w.s.id,
		Seq:          w.s.seq,
		StrippedText: string(p),
		SHA256:       sha256Hex(p),
		CreatedAt:    time.Now(),
	}
	w.s.chunks = append(w.s.chunks, chunk)
	if len(w.s.chunks) > 256 {
		w.s.chunks = w.s.chunks[len(w.s.chunks)-256:]
	}
	w.s.mu.Unlock()
	return len(p), nil
}

func sha256Hex(p []byte) string {
	sum := sha256.Sum256(p)
	return hex.EncodeToString(sum[:])
}

func (d *Drone) getSession(id string) (*session, bool) {
	d.sessMu.Lock()
	s, ok := d.sessions[id]
	d.sessMu.Unlock()
	return s, ok
}

func (d *Drone) sessionSend(ctx context.Context, payload json.RawMessage) (fleet.RemoteSessionResult, error) {
	var req fleet.RemoteSessionSendRequest
	if err := decodePayload(payload, &req); err != nil {
		return fleet.RemoteSessionResult{}, err
	}
	s, ok := d.getSession(req.SessionID)
	if !ok {
		return fleet.RemoteSessionResult{}, fmt.Errorf("session not found")
	}
	input := req.Input
	if req.AppendNL {
		input += "\n"
	}
	if _, err := io.WriteString(s.stdin, input); err != nil {
		return fleet.RemoteSessionResult{}, err
	}
	if req.WaitMS > 0 {
		time.Sleep(time.Duration(req.WaitMS) * time.Millisecond)
	}
	s.mu.Lock()
	output := s.out.String()
	lastSeq := s.seq
	s.mu.Unlock()
	return fleet.RemoteSessionResult{RuntimeID: d.cfg.ID, Output: output, LastSeq: lastSeq}, nil
}

func (d *Drone) sessionRead(ctx context.Context, payload json.RawMessage) (fleet.RemoteSessionResult, error) {
	var req fleet.RemoteSessionReadRequest
	if err := decodePayload(payload, &req); err != nil {
		return fleet.RemoteSessionResult{}, err
	}
	s, ok := d.getSession(req.SessionID)
	if !ok {
		return fleet.RemoteSessionResult{}, fmt.Errorf("session not found")
	}
	if req.WaitMS > 0 {
		time.Sleep(time.Duration(req.WaitMS) * time.Millisecond)
	}
	s.mu.Lock()
	output := s.out.String()
	lastSeq := s.seq
	chunks := make([]platform.StoredSessionChunk, 0)
	for _, c := range s.chunks {
		if c.Seq > req.AfterSeq {
			chunks = append(chunks, c)
		}
	}
	s.mu.Unlock()
	if len(chunks) > 0 {
		d.emitDelta(fleet.SyncDeltaPayload{TaskID: s.taskID, RuntimeID: d.cfg.ID, SessionChunks: chunks})
	}
	return fleet.RemoteSessionResult{RuntimeID: d.cfg.ID, Output: output, LastSeq: lastSeq}, nil
}

func (d *Drone) sessionResize(ctx context.Context, payload json.RawMessage) (any, error) {
	var req fleet.RemoteSessionResizeRequest
	if err := decodePayload(payload, &req); err != nil {
		return nil, err
	}
	if _, ok := d.getSession(req.SessionID); !ok {
		return nil, fmt.Errorf("session not found")
	}
	// Pipe sessions have no PTY geometry; resize is a no-op success.
	return map[string]any{"ok": true}, nil
}

func (d *Drone) sessionClose(ctx context.Context, payload json.RawMessage) (fleet.RemoteSessionResult, error) {
	var req fleet.RemoteSessionCloseRequest
	if err := decodePayload(payload, &req); err != nil {
		return fleet.RemoteSessionResult{}, err
	}
	s, ok := d.getSession(req.SessionID)
	if !ok {
		return fleet.RemoteSessionResult{}, fmt.Errorf("session not found")
	}
	_ = s.stdin.Close()
	killProcessGroup(s.cmd)
	d.sessMu.Lock()
	delete(d.sessions, req.SessionID)
	d.sessMu.Unlock()
	s.mu.Lock()
	out := s.out.String()
	lastSeq := s.seq
	s.mu.Unlock()
	return fleet.RemoteSessionResult{RuntimeID: d.cfg.ID, Output: out, LastSeq: lastSeq}, nil
}

// closeAll terminates all local sessions and listeners on shutdown.
func (d *Drone) closeAll() {
	d.closeBrowserSessions()
	d.sessMu.Lock()
	for id, s := range d.sessions {
		_ = s.stdin.Close()
		killProcessGroup(s.cmd)
		delete(d.sessions, id)
	}
	for id, l := range d.listeners {
		close(l.done)
		_ = l.ln.Close()
		delete(d.listeners, id)
	}
	d.sessMu.Unlock()
	if d.egress != nil {
		_ = d.egress.Close()
	}
}

// =============================================================================
// Listeners (OOB callback listeners)
// =============================================================================

type listener struct {
	id       string
	taskID   string
	protocol string
	bindAddr string
	ln       net.Listener
	done     chan struct{}
	mu       sync.Mutex
	events   []fleet.RemoteListenerEvent
}

func (d *Drone) listenerOpen(ctx context.Context, payload json.RawMessage) (fleet.RemoteListenerResult, error) {
	var req fleet.RemoteListenerOpenRequest
	if err := decodePayload(payload, &req); err != nil {
		return fleet.RemoteListenerResult{}, err
	}
	req.TaskID = strings.TrimSpace(req.TaskID)
	if req.TaskID == "" {
		return fleet.RemoteListenerResult{}, fmt.Errorf("listener taskId is required")
	}
	if req.Protocol == "" {
		req.Protocol = "tcp"
	}
	bind := strings.TrimSpace(req.BindAddr)
	if bind == "" {
		bind = "127.0.0.1"
	}
	if req.Port > 0 {
		bind = net.JoinHostPort(bind, fmt.Sprintf("%d", req.Port))
	} else {
		bind = net.JoinHostPort(bind, "0")
	}
	ln, err := net.Listen("tcp", bind)
	if err != nil {
		return fleet.RemoteListenerResult{}, err
	}
	l := &listener{
		id:       "lst_" + randHex(10),
		taskID:   req.TaskID,
		protocol: req.Protocol,
		bindAddr: ln.Addr().String(),
		ln:       ln,
		done:     make(chan struct{}),
	}
	d.sessMu.Lock()
	d.listeners[l.id] = l
	d.sessMu.Unlock()
	go l.serve(d)
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port := 0
	_, _ = fmt.Sscanf(portStr, "%d", &port)
	rec := fleet.RemoteListenerRecord{
		ID:        l.id,
		TaskID:    req.TaskID,
		RuntimeID: d.cfg.ID,
		Protocol:  req.Protocol,
		BindAddr:  host,
		Port:      port,
		Status:    "listening",
		CreatedAt: time.Now(),
	}
	return fleet.RemoteListenerResult{RuntimeID: d.cfg.ID, Listener: &rec}, nil
}

func (l *listener) serve(d *Drone) {
	for {
		conn, err := l.ln.Accept()
		if err != nil {
			return
		}
		go l.handleConn(conn)
	}
}

func (l *listener) handleConn(conn net.Conn) {
	defer conn.Close()
	remote := conn.RemoteAddr().String()
	var summary, payload string
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if l.protocol == "http" {
		summary, payload = captureHTTPListenerPayload(conn)
		_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
	} else {
		buf := make([]byte, fleet.MaxRemoteListenerPayloadBytes+1)
		n, _ := conn.Read(buf)
		payload = string(buf[:n])
		summary = fmt.Sprintf("tcp connect from %s (%d bytes)", remote, n)
	}
	payload = capListenerPayload(payload)
	ev := fleet.RemoteListenerEvent{Timestamp: time.Now(), RemoteAddr: remote, Summary: summary, Payload: payload}
	l.mu.Lock()
	l.events = append(l.events, ev)
	if len(l.events) > 64 {
		l.events = l.events[len(l.events)-64:]
	}
	l.mu.Unlock()
}

func captureHTTPListenerPayload(conn net.Conn) (summary, payload string) {
	// Bound total bytes read from the socket and tee the exact wire bytes while
	// ReadRequest handles Content-Length and chunked bodies. The per-connection
	// deadline prevents a slow or stalled callback from holding the handler.
	var raw bytes.Buffer
	limited := io.LimitReader(io.TeeReader(conn, &raw), int64(fleet.MaxRemoteListenerPayloadBytes)+1)
	req, err := http.ReadRequest(bufio.NewReader(limited))
	if err != nil {
		return "malformed HTTP request: " + err.Error(), raw.String()
	}
	defer req.Body.Close()
	summary = strings.TrimSpace(req.Method + " " + req.RequestURI)
	// Drain the parsed body through the same tee so Content-Length and chunked
	// bodies are captured in full up to the socket read limit.
	_, _ = io.ReadAll(io.LimitReader(req.Body, int64(fleet.MaxRemoteListenerPayloadBytes)+1))
	return summary, raw.String()
}

func capListenerPayload(payload string) string {
	if len(payload) <= fleet.MaxRemoteListenerPayloadBytes {
		return payload
	}
	const marker = "\n...[listener payload truncated]"
	keep := fleet.MaxRemoteListenerPayloadBytes - len(marker)
	if keep < 0 {
		keep = 0
	}
	return payload[:keep] + marker
}

func (d *Drone) listenerList(ctx context.Context, payload json.RawMessage) (fleet.RemoteListenerResult, error) {
	var req fleet.RemoteListenerListRequest
	if err := decodePayload(payload, &req); err != nil {
		return fleet.RemoteListenerResult{}, err
	}
	taskID := strings.TrimSpace(req.TaskID)
	if taskID == "" {
		return fleet.RemoteListenerResult{}, fmt.Errorf("listener taskId is required")
	}
	d.sessMu.Lock()
	out := make([]fleet.RemoteListenerRecord, 0, len(d.listeners))
	for _, l := range d.listeners {
		if l.taskID != taskID {
			continue
		}
		host, portStr, _ := net.SplitHostPort(l.ln.Addr().String())
		port := 0
		_, _ = fmt.Sscanf(portStr, "%d", &port)
		l.mu.Lock()
		events := append([]fleet.RemoteListenerEvent(nil), l.events...)
		l.mu.Unlock()
		out = append(out, fleet.RemoteListenerRecord{
			ID: l.id, TaskID: l.taskID, RuntimeID: d.cfg.ID, Protocol: l.protocol,
			BindAddr: host, Port: port, Status: "listening", Events: events, CreatedAt: time.Now(),
		})
	}
	d.sessMu.Unlock()
	return fleet.RemoteListenerResult{RuntimeID: d.cfg.ID, Listeners: out}, nil
}

func (d *Drone) listenerClose(ctx context.Context, payload json.RawMessage) (any, error) {
	var req fleet.RemoteListenerCloseRequest
	if err := decodePayload(payload, &req); err != nil {
		return nil, err
	}
	taskID := strings.TrimSpace(req.TaskID)
	if taskID == "" {
		return nil, fmt.Errorf("listener taskId is required")
	}
	d.sessMu.Lock()
	l, ok := d.listeners[req.ListenerID]
	if ok && l.taskID != taskID {
		ok = false
	}
	if ok {
		delete(d.listeners, req.ListenerID)
	}
	d.sessMu.Unlock()
	if !ok {
		return nil, fmt.Errorf("listener not found")
	}
	close(l.done)
	_ = l.ln.Close()
	return map[string]any{"closed": true}, nil
}
