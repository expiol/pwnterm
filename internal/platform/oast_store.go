package platform

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	oastDefaultTTLSeconds   = 300
	oastMaxTTLSeconds       = 3600
	oastMaxRawWireBytes     = 512 * 1024
	oastBodyPreviewBytes    = 512
	oastSigHexLen           = 16
	maxOASTListenersPerTask = 4
)

// OASTReceiverManager manages task-scoped raw-wire HTTP callback listeners and
// dispatches HMAC-SHA256 verified out-of-band interactions into platform.db + CAS.
type OASTReceiverManager struct {
	store *Store

	mu        sync.Mutex
	closed    bool
	listeners map[string]*oastTaskListener
	waiters   map[string]map[chan struct{}]struct{}
}

type oastTaskListener struct {
	taskID   string
	ln       net.Listener
	addr     string
	closedCh chan struct{}
	wg       sync.WaitGroup
}

// NewOASTReceiverManager creates an OAST callback listener manager backed by store.
func NewOASTReceiverManager(store *Store) *OASTReceiverManager {
	return &OASTReceiverManager{
		store:     store,
		listeners: make(map[string]*oastTaskListener),
		waiters:   make(map[string]map[chan struct{}]struct{}),
	}
}

// OASTManager returns the store's lazily initialized OASTReceiverManager.
func (s *Store) OASTManager() *OASTReceiverManager {
	s.oastMu.Lock()
	defer s.oastMu.Unlock()
	if s.oast == nil {
		s.oast = NewOASTReceiverManager(s)
	}
	return s.oast
}

// Close shuts down all active OAST TCP listeners managed by this receiver.
func (m *OASTReceiverManager) Close() error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	active := make([]*oastTaskListener, 0, len(m.listeners))
	for k, tl := range m.listeners {
		active = append(active, tl)
		delete(m.listeners, k)
	}
	m.mu.Unlock()

	var firstErr error
	for _, tl := range active {
		close(tl.closedCh)
		if err := tl.ln.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		tl.wg.Wait()
	}
	return firstErr
}

// CloseTaskListeners shuts down and removes all active OAST TCP listeners for taskID.
func (m *OASTReceiverManager) CloseTaskListeners(taskID string) {
	if m == nil {
		return
	}
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return
	}
	m.mu.Lock()
	var active []*oastTaskListener
	for k, tl := range m.listeners {
		if tl != nil && tl.taskID == taskID {
			active = append(active, tl)
			delete(m.listeners, k)
		}
	}
	m.mu.Unlock()

	for _, tl := range active {
		close(tl.closedCh)
		_ = tl.ln.Close()
		tl.wg.Wait()
	}
}

func (m *OASTReceiverManager) countTaskListenersLocked(taskID string) int {
	n := 0
	for _, tl := range m.listeners {
		if tl != nil && tl.taskID == taskID {
			n++
		}
	}
	return n
}

// ensureListener starts or reuses the task-scoped TCP HTTP listener.
func (m *OASTReceiverManager) ensureListener(taskID, bindAddr string) (string, error) {
	taskID = strings.TrimSpace(taskID)
	bindAddr = strings.TrimSpace(bindAddr)
	if bindAddr == "" {
		bindAddr = "127.0.0.1:0"
	}
	key := taskID + "|" + bindAddr

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return "", fmt.Errorf("OAST receiver manager is closed")
	}
	// If bindAddr is ephemeral ("127.0.0.1:0"), reuse any existing task listener on 127.0.0.1.
	if bindAddr == "127.0.0.1:0" {
		if existing, ok := m.listeners[taskID]; ok && existing != nil {
			addr := existing.addr
			m.mu.Unlock()
			return addr, nil
		}
		key = taskID
	} else if existing, ok := m.listeners[key]; ok && existing != nil {
		addr := existing.addr
		m.mu.Unlock()
		return addr, nil
	}
	if m.countTaskListenersLocked(taskID) >= maxOASTListenersPerTask {
		m.mu.Unlock()
		return "", fmt.Errorf("task %s exceeded maximum distinct active OAST listeners (%d)", taskID, maxOASTListenersPerTask)
	}
	m.mu.Unlock()

	host, _, err := net.SplitHostPort(bindAddr)
	if err != nil {
		return "", fmt.Errorf("invalid OAST bind_addr %q: %w", bindAddr, err)
	}
	if host != "" && host != "127.0.0.1" && host != "::1" && host != "localhost" && host != "0.0.0.0" {
		if ip := net.ParseIP(host); ip == nil {
			return "", fmt.Errorf("invalid OAST bind_addr host %q", host)
		}
	}

	ln, err := net.Listen("tcp", bindAddr)
	if err != nil {
		return "", fmt.Errorf("listen OAST callback receiver on %s: %w", bindAddr, err)
	}
	tl := &oastTaskListener{
		taskID:   taskID,
		ln:       ln,
		addr:     ln.Addr().String(),
		closedCh: make(chan struct{}),
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		_ = ln.Close()
		return "", fmt.Errorf("OAST receiver manager is closed")
	}
	if existing, ok := m.listeners[key]; ok && existing != nil {
		addr := existing.addr
		m.mu.Unlock()
		_ = ln.Close()
		return addr, nil
	}
	if m.countTaskListenersLocked(taskID) >= maxOASTListenersPerTask {
		m.mu.Unlock()
		_ = ln.Close()
		return "", fmt.Errorf("task %s exceeded maximum distinct active OAST listeners (%d)", taskID, maxOASTListenersPerTask)
	}
	m.listeners[key] = tl
	tl.wg.Add(1)
	m.mu.Unlock()

	go m.acceptLoop(tl)
	return tl.addr, nil
}

func (m *OASTReceiverManager) acceptLoop(tl *oastTaskListener) {
	defer tl.wg.Done()
	for {
		conn, err := tl.ln.Accept()
		if err != nil {
			select {
			case <-tl.closedCh:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		tl.wg.Add(1)
		go func(c net.Conn) {
			defer tl.wg.Done()
			m.handleConn(c)
		}(conn)
	}
}

func (m *OASTReceiverManager) subscribe(interactionID string) (chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	m.mu.Lock()
	set := m.waiters[interactionID]
	if set == nil {
		set = make(map[chan struct{}]struct{})
		m.waiters[interactionID] = set
	}
	set[ch] = struct{}{}
	m.mu.Unlock()
	return ch, func() {
		m.mu.Lock()
		if s := m.waiters[interactionID]; s != nil {
			delete(s, ch)
			if len(s) == 0 {
				delete(m.waiters, interactionID)
			}
		}
		m.mu.Unlock()
	}
}

func (m *OASTReceiverManager) notifyWaiters(interactionID string) {
	m.mu.Lock()
	var chans []chan struct{}
	for ch := range m.waiters[interactionID] {
		chans = append(chans, ch)
	}
	m.mu.Unlock()
	for _, ch := range chans {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (m *OASTReceiverManager) handleConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	remoteAddr := ""
	if conn.RemoteAddr() != nil {
		remoteAddr = conn.RemoteAddr().String()
	}

	var rawWire bytes.Buffer
	limited := io.LimitReader(conn, oastMaxRawWireBytes)
	tee := io.TeeReader(limited, &rawWire)
	br := bufio.NewReader(tee)

	req, err := http.ReadRequest(br)
	method := ""
	reqPath := ""
	var headersSummary string
	var bodyBytes []byte

	if err == nil && req != nil {
		method = req.Method
		reqPath = req.RequestURI
		if reqPath == "" && req.URL != nil {
			reqPath = req.URL.RequestURI()
		}
		bodyBytes, _ = io.ReadAll(io.LimitReader(req.Body, 256*1024))
		_ = req.Body.Close()
		headersSummary = summarizeRedactedOASTHeaders(req.Host, req.Header)
	} else {
		// Best-effort drain initial raw wire line when request framing is non-standard.
		if rawWire.Len() == 0 {
			buf := make([]byte, 4096)
			_, _ = conn.Read(buf)
		}
		line := firstLineOf(rawWire.Bytes())
		parts := strings.Fields(line)
		if len(parts) >= 2 {
			method = parts[0]
			reqPath = parts[1]
		}
	}

	token, sig, ok := parseOASTCallbackPath(reqPath)
	if !ok || m.store == nil {
		_, _ = io.WriteString(conn, "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found")
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	interaction, ierr := m.store.getOASTInteractionByToken(ctx, token)
	if ierr != nil {
		_, _ = io.WriteString(conn, "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found")
		return
	}

	key, kerr := m.store.EnsureTaskOASTKey(ctx, interaction.TaskID)
	if kerr != nil {
		_, _ = io.WriteString(conn, "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 5\r\nConnection: close\r\n\r\nerror")
		return
	}
	expectedSig := ComputeOASTSignature(key, interaction.TaskID, interaction.ID, interaction.Token)
	hmacValid := hmac.Equal([]byte(strings.ToLower(sig)), []byte(expectedSig))
	if !hmacValid {
		// Reject forged/unauthenticated callbacks before allocating CAS blobs.
		_, _ = io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nforbidden")
		return
	}

	rawBytes := rawWire.Bytes()
	if len(rawBytes) == 0 {
		rawBytes = []byte(fmt.Sprintf("%s %s HTTP/1.1\r\n\r\n", method, reqPath))
	}
	blobRef, shaHex, berr := m.store.PutBlob(ctx, rawBytes)
	if berr != nil {
		_, _ = io.WriteString(conn, "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 5\r\nConnection: close\r\n\r\nerror")
		return
	}

	now := time.Now().UTC()
	late := !interaction.ExpiresAt.IsZero() && now.After(interaction.ExpiresAt)
	bodyPreview := ""
	if len(bodyBytes) > 0 {
		if isBinaryPayload(string(bodyBytes)) {
			bodyPreview = fmt.Sprintf("[binary body: %d bytes]", len(bodyBytes))
		} else {
			bodyPreview = truncateUTF8Bytes(string(bodyBytes), oastBodyPreviewBytes)
		}
	}

	ev := OASTEvent{
		ID:             NewID("oev"),
		InteractionID:  interaction.ID,
		TaskID:         interaction.TaskID,
		RemoteAddr:     remoteAddr,
		Method:         method,
		Path:           RedactURL(reqPath),
		HeadersSummary: headersSummary,
		BodyPreview:    bodyPreview,
		RawWireBlobRef: blobRef,
		RawSHA256:      shaHex,
		ByteSize:       int64(len(rawBytes)),
		HMACValid:      true,
		Late:           late,
		ReceivedAt:     now,
	}
	if _, err := m.store.recordOASTEvent(ctx, ev); err == nil {
		m.notifyWaiters(interaction.ID)
	}

	_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
}

func firstLineOf(raw []byte) string {
	if idx := bytes.IndexAny(raw, "\r\n"); idx >= 0 {
		return string(raw[:idx])
	}
	return string(raw)
}

func summarizeRedactedOASTHeaders(host string, hdr http.Header) string {
	m := make(map[string]string, len(hdr)+1)
	if strings.TrimSpace(host) != "" {
		m["Host"] = strings.TrimSpace(host)
	}
	for k, vals := range hdr {
		if len(vals) > 0 {
			m[k] = strings.Join(vals, ", ")
		}
	}
	redacted := RedactHeadersMap(m)
	keys := make([]string, 0, len(redacted))
	for k := range redacted {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k)
		b.WriteString(": ")
		b.WriteString(redacted[k])
		b.WriteString("\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

// parseOASTCallbackPath extracts <token> and <sig16> from "/cb/<token>/<sig16>[/...]?[...]".
func parseOASTCallbackPath(rawTarget string) (token, sig string, ok bool) {
	pathOnly := strings.TrimSpace(rawTarget)
	if q := strings.IndexAny(pathOnly, "?#"); q >= 0 {
		pathOnly = pathOnly[:q]
	}
	// Tolerate absolute-form request target "http://host/cb/..."
	if strings.HasPrefix(strings.ToLower(pathOnly), "http://") || strings.HasPrefix(strings.ToLower(pathOnly), "https://") {
		if idx := strings.Index(pathOnly, "://"); idx >= 0 {
			rest := pathOnly[idx+3:]
			if slash := strings.IndexByte(rest, '/'); slash >= 0 {
				pathOnly = rest[slash:]
			}
		}
	}
	if !strings.HasPrefix(pathOnly, "/cb/") {
		return "", "", false
	}
	trimmed := strings.TrimPrefix(pathOnly, "/cb/")
	parts := strings.Split(trimmed, "/")
	if len(parts) < 2 {
		return "", "", false
	}
	token = strings.TrimSpace(parts[0])
	sig = strings.TrimSpace(parts[1])
	if len(token) < 16 || len(sig) != oastSigHexLen {
		return "", "", false
	}
	return token, sig, true
}

// ComputeOASTSignature computes the truncated 16-hex HMAC-SHA256 tag over
// taskID + ":" + interactionID + ":" + token.
func ComputeOASTSignature(key []byte, taskID, interactionID, token string) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(strings.TrimSpace(taskID) + ":" + strings.TrimSpace(interactionID) + ":" + strings.TrimSpace(token)))
	full := hex.EncodeToString(mac.Sum(nil))
	return full[:oastSigHexLen]
}

// EnsureTaskOASTKey loads or atomically initializes the per-task 256-bit random
// HMAC secret in oast_secrets.
func (s *Store) EnsureTaskOASTKey(ctx context.Context, taskID string) ([]byte, error) {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return nil, fmt.Errorf("task_id is required for OAST key")
	}
	var existingHex string
	err := s.ReadDB().QueryRowContext(ctx, `SELECT hmac_key_hex FROM oast_secrets WHERE task_id = ?`, taskID).Scan(&existingHex)
	if err == nil && len(existingHex) == 64 {
		if decoded, derr := hex.DecodeString(existingHex); derr == nil && len(decoded) == 32 {
			return decoded, nil
		}
	}

	var rawKey [32]byte
	if _, rerr := io.ReadFull(rand.Reader, rawKey[:]); rerr != nil {
		return nil, fmt.Errorf("generate task OAST HMAC key: %w", rerr)
	}
	freshHex := hex.EncodeToString(rawKey[:])
	now := ms(time.Now().UTC())

	if werr := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		_, ierr := tx.ExecContext(ctx, `INSERT OR IGNORE INTO oast_secrets(task_id, hmac_key_hex, created_at) VALUES(?,?,?)`,
			taskID, freshHex, now)
		return ierr
	}); werr != nil {
		return nil, werr
	}

	if qerr := s.db.QueryRowContext(ctx, `SELECT hmac_key_hex FROM oast_secrets WHERE task_id = ?`, taskID).Scan(&existingHex); qerr != nil {
		return nil, qerr
	}
	decoded, derr := hex.DecodeString(existingHex)
	if derr != nil || len(decoded) != 32 {
		return nil, fmt.Errorf("corrupt OAST HMAC key stored for task %s", taskID)
	}
	return decoded, nil
}

// AllocateOASTInteraction binds/reuses the task's local HTTP callback listener
// and persists a fresh HMAC-signed callback interaction.
func (s *Store) AllocateOASTInteraction(ctx context.Context, in AllocateOASTInput) (OASTInteraction, error) {
	taskID := strings.TrimSpace(in.TaskID)
	if taskID == "" {
		return OASTInteraction{}, fmt.Errorf("task_id is required")
	}
	task, err := s.GetTask(ctx, taskID)
	if err != nil {
		return OASTInteraction{}, err
	}
	taskID = task.ID

	findingID := strings.TrimSpace(in.FindingID)
	if findingID != "" {
		f, ferr := s.GetFinding(ctx, findingID)
		if ferr != nil {
			return OASTInteraction{}, fmt.Errorf("load finding %s: %w", findingID, ferr)
		}
		if strings.TrimSpace(f.TaskID) != taskID {
			return OASTInteraction{}, fmt.Errorf("finding %s does not belong to task %s", findingID, taskID)
		}
	}

	ttlSec := in.TTLSeconds
	if ttlSec <= 0 {
		ttlSec = oastDefaultTTLSeconds
	}
	if ttlSec > oastMaxTTLSeconds {
		ttlSec = oastMaxTTLSeconds
	}

	key, err := s.EnsureTaskOASTKey(ctx, taskID)
	if err != nil {
		return OASTInteraction{}, err
	}
	listenAddr, err := s.OASTManager().ensureListener(taskID, in.BindAddr)
	if err != nil {
		return OASTInteraction{}, err
	}

	var tokenBytes [16]byte
	if _, err := io.ReadFull(rand.Reader, tokenBytes[:]); err != nil {
		return OASTInteraction{}, fmt.Errorf("generate OAST token: %w", err)
	}
	interactionID := NewID("oast")
	token := hex.EncodeToString(tokenBytes[:])
	sig16 := ComputeOASTSignature(key, taskID, interactionID, token)
	cbPath := "/cb/" + token + "/" + sig16
	cbURL := "http://" + listenAddr + cbPath
	now := time.Now().UTC()
	expiresAt := now.Add(time.Duration(ttlSec) * time.Second)

	item := OASTInteraction{
		ID:           interactionID,
		TaskID:       taskID,
		FindingID:    findingID,
		Token:        token,
		SigHex:       sig16,
		CallbackPath: cbPath,
		CallbackURL:  cbURL,
		ListenAddr:   listenAddr,
		Label:        strings.TrimSpace(in.Label),
		Status:       "active",
		ExpiresAt:    expiresAt,
		CreatedAt:    now,
	}

	err = s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		_, ierr := tx.ExecContext(ctx, `INSERT INTO oast_interactions
			(id, task_id, finding_id, token, sig_hex, callback_path, callback_url, listen_addr, label, status, expires_at, created_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
			item.ID, item.TaskID, item.FindingID, item.Token, item.SigHex,
			item.CallbackPath, item.CallbackURL, item.ListenAddr, item.Label,
			item.Status, ms(item.ExpiresAt), ms(item.CreatedAt))
		return ierr
	})
	if err != nil {
		return OASTInteraction{}, err
	}
	return item, nil
}

// GetOASTInteraction loads an OAST interaction by ID.
func (s *Store) GetOASTInteraction(ctx context.Context, id string) (OASTInteraction, error) {
	row := s.ReadDB().QueryRowContext(ctx, `SELECT id, task_id, finding_id, token, sig_hex, callback_path, callback_url,
		listen_addr, label, status, expires_at, created_at FROM oast_interactions WHERE id = ?`, strings.TrimSpace(id))
	item, err := scanOASTInteraction(row)
	if errors.Is(err, sql.ErrNoRows) {
		return OASTInteraction{}, ErrNotFound
	}
	return item, err
}

func (s *Store) getOASTInteractionByToken(ctx context.Context, token string) (OASTInteraction, error) {
	row := s.ReadDB().QueryRowContext(ctx, `SELECT id, task_id, finding_id, token, sig_hex, callback_path, callback_url,
		listen_addr, label, status, expires_at, created_at FROM oast_interactions WHERE token = ?`, strings.TrimSpace(token))
	item, err := scanOASTInteraction(row)
	if errors.Is(err, sql.ErrNoRows) {
		return OASTInteraction{}, ErrNotFound
	}
	return item, err
}

// ListOASTInteractions returns OAST interactions for a task, newest first.
func (s *Store) ListOASTInteractions(ctx context.Context, taskID string, limit int) ([]OASTInteraction, error) {
	limit = clampLimit(limit, 200)
	rows, err := s.ReadDB().QueryContext(ctx, `SELECT id, task_id, finding_id, token, sig_hex, callback_path, callback_url,
		listen_addr, label, status, expires_at, created_at
		FROM oast_interactions WHERE task_id = ? ORDER BY created_at DESC LIMIT ?`, strings.TrimSpace(taskID), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OASTInteraction
	for rows.Next() {
		item, serr := scanOASTInteraction(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) recordOASTEvent(ctx context.Context, ev OASTEvent) (OASTEvent, error) {
	if ev.ID == "" {
		ev.ID = NewID("oev")
	}
	if ev.ReceivedAt.IsZero() {
		ev.ReceivedAt = time.Now().UTC()
	}
	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		_, ierr := tx.ExecContext(ctx, `INSERT INTO oast_events
			(id, interaction_id, task_id, remote_addr, method, path, headers_summary, body_preview,
			 raw_wire_blob_ref, raw_sha256, byte_size, hmac_valid, late, received_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			ev.ID, ev.InteractionID, ev.TaskID, ev.RemoteAddr, ev.Method, ev.Path,
			ev.HeadersSummary, ev.BodyPreview, ev.RawWireBlobRef, ev.RawSHA256,
			ev.ByteSize, boolInt(ev.HMACValid), boolInt(ev.Late), ms(ev.ReceivedAt))
		return ierr
	})
	return ev, err
}

// ListOASTEvents returns recorded callback events for an interaction (or all
// interactions in taskID when interactionID is empty).
func (s *Store) ListOASTEvents(ctx context.Context, taskID, interactionID string) ([]OASTEvent, error) {
	taskID = strings.TrimSpace(taskID)
	interactionID = strings.TrimSpace(interactionID)
	var rows *sql.Rows
	var err error
	if interactionID != "" {
		rows, err = s.ReadDB().QueryContext(ctx, `SELECT id, interaction_id, task_id, remote_addr, method, path,
			headers_summary, body_preview, raw_wire_blob_ref, raw_sha256, byte_size, hmac_valid, late, received_at
			FROM oast_events WHERE task_id = ? AND interaction_id = ? ORDER BY received_at ASC`, taskID, interactionID)
	} else {
		rows, err = s.ReadDB().QueryContext(ctx, `SELECT id, interaction_id, task_id, remote_addr, method, path,
			headers_summary, body_preview, raw_wire_blob_ref, raw_sha256, byte_size, hmac_valid, late, received_at
			FROM oast_events WHERE task_id = ? ORDER BY received_at DESC LIMIT 200`, taskID)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OASTEvent
	for rows.Next() {
		item, serr := scanOASTEvent(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// PollOASTEvents returns recorded events for an interaction, optionally waiting
// up to wait for an inbound callback to arrive.
func (s *Store) PollOASTEvents(ctx context.Context, taskID, interactionID string, wait time.Duration) (OASTInteraction, []OASTEvent, error) {
	interaction, err := s.GetOASTInteraction(ctx, interactionID)
	if err != nil {
		return OASTInteraction{}, nil, err
	}
	if strings.TrimSpace(taskID) != "" && interaction.TaskID != strings.TrimSpace(taskID) {
		return OASTInteraction{}, nil, fmt.Errorf("OAST interaction %s does not belong to task %s", interactionID, taskID)
	}
	events, err := s.ListOASTEvents(ctx, interaction.TaskID, interaction.ID)
	if err != nil || len(events) > 0 || wait <= 0 {
		return interaction, events, err
	}

	ch, unsub := s.OASTManager().subscribe(interaction.ID)
	defer unsub()

	// Re-check immediately after subscribing so a callback racing with subscribe is never missed.
	events, err = s.ListOASTEvents(ctx, interaction.TaskID, interaction.ID)
	if err != nil || len(events) > 0 {
		return interaction, events, err
	}

	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return interaction, nil, ctx.Err()
	case <-ch:
	case <-timer.C:
	}
	events, err = s.ListOASTEvents(ctx, interaction.TaskID, interaction.ID)
	return interaction, events, err
}

// VerifyOASTInteractionHMAC re-verifies that interaction's stored SigHex matches
// the task's 256-bit HMAC secret in oast_secrets.
func (s *Store) VerifyOASTInteractionHMAC(ctx context.Context, interaction OASTInteraction) (bool, error) {
	key, err := s.EnsureTaskOASTKey(ctx, interaction.TaskID)
	if err != nil {
		return false, err
	}
	expected := ComputeOASTSignature(key, interaction.TaskID, interaction.ID, interaction.Token)
	return hmac.Equal([]byte(strings.ToLower(strings.TrimSpace(interaction.SigHex))), []byte(expected)), nil
}

func scanOASTInteraction(sc scanner) (OASTInteraction, error) {
	var item OASTInteraction
	var expires, created int64
	if err := sc.Scan(&item.ID, &item.TaskID, &item.FindingID, &item.Token, &item.SigHex,
		&item.CallbackPath, &item.CallbackURL, &item.ListenAddr, &item.Label,
		&item.Status, &expires, &created); err != nil {
		return OASTInteraction{}, err
	}
	item.ExpiresAt = fromMS(expires)
	item.CreatedAt = fromMS(created)
	return item, nil
}

func scanOASTEvent(sc scanner) (OASTEvent, error) {
	var item OASTEvent
	var hmacValid, late int
	var received int64
	if err := sc.Scan(&item.ID, &item.InteractionID, &item.TaskID, &item.RemoteAddr, &item.Method,
		&item.Path, &item.HeadersSummary, &item.BodyPreview, &item.RawWireBlobRef,
		&item.RawSHA256, &item.ByteSize, &hmacValid, &late, &received); err != nil {
		return OASTEvent{}, err
	}
	item.HMACValid = hmacValid != 0
	item.Late = late != 0
	item.ReceivedAt = fromMS(received)
	return item, nil
}
