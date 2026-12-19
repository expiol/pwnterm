package browser

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Remote browser sessions live on Fleet drones, not in this process. The
// coordinator nevertheless needs a small, shared, in-memory view of them so the
// agent browser tool and the operator Web workspace see the same live sessions,
// operator takeover lease, annotations and bounded action timeline.
//
// RemoteHub is attached to a Manager (the same Manager instance is shared by
// every BrowserTool instance and the daemon Web server). It is intentionally
// in-memory only: a coordinator restart loses remote metadata, annotations and
// timeline events (the drone-side session also closes when its transport
// drops). Remote session ids are opaque drone-generated ids; the hub never
// stores or returns node addresses, CDP endpoints, file paths or page content.
type RemoteHub struct {
	mu       sync.Mutex
	sessions map[string]*RemoteSession
}

func newRemoteHub() *RemoteHub {
	return &RemoteHub{sessions: make(map[string]*RemoteSession)}
}

// RemoteSessionMeta is the coordinator-side metadata for one browser session
// running on a Fleet drone. URL/Title are best-effort navigation metadata
// (updated from open/navigate/snapshot/screenshot results and Web frame
// captures). Headed is the drone-acknowledged launch mode when known.
type RemoteSessionMeta struct {
	SessionID string    `json:"session_id"`
	TaskID    string    `json:"task_id,omitempty"`
	Node      string    `json:"node,omitempty"`
	Via       string    `json:"via,omitempty"`
	RuntimeID string    `json:"runtime_id,omitempty"`
	URL       string    `json:"url,omitempty"`
	Title     string    `json:"title,omitempty"`
	TabID     string    `json:"tab_id,omitempty"`
	Profile   string    `json:"profile,omitempty"`
	Headed    *bool     `json:"headed,omitempty"`
	OpenedAt  time.Time `json:"opened_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func cloneRemoteSessionMeta(in RemoteSessionMeta) RemoteSessionMeta {
	if in.Headed != nil {
		h := *in.Headed
		in.Headed = &h
	}
	return in
}

// validRemoteSessionID restricts remote session ids to the opaque generated-id
// alphabet (the same shape the daemon accepts in URL path segments).
func validRemoteSessionID(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= 'a' && c <= 'z':
		case c >= 'A' && c <= 'Z':
		case c >= '0' && c <= '9':
		case c == '_' || c == '-':
		default:
			return false
		}
	}
	return true
}

// RemoteSession is the coordinator-side state for one remote browser session:
// metadata, operator annotations and the bounded action timeline. It mirrors
// the local Session's annotation/event semantics. All mutating methods are safe
// for concurrent use.
type RemoteSession struct {
	hub *RemoteHub

	metaMu sync.RWMutex
	meta   RemoteSessionMeta

	annoMu      sync.Mutex
	annotations []Annotation
	eventMu     sync.Mutex
	events      []Event

	closed atomic.Bool
}

// Meta returns the last known URL and title for the remote session.
func (r *RemoteSession) Meta() (url, title string) {
	if r == nil {
		return "", ""
	}
	r.metaMu.RLock()
	defer r.metaMu.RUnlock()
	return r.meta.URL, r.meta.Title
}

// Info returns a deep copy of the session metadata.
func (r *RemoteSession) Info() RemoteSessionMeta {
	if r == nil {
		return RemoteSessionMeta{}
	}
	r.metaMu.RLock()
	defer r.metaMu.RUnlock()
	return cloneRemoteSessionMeta(r.meta)
}

// SetMeta records best-effort navigation metadata. Empty values never erase an
// existing value. It is called with data echoed by the drone (or observed from
// a Web frame capture), never with caller-supplied paths or endpoints.
func (r *RemoteSession) SetMeta(url, title, tabID string) {
	if r == nil || r.closed.Load() {
		return
	}
	url = strings.TrimSpace(url)
	title = strings.TrimSpace(title)
	tabID = strings.TrimSpace(tabID)
	r.metaMu.Lock()
	if url != "" {
		r.meta.URL = url
	}
	if title != "" {
		r.meta.Title = title
	}
	if tabID != "" {
		r.meta.TabID = tabID
	}
	r.meta.UpdatedAt = time.Now().UTC()
	r.metaMu.Unlock()
}

// RecordEvent appends one safe summary event to the remote session's bounded
// timeline. It mirrors Session.RecordEvent: the oldest event is dropped at the
// cap; a nil/closed session or empty type returns false. Callers must never put
// typed text, cookie values, evaluate expressions/results or page content into
// Summary.
func (r *RemoteSession) RecordEvent(in EventInput) bool {
	if r == nil || r.closed.Load() {
		return false
	}
	typ := clipEventText(in.Type, 32)
	if typ == "" {
		return false
	}
	url, title, tabID := in.URL, in.Title, in.TabID
	if url == "" && title == "" {
		url, title = r.Meta()
	}
	if tabID == "" {
		r.metaMu.RLock()
		tabID = r.meta.TabID
		r.metaMu.RUnlock()
	}
	actor := strings.TrimSpace(in.Actor)
	if actor == "" {
		actor = EventActorAgent
	}
	ev := Event{
		ID:           newEventID(),
		Time:         time.Now().UTC(),
		Type:         typ,
		Actor:        clipEventText(actor, 32),
		Summary:      clipEventText(in.Summary, MaxEventSummaryLen),
		URL:          clipEventText(url, MaxEventURLLen),
		Title:        clipEventText(title, MaxEventTitleLen),
		TabID:        clipEventText(tabID, MaxEventRefLen),
		X:            cloneFloat(in.X),
		Y:            cloneFloat(in.Y),
		AnnotationID: clipEventText(in.AnnotationID, MaxEventRefLen),
		ArtifactID:   clipEventText(in.ArtifactID, MaxEventRefLen),
		EvidenceID:   clipEventText(in.EvidenceID, MaxEventRefLen),
		SHA256:       clipEventText(in.SHA256, MaxEventRefLen),
	}
	r.eventMu.Lock()
	if r.closed.Load() {
		r.eventMu.Unlock()
		return false
	}
	if len(r.events) >= MaxEventsPerSession {
		copy(r.events, r.events[1:])
		r.events[len(r.events)-1] = ev
	} else {
		r.events = append(r.events, ev)
	}
	r.eventMu.Unlock()
	return true
}

// Events returns a deep copy of the remote session's bounded timeline, oldest
// first.
func (r *RemoteSession) Events() []Event {
	out := make([]Event, 0)
	if r == nil {
		return out
	}
	r.eventMu.Lock()
	defer r.eventMu.Unlock()
	out = make([]Event, 0, len(r.events))
	for i := range r.events {
		out = append(out, cloneEvent(r.events[i]))
	}
	return out
}

// AddAnnotation records an operator note on the remote session. It mirrors
// Session.AddAnnotation: bounded text/author, optional normalized x/y, limit
// err, and a timeline event. The active page URL/title are snapshotted from the
// hub metadata, never captured from page content.
func (r *RemoteSession) AddAnnotation(in AnnotationInput) (Annotation, error) {
	if r == nil || r.closed.Load() {
		return Annotation{}, ErrSessionClosed
	}
	text, author, x, y, err := normalizeAnnotationInput(in)
	if err != nil {
		return Annotation{}, err
	}
	url, title := r.Meta()
	ann := Annotation{
		ID:        newAnnotationID(),
		Text:      text,
		X:         x,
		Y:         y,
		URL:       url,
		Title:     title,
		Author:    author,
		CreatedAt: time.Now().UTC(),
	}
	r.annoMu.Lock()
	if r.closed.Load() {
		r.annoMu.Unlock()
		return Annotation{}, ErrSessionClosed
	}
	if len(r.annotations) >= MaxAnnotationsPerSession {
		r.annoMu.Unlock()
		return Annotation{}, fmt.Errorf("%w: at most %d annotations per session; delete one first", ErrAnnotationLimit, MaxAnnotationsPerSession)
	}
	r.annotations = append(r.annotations, ann)
	r.annoMu.Unlock()

	r.RecordEvent(EventInput{
		Type:         EventAnnotation,
		Actor:        EventActorOperator,
		Summary:      "note: " + ann.Text,
		URL:          ann.URL,
		Title:        ann.Title,
		AnnotationID: ann.ID,
		X:            ann.X,
		Y:            ann.Y,
	})
	return cloneAnnotation(ann), nil
}

// Annotations returns a deep copy of the remote session's operator notes in
// creation order.
func (r *RemoteSession) Annotations() []Annotation {
	out := make([]Annotation, 0)
	if r == nil {
		return out
	}
	r.annoMu.Lock()
	defer r.annoMu.Unlock()
	out = make([]Annotation, 0, len(r.annotations))
	for i := range r.annotations {
		out = append(out, cloneAnnotation(r.annotations[i]))
	}
	return out
}

// DeleteAnnotation removes one note from the remote session; annotation ids are
// scoped to the session. It mirrors Session.DeleteAnnotation.
func (r *RemoteSession) DeleteAnnotation(id string) error {
	if r == nil || r.closed.Load() {
		return ErrSessionClosed
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return ErrAnnotationNotFound
	}
	r.annoMu.Lock()
	if r.closed.Load() {
		r.annoMu.Unlock()
		return ErrSessionClosed
	}
	idx := -1
	for i := range r.annotations {
		if r.annotations[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		r.annoMu.Unlock()
		return ErrAnnotationNotFound
	}
	removed := r.annotations[idx]
	r.annotations = append(r.annotations[:idx], r.annotations[idx+1:]...)
	r.annoMu.Unlock()

	r.RecordEvent(EventInput{
		Type:         EventAnnotationDelete,
		Actor:        EventActorOperator,
		Summary:      "deleted note " + removed.ID,
		URL:          removed.URL,
		Title:        removed.Title,
		AnnotationID: removed.ID,
		X:            removed.X,
		Y:            removed.Y,
	})
	return nil
}

// close drops the ephemeral state. It is called by the hub when the remote
// session is removed (drone close / transport loss), mirroring the local
// Session.Close clearing notes and timeline.
func (r *RemoteSession) close() {
	if r == nil {
		return
	}
	r.closed.Store(true)
	r.annoMu.Lock()
	r.annotations = nil
	r.annoMu.Unlock()
	r.eventMu.Lock()
	r.events = nil
	r.eventMu.Unlock()
}

func (h *RemoteHub) register(meta RemoteSessionMeta) (*RemoteSession, error) {
	if h == nil {
		return nil, fmt.Errorf("remote browser hub is not configured")
	}
	meta.SessionID = strings.TrimSpace(meta.SessionID)
	if !validRemoteSessionID(meta.SessionID) {
		return nil, fmt.Errorf("invalid remote browser session id")
	}
	meta.TaskID = strings.TrimSpace(meta.TaskID)
	meta.Node = strings.TrimSpace(meta.Node)
	meta.Via = strings.TrimSpace(meta.Via)
	meta.RuntimeID = strings.TrimSpace(meta.RuntimeID)
	meta.URL = strings.TrimSpace(meta.URL)
	meta.Title = strings.TrimSpace(meta.Title)
	meta.TabID = strings.TrimSpace(meta.TabID)
	meta.Profile = strings.TrimSpace(meta.Profile)
	now := time.Now().UTC()
	if meta.OpenedAt.IsZero() {
		meta.OpenedAt = now
	}
	meta.UpdatedAt = now

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sessions == nil {
		h.sessions = make(map[string]*RemoteSession)
	}
	if existing, ok := h.sessions[meta.SessionID]; ok {
		existing.metaMu.Lock()
		// Preserve the original open time; refresh everything the drone echoed.
		if !existing.meta.OpenedAt.IsZero() {
			meta.OpenedAt = existing.meta.OpenedAt
		}
		existing.meta = cloneRemoteSessionMeta(meta)
		existing.metaMu.Unlock()
		existing.closed.Store(false)
		return existing, nil
	}
	sess := &RemoteSession{hub: h, meta: cloneRemoteSessionMeta(meta)}
	h.sessions[meta.SessionID] = sess
	return sess, nil
}

func (h *RemoteHub) get(id string) (*RemoteSession, bool) {
	if h == nil {
		return nil, false
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	s, ok := h.sessions[id]
	return s, ok && s != nil
}

func (h *RemoteHub) list() []RemoteSessionMeta {
	if h == nil {
		return []RemoteSessionMeta{}
	}
	h.mu.Lock()
	out := make([]RemoteSessionMeta, 0, len(h.sessions))
	for _, s := range h.sessions {
		if s != nil {
			out = append(out, s.Info())
		}
	}
	h.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].SessionID < out[j].SessionID })
	return out
}

func (h *RemoteHub) remove(id string) bool {
	if h == nil {
		return false
	}
	id = strings.TrimSpace(id)
	h.mu.Lock()
	s, ok := h.sessions[id]
	if ok {
		delete(h.sessions, id)
	}
	h.mu.Unlock()
	if ok && s != nil {
		s.close()
	}
	return ok
}

// hub returns the manager's remote session hub, creating it lazily so a
// zero-value Manager (used by some callers/tests) still works.
func (m *Manager) hub() *RemoteHub {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.remote == nil {
		m.remote = newRemoteHub()
	}
	return m.remote
}

// RemoteRegister records (or refreshes) coordinator-side metadata for a remote
// browser session after the drone acknowledged an open. The session id must be
// a generated opaque id; local session ids are never reused.
func (m *Manager) RemoteRegister(meta RemoteSessionMeta) (*RemoteSession, error) {
	if m == nil {
		return nil, fmt.Errorf("browser manager is not configured")
	}
	id := strings.TrimSpace(meta.SessionID)
	if !validRemoteSessionID(id) {
		return nil, fmt.Errorf("invalid remote browser session id")
	}
	if _, ok := m.Get(id); ok {
		return nil, fmt.Errorf("browser session id %q is already used by a local session", id)
	}
	return m.hub().register(meta)
}

// Remote returns the remote session state for id.
func (m *Manager) Remote(id string) (*RemoteSession, bool) {
	if m == nil {
		return nil, false
	}
	return m.hub().get(id)
}

// RemoteList returns a snapshot of all remote session metadata, sorted by
// session id.
func (m *Manager) RemoteList() []RemoteSessionMeta {
	if m == nil {
		return []RemoteSessionMeta{}
	}
	return m.hub().list()
}

// RemoteRemove forgets a remote session (after a successful close or when the
// drone reports it gone) and drops any operator lease attached to it.
func (m *Manager) RemoteRemove(id string) bool {
	if m == nil {
		return false
	}
	removed := m.hub().remove(id)
	if removed {
		m.forgetControl(strings.TrimSpace(id))
	}
	return removed
}

// RemoteTouch updates best-effort navigation metadata for a remote session.
func (m *Manager) RemoteTouch(id, url, title, tabID string) bool {
	r, ok := m.Remote(id)
	if !ok {
		return false
	}
	r.SetMeta(url, title, tabID)
	return true
}

// HasSession reports whether id names a live local or remote session.
func (m *Manager) HasSession(id string) bool {
	if m == nil {
		return false
	}
	if _, ok := m.Get(id); ok {
		return true
	}
	_, ok := m.Remote(id)
	return ok
}

// RecordEvent appends a timeline event to whichever live session (local or
// remote) owns sessionID. It returns false for unknown/closed sessions.
func (m *Manager) RecordEvent(sessionID string, in EventInput) bool {
	if m == nil {
		return false
	}
	if sess, ok := m.Get(sessionID); ok {
		return sess.RecordEvent(in)
	}
	if remote, ok := m.Remote(sessionID); ok {
		return remote.RecordEvent(in)
	}
	return false
}
