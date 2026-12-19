package browser

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"sync/atomic"
	"time"
)

const (
	// MaxAnnotationsPerSession bounds the in-memory annotation store. Adding a
	// note when the cap is reached fails with ErrAnnotationLimit until an older
	// note is deleted, so operator notes are never silently evicted.
	MaxAnnotationsPerSession = 200
	// MaxAnnotationTextLen is the largest annotation text accepted, in bytes.
	MaxAnnotationTextLen = 4 * 1024
	// MaxAnnotationAuthorLen bounds the author label.
	MaxAnnotationAuthorLen = 64
	// DefaultAnnotationAuthor is used when AnnotationInput.Author is empty.
	DefaultAnnotationAuthor = "operator"
)

var (
	// ErrSessionNotFound is returned by Manager annotation/event helpers when
	// the session id is unknown (including after the session was closed).
	ErrSessionNotFound = errors.New("browser session not found")
	// ErrAnnotationNotFound is returned when an annotation id is not present in
	// the addressed session. Annotation ids are scoped to one session.
	ErrAnnotationNotFound = errors.New("browser annotation not found")
	// ErrAnnotationLimit is returned when the per-session annotation cap is
	// reached; delete an existing note before adding another.
	ErrAnnotationLimit = errors.New("browser annotation limit reached")
	// ErrInvalidAnnotation wraps annotation validation failures. The wrapped
	// message names the invalid field but never echoes caller text.
	ErrInvalidAnnotation = errors.New("invalid browser annotation")
)

// Annotation is an operator note attached to a live browser session. It is
// in-memory only: notes live until the session closes or the PwnTerm process
// exits. X and Y are optional normalized viewport coordinates in 0..1; URL and
// Title are best-effort snapshots of the active tab at the time the note was
// added. Text is operator input (trusted instruction), never page content, and
// must always be rendered as text by consumers.
type Annotation struct {
	ID        string    `json:"id"`
	Text      string    `json:"text"`
	X         *float64  `json:"x,omitempty"`
	Y         *float64  `json:"y,omitempty"`
	URL       string    `json:"url,omitempty"`
	Title     string    `json:"title,omitempty"`
	Author    string    `json:"author"`
	CreatedAt time.Time `json:"created_at"`
}

// AnnotationInput is the caller-supplied part of an annotation. Text is
// required; X and Y must either both be set (normalized 0..1) or both omitted.
type AnnotationInput struct {
	Text   string
	X      *float64
	Y      *float64
	Author string
}

var annotationCounter atomic.Uint64

func newAnnotationID() string {
	return fmt.Sprintf("ann_%d_%d", time.Now().UnixMilli(), annotationCounter.Add(1))
}

func cloneFloat(v *float64) *float64 {
	if v == nil {
		return nil
	}
	c := *v
	return &c
}

func cloneAnnotation(a Annotation) Annotation {
	a.X = cloneFloat(a.X)
	a.Y = cloneFloat(a.Y)
	return a
}

// validateAnnotationPoint accepts either no position or a complete normalized
// (0..1) point. NaN and infinities are rejected.
func validateAnnotationPoint(x, y *float64) error {
	if x == nil && y == nil {
		return nil
	}
	if x == nil || y == nil {
		return fmt.Errorf("%w: x and y must both be provided or both omitted", ErrInvalidAnnotation)
	}
	check := func(name string, v float64) error {
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > 1 {
			return fmt.Errorf("%w: %s must be a normalized coordinate between 0 and 1", ErrInvalidAnnotation, name)
		}
		return nil
	}
	if err := check("x", *x); err != nil {
		return err
	}
	return check("y", *y)
}

func normalizeAnnotationInput(in AnnotationInput) (text, author string, x, y *float64, err error) {
	text = strings.TrimSpace(in.Text)
	if text == "" {
		return "", "", nil, nil, fmt.Errorf("%w: text is required", ErrInvalidAnnotation)
	}
	if len(text) > MaxAnnotationTextLen {
		return "", "", nil, nil, fmt.Errorf("%w: text must be at most %d bytes", ErrInvalidAnnotation, MaxAnnotationTextLen)
	}
	if err := validateAnnotationPoint(in.X, in.Y); err != nil {
		return "", "", nil, nil, err
	}
	author = strings.TrimSpace(in.Author)
	if author == "" {
		author = DefaultAnnotationAuthor
	}
	if len(author) > MaxAnnotationAuthorLen {
		// Cut on a rune boundary so the stored author stays valid UTF-8.
		cut := MaxAnnotationAuthorLen
		for cut > 0 && (author[cut]&0xc0) == 0x80 {
			cut--
		}
		author = author[:cut]
	}
	return text, author, cloneFloat(in.X), cloneFloat(in.Y), nil
}

// AddAnnotation records an operator note on the session. The active tab's
// URL/title are snapshotted into the note (best-effort metadata, see Meta).
// Notes are bounded to MaxAnnotationsPerSession; a full store returns
// ErrAnnotationLimit. Adding a note does not touch the page and does not
// require or take operator control. A successful add also appends an
// "annotation" event to the session timeline.
func (s *Session) AddAnnotation(in AnnotationInput) (Annotation, error) {
	if s == nil {
		return Annotation{}, ErrSessionClosed
	}
	text, author, x, y, err := normalizeAnnotationInput(in)
	if err != nil {
		return Annotation{}, err
	}
	url, title := s.Meta()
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

	s.annoMu.Lock()
	if s.closed.Load() {
		s.annoMu.Unlock()
		return Annotation{}, ErrSessionClosed
	}
	if len(s.annotations) >= MaxAnnotationsPerSession {
		s.annoMu.Unlock()
		return Annotation{}, fmt.Errorf("%w: at most %d annotations per session; delete one first", ErrAnnotationLimit, MaxAnnotationsPerSession)
	}
	s.annotations = append(s.annotations, ann)
	s.annoMu.Unlock()

	s.RecordEvent(EventInput{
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

// Annotations returns a snapshot of the session's notes in creation order.
// The result is a deep copy and never shares mutable state with the store.
func (s *Session) Annotations() []Annotation {
	out := make([]Annotation, 0)
	if s == nil {
		return out
	}
	s.annoMu.Lock()
	defer s.annoMu.Unlock()
	out = make([]Annotation, 0, len(s.annotations))
	for i := range s.annotations {
		out = append(out, cloneAnnotation(s.annotations[i]))
	}
	return out
}

// DeleteAnnotation removes one note from the session. Annotation ids are
// scoped to the session: an id owned by another session is simply not found.
// Deleting a missing note returns ErrAnnotationNotFound.
func (s *Session) DeleteAnnotation(id string) error {
	if s == nil {
		return ErrSessionClosed
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return ErrAnnotationNotFound
	}
	s.annoMu.Lock()
	if s.closed.Load() {
		s.annoMu.Unlock()
		return ErrSessionClosed
	}
	idx := -1
	for i := range s.annotations {
		if s.annotations[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		s.annoMu.Unlock()
		return ErrAnnotationNotFound
	}
	removed := s.annotations[idx]
	s.annotations = append(s.annotations[:idx], s.annotations[idx+1:]...)
	s.annoMu.Unlock()

	s.RecordEvent(EventInput{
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

// clearEphemeralState drops the in-memory notes and timeline. It is called by
// Session.Close after closed is set so a concurrent add cannot repopulate the
// store.
func (s *Session) clearEphemeralState() {
	if s == nil {
		return
	}
	s.annoMu.Lock()
	s.annotations = nil
	s.annoMu.Unlock()
	s.eventMu.Lock()
	s.events = nil
	s.eventMu.Unlock()
}

func (m *Manager) sessionOrErr(sessionID string) (*Session, error) {
	if m == nil {
		return nil, ErrSessionNotFound
	}
	id := strings.TrimSpace(sessionID)
	if id == "" {
		return nil, ErrSessionNotFound
	}
	s, ok := m.Get(id)
	if !ok || s == nil || s.closed.Load() {
		return nil, ErrSessionNotFound
	}
	return s, nil
}

// AddAnnotation is the manager-level entry point for adding an operator note to
// a live session (local or remote). Unknown or closed session ids return
// ErrSessionNotFound.
func (m *Manager) AddAnnotation(sessionID string, in AnnotationInput) (Annotation, error) {
	sess, err := m.sessionOrErr(sessionID)
	if err == nil {
		return sess.AddAnnotation(in)
	}
	if remote, ok := m.Remote(sessionID); ok {
		return remote.AddAnnotation(in)
	}
	return Annotation{}, err
}

// Annotations is the manager-level entry point for listing a live session's
// notes. It works for local and remote sessions and returns ErrSessionNotFound
// for unknown session ids.
func (m *Manager) Annotations(sessionID string) ([]Annotation, error) {
	sess, err := m.sessionOrErr(sessionID)
	if err == nil {
		return sess.Annotations(), nil
	}
	if remote, ok := m.Remote(sessionID); ok {
		return remote.Annotations(), nil
	}
	return nil, err
}

// DeleteAnnotation is the manager-level entry point for deleting one note from
// a live session (local or remote). Annotation ids are always resolved within
// sessionID.
func (m *Manager) DeleteAnnotation(sessionID, annotationID string) error {
	sess, err := m.sessionOrErr(sessionID)
	if err == nil {
		return sess.DeleteAnnotation(annotationID)
	}
	if remote, ok := m.Remote(sessionID); ok {
		return remote.DeleteAnnotation(annotationID)
	}
	return err
}
