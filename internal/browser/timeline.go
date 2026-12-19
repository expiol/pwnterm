package browser

import (
	"fmt"
	"strings"
	"sync/atomic"
	"time"
)

const (
	// MaxEventsPerSession bounds the in-memory action timeline. The oldest event
	// is dropped when a new one arrives at the cap.
	MaxEventsPerSession = 500
	// MaxEventSummaryLen bounds an event summary in bytes.
	MaxEventSummaryLen = 240
	// MaxEventURLLen bounds the URL stored on an event in bytes.
	MaxEventURLLen = 2048
	// MaxEventTitleLen bounds the page title stored on an event in bytes.
	MaxEventTitleLen = 512
	// MaxEventRefLen bounds opaque references such as ids on an event.
	MaxEventRefLen = 256

	// EventActorAgent marks actions driven by the agent's browser tool.
	EventActorAgent = "agent"
	// EventActorOperator marks operator actions (takeover input, control,
	// annotations).
	EventActorOperator = "operator"
)

// Event type names used by the bounded per-session action timeline. The values
// mirror the browser tool action names where one exists.
const (
	EventOpen             = "open"
	EventNavigate         = "navigate"
	EventSnapshot         = "snapshot"
	EventWait             = "wait"
	EventClick            = "click"
	EventTypeText         = "type"
	EventScroll           = "scroll"
	EventEvaluate         = "evaluate"
	EventStorage          = "storage"
	EventDOM              = "dom"
	EventScreenshot       = "screenshot"
	EventTabs             = "tabs"
	EventNewTab           = "new_tab"
	EventSwitchTab        = "switch_tab"
	EventCloseTab         = "close_tab"
	EventCookies          = "cookies"
	EventCookieSet        = "cookie_set"
	EventCookieDelete     = "cookie_delete"
	EventKeyPress         = "key"
	EventAnnotation       = "annotation"
	EventAnnotationDelete = "annotation_delete"
	EventControl          = "control"
	EventUpload           = "upload"
	EventDownloads        = "downloads"
	EventDownload         = "download"
	EventDownloadWait     = "download_wait"
	EventDialog           = "dialog"
	EventConsole          = "console"
	EventConsoleClear     = "console_clear"
	EventHAR              = "har"
	EventHARClear         = "har_clear"
)

// Event is one entry of a browser session's bounded in-memory action timeline.
// It is a safe summary only: callers must not put typed text, cookie values,
// evaluate expressions/results or page content into Summary. Screenshot events
// carry artifact/evidence references and a SHA-256 when one was persisted.
// Time is UTC; the list returned by Session.Events is oldest-first.
type Event struct {
	ID           string    `json:"id"`
	Time         time.Time `json:"time"`
	Type         string    `json:"type"`
	Actor        string    `json:"actor,omitempty"`
	Summary      string    `json:"summary"`
	URL          string    `json:"url,omitempty"`
	Title        string    `json:"title,omitempty"`
	TabID        string    `json:"tab_id,omitempty"`
	X            *float64  `json:"x,omitempty"`
	Y            *float64  `json:"y,omitempty"`
	AnnotationID string    `json:"annotation_id,omitempty"`
	ArtifactID   string    `json:"artifact_id,omitempty"`
	EvidenceID   string    `json:"evidence_id,omitempty"`
	SHA256       string    `json:"sha256,omitempty"`
}

// EventInput is the caller-supplied part of an event. Empty Actor defaults to
// "agent"; empty TabID/URL/Title default to the session's active tab metadata.
// Summary is clipped and single-lined; never pass secrets or raw page text.
type EventInput struct {
	Type         string
	Actor        string
	Summary      string
	URL          string
	Title        string
	TabID        string
	X            *float64
	Y            *float64
	AnnotationID string
	ArtifactID   string
	EvidenceID   string
	SHA256       string
}

var eventCounter atomic.Uint64

func newEventID() string {
	return fmt.Sprintf("evt_%d_%d", time.Now().UnixMilli(), eventCounter.Add(1))
}

// clipEventText collapses whitespace into single spaces (so summaries stay on
// one line), trims, and cuts to max bytes without splitting a UTF-8 rune. The
// return value is always valid UTF-8 when the input was.
func clipEventText(s string, max int) string {
	if max <= 0 {
		return ""
	}
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && (s[cut]&0xc0) == 0x80 {
		cut--
	}
	return strings.TrimRight(s[:cut], " ") + "…"
}

func cloneEvent(e Event) Event {
	e.X = cloneFloat(e.X)
	e.Y = cloneFloat(e.Y)
	return e
}

// RecordEvent appends one safe summary event to the session's bounded timeline.
// It never fails the caller: a nil/closed session or an empty type returns
// false. The oldest event is dropped once MaxEventsPerSession is reached.
//
// Active-tab metadata is read from the meta snapshot rather than through
// ActiveTabID: the latter shares s.mu with in-flight page actions, and a
// timeline append (for example from an operator annotation POST) must not wait
// seconds for a slow snapshot/navigate to finish.
func (s *Session) RecordEvent(in EventInput) bool {
	if s == nil || s.closed.Load() {
		return false
	}
	typ := clipEventText(in.Type, 32)
	if typ == "" {
		return false
	}
	url, title, tabID := in.URL, in.Title, in.TabID
	if url == "" && title == "" {
		url, title = s.Meta()
	}
	if tabID == "" {
		tabID = s.activeTabIDFromMeta()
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

	s.eventMu.Lock()
	if s.closed.Load() {
		s.eventMu.Unlock()
		return false
	}
	if len(s.events) >= MaxEventsPerSession {
		// Ring behavior: drop the oldest entry so the newest stays available.
		copy(s.events, s.events[1:])
		s.events[len(s.events)-1] = ev
	} else {
		s.events = append(s.events, ev)
	}
	s.eventMu.Unlock()
	return true
}

// activeTabIDFromMeta mirrors ActiveTabID without taking s.mu. setActiveLocked
// and initDefaultTab keep metaTab in sync with activeTab under metaMu, so this
// is safe to call while a slow page action holds s.mu.
func (s *Session) activeTabIDFromMeta() string {
	s.metaMu.RLock()
	defer s.metaMu.RUnlock()
	if s.metaTab != nil {
		return s.metaTab.ID
	}
	return ""
}

// Events returns the session's bounded action timeline, oldest first. The
// result is a deep copy.
func (s *Session) Events() []Event {
	out := make([]Event, 0)
	if s == nil {
		return out
	}
	s.eventMu.Lock()
	defer s.eventMu.Unlock()
	out = make([]Event, 0, len(s.events))
	for i := range s.events {
		out = append(out, cloneEvent(s.events[i]))
	}
	return out
}

// Events is the manager-level entry point for reading a live session's
// timeline (local or remote). Unknown or closed session ids return
// ErrSessionNotFound.
func (m *Manager) Events(sessionID string) ([]Event, error) {
	sess, err := m.sessionOrErr(sessionID)
	if err == nil {
		return sess.Events(), nil
	}
	if remote, ok := m.Remote(sessionID); ok {
		return remote.Events(), nil
	}
	return nil, err
}
