package browser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"
)

// newBareAnnotationSession builds a Session without launching Chrome. The
// annotation/timeline stores do not touch chromedp, so these tests run without
// a browser; Close is still safe because chromedp.Cancel rejects a non-chromedp
// context and the session's cancel funcs are plain context cancels.
func newBareAnnotationSession(id string) *Session {
	ctx, cancel := context.WithCancel(context.Background())
	return &Session{ID: id, ctx: ctx, cancel: cancel, allocCancel: func() {}}
}

func TestSessionAnnotationsAddListDelete(t *testing.T) {
	s := newBareAnnotationSession("br_ann_1")
	s.setMeta("https://example.test/login?token=abc", "Example Login")

	x, y := 0.25, 0.75
	ann, err := s.AddAnnotation(AnnotationInput{Text: "  check the login form  ", X: &x, Y: &y})
	if err != nil {
		t.Fatalf("AddAnnotation: %v", err)
	}
	if !strings.HasPrefix(ann.ID, "ann_") || len(ann.ID) > 64 {
		t.Fatalf("annotation id = %q, want ann_ prefix and bounded length", ann.ID)
	}
	if ann.Text != "check the login form" {
		t.Fatalf("text = %q, want trimmed text", ann.Text)
	}
	if ann.X == nil || *ann.X != 0.25 || ann.Y == nil || *ann.Y != 0.75 {
		t.Fatalf("coords = (%v,%v), want (0.25,0.75)", ann.X, ann.Y)
	}
	if ann.URL != "https://example.test/login?token=abc" || ann.Title != "Example Login" {
		t.Fatalf("url/title snapshot = %q / %q", ann.URL, ann.Title)
	}
	if ann.Author != "operator" {
		t.Fatalf("author = %q, want operator", ann.Author)
	}
	if ann.CreatedAt.IsZero() || time.Since(ann.CreatedAt) > time.Minute {
		t.Fatalf("created_at = %v, want a recent UTC timestamp", ann.CreatedAt)
	}

	// The timeline got the annotation event with the id and note summary.
	events := s.Events()
	if len(events) != 1 || events[0].Type != EventAnnotation || events[0].Actor != EventActorOperator {
		t.Fatalf("events after add = %+v", events)
	}
	if events[0].AnnotationID != ann.ID || !strings.Contains(events[0].Summary, "check the login form") {
		t.Fatalf("annotation event = %+v", events[0])
	}
	if events[0].URL != ann.URL || events[0].Title != ann.Title {
		t.Fatalf("annotation event url/title = %q / %q", events[0].URL, events[0].Title)
	}

	// Unanchored notes omit x/y from JSON entirely.
	second, err := s.AddAnnotation(AnnotationInput{Text: "second note"})
	if err != nil {
		t.Fatalf("AddAnnotation unanchored: %v", err)
	}
	raw, _ := json.Marshal(second)
	if strings.Contains(string(raw), `"x"`) || strings.Contains(string(raw), `"y"`) {
		t.Fatalf("unanchored annotation JSON = %s, want no x/y", raw)
	}

	got := s.Annotations()
	if len(got) != 2 || got[0].ID != ann.ID || got[1].ID != second.ID {
		t.Fatalf("Annotations = %+v", got)
	}
	// The snapshot is a deep copy: mutating it cannot change the store.
	got[0].Text = "mutated"
	*got[0].X = 0.99
	got[1].Text = "mutated"
	again := s.Annotations()
	if again[0].Text != "check the login form" || *again[0].X != 0.25 || again[1].Text != "second note" {
		t.Fatalf("Annotations store was mutated through its snapshot: %+v", again)
	}

	// Adding with a generic author keeps the author; overlong authors are bounded.
	custom, err := s.AddAnnotation(AnnotationInput{Text: "custom", Author: "  " + strings.Repeat("a", 80) + "  "})
	if err != nil {
		t.Fatalf("AddAnnotation custom author: %v", err)
	}
	if len(custom.Author) != MaxAnnotationAuthorLen {
		t.Fatalf("author length = %d, want %d", len(custom.Author), MaxAnnotationAuthorLen)
	}

	// Delete removes exactly one note and records an audit event.
	if err := s.DeleteAnnotation(ann.ID); err != nil {
		t.Fatalf("DeleteAnnotation: %v", err)
	}
	left := s.Annotations()
	if len(left) != 2 || left[0].ID != second.ID {
		t.Fatalf("Annotations after delete = %+v", left)
	}
	if err := s.DeleteAnnotation(ann.ID); !errors.Is(err, ErrAnnotationNotFound) {
		t.Fatalf("delete missing = %v, want ErrAnnotationNotFound", err)
	}
	if err := s.DeleteAnnotation(""); !errors.Is(err, ErrAnnotationNotFound) {
		t.Fatalf("delete empty id = %v, want ErrAnnotationNotFound", err)
	}
	events = s.Events()
	last := events[len(events)-1]
	if last.Type != EventAnnotationDelete || last.AnnotationID != ann.ID || last.Actor != EventActorOperator {
		t.Fatalf("annotation delete event = %+v", last)
	}

	// Annotation ids are scoped to one session and never resolve across sessions.
	other := newBareAnnotationSession("br_ann_2")
	if err := other.DeleteAnnotation(second.ID); !errors.Is(err, ErrAnnotationNotFound) {
		t.Fatalf("cross-session delete = %v, want ErrAnnotationNotFound", err)
	}
	if got := other.Annotations(); len(got) != 0 {
		t.Fatalf("other session annotations = %+v, want empty", got)
	}
	if got := other.Events(); len(got) != 0 {
		t.Fatalf("other session events = %+v, want empty", got)
	}
}

func TestAnnotationValidation(t *testing.T) {
	s := newBareAnnotationSession("br_ann_validate")
	good := 0.5
	badLow := -0.01
	badHigh := 1.01
	nan := math.NaN()
	inf := math.Inf(1)

	cases := []struct {
		name string
		in   AnnotationInput
		want error
	}{
		{name: "empty text", in: AnnotationInput{Text: ""}, want: ErrInvalidAnnotation},
		{name: "whitespace text", in: AnnotationInput{Text: " \n\t "}, want: ErrInvalidAnnotation},
		{name: "x without y", in: AnnotationInput{Text: "n", X: &good}, want: ErrInvalidAnnotation},
		{name: "y without x", in: AnnotationInput{Text: "n", Y: &good}, want: ErrInvalidAnnotation},
		{name: "x below zero", in: AnnotationInput{Text: "n", X: &badLow, Y: &good}, want: ErrInvalidAnnotation},
		{name: "x above one", in: AnnotationInput{Text: "n", X: &badHigh, Y: &good}, want: ErrInvalidAnnotation},
		{name: "y above one", in: AnnotationInput{Text: "n", X: &good, Y: &badHigh}, want: ErrInvalidAnnotation},
		{name: "x NaN", in: AnnotationInput{Text: "n", X: &nan, Y: &good}, want: ErrInvalidAnnotation},
		{name: "y Inf", in: AnnotationInput{Text: "n", X: &good, Y: &inf}, want: ErrInvalidAnnotation},
		{name: "overlong text", in: AnnotationInput{Text: strings.Repeat("x", MaxAnnotationTextLen+1)}, want: ErrInvalidAnnotation},
	}
	for _, tc := range cases {
		if _, err := s.AddAnnotation(tc.in); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
	}
	if got := s.Annotations(); len(got) != 0 {
		t.Fatalf("invalid annotations were stored: %+v", got)
	}
	if got := s.Events(); len(got) != 0 {
		t.Fatalf("invalid annotations recorded events: %+v", got)
	}

	// Boundary values are accepted: exactly 4 KiB of text and (0,0)/(1,1).
	zero, one := 0.0, 1.0
	exact, err := s.AddAnnotation(AnnotationInput{Text: strings.Repeat("x", MaxAnnotationTextLen), X: &zero, Y: &zero})
	if err != nil {
		t.Fatalf("exactly %d-byte text rejected: %v", MaxAnnotationTextLen, err)
	}
	if len(exact.Text) != MaxAnnotationTextLen || exact.X == nil || *exact.X != 0 || exact.Y == nil || *exact.Y != 0 {
		t.Fatalf("boundary annotation = %+v", exact)
	}
	corner, err := s.AddAnnotation(AnnotationInput{Text: "corner", X: &one, Y: &one})
	if err != nil || corner.X == nil || *corner.X != 1 || *corner.Y != 1 {
		t.Fatalf("(1,1) annotation = %+v err=%v", corner, err)
	}

	// Validation errors never echo caller text.
	secret := "super-secret-annotation-value"
	if _, err := s.AddAnnotation(AnnotationInput{Text: strings.Repeat(secret, 300)}); err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("overlong text error = %v, must not echo the text", err)
	}
	bad := 2.0
	if _, err := s.AddAnnotation(AnnotationInput{Text: secret, X: &bad, Y: &good}); err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("coordinate error = %v, must not echo the text", err)
	}
}

func TestAnnotationStoreCap(t *testing.T) {
	s := newBareAnnotationSession("br_ann_cap")
	firstID := ""
	for i := 0; i < MaxAnnotationsPerSession; i++ {
		ann, err := s.AddAnnotation(AnnotationInput{Text: fmt.Sprintf("note %d", i)})
		if err != nil {
			t.Fatalf("AddAnnotation %d: %v", i, err)
		}
		if i == 0 {
			firstID = ann.ID
		}
	}
	if _, err := s.AddAnnotation(AnnotationInput{Text: "one too many"}); !errors.Is(err, ErrAnnotationLimit) {
		t.Fatalf("add over cap = %v, want ErrAnnotationLimit", err)
	}
	if got := len(s.Annotations()); got != MaxAnnotationsPerSession {
		t.Fatalf("annotations len = %d, want %d", got, MaxAnnotationsPerSession)
	}
	// Nothing was silently evicted: the first note is still there.
	if got := s.Annotations()[0]; got.ID != firstID || got.Text != "note 0" {
		t.Fatalf("first annotation after cap = %+v", got)
	}
	// Deleting one makes room again.
	if err := s.DeleteAnnotation(firstID); err != nil {
		t.Fatalf("DeleteAnnotation: %v", err)
	}
	if _, err := s.AddAnnotation(AnnotationInput{Text: "after delete"}); err != nil {
		t.Fatalf("add after delete: %v", err)
	}
	if got := len(s.Annotations()); got != MaxAnnotationsPerSession {
		t.Fatalf("annotations len after replace = %d, want %d", got, MaxAnnotationsPerSession)
	}
}

func TestAnnotationsAndEventsClearedOnClose(t *testing.T) {
	mgr := NewManager(Config{})
	s := newBareAnnotationSession("br_ann_close")
	s.owner = mgr
	mgr.sessions[s.ID] = s
	if _, err := s.AddAnnotation(AnnotationInput{Text: "note before close"}); err != nil {
		t.Fatalf("AddAnnotation: %v", err)
	}
	if !s.RecordEvent(EventInput{Type: EventSnapshot, Summary: "snapshot"}) {
		t.Fatal("RecordEvent returned false for an open session")
	}
	if len(s.Annotations()) != 1 || len(s.Events()) != 2 {
		t.Fatalf("before close: annotations=%d events=%d", len(s.Annotations()), len(s.Events()))
	}

	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := s.Annotations(); len(got) != 0 {
		t.Fatalf("annotations after close = %+v, want empty", got)
	}
	if got := s.Events(); len(got) != 0 {
		t.Fatalf("events after close = %+v, want empty", got)
	}
	if _, err := s.AddAnnotation(AnnotationInput{Text: "late"}); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("AddAnnotation after close = %v, want ErrSessionClosed", err)
	}
	if err := s.DeleteAnnotation("ann_x"); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("DeleteAnnotation after close = %v, want ErrSessionClosed", err)
	}
	if s.RecordEvent(EventInput{Type: EventSnapshot, Summary: "late"}) {
		t.Fatal("RecordEvent after close returned true")
	}
	if _, ok := mgr.Get(s.ID); ok {
		t.Fatal("closed session still present in manager")
	}
	if _, err := mgr.Annotations(s.ID); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("manager Annotations after close = %v, want ErrSessionNotFound", err)
	}
	if _, err := mgr.Events(s.ID); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("manager Events after close = %v, want ErrSessionNotFound", err)
	}
	if _, err := mgr.AddAnnotation(s.ID, AnnotationInput{Text: "late"}); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("manager AddAnnotation after close = %v, want ErrSessionNotFound", err)
	}
	if err := mgr.DeleteAnnotation(s.ID, "ann_x"); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("manager DeleteAnnotation after close = %v, want ErrSessionNotFound", err)
	}
}

func TestManagerAnnotationAndEventAPI(t *testing.T) {
	mgr := NewManager(Config{})
	s := newBareAnnotationSession("br_mgr")
	s.setMeta("https://mgr.example.test/", "Manager Page")
	s.owner = mgr
	mgr.sessions[s.ID] = s

	// Unknown/empty ids are clean not-found errors, not panics.
	for _, id := range []string{"", "   ", "br_missing"} {
		if _, err := mgr.Annotations(id); !errors.Is(err, ErrSessionNotFound) {
			t.Errorf("Annotations(%q) = %v, want ErrSessionNotFound", id, err)
		}
		if _, err := mgr.AddAnnotation(id, AnnotationInput{Text: "x"}); !errors.Is(err, ErrSessionNotFound) {
			t.Errorf("AddAnnotation(%q) = %v, want ErrSessionNotFound", id, err)
		}
		if err := mgr.DeleteAnnotation(id, "ann_x"); !errors.Is(err, ErrSessionNotFound) {
			t.Errorf("DeleteAnnotation(%q) = %v, want ErrSessionNotFound", id, err)
		}
		if _, err := mgr.Events(id); !errors.Is(err, ErrSessionNotFound) {
			t.Errorf("Events(%q) = %v, want ErrSessionNotFound", id, err)
		}
	}
	if got, err := mgr.Annotations(" " + s.ID + " "); err != nil || len(got) != 0 {
		t.Fatalf("Annotations with padded id = %+v err=%v", got, err)
	}

	ann, err := mgr.AddAnnotation(s.ID, AnnotationInput{Text: "manager note"})
	if err != nil {
		t.Fatalf("manager AddAnnotation: %v", err)
	}
	got, err := mgr.Annotations(s.ID)
	if err != nil || len(got) != 1 || got[0].ID != ann.ID || got[0].Text != "manager note" {
		t.Fatalf("manager Annotations = %+v err=%v", got, err)
	}
	events, err := mgr.Events(s.ID)
	if err != nil || len(events) != 1 || events[0].Type != EventAnnotation {
		t.Fatalf("manager Events = %+v err=%v", events, err)
	}
	if err := mgr.DeleteAnnotation(s.ID, ann.ID); err != nil {
		t.Fatalf("manager DeleteAnnotation: %v", err)
	}
	if got, _ := mgr.Annotations(s.ID); len(got) != 0 {
		t.Fatalf("manager annotations after delete = %+v", got)
	}
}

func TestEventRecordBoundsAndCopies(t *testing.T) {
	s := newBareAnnotationSession("br_events")
	s.setMeta("https://events.example.test/path?token=abc", "Events Page")

	if s.RecordEvent(EventInput{Summary: "no type"}) {
		t.Fatal("RecordEvent with an empty type returned true")
	}
	if len(s.Events()) != 0 {
		t.Fatal("empty-type event was stored")
	}

	early := 0.2
	x := early
	if !s.RecordEvent(EventInput{Type: EventSnapshot, Summary: "first", X: &x, Y: &x}) {
		t.Fatal("RecordEvent returned false for open session")
	}
	snap := s.Events()
	if len(snap) != 1 {
		t.Fatalf("events = %+v", snap)
	}
	ev := snap[0]
	if !strings.HasPrefix(ev.ID, "evt_") || ev.Time.IsZero() {
		t.Fatalf("event id/time = %q / %v", ev.ID, ev.Time)
	}
	if ev.Actor != EventActorAgent {
		t.Fatalf("default actor = %q, want agent", ev.Actor)
	}
	if ev.URL != "https://events.example.test/path?token=abc" || ev.Title != "Events Page" {
		t.Fatalf("default url/title = %q / %q", ev.URL, ev.Title)
	}

	// Mutating the returned snapshot (including through coordinate pointers)
	// cannot change the stored event.
	snap[0].Summary = "mutated"
	*snap[0].X = 0.9
	again := s.Events()[0]
	if again.Summary != "first" || again.X == nil || *again.X != 0.2 {
		t.Fatalf("stored event mutated through snapshot: %+v", again)
	}

	// Bounds: summary stays on one line, is clipped and marked with an ellipsis.
	noisy := "line one\n\tline two " + strings.Repeat("z", MaxEventSummaryLen*2)
	s.RecordEvent(EventInput{Type: EventEvaluate, Summary: noisy, Actor: EventActorOperator})
	all := s.Events()
	clipped := all[len(all)-1]
	if strings.ContainsAny(clipped.Summary, "\n\t") {
		t.Fatalf("summary not single-line: %q", clipped.Summary)
	}
	if len(clipped.Summary) > MaxEventSummaryLen+len("…") || !strings.HasSuffix(clipped.Summary, "…") {
		t.Fatalf("long summary = %q (len %d)", clipped.Summary, len(clipped.Summary))
	}
	if clipped.Actor != EventActorOperator {
		t.Fatalf("explicit actor = %q, want operator", clipped.Actor)
	}
	longURL := "https://example.test/" + strings.Repeat("a", MaxEventURLLen*2)
	s.RecordEvent(EventInput{Type: EventNavigate, Summary: "long url", URL: longURL, Title: strings.Repeat("t", MaxEventTitleLen*2)})
	all = s.Events()
	last := all[len(all)-1]
	if len(last.URL) > MaxEventURLLen+len("…") || len(last.Title) > MaxEventTitleLen+len("…") {
		t.Fatalf("url/title not clipped: %d/%d", len(last.URL), len(last.Title))
	}

	// Ring buffer: 500 events max, oldest dropped, newest kept, ids unique.
	base := len(s.Events())
	if base > MaxEventsPerSession {
		t.Fatalf("event store exceeded cap: %d", base)
	}
	for i := 0; i < MaxEventsPerSession+7; i++ {
		if !s.RecordEvent(EventInput{Type: EventSnapshot, Summary: fmt.Sprintf("ring %d", i)}) {
			t.Fatalf("RecordEvent ring %d returned false", i)
		}
	}
	ring := s.Events()
	if len(ring) != MaxEventsPerSession {
		t.Fatalf("event len = %d, want %d", len(ring), MaxEventsPerSession)
	}
	seen := make(map[string]bool, len(ring))
	for i, e := range ring {
		if seen[e.ID] {
			t.Fatalf("duplicate event id %q", e.ID)
		}
		seen[e.ID] = true
		if i > 0 && e.Time.Before(ring[i-1].Time) {
			t.Fatalf("events not chronological at %d: %v before %v", i, e.Time, ring[i-1].Time)
		}
	}
	if ring[len(ring)-1].Summary != fmt.Sprintf("ring %d", MaxEventsPerSession+6) {
		t.Fatalf("newest event = %q", ring[len(ring)-1].Summary)
	}
	if ring[0].Summary != fmt.Sprintf("ring %d", 7) {
		t.Fatalf("oldest retained event = %q, want ring 7", ring[0].Summary)
	}
}
