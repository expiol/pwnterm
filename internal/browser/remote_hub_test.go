package browser

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func registerTestRemote(t *testing.T, mgr *Manager, id string) *RemoteSession {
	t.Helper()
	rs, err := mgr.RemoteRegister(RemoteSessionMeta{
		SessionID: id,
		TaskID:    "task-1",
		Node:      "worker-a",
		Via:       "relay-a",
		RuntimeID: "rt_worker",
		URL:       "https://target.test/login?token=abc",
		Title:     "Login",
		Profile:   "profile-1",
	})
	if err != nil {
		t.Fatalf("RemoteRegister(%q): %v", id, err)
	}
	return rs
}

func TestRemoteHubRegisterMetaListAndRemove(t *testing.T) {
	mgr := NewManager(Config{})
	rs := registerTestRemote(t, mgr, "br_remote_1")
	if rs == nil {
		t.Fatal("RemoteRegister returned nil session")
	}

	// Metadata is mirrored and returned as a deep copy.
	info := rs.Info()
	headed := true
	rs.metaMu.Lock()
	rs.meta.Headed = &headed
	rs.metaMu.Unlock()
	got := rs.Info()
	if got.SessionID != "br_remote_1" || got.TaskID != "task-1" || got.Node != "worker-a" ||
		got.Via != "relay-a" || got.RuntimeID != "rt_worker" || got.Profile != "profile-1" ||
		got.URL != "https://target.test/login?token=abc" || got.Title != "Login" {
		t.Fatalf("remote meta = %+v", got)
	}
	if got.Headed == nil || !*got.Headed || info.Headed != nil {
		t.Fatalf("headed metadata not isolated: got=%+v previous=%+v", got.Headed, info.Headed)
	}
	url, title := rs.Meta()
	if url != "https://target.test/login?token=abc" || title != "Login" {
		t.Fatalf("Meta() = %q, %q", url, title)
	}

	list := mgr.RemoteList()
	if len(list) != 1 || list[0].SessionID != "br_remote_1" {
		t.Fatalf("RemoteList = %+v", list)
	}
	if _, ok := mgr.Remote("br_remote_1"); !ok {
		t.Fatal("Remote() did not find the registered session")
	}
	if _, ok := mgr.Remote("br_missing"); ok {
		t.Fatal("Remote() found an unknown session")
	}
	if !mgr.HasSession("br_remote_1") || mgr.HasSession("br_missing") {
		t.Fatal("HasSession mismatch for remote ids")
	}

	// Registering the same id again refreshes metadata but preserves the
	// original open time, annotations and timeline.
	origOpened := rs.Info().OpenedAt
	if _, err := mgr.AddAnnotation("br_remote_1", AnnotationInput{Text: "keep me"}); err != nil {
		t.Fatalf("AddAnnotation: %v", err)
	}
	if _, err := mgr.RemoteRegister(RemoteSessionMeta{
		SessionID: "br_remote_1", TaskID: "task-1", Node: "worker-a", Via: "relay-a",
		RuntimeID: "rt_worker", URL: "https://target.test/next", Title: "Next",
	}); err != nil {
		t.Fatalf("RemoteRegister refresh: %v", err)
	}
	refreshed := rs.Info()
	if refreshed.URL != "https://target.test/next" || refreshed.Title != "Next" {
		t.Fatalf("refreshed meta = %+v", refreshed)
	}
	if !refreshed.OpenedAt.Equal(origOpened) {
		t.Fatalf("re-register changed opened_at: %v -> %v", origOpened, refreshed.OpenedAt)
	}
	if anns, _ := mgr.Annotations("br_remote_1"); len(anns) != 1 || anns[0].Text != "keep me" {
		t.Fatalf("re-register dropped annotations: %+v", anns)
	}

	// SetMeta never erases known metadata with empty echoes.
	rs.SetMeta("", "", "tab-2")
	if u, ti := rs.Meta(); u != "https://target.test/next" || ti != "Next" {
		t.Fatalf("empty SetMeta erased metadata: %q %q", u, ti)
	}
	if rs.Info().TabID != "tab-2" {
		t.Fatalf("SetMeta tab id = %q", rs.Info().TabID)
	}

	// A local session id cannot be shadowed by a remote hub registration.
	mgr.mu.Lock()
	mgr.sessions["br_local_1"] = &Session{ID: "br_local_1"}
	mgr.mu.Unlock()
	if _, err := mgr.RemoteRegister(RemoteSessionMeta{SessionID: "br_local_1"}); err == nil || !strings.Contains(err.Error(), "local session") {
		t.Fatalf("RemoteRegister colliding with local session = %v", err)
	}
	for _, bad := range []string{"", "br/remote", "br remote", "../x", strings.Repeat("a", 65)} {
		if _, err := mgr.RemoteRegister(RemoteSessionMeta{SessionID: bad}); err == nil {
			t.Fatalf("RemoteRegister accepted invalid id %q", bad)
		}
	}
	// Clean up the fake local session so list/lookup checks are unaffected.
	mgr.mu.Lock()
	delete(mgr.sessions, "br_local_1")
	mgr.mu.Unlock()

	if !mgr.RemoteRemove("br_remote_1") {
		t.Fatal("RemoteRemove returned false")
	}
	if mgr.RemoteRemove("br_remote_1") {
		t.Fatal("second RemoteRemove returned true")
	}
	if _, ok := mgr.Remote("br_remote_1"); ok {
		t.Fatal("remote session still present after remove")
	}
	if _, err := mgr.Events("br_remote_1"); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("Events after remove = %v, want ErrSessionNotFound", err)
	}
	if _, err := mgr.Annotations("br_remote_1"); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("Annotations after remove = %v, want ErrSessionNotFound", err)
	}
	if _, err := mgr.AddAnnotation("br_remote_1", AnnotationInput{Text: "late"}); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("AddAnnotation after remove = %v, want ErrSessionNotFound", err)
	}
	if err := mgr.DeleteAnnotation("br_remote_1", "ann_x"); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("DeleteAnnotation after remove = %v, want ErrSessionNotFound", err)
	}
}

func TestRemoteHubOperatorLeaseAndExpiry(t *testing.T) {
	mgr := NewManager(Config{})
	registerTestRemote(t, mgr, "br_remote_lease")

	if mgr.OperatorControlled("br_remote_lease") {
		t.Fatal("new remote session is operator-controlled without a lease")
	}
	if _, err := mgr.TakeControl("br_missing", "operator", time.Minute); err == nil {
		t.Fatal("TakeControl on unknown session succeeded")
	}
	if _, err := mgr.TakeControl("", "operator", time.Minute); err == nil {
		t.Fatal("TakeControl with empty id succeeded")
	}

	// Default owner is "operator"; an explicit ttl expires the lease and returns
	// control to the agent.
	info, err := mgr.TakeControl("br_remote_lease", "", 60*time.Millisecond)
	if err != nil {
		t.Fatalf("TakeControl: %v", err)
	}
	if info.Owner != "operator" || info.Since.IsZero() || info.ExpiresAt.IsZero() {
		t.Fatalf("lease info = %+v", info)
	}
	if !mgr.OperatorControlled("br_remote_lease") {
		t.Fatal("lease not reported as operator-controlled")
	}
	cur := mgr.Control("br_remote_lease")
	if cur.Owner != "operator" || !cur.ExpiresAt.Equal(info.ExpiresAt) {
		t.Fatalf("Control = %+v, want %+v", cur, info)
	}
	deadline := time.Now().Add(2 * time.Second)
	for mgr.OperatorControlled("br_remote_lease") {
		if time.Now().After(deadline) {
			t.Fatal("operator lease did not expire")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if c := mgr.Control("br_remote_lease"); c.Owner != "" {
		t.Fatalf("expired Control = %+v, want zero", c)
	}

	// An agent-style action must not refresh/extend the lease: taking a short
	// lease and recording events/annotations does not move ExpiresAt.
	short, err := mgr.TakeControl("br_remote_lease", "operator", 80*time.Millisecond)
	if err != nil {
		t.Fatalf("TakeControl short: %v", err)
	}
	mgr.RecordEvent("br_remote_lease", EventInput{Type: EventSnapshot, Summary: "agent action while leased"})
	if _, err := mgr.AddAnnotation("br_remote_lease", AnnotationInput{Text: "note while leased"}); err != nil {
		t.Fatalf("AddAnnotation while leased: %v", err)
	}
	after := mgr.Control("br_remote_lease")
	if !after.ExpiresAt.Equal(short.ExpiresAt) {
		t.Fatalf("agent activity refreshed the lease: %v -> %v", short.ExpiresAt, after.ExpiresAt)
	}

	// Release is explicit and idempotent.
	if _, err := mgr.TakeControl("br_remote_lease", "operator", time.Minute); err != nil {
		t.Fatalf("TakeControl again: %v", err)
	}
	if !mgr.ReleaseControl("br_remote_lease") {
		t.Fatal("ReleaseControl returned false for an active lease")
	}
	if mgr.ReleaseControl("br_remote_lease") {
		t.Fatal("second ReleaseControl returned true")
	}
	if mgr.OperatorControlled("br_remote_lease") {
		t.Fatal("lease still active after release")
	}

	// Removing the session drops any lease left behind.
	if _, err := mgr.TakeControl("br_remote_lease", "operator", time.Minute); err != nil {
		t.Fatalf("TakeControl before remove: %v", err)
	}
	mgr.RemoteRemove("br_remote_lease")
	if mgr.OperatorControlled("br_remote_lease") {
		t.Fatal("lease survived session removal")
	}
}

func TestRemoteHubAnnotationsDispatchAndValidation(t *testing.T) {
	mgr := NewManager(Config{})
	registerTestRemote(t, mgr, "br_remote_ann")

	// Validation mirrors the local store: required text, bounded text/author,
	// complete normalized coordinates.
	if _, err := mgr.AddAnnotation("br_remote_ann", AnnotationInput{Text: "   "}); !errors.Is(err, ErrInvalidAnnotation) {
		t.Fatalf("empty text error = %v, want ErrInvalidAnnotation", err)
	}
	if _, err := mgr.AddAnnotation("br_remote_ann", AnnotationInput{Text: "x", X: f64(0.5)}); !errors.Is(err, ErrInvalidAnnotation) {
		t.Fatalf("half coordinate error = %v, want ErrInvalidAnnotation", err)
	}
	if _, err := mgr.AddAnnotation("br_remote_ann", AnnotationInput{Text: "x", X: f64(1.5), Y: f64(0.5)}); !errors.Is(err, ErrInvalidAnnotation) {
		t.Fatalf("out of range coordinate error = %v, want ErrInvalidAnnotation", err)
	}
	if _, err := mgr.AddAnnotation("br_remote_ann", AnnotationInput{Text: strings.Repeat("a", MaxAnnotationTextLen+1)}); !errors.Is(err, ErrInvalidAnnotation) {
		t.Fatalf("oversized text error = %v, want ErrInvalidAnnotation", err)
	}

	ann, err := mgr.AddAnnotation("br_remote_ann", AnnotationInput{
		Text: "  check the login form  ", X: f64(0.25), Y: f64(0.75), Author: strings.Repeat("a", MaxAnnotationAuthorLen+20),
	})
	if err != nil {
		t.Fatalf("AddAnnotation: %v", err)
	}
	if ann.ID == "" || ann.Text != "check the login form" || ann.X == nil || *ann.X != 0.25 ||
		ann.Y == nil || *ann.Y != 0.75 || len(ann.Author) != MaxAnnotationAuthorLen || ann.Author == "" {
		t.Fatalf("annotation = %+v", ann)
	}
	if ann.URL != "https://target.test/login?token=abc" || ann.Title != "Login" {
		t.Fatalf("annotation did not snapshot hub metadata: %+v", ann)
	}
	// Returned annotations are deep copies.
	anns, err := mgr.Annotations("br_remote_ann")
	if err != nil || len(anns) != 1 {
		t.Fatalf("Annotations = %+v err=%v", anns, err)
	}
	*anns[0].X = 0.99
	if fresh, _ := mgr.Annotations("br_remote_ann"); *fresh[0].X != 0.25 {
		t.Fatalf("annotation copy shared coordinates: %v", *fresh[0].X)
	}

	// The add emitted an operator annotation event with the note id.
	events, err := mgr.Events("br_remote_ann")
	if err != nil || len(events) != 1 {
		t.Fatalf("Events = %+v err=%v", events, err)
	}
	if events[0].Type != EventAnnotation || events[0].Actor != EventActorOperator ||
		events[0].AnnotationID != ann.ID || events[0].X == nil || *events[0].X != 0.25 {
		t.Fatalf("annotation event = %+v", events[0])
	}

	// Annotation ids are scoped to the session.
	if err := mgr.DeleteAnnotation("br_remote_ann", "ann_other"); !errors.Is(err, ErrAnnotationNotFound) {
		t.Fatalf("DeleteAnnotation unknown = %v, want ErrAnnotationNotFound", err)
	}
	if err := mgr.DeleteAnnotation("br_remote_ann", ann.ID); err != nil {
		t.Fatalf("DeleteAnnotation = %v", err)
	}
	if err := mgr.DeleteAnnotation("br_remote_ann", ann.ID); !errors.Is(err, ErrAnnotationNotFound) {
		t.Fatalf("second DeleteAnnotation = %v, want ErrAnnotationNotFound", err)
	}
	events, _ = mgr.Events("br_remote_ann")
	if len(events) != 2 || events[1].Type != EventAnnotationDelete || events[1].AnnotationID != ann.ID {
		t.Fatalf("delete event = %+v", events)
	}

	// Bounded store: at most MaxAnnotationsPerSession notes, then ErrAnnotationLimit.
	other := registerTestRemote(t, mgr, "br_remote_limit")
	_ = other
	for i := 0; i < MaxAnnotationsPerSession; i++ {
		if _, err := mgr.AddAnnotation("br_remote_limit", AnnotationInput{Text: fmt.Sprintf("note %d", i)}); err != nil {
			t.Fatalf("AddAnnotation %d: %v", i, err)
		}
	}
	if _, err := mgr.AddAnnotation("br_remote_limit", AnnotationInput{Text: "one too many"}); !errors.Is(err, ErrAnnotationLimit) {
		t.Fatalf("annotation over limit = %v, want ErrAnnotationLimit", err)
	}
	if got, _ := mgr.Annotations("br_remote_limit"); len(got) != MaxAnnotationsPerSession {
		t.Fatalf("annotation count = %d, want %d", len(got), MaxAnnotationsPerSession)
	}
}

func TestRemoteHubTimelineBoundedAndSafe(t *testing.T) {
	mgr := NewManager(Config{})
	registerTestRemote(t, mgr, "br_remote_events")

	// A typical remote timeline records the safe summaries supplied by the
	// browser tool / daemon layers.
	for i := 0; i < MaxEventsPerSession+15; i++ {
		if !mgr.RecordEvent("br_remote_events", EventInput{
			Type:    EventClick,
			Summary: fmt.Sprintf("clicked selector #btn-%d", i),
		}) {
			t.Fatalf("RecordEvent %d returned false", i)
		}
	}
	events, err := mgr.Events("br_remote_events")
	if err != nil {
		t.Fatalf("Events: %v", err)
	}
	if len(events) != MaxEventsPerSession {
		t.Fatalf("event count = %d, want %d", len(events), MaxEventsPerSession)
	}
	if !strings.Contains(events[0].Summary, fmt.Sprintf("#btn-%d", 15)) {
		t.Fatalf("oldest retained event = %q, want ring drop of first 15", events[0].Summary)
	}
	if events[len(events)-1].Summary != fmt.Sprintf("clicked selector #btn-%d", MaxEventsPerSession+14) {
		t.Fatalf("newest event = %q", events[len(events)-1].Summary)
	}

	// Event defaults: actor agent, URL/title/tab from the remote metadata; all
	// fields are bounded and single-lined.
	fresh := registerTestRemote(t, mgr, "br_remote_defaults")
	_ = fresh
	mgr.RecordEvent("br_remote_defaults", EventInput{
		Type:    EventTypeText,
		Summary: "typed 12 chars into #name\nsecond line " + strings.Repeat("x", 500),
		URL:     "https://target.test/a?b=1",
		Title:   strings.Repeat("t", 900),
	})
	got, _ := mgr.Events("br_remote_defaults")
	if len(got) != 1 {
		t.Fatalf("defaults events = %+v", got)
	}
	ev := got[0]
	if ev.Actor != EventActorAgent || ev.URL != "https://target.test/a?b=1" || ev.TabID != "" ||
		strings.Contains(ev.Summary, "\n") || len(ev.Summary) > MaxEventSummaryLen+3 ||
		len(ev.Title) > MaxEventTitleLen+3 || ev.ID == "" || ev.Time.IsZero() {
		t.Fatalf("default event = %+v", ev)
	}
	// Empty type is rejected; unknown session returns false.
	if mgr.RecordEvent("br_remote_defaults", EventInput{Type: "  "}) {
		t.Fatal("empty event type accepted")
	}
	if mgr.RecordEvent("br_missing", EventInput{Type: EventClick, Summary: "x"}) {
		t.Fatal("event recorded for unknown session")
	}
}

func f64(v float64) *float64 { return &v }
