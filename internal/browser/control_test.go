package browser

import (
	"testing"
	"time"
)

func TestControlLeaseTakeExpireRelease(t *testing.T) {
	m := NewManager(Config{})
	s := &Session{ID: "br_test"}
	m.sessions = map[string]*Session{s.ID: s}
	info, err := m.TakeControl(s.ID, "operator", 50*time.Millisecond)
	if err != nil {
		t.Fatalf("TakeControl: %v", err)
	}
	if info.Owner != "operator" || alreadyExpired(info.ExpiresAt) {
		t.Fatalf("lease = %+v", info)
	}
	if !m.OperatorControlled(s.ID) {
		t.Fatal("OperatorControlled = false after take")
	}
	time.Sleep(70 * time.Millisecond)
	if m.OperatorControlled(s.ID) {
		t.Fatal("OperatorControlled = true after lease expiry")
	}
	if _, err := m.TakeControl("br_missing", "", 0); err == nil {
		t.Fatal("TakeControl on unknown session unexpectedly succeeded")
	}
	if _, err := m.TakeControl(s.ID, "operator", time.Minute); err != nil {
		t.Fatalf("TakeControl second: %v", err)
	}
	if !m.ReleaseControl(s.ID) {
		t.Fatal("ReleaseControl reported no lease")
	}
	if m.OperatorControlled(s.ID) {
		t.Fatal("OperatorControlled = true after release")
	}
	m.forgetControl(s.ID)
}

func alreadyExpired(t time.Time) bool { return !time.Now().Before(t) }
