package browser

import (
	"fmt"
	"time"
)

// DefaultControlTTL bounds an operator takeover lease. The operator can release
// it early; when it expires the agent tools may drive the session again.
const DefaultControlTTL = 5 * time.Minute

// ControlInfo reports who currently owns a session's input. Owner "operator"
// means agent tools are blocked until release or expiry.
type ControlInfo struct {
	Owner     string    `json:"owner"`
	Since     time.Time `json:"since"`
	ExpiresAt time.Time `json:"expires_at"`
}

// TakeControl grants the operator (or another named owner) exclusive input
// ownership of a live browser session for ttl. An empty ttl uses
// DefaultControlTTL. The lease is in-process only.
func (m *Manager) TakeControl(sessionID, owner string, ttl time.Duration) (ControlInfo, error) {
	if m == nil {
		return ControlInfo{}, fmt.Errorf("browser manager is not configured")
	}
	sessionID = trimSpace(sessionID)
	if sessionID == "" {
		return ControlInfo{}, fmt.Errorf("browser session id is required")
	}
	if _, ok := m.Get(sessionID); !ok {
		return ControlInfo{}, fmt.Errorf("browser session %q not found", sessionID)
	}
	if ttl <= 0 {
		ttl = DefaultControlTTL
	}
	if trimSpace(owner) == "" {
		owner = "operator"
	}
	now := time.Now()
	info := ControlInfo{Owner: trimSpace(owner), Since: now, ExpiresAt: now.Add(ttl)}
	m.controlMu.Lock()
	if m.controls == nil {
		m.controls = make(map[string]ControlInfo)
	}
	m.controls[sessionID] = info
	m.controlMu.Unlock()
	return info, nil
}

// Control returns the current lease for a session, or a zero ControlInfo when
// the session is agent-driven, unknown, or the lease has expired.
func (m *Manager) Control(sessionID string) ControlInfo {
	if m == nil {
		return ControlInfo{}
	}
	sessionID = trimSpace(sessionID)
	m.controlMu.Lock()
	defer m.controlMu.Unlock()
	info, ok := m.controls[sessionID]
	if !ok {
		return ControlInfo{}
	}
	if !info.ExpiresAt.IsZero() && !time.Now().Before(info.ExpiresAt) {
		delete(m.controls, sessionID)
		return ControlInfo{}
	}
	return info
}

// OperatorControlled reports whether an unexpired operator takeover lease is
// active for the session.
func (m *Manager) OperatorControlled(sessionID string) bool {
	info := m.Control(sessionID)
	return info.Owner != "" && info.Owner != "agent"
}

// ReleaseControl drops a takeover lease early. It reports whether a lease was
// present.
func (m *Manager) ReleaseControl(sessionID string) bool {
	if m == nil {
		return false
	}
	sessionID = trimSpace(sessionID)
	m.controlMu.Lock()
	defer m.controlMu.Unlock()
	_, ok := m.controls[sessionID]
	delete(m.controls, sessionID)
	return ok
}

func (m *Manager) forgetControl(sessionID string) {
	if m == nil {
		return
	}
	m.controlMu.Lock()
	delete(m.controls, sessionID)
	m.controlMu.Unlock()
}

func trimSpace(s string) string {
	for len(s) > 0 && (s[0] == ' ' || s[0] == '\t' || s[0] == '\n' || s[0] == '\r') {
		s = s[1:]
	}
	for len(s) > 0 {
		c := s[len(s)-1]
		if c != ' ' && c != '\t' && c != '\n' && c != '\r' {
			break
		}
		s = s[:len(s)-1]
	}
	return s
}
