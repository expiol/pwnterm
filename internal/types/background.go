package types

import "sync"

// BackgroundControl lets the operator (via the TUI) request that a currently
// running foreground tool move itself into the background without being
// cancelled. Tools that support detaching (currently Bash) call Arm() for the
// duration of their foreground execution; the host UI calls
// RequestBackground(). The zero value is not usable; construct with
// NewBackgroundControl.
type BackgroundControl struct {
	mu    sync.Mutex
	ch    chan struct{}
	armed int
}

// NewBackgroundControl creates a control channel shared by one query engine.
func NewBackgroundControl() *BackgroundControl {
	return &BackgroundControl{ch: make(chan struct{}, 1)}
}

// Arm marks a foreground operation as backgroundable. The returned channel
// receives at most one pending background request; the release function must be
// called when the operation ends (it disarms and drains stale requests).
func (b *BackgroundControl) Arm() (<-chan struct{}, func()) {
	if b == nil {
		return nil, func() {}
	}
	b.mu.Lock()
	b.armed++
	b.mu.Unlock()
	release := func() {
		b.mu.Lock()
		if b.armed > 0 {
			b.armed--
		}
		if b.armed == 0 {
			select {
			case <-b.ch:
			default:
			}
		}
		b.mu.Unlock()
	}
	return b.ch, release
}

// CanBackground reports whether a foreground operation is currently armed to
// accept a background request. The TUI uses it to show the Ctrl+B hint only
// while pressing Ctrl+B would do something.
func (b *BackgroundControl) CanBackground() bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.armed > 0
}

// RequestBackground asks the currently armed foreground operation to move to
// the background. It reports false when no backgroundable operation is
// running, so the UI can show an accurate hint instead of queuing a stale
// request for a future command.
func (b *BackgroundControl) RequestBackground() bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.armed <= 0 {
		return false
	}
	select {
	case b.ch <- struct{}{}:
	default:
	}
	return true
}
