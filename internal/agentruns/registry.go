// Package agentruns keeps the live state of delegated sub-agent runs.
//
// It is intentionally in-memory: the durable, user-facing record of work is
// the PWN-N issue timeline, while this registry is the low-latency view that
// feeds the terminal spinner, the /remote live stream, and runtime snapshots.
package agentruns

import (
	"sort"
	"sync"
	"time"

	"github.com/expiol/pwnterm/internal/types"
)

const maxRetainedRuns = 128

// Registry stores runs and notifies subscribers after every state change.
// Subscriber callbacks must not block; callers fan out to the UI/transport
// layers which perform their own buffering.
type Registry struct {
	mu     sync.RWMutex
	runs   map[string]types.AgentRun
	order  []string
	subs   map[int]func(types.AgentRun)
	nextID int
}

// New constructs an empty run registry.
func New() *Registry {
	return &Registry{
		runs: make(map[string]types.AgentRun),
		subs: make(map[int]func(types.AgentRun)),
	}
}

// Upsert inserts or replaces a run and notifies subscribers.
func (r *Registry) Upsert(run types.AgentRun) types.AgentRun {
	if r == nil {
		return run
	}
	now := time.Now()
	if run.StartedAt.IsZero() {
		run.StartedAt = now
	}
	run.UpdatedAt = now
	if run.Status == "" {
		run.Status = types.AgentRunQueued
	}

	r.mu.Lock()
	if _, exists := r.runs[run.ID]; !exists {
		r.order = append(r.order, run.ID)
	}
	r.runs[run.ID] = run
	r.pruneLocked()
	subs := r.snapshotSubsLocked()
	cp := run
	r.mu.Unlock()

	for _, fn := range subs {
		fn(cp)
	}
	return cp
}

// Update mutates one run under the registry lock and notifies subscribers.
func (r *Registry) Update(id string, fn func(*types.AgentRun)) (types.AgentRun, bool) {
	if r == nil {
		return types.AgentRun{}, false
	}
	r.mu.Lock()
	run, ok := r.runs[id]
	if !ok {
		r.mu.Unlock()
		return types.AgentRun{}, false
	}
	if fn != nil {
		fn(&run)
	}
	run.UpdatedAt = time.Now()
	r.runs[id] = run
	subs := r.snapshotSubsLocked()
	r.mu.Unlock()

	for _, sub := range subs {
		sub(run)
	}
	return run, true
}

// Get returns a snapshot of one run.
func (r *Registry) Get(id string) (types.AgentRun, bool) {
	if r == nil {
		return types.AgentRun{}, false
	}
	r.mu.RLock()
	run, ok := r.runs[id]
	r.mu.RUnlock()
	return run, ok
}

// List returns runs ordered newest-first.
func (r *Registry) List() []types.AgentRun {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	out := make([]types.AgentRun, 0, len(r.runs))
	for _, run := range r.runs {
		out = append(out, run)
	}
	r.mu.RUnlock()
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].StartedAt.After(out[j].StartedAt)
	})
	return out
}

// Subscribe registers a listener and returns an unsubscribe function.
func (r *Registry) Subscribe(fn func(types.AgentRun)) func() {
	if r == nil || fn == nil {
		return func() {}
	}
	r.mu.Lock()
	r.nextID++
	id := r.nextID
	r.subs[id] = fn
	r.mu.Unlock()
	return func() {
		r.mu.Lock()
		delete(r.subs, id)
		r.mu.Unlock()
	}
}

func (r *Registry) snapshotSubsLocked() []func(types.AgentRun) {
	subs := make([]func(types.AgentRun), 0, len(r.subs))
	for _, fn := range r.subs {
		subs = append(subs, fn)
	}
	return subs
}

// pruneLocked keeps active runs and drops the oldest terminal runs when the
// registry grows beyond its retention bound.
func (r *Registry) pruneLocked() {
	if len(r.order) <= maxRetainedRuns {
		return
	}
	for len(r.order) > maxRetainedRuns {
		idx := -1
		for i, id := range r.order {
			if run, ok := r.runs[id]; ok && types.IsTerminalAgentRunStatus(run.Status) {
				idx = i
				break
			}
		}
		if idx < 0 {
			return
		}
		delete(r.runs, r.order[idx])
		r.order = append(r.order[:idx], r.order[idx+1:]...)
	}
}
