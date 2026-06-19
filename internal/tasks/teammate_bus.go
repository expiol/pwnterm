package tasks

import (
	"fmt"
	"strings"
	"sync"

	"autopentest-go/internal/types"
)

// TeammateBus routes in-process teammate messages by agent name or id.
type TeammateBus struct {
	mu       sync.Mutex
	registry map[string]types.AgentId
	pending  map[types.AgentId][]string
	maxQueue int
}

// NewTeammateBus creates an empty teammate bus.
func NewTeammateBus() *TeammateBus {
	return &TeammateBus{
		registry: make(map[string]types.AgentId),
		pending:  make(map[types.AgentId][]string),
		maxQueue: 100,
	}
}

// Register records a teammate name and returns its id.
func (b *TeammateBus) Register(name string) types.AgentId {
	b.mu.Lock()
	defer b.mu.Unlock()
	name = normalizeTeammateName(name)
	id := types.AgentId(name)
	if name == "" {
		id = types.AgentId(fmt.Sprintf("agent-%d", len(b.registry)+1))
		name = string(id)
	}
	b.registry[name] = id
	if _, ok := b.pending[id]; !ok {
		b.pending[id] = nil
	}
	return id
}

// Send delivers a message to one teammate or broadcasts with "*".
func (b *TeammateBus) Send(to, from, msg string) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	msg = strings.TrimSpace(msg)
	if msg == "" {
		return 0, fmt.Errorf("message is required")
	}
	from = strings.TrimSpace(from)
	if from == "" {
		from = "coordinator"
	}
	formatted := fmt.Sprintf("Message from %s: %s", from, msg)
	var targets []types.AgentId
	to = normalizeTeammateName(to)
	if to == "" {
		return 0, fmt.Errorf("recipient is required")
	}
	if to == "*" {
		for _, id := range b.registry {
			targets = append(targets, id)
		}
	} else if id, ok := b.registry[to]; ok {
		targets = append(targets, id)
	} else {
		id := types.AgentId(to)
		if _, ok := b.pending[id]; !ok {
			return 0, fmt.Errorf("recipient %q is not registered", to)
		}
		targets = append(targets, id)
	}
	for _, id := range targets {
		queue := append(b.pending[id], formatted)
		if b.maxQueue > 0 && len(queue) > b.maxQueue {
			queue = queue[len(queue)-b.maxQueue:]
		}
		b.pending[id] = queue
	}
	return len(targets), nil
}

// Drain returns and clears pending messages for an agent.
func (b *TeammateBus) Drain(id types.AgentId) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	messages := append([]string(nil), b.pending[id]...)
	delete(b.pending, id)
	b.pending[id] = nil
	return messages
}

func normalizeTeammateName(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}
