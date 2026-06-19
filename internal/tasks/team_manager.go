package tasks

import (
	"fmt"
	"strings"
	"sync"
)

// TeamManager tracks groups of in-process teammate task IDs.
type TeamManager struct {
	mu    sync.Mutex
	teams map[string][]string
}

// NewTeamManager creates an empty team manager.
func NewTeamManager() *TeamManager {
	return &TeamManager{teams: make(map[string][]string)}
}

// Create records a team and its task IDs.
func (m *TeamManager) Create(name string, taskIDs []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	name = normalizeTeamName(name)
	if name == "" {
		return fmt.Errorf("team name is required")
	}
	if len(taskIDs) == 0 {
		return fmt.Errorf("at least one teammate task is required")
	}
	if _, ok := m.teams[name]; ok {
		return fmt.Errorf("team %q already exists", name)
	}
	m.teams[name] = append([]string(nil), taskIDs...)
	return nil
}

// Delete removes and returns tracked task IDs for a team.
func (m *TeamManager) Delete(name string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	name = normalizeTeamName(name)
	taskIDs, ok := m.teams[name]
	if !ok {
		return nil, fmt.Errorf("team %q not found", name)
	}
	delete(m.teams, name)
	return append([]string(nil), taskIDs...), nil
}

// List returns a copy of all teams.
func (m *TeamManager) List() map[string][]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string][]string, len(m.teams))
	for name, taskIDs := range m.teams {
		out[name] = append([]string(nil), taskIDs...)
	}
	return out
}

func normalizeTeamName(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}
