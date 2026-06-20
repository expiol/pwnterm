package memory

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Store persists chat sessions as one JSON document per session.
type Store struct {
	dir string
}

func NewStore(dir string) *Store {
	return &Store{dir: dir}
}

func (s *Store) Clear() error {
	if strings.TrimSpace(s.dir) == "" {
		return nil
	}
	if err := os.RemoveAll(s.dir); err != nil {
		return err
	}
	return os.MkdirAll(s.dir, 0755)
}

func (s *Store) ListSessions() ([]ChatSessionSummary, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		if os.IsNotExist(err) {
			return []ChatSessionSummary{}, nil
		}
		return nil, err
	}

	summaries := make([]ChatSessionSummary, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		session, err := s.ReadSession(id)
		if err != nil {
			continue
		}
		summaries = append(summaries, ChatSessionSummary{
			ID:        session.ID,
			Title:     nonEmpty(session.Title, SessionTitle(session.Messages)),
			UpdatedAt: session.UpdatedAt,
			Count:     len(session.Messages),
			Usage:     normalizedTokenUsage(session.Usage, session.TokenEvents),
		})
	}
	sort.Slice(summaries, func(i, j int) bool {
		return summaries[i].UpdatedAt > summaries[j].UpdatedAt
	})
	return summaries, nil
}

func (s *Store) ReadSession(id string) (ChatSession, error) {
	if !ValidSessionID(id) {
		return ChatSession{}, fmt.Errorf("invalid session id")
	}
	data, err := os.ReadFile(s.sessionPath(id))
	if err != nil {
		return ChatSession{}, err
	}
	var session ChatSession
	if err := json.Unmarshal(data, &session); err != nil {
		return ChatSession{}, err
	}
	if session.ID == "" {
		session.ID = id
	}
	if session.Title == "" {
		session.Title = SessionTitle(session.Messages)
	}
	session.Messages = cleanPersistedChatMessages(session.Messages)
	return session, nil
}

func (s *Store) WriteSession(session ChatSession) error {
	if session.ID == "" {
		return nil
	}
	if err := os.MkdirAll(s.dir, 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(session, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.sessionPath(session.ID), data, 0600)
}

func (s *Store) DeleteSession(id string) error {
	if !ValidSessionID(id) {
		return fmt.Errorf("invalid session id")
	}
	if err := os.Remove(s.sessionPath(id)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (s *Store) sessionPath(id string) string {
	return filepath.Join(s.dir, id+".json")
}

func nonEmpty(value, fallback string) string {
	if strings.TrimSpace(value) != "" {
		return value
	}
	return fallback
}
