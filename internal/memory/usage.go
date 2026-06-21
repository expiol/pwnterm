package memory

import (
	"context"
	"fmt"
	"time"
)

func (s *Service) AddTokenUsage(sessionID string, event TokenUsageEvent) (TokenUsage, error) {
	if !ValidSessionID(sessionID) {
		return TokenUsage{}, fmt.Errorf("invalid session id")
	}
	if event.Timestamp <= 0 {
		event.Timestamp = time.Now().UnixMilli()
	}
	event.SessionID = sessionID
	event.InputTokens = maxInt(event.InputTokens, 0)
	event.OutputTokens = maxInt(event.OutputTokens, 0)
	event.TotalTokens = event.InputTokens + event.OutputTokens
	if event.TotalTokens == 0 {
		return s.SessionUsage(sessionID)
	}
	if err := s.ensureSession(context.Background(), sessionID, event.Timestamp); err != nil {
		return TokenUsage{}, err
	}
	_, err := s.db.ExecContext(context.Background(), `INSERT INTO usage_events(session_id, turn_id, provider, model, input_tokens, output_tokens, total_tokens, estimated, timestamp) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sessionID, event.TurnID, event.Provider, event.Model, event.InputTokens, event.OutputTokens, event.TotalTokens, boolInt(event.Estimated), event.Timestamp)
	if err != nil {
		return TokenUsage{}, err
	}
	_ = s.touchSession(context.Background(), sessionID, event.Timestamp)
	return s.SessionUsage(sessionID)
}

func (s *Service) SessionUsage(sessionID string) (TokenUsage, error) {
	events, err := s.loadUsageEvents(sessionID)
	if err != nil {
		return TokenUsage{}, err
	}
	return normalizedTokenUsage(TokenUsage{}, events), nil
}

func (s *Service) UsageSummary(now time.Time) (TokenUsageSummary, error) {
	if now.IsZero() {
		now = time.Now()
	}
	rows, err := s.db.QueryContext(context.Background(), `SELECT session_id, turn_id, provider, model, input_tokens, output_tokens, total_tokens, estimated, timestamp FROM usage_events ORDER BY timestamp ASC`)
	if err != nil {
		return TokenUsageSummary{}, err
	}
	defer rows.Close()
	today := localDateString(now)
	daysByDate := make(map[string]*TokenUsageDay)
	sessionIDs := make(map[string]bool)
	sessionDays := make(map[string]map[string]bool)
	turnKeys := make(map[string]bool)
	summary := TokenUsageSummary{}
	for rows.Next() {
		var event TokenUsageEvent
		var estimated int
		if err := rows.Scan(&event.SessionID, &event.TurnID, &event.Provider, &event.Model, &event.InputTokens, &event.OutputTokens, &event.TotalTokens, &estimated, &event.Timestamp); err != nil {
			return TokenUsageSummary{}, err
		}
		event.Estimated = estimated != 0
		if event.TotalTokens == 0 {
			event.TotalTokens = event.InputTokens + event.OutputTokens
		}
		if event.TotalTokens <= 0 {
			continue
		}
		sessionIDs[event.SessionID] = true
		date := localDateString(time.UnixMilli(event.Timestamp))
		day := daysByDate[date]
		if day == nil {
			day = &TokenUsageDay{Date: date}
			daysByDate[date] = day
		}
		day.InputTokens += event.InputTokens
		day.OutputTokens += event.OutputTokens
		day.TotalTokens += event.TotalTokens
		day.Requests++
		summary.Requests++
		summary.Total = mergeTokenUsage(summary.Total, TokenUsage{
			InputTokens: event.InputTokens, OutputTokens: event.OutputTokens, TotalTokens: event.TotalTokens, Estimated: true, UpdatedAt: event.Timestamp,
		})
		if date == today {
			summary.Today = mergeTokenUsage(summary.Today, TokenUsage{
				InputTokens: event.InputTokens, OutputTokens: event.OutputTokens, TotalTokens: event.TotalTokens, Estimated: true, UpdatedAt: event.Timestamp,
			})
		}
		if event.TurnID != "" {
			key := event.SessionID + "\x00" + event.TurnID
			if !turnKeys[key] {
				turnKeys[key] = true
				day.Turns++
				summary.Turns++
			}
		}
		if sessionDays[date] == nil {
			sessionDays[date] = make(map[string]bool)
		}
		sessionDays[date][event.SessionID] = true
		if event.Timestamp > summary.UpdatedAt {
			summary.UpdatedAt = event.Timestamp
		}
	}
	if err := rows.Err(); err != nil {
		return TokenUsageSummary{}, err
	}
	summary.Sessions = len(sessionIDs)
	for date, ids := range sessionDays {
		if day := daysByDate[date]; day != nil {
			day.Sessions = len(ids)
		}
	}
	for _, day := range daysByDate {
		summary.Days = append(summary.Days, *day)
	}
	sortUsageDays(summary.Days)
	return summary, nil
}

func (s *Service) loadUsageEvents(sessionID string) ([]TokenUsageEvent, error) {
	rows, err := s.db.QueryContext(context.Background(), `SELECT session_id, turn_id, provider, model, input_tokens, output_tokens, total_tokens, estimated, timestamp FROM usage_events WHERE session_id = ? ORDER BY timestamp ASC`, sessionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events []TokenUsageEvent
	for rows.Next() {
		var event TokenUsageEvent
		var estimated int
		if err := rows.Scan(&event.SessionID, &event.TurnID, &event.Provider, &event.Model, &event.InputTokens, &event.OutputTokens, &event.TotalTokens, &estimated, &event.Timestamp); err != nil {
			return nil, err
		}
		event.Estimated = estimated != 0
		events = append(events, event)
	}
	return events, rows.Err()
}
