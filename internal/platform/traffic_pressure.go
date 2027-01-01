package platform

import (
	"context"
	"strings"
	"time"
)

// TrafficPressureSummary is a task-wide view of recent HTTP outcomes across
// all runs (including concurrent ones). It is a soft coordination signal: a
// full-site WAF punishment observed by one run is typically caused by the
// shared egress IP and affects every run on the same task.
type TrafficPressureSummary struct {
	Window           time.Duration
	Total            int
	Blockish         int // 403/405/429
	WAFPunishHeaders int // response headers contain Punish-Loc/keepper
	RootBlocked      int // "/" returned 403/405/429
	LastBlockAge     time.Duration
	BlockishPercent  int
}

// TrafficPressureSummary aggregates recent task traffic for shared WAF-pressure
// coordination. It reads the current task's traffic rows across sessions so
// concurrent runs can see each other's block storm.
func (s *Store) TrafficPressureSummary(ctx context.Context, taskID string, since time.Time, now time.Time) (TrafficPressureSummary, error) {
	var out TrafficPressureSummary
	if now.IsZero() {
		now = time.Now()
	}
	if since.After(now) {
		since = now
	}
	out.Window = now.Sub(since)
	var total, blockish, punish, rootBlocked, lastBlock int64
	err := s.db.QueryRowContext(ctx, `SELECT
		COUNT(*),
		COALESCE(SUM(CASE WHEN status_code IN (403,405,429) THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN LOWER(COALESCE(response_headers,'')) LIKE '%punish-loc%'
			OR LOWER(COALESCE(response_headers,'')) LIKE '%keepper%' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN (path = '/' OR path = '' OR path IS NULL)
			AND status_code IN (403,405,429) THEN 1 ELSE 0 END), 0),
		COALESCE(MAX(CASE WHEN status_code IN (403,405,429) THEN created_at ELSE 0 END), 0)
		FROM traffic
		WHERE task_id = ? AND created_at >= ?`, strings.TrimSpace(taskID), ms(since)).Scan(
		&total, &blockish, &punish, &rootBlocked, &lastBlock)
	if err != nil {
		return out, err
	}
	out.Total = int(total)
	out.Blockish = int(blockish)
	out.WAFPunishHeaders = int(punish)
	out.RootBlocked = int(rootBlocked)
	if total > 0 {
		out.BlockishPercent = int((blockish * 100) / total)
	}
	if lastBlock > 0 {
		out.LastBlockAge = now.Sub(fromMS(lastBlock))
		if out.LastBlockAge < 0 {
			out.LastBlockAge = 0
		}
	}
	return out, nil
}
