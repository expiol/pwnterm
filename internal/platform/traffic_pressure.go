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
	Blockish         int // 403/405/429/456 (custom WAF blocks)
	WAFPunishHeaders int // response headers contain Punish-Loc/keepper
	RootBlocked      int // "/" returned 403/405/429
	LastBlockAge     time.Duration
	BlockishPercent  int
	// Persistent root-path punishment history. A full-site WAF ban can outlive
	// the 10-minute pressure window by hours; without this history a new run on
	// a quiet task would immediately start probing a still-banned IP again.
	HistoryWindow       time.Duration
	PersistentRootBlock bool
	LastRootBlockAge    time.Duration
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
		COALESCE(SUM(CASE WHEN status_code IN (403,405,429,456) THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN LOWER(COALESCE(response_headers,'')) LIKE '%punish-loc%'
			OR LOWER(COALESCE(response_headers,'')) LIKE '%keepper%' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN (path = '/' OR path = '' OR path IS NULL)
			AND status_code IN (403,405,429,456) THEN 1 ELSE 0 END), 0),
		COALESCE(MAX(CASE WHEN status_code IN (403,405,429,456) THEN created_at ELSE 0 END), 0)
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

// TrafficWAFHistory reports whether the most recent usable root-path response
// within the lookback window is still a WAF block (403/405/429 or punishment
// headers) with no non-blocking root baseline after it. A clean root response
// clears the persistent state; 5xx/unknown rows are skipped as inconclusive.
func (s *Store) TrafficWAFHistory(ctx context.Context, taskID string, since time.Time, now time.Time) (persistent bool, lastBlockAge time.Duration, err error) {
	if now.IsZero() {
		now = time.Now()
	}
	if since.After(now) {
		since = now
	}
	rows, qerr := s.db.QueryContext(ctx, `SELECT status_code, COALESCE(response_headers, ''), created_at
		FROM traffic
		WHERE task_id = ? AND created_at >= ?
		  AND (path = '/' OR path = '' OR path IS NULL)
		ORDER BY created_at DESC LIMIT 100`, strings.TrimSpace(taskID), ms(since))
	if qerr != nil {
		return false, 0, qerr
	}
	defer rows.Close()
	for rows.Next() {
		var status int
		var headers string
		var created int64
		if scanErr := rows.Scan(&status, &headers, &created); scanErr != nil {
			return false, 0, scanErr
		}
		lowerHeaders := strings.ToLower(headers)
		punishHeader := strings.Contains(lowerHeaders, "punish-loc") || strings.Contains(lowerHeaders, "keepper")
		block := status == 403 || status == 405 || status == 429 || status == 456 || punishHeader
		if block {
			age := now.Sub(fromMS(created))
			if age < 0 {
				age = 0
			}
			return true, age, nil
		}
		if status >= 200 && status < 500 {
			// A non-blocking root response (200/302/401/404 etc.) shows the
			// egress path is no longer in a full-site WAF punishment state.
			return false, 0, nil
		}
	}
	if rerr := rows.Err(); rerr != nil {
		return false, 0, rerr
	}
	return false, 0, nil
}
