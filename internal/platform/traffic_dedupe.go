package platform

import (
	"context"
	"strings"
	"time"
)

// FindRecentTrafficForDedupe returns recent tool-captured exchanges that are
// safe candidates for a duplicate-probe preflight: same task, method, exact URL
// and identity role, empty request body, and from the HTTP tool sources. It is
// deliberately read-only; callers decide whether a given response (e.g. 5xx)
// should be reused or re-sent.
func (s *Store) FindRecentTrafficForDedupe(ctx context.Context, taskID, method, rawURL, identityRole string, since time.Time, limit int) ([]Traffic, error) {
	limit = clampLimit(limit, 20)
	method = strings.ToUpper(strings.TrimSpace(method))
	rows, err := s.db.QueryContext(ctx, `SELECT `+trafficSelectColumns+`
		FROM traffic
			WHERE task_id = ? AND method = ? AND url = ? AND identity_role = ?
			  AND COALESCE(request_body, '') = ''
			  AND source IN ('tool', 'raw_http_request')
			  AND COALESCE(runtime_id, '') = '' AND COALESCE(via_runtime_id, '') = ''
			  AND COALESCE(proxy_profile, '') = ''
			  AND created_at >= ?
		ORDER BY created_at DESC LIMIT ?`,
		strings.TrimSpace(taskID), method, rawURL, strings.TrimSpace(identityRole), ms(since), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []Traffic
	for rows.Next() {
		item, err := scanTraffic(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}
