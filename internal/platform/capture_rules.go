package platform

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// CaptureRule storage and host matching for the recording proxy.

// ListCaptureRules returns rules, newest first.
func (s *Store) ListCaptureRules(ctx context.Context) ([]CaptureRule, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, pattern, action, note, created_at
		FROM capture_rules ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var rules []CaptureRule
	for rows.Next() {
		var rule CaptureRule
		var created int64
		if err := rows.Scan(&rule.ID, &rule.Pattern, &rule.Action, &rule.Note, &created); err != nil {
			return nil, err
		}
		rule.CreatedAt = fromMS(created)
		rules = append(rules, rule)
	}
	return rules, rows.Err()
}

// SaveCaptureRule creates a rule; action must be allow or block.
func (s *Store) SaveCaptureRule(ctx context.Context, rule CaptureRule) (CaptureRule, error) {
	rule.Pattern = strings.TrimSpace(strings.ToLower(rule.Pattern))
	rule.Action = strings.ToLower(strings.TrimSpace(rule.Action))
	rule.Note = strings.TrimSpace(rule.Note)
	if rule.Pattern == "" {
		return CaptureRule{}, fmt.Errorf("pattern is required")
	}
	if rule.Action != CaptureAllow && rule.Action != CaptureBlock {
		return CaptureRule{}, fmt.Errorf("action must be allow or block")
	}
	if rule.ID == "" {
		rule.ID = NewID("cpr")
	}
	if rule.CreatedAt.IsZero() {
		rule.CreatedAt = time.Now()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO capture_rules (id, pattern, action, note, created_at)
		VALUES(?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET pattern = excluded.pattern,
		action = excluded.action, note = excluded.note`,
		rule.ID, rule.Pattern, rule.Action, rule.Note, ms(rule.CreatedAt))
	if err != nil {
		return CaptureRule{}, err
	}
	return rule, nil
}

// DeleteCaptureRule removes a rule.
func (s *Store) DeleteCaptureRule(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM capture_rules WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// GetCaptureRule loads one rule.
func (s *Store) GetCaptureRule(ctx context.Context, id string) (CaptureRule, error) {
	var rule CaptureRule
	var created int64
	err := s.db.QueryRowContext(ctx, `SELECT id, pattern, action, note, created_at FROM capture_rules WHERE id = ?`, id).
		Scan(&rule.ID, &rule.Pattern, &rule.Action, &rule.Note, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return CaptureRule{}, ErrNotFound
	}
	if err != nil {
		return CaptureRule{}, err
	}
	rule.CreatedAt = fromMS(created)
	return rule, nil
}

// MatchCaptureHost reports whether host passes the rule set: block wins, then
// if any allow rule exists the host must match one.
func MatchCaptureHost(rules []CaptureRule, host string) bool {
	host = normalizeHost(host)
	if host == "" {
		return true
	}
	hasAllow := false
	for _, rule := range rules {
		if rule.Action != CaptureAllow {
			continue
		}
		hasAllow = true
		if matchHostPattern(rule.Pattern, host) {
			return true
		}
	}
	for _, rule := range rules {
		if rule.Action == CaptureBlock && matchHostPattern(rule.Pattern, host) {
			return false
		}
	}
	return !hasAllow
}

func normalizeHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return host
}

func matchHostPattern(pattern, host string) bool {
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	pattern = normalizeHost(pattern)
	if pattern == "" {
		return false
	}
	if pattern == "*" {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := strings.TrimPrefix(pattern, "*.")
		return host == suffix || strings.HasSuffix(host, "."+suffix)
	}
	if strings.Contains(pattern, "/") {
		if _, network, err := net.ParseCIDR(pattern); err == nil {
			if ip := net.ParseIP(host); ip != nil {
				return network.Contains(ip)
			}
		}
	}
	return host == pattern || strings.HasSuffix(host, "."+pattern)
}
