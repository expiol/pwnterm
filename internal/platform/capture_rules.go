package platform

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// CaptureRule storage and host matching for the recording proxy
// (backed by config/capture_rules.json, mode 0600).

func (s *Store) captureRulesPath() string {
	dir := s.WorkspaceConfigDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "capture_rules.json")
}

// ListCaptureRules returns rules, newest first.
func (s *Store) ListCaptureRules(_ context.Context) ([]CaptureRule, error) {
	path := s.captureRulesPath()
	if path == "" {
		return nil, fmt.Errorf("store workspace config directory is unavailable")
	}
	var rules []CaptureRule
	ok, err := s.readJSONFile(path, &rules)
	if err != nil || !ok {
		return nil, err
	}
	for i, j := 0, len(rules)-1; i < j; i, j = i+1, j-1 {
		rules[i], rules[j] = rules[j], rules[i]
	}
	sort.SliceStable(rules, func(i, j int) bool {
		return rules[i].CreatedAt.After(rules[j].CreatedAt)
	})
	return rules, nil
}

// SaveCaptureRule creates or updates a rule; action must be allow or block.
func (s *Store) SaveCaptureRule(_ context.Context, rule CaptureRule) (CaptureRule, error) {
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
	path := s.captureRulesPath()
	if path == "" {
		return CaptureRule{}, fmt.Errorf("store workspace config directory is unavailable")
	}
	var rules []CaptureRule
	err := s.updateJSONFile(path, &rules, func(_ bool) (any, error) {
		for i := range rules {
			if rules[i].ID == rule.ID {
				rule.CreatedAt = rules[i].CreatedAt
				rules[i] = rule
				return rules, nil
			}
		}
		rules = append(rules, rule)
		return rules, nil
	})
	if err != nil {
		return CaptureRule{}, err
	}
	return rule, nil
}

// DeleteCaptureRule removes a rule.
func (s *Store) DeleteCaptureRule(_ context.Context, id string) error {
	path := s.captureRulesPath()
	if path == "" {
		return fmt.Errorf("store workspace config directory is unavailable")
	}
	var rules []CaptureRule
	return s.updateJSONFile(path, &rules, func(exists bool) (any, error) {
		if !exists {
			return nil, ErrNotFound
		}
		out := make([]CaptureRule, 0, len(rules))
		found := false
		for _, r := range rules {
			if r.ID == id {
				found = true
				continue
			}
			out = append(out, r)
		}
		if !found {
			return nil, ErrNotFound
		}
		return out, nil
	})
}

// GetCaptureRule loads one rule.
func (s *Store) GetCaptureRule(ctx context.Context, id string) (CaptureRule, error) {
	rules, err := s.ListCaptureRules(ctx)
	if err != nil {
		return CaptureRule{}, err
	}
	for _, r := range rules {
		if r.ID == id {
			return r, nil
		}
	}
	return CaptureRule{}, ErrNotFound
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
