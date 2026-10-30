package platform

import (
	"context"
	"net"
	"net/url"
	"strings"
)

// TaskCoverage summarises how much of a task's asset surface has been touched
// by traffic or findings. It mirrors ARTEX's "untested assets" workflow: the
// denominator is the asset inventory, the numerator is any asset with observed
// activity.
type TaskCoverage struct {
	TaskID         string  `json:"taskId"`
	Total          int     `json:"total"`
	Tested         int     `json:"tested"`
	Untested       int     `json:"untested"`
	Ratio          float64 `json:"ratio"`
	UntestedAssets []Asset `json:"untestedAssets"`
}

// TaskCoverage computes coverage for one task.
func (s *Store) TaskCoverage(ctx context.Context, taskID string) (TaskCoverage, error) {
	coverage := TaskCoverage{TaskID: taskID}
	assets, err := s.ListAssets(ctx, taskID, "", 5000)
	if err != nil {
		return coverage, err
	}
	coverage.Total = len(assets)
	if coverage.Total == 0 {
		return coverage, nil
	}

	tested := map[string]bool{}
	collect := func(host string) {
		if host = normalizeCoverageHost(host); host != "" {
			tested[host] = true
		}
	}
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT host FROM traffic WHERE task_id = ?`, taskID)
	if err != nil {
		return coverage, err
	}
	for rows.Next() {
		var host string
		if err := rows.Scan(&host); err != nil {
			_ = rows.Close()
			return coverage, err
		}
		collect(host)
	}
	if err := rows.Close(); err != nil {
		return coverage, err
	}
	findingRows, err := s.db.QueryContext(ctx, `SELECT target, url FROM findings
		WHERE task_id = ? AND status != ?`, taskID, FindingDuplicate)
	if err != nil {
		return coverage, err
	}
	for findingRows.Next() {
		var target, rawURL string
		if err := findingRows.Scan(&target, &rawURL); err != nil {
			_ = findingRows.Close()
			return coverage, err
		}
		collect(target)
		collect(rawURL)
	}
	if err := findingRows.Close(); err != nil {
		return coverage, err
	}

	for _, asset := range assets {
		if assetTouched(asset, tested) {
			coverage.Tested++
			continue
		}
		coverage.UntestedAssets = append(coverage.UntestedAssets, asset)
	}
	coverage.Untested = len(coverage.UntestedAssets)
	coverage.Ratio = float64(coverage.Tested) / float64(coverage.Total)
	return coverage, nil
}

func assetTouched(asset Asset, tested map[string]bool) bool {
	host := assetHost(asset)
	if host == "" {
		return false
	}
	if tested[host] {
		return true
	}
	// Domain containment in either direction: parent/child assets share
	// discovery coverage.
	if net.ParseIP(host) != nil {
		return false
	}
	for candidate := range tested {
		if net.ParseIP(candidate) != nil {
			continue
		}
		if strings.HasSuffix(host, "."+candidate) || strings.HasSuffix(candidate, "."+host) {
			return true
		}
	}
	return false
}

func assetHost(asset Asset) string {
	if strings.TrimSpace(asset.URL) != "" {
		if parsed, err := url.Parse(asset.URL); err == nil && parsed.Hostname() != "" {
			return normalizeCoverageHost(parsed.Hostname())
		}
	}
	if strings.TrimSpace(asset.IP) != "" {
		return normalizeCoverageHost(asset.IP)
	}
	return normalizeCoverageHost(asset.Value)
}

func normalizeCoverageHost(value string) string {
	value = strings.TrimSpace(strings.ToLower(value))
	if value == "" {
		return ""
	}
	if strings.Contains(value, "://") {
		if parsed, err := url.Parse(value); err == nil && parsed.Hostname() != "" {
			return parsed.Hostname()
		}
	}
	value = strings.TrimSuffix(value, "/")
	if i := strings.Index(value, "/"); i >= 0 {
		value = value[:i]
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		return host
	}
	return value
}
