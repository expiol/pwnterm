// Package update checks GitHub Releases for a newer PwnTerm version.
// The check is best-effort: results are cached on disk, network failures are
// ignored by callers, and operators can disable it with PWNTERM_NO_UPDATE_CHECK.
package update

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultAPIURL is the GitHub Releases latest endpoint.
	DefaultAPIURL = "https://api.github.com/repos/expiol/pwnterm/releases/latest"
	// DefaultCacheTTL limits network checks to once per day.
	DefaultCacheTTL = 24 * time.Hour
	// DefaultTimeout bounds startup latency when no fresh cache exists.
	DefaultTimeout = 1500 * time.Millisecond
)

// Options configures one update check.
type Options struct {
	CurrentVersion string
	CacheFile      string
	APIURL         string
	Timeout        time.Duration
	CacheTTL       time.Duration
	Disabled       bool
	CacheOnly      bool
	// ForceRefresh bypasses a fresh cache and performs the release API request.
	// Startup checks set this so every launch actually checks for a newer release.
	ForceRefresh bool
	Now          func() time.Time
}

// Result reports the latest release and whether a newer version is available.
type Result struct {
	CurrentVersion string
	LatestVersion  string
	URL            string
	Available      bool
	FromCache      bool
	CheckedAt      time.Time
}

type cacheEntry struct {
	LatestVersion string    `json:"latest_version"`
	URL           string    `json:"url,omitempty"`
	CheckedAt     time.Time `json:"checked_at"`
}

type releaseResponse struct {
	TagName string `json:"tag_name"`
	HTMLURL string `json:"html_url"`
}

// Check returns whether a newer release is available. A fresh cache avoids the
// network entirely; stale or missing caches are refreshed with a bounded
// timeout. Callers may ignore errors to keep startup non-blocking in practice.
func Check(ctx context.Context, opts Options) (Result, error) {
	result := Result{CurrentVersion: NormalizeVersion(opts.CurrentVersion)}
	if opts.Disabled {
		return result, nil
	}
	now := time.Now()
	if opts.Now != nil {
		now = opts.Now()
	}
	ttl := opts.CacheTTL
	if ttl <= 0 {
		ttl = DefaultCacheTTL
	}
	if entry, ok := readCache(opts.CacheFile); ok {
		age := now.Sub(entry.CheckedAt)
		if !opts.ForceRefresh && age >= 0 && age < ttl {
			result.LatestVersion = NormalizeVersion(entry.LatestVersion)
			result.URL = entry.URL
			result.CheckedAt = entry.CheckedAt
			result.FromCache = true
			result.Available = IsNewer(result.LatestVersion, result.CurrentVersion)
			return result, nil
		}
	}

	if opts.CacheOnly {
		return result, nil
	}
	apiURL := strings.TrimSpace(opts.APIURL)
	if apiURL == "" {
		apiURL = DefaultAPIURL
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, apiURL, nil)
	if err != nil {
		return result, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "pwnterm/"+result.CurrentVersion)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return result, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return result, fmt.Errorf("update API status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return result, err
	}
	var release releaseResponse
	if err := json.Unmarshal(body, &release); err != nil {
		return result, err
	}
	latest := NormalizeVersion(release.TagName)
	if latest == "" {
		return result, fmt.Errorf("update API returned no tag_name")
	}
	result.LatestVersion = latest
	result.URL = strings.TrimSpace(release.HTMLURL)
	result.CheckedAt = now
	result.Available = IsNewer(latest, result.CurrentVersion)
	if opts.CacheFile != "" {
		_ = writeCache(opts.CacheFile, cacheEntry{LatestVersion: latest, URL: result.URL, CheckedAt: now})
	}
	return result, nil
}

func readCache(path string) (cacheEntry, bool) {
	if strings.TrimSpace(path) == "" {
		return cacheEntry{}, false
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		return cacheEntry{}, false
	}
	var entry cacheEntry
	if err := json.Unmarshal(data, &entry); err != nil {
		return cacheEntry{}, false
	}
	if strings.TrimSpace(entry.LatestVersion) == "" || entry.CheckedAt.IsZero() {
		return cacheEntry{}, false
	}
	return entry, true
}

func writeCache(path string, entry cacheEntry) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(entry, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

// NormalizeVersion strips a leading "v" and build/dirty metadata for display
// and comparison.
func NormalizeVersion(raw string) string {
	value := strings.TrimSpace(raw)
	value = strings.TrimPrefix(value, "v")
	value = strings.TrimPrefix(value, "V")
	if i := strings.IndexAny(value, " +"); i >= 0 {
		value = value[:i]
	}
	value = strings.TrimSuffix(value, "-dirty")
	return value
}

// IsNewer reports whether candidate is a newer release than current.
func IsNewer(candidate, current string) bool {
	return CompareVersions(candidate, current) > 0
}

// CompareVersions compares two version strings. It returns >0 if a is newer,
// <0 if a is older and 0 when equal. Invalid versions compare as 0.
func CompareVersions(a, b string) int {
	av := parseVersion(NormalizeVersion(a))
	bv := parseVersion(NormalizeVersion(b))
	if !av.valid || !bv.valid {
		return 0
	}
	maxLen := len(av.core)
	if len(bv.core) > maxLen {
		maxLen = len(bv.core)
	}
	for i := 0; i < maxLen; i++ {
		x, y := 0, 0
		if i < len(av.core) {
			x = av.core[i]
		}
		if i < len(bv.core) {
			y = bv.core[i]
		}
		if x != y {
			if x > y {
				return 1
			}
			return -1
		}
	}
	if av.pre == bv.pre {
		return 0
	}
	if av.pre == "" {
		return 1
	}
	if bv.pre == "" {
		return -1
	}
	// Compare dot-separated prerelease identifiers per semver basics.
	ap := strings.Split(av.pre, ".")
	bp := strings.Split(bv.pre, ".")
	for i := 0; i < len(ap) || i < len(bp); i++ {
		if i >= len(ap) {
			return -1
		}
		if i >= len(bp) {
			return 1
		}
		ai, aerr := strconv.Atoi(ap[i])
		bi, berr := strconv.Atoi(bp[i])
		switch {
		case aerr == nil && berr == nil:
			if ai != bi {
				if ai > bi {
					return 1
				}
				return -1
			}
		case aerr == nil:
			return -1
		case berr == nil:
			return 1
		default:
			if ap[i] != bp[i] {
				if ap[i] > bp[i] {
					return 1
				}
				return -1
			}
		}
	}
	return 0
}

type parsedVersion struct {
	core  []int
	pre   string
	valid bool
}

func parseVersion(value string) parsedVersion {
	if value == "" {
		return parsedVersion{}
	}
	corePart := value
	pre := ""
	if i := strings.Index(value, "-"); i >= 0 {
		corePart = value[:i]
		pre = value[i+1:]
	}
	parts := strings.Split(corePart, ".")
	core := make([]int, 0, len(parts))
	for _, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return parsedVersion{}
		}
		core = append(core, n)
	}
	return parsedVersion{core: core, pre: pre, valid: true}
}
