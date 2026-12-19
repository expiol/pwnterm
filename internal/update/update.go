// Package update checks GitHub Releases for a newer PwnTerm version.
// The check is best-effort: results are cached on disk, network failures are
// ignored by callers, and operators can disable automatic checks with
// PWNTERM_NO_UPDATE_CHECK or PWNTERM_UPDATE_CHECK=0.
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
	// DefaultTimeout bounds a release API request when the caller does not set
	// Options.Timeout. Startup never blocks on it; it reads the cache only.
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
	// Explicit /update checks set this so the operator always gets a live answer.
	ForceRefresh bool
	// Client performs the release API request. Nil uses http.DefaultClient; the
	// CLI passes an egress-proxy-aware client when an upstream proxy is pinned.
	Client *http.Client
	Now    func() time.Time
}

// Result reports the latest release and whether a newer version is available.
type Result struct {
	CurrentVersion string
	LatestVersion  string
	URL            string
	Available      bool
	FromCache      bool
	CheckedAt      time.Time
	// DismissedVersion is the release the operator skipped ("skip until next
	// version"). It is carried from the cache and preserved across refreshes.
	DismissedVersion string
}

// Dismissed reports whether the latest release is covered by the operator's
// skip-until-next-version choice. A newer release automatically un-dismisses.
func (r Result) Dismissed() bool {
	return r.DismissedVersion != "" && r.LatestVersion != "" &&
		CompareVersions(r.LatestVersion, r.DismissedVersion) <= 0
}

type cacheEntry struct {
	LatestVersion    string    `json:"latest_version"`
	URL              string    `json:"url,omitempty"`
	CheckedAt        time.Time `json:"checked_at"`
	DismissedVersion string    `json:"dismissed_version,omitempty"`
}

type releaseResponse struct {
	TagName string `json:"tag_name"`
	HTMLURL string `json:"html_url"`
}

// Check returns whether a newer release is available. A fresh cache avoids the
// network entirely; stale or missing caches are refreshed with a bounded
// timeout. The CLI calls it explicitly for /update and from a silent background
// goroutine for TTL refresh; the startup banner only reads PeekCached.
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
	cached, hasCache := readCache(opts.CacheFile)
	dismissed := ""
	if hasCache {
		dismissed = NormalizeVersion(cached.DismissedVersion)
	}
	result.DismissedVersion = dismissed
	if hasCache {
		age := now.Sub(cached.CheckedAt)
		if !opts.ForceRefresh && age >= 0 && age < ttl {
			result.LatestVersion = NormalizeVersion(cached.LatestVersion)
			result.URL = cached.URL
			result.CheckedAt = cached.CheckedAt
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

	client := opts.Client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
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
		// Preserve the operator's dismissed_version across every refresh: it
		// stays effective until a strictly newer release appears.
		_ = writeCache(opts.CacheFile, cacheEntry{
			LatestVersion:    latest,
			URL:              result.URL,
			CheckedAt:        now,
			DismissedVersion: dismissed,
		})
	}
	return result, nil
}

// PeekCached reads the local update cache without any network I/O. It is the
// only update data source the startup banner uses, so rendering a session
// never blocks on GitHub. Unlike Check it ignores the TTL: a stale cache is
// still a truthful hint until the silent background refresh replaces it.
func PeekCached(currentVersion, cacheFile string) (Result, bool) {
	entry, ok := readCache(cacheFile)
	if !ok {
		return Result{}, false
	}
	result := Result{
		CurrentVersion:   NormalizeVersion(currentVersion),
		LatestVersion:    NormalizeVersion(entry.LatestVersion),
		URL:              entry.URL,
		FromCache:        true,
		CheckedAt:        entry.CheckedAt,
		DismissedVersion: NormalizeVersion(entry.DismissedVersion),
	}
	result.Available = IsNewer(result.LatestVersion, result.CurrentVersion)
	return result, true
}

// DismissVersion records that the operator skipped version until a newer
// release appears. The next startup hint is hidden while LatestVersion is not
// newer than version; an explicit /update always bypasses the dismissal.
func DismissVersion(cacheFile, version string) error {
	version = NormalizeVersion(version)
	if version == "" {
		return fmt.Errorf("dismiss update: empty version")
	}
	entry, ok := readCache(cacheFile)
	if !ok {
		entry = cacheEntry{LatestVersion: version, CheckedAt: time.Now()}
	}
	entry.DismissedVersion = version
	return writeCache(cacheFile, entry)
}

// IsValidSemver reports whether raw is a comparable release version. Local
// development builds ("dev") are not, and must not be compared as "up to date".
func IsValidSemver(raw string) bool {
	value := NormalizeVersion(raw)
	if value == "" {
		return false
	}
	return parseVersion(value).valid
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

// writeCache replaces the cache atomically: the JSON payload is written to a
// sibling temp file (0600), synced, then renamed over the destination. Readers
// (startup banner, concurrent background refresh, daemon poller) therefore see
// either the complete previous cache or the complete new one, never a truncated
// file, and the mode is always tightened to 0600 regardless of the old file.
func writeCache(path string, entry cacheEntry) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(entry, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".update-check-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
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
