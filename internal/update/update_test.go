package update

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.2.3", "1.2.3", 0},
		{"v1.2.4", "1.2.3", 1},
		{"1.2.3", "1.2.4", -1},
		{"1.10.0", "1.9.9", 1},
		{"2.0.0", "1.99.99", 1},
		{"3.0.3", "3.0.3-dirty", 0},
		{"1.0.0", "1.0.0-rc.1", 1},
		{"1.0.0-rc.2", "1.0.0-rc.1", 1},
		{"bad", "1.0.0", 0},
	}
	for _, tc := range cases {
		if got := CompareVersions(tc.a, tc.b); (got > 0) != (tc.want > 0) || (got < 0) != (tc.want < 0) || (got == 0) != (tc.want == 0) {
			t.Fatalf("CompareVersions(%q,%q) = %d, want sign %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestCheckCachesReleaseAndAvoidsSecondRequest(t *testing.T) {
	var calls int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		if got := r.Header.Get("User-Agent"); got != "pwnterm/3.0.3" {
			t.Errorf("User-Agent = %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tag_name": "v9.9.9",
			"html_url": "https://example.test/releases/v9.9.9",
		})
	}))
	defer server.Close()

	cache := filepath.Join(t.TempDir(), "nested", "update-check.json")
	opts := Options{CurrentVersion: "3.0.3", CacheFile: cache, APIURL: server.URL}
	first, err := Check(context.Background(), opts)
	if err != nil {
		t.Fatalf("first Check: %v", err)
	}
	if !first.Available || first.LatestVersion != "9.9.9" || first.FromCache {
		t.Fatalf("first result = %+v", first)
	}
	if first.URL != "https://example.test/releases/v9.9.9" {
		t.Fatalf("first url = %q", first.URL)
	}
	info, err := os.Stat(cache)
	if err != nil {
		t.Fatalf("cache missing: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("cache mode = %o, want 600", info.Mode().Perm())
	}

	second, err := Check(context.Background(), opts)
	if err != nil {
		t.Fatalf("second Check: %v", err)
	}
	if !second.Available || !second.FromCache || second.LatestVersion != "9.9.9" {
		t.Fatalf("second result = %+v", second)
	}
	if atomic.LoadInt32(&calls) != 1 {
		t.Fatalf("API calls = %d, want 1", calls)
	}
}

func TestCheckReportsNoUpdateAndRefreshesStaleCache(t *testing.T) {
	var calls int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		_ = json.NewEncoder(w).Encode(map[string]any{"tag_name": "v3.0.3", "html_url": "https://example.test/3.0.3"})
	}))
	defer server.Close()
	cache := filepath.Join(t.TempDir(), "update-check.json")
	if err := writeCache(cache, cacheEntry{LatestVersion: "9.9.9", URL: "https://stale", CheckedAt: time.Now().Add(-72 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	result, err := Check(context.Background(), Options{CurrentVersion: "3.0.3", CacheFile: cache, APIURL: server.URL})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if result.Available || result.FromCache || result.LatestVersion != "3.0.3" {
		t.Fatalf("result = %+v", result)
	}
	if atomic.LoadInt32(&calls) != 1 {
		t.Fatalf("API calls = %d, want 1", calls)
	}
}

func TestCheckForceRefreshBypassesFreshCache(t *testing.T) {
	var calls int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tag_name": "v9.9.9",
			"html_url": "https://example.test/releases/v9.9.9",
		})
	}))
	defer server.Close()
	cache := filepath.Join(t.TempDir(), "update-check.json")
	if err := writeCache(cache, cacheEntry{LatestVersion: "1.0.0", CheckedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	opts := Options{CurrentVersion: "3.0.3", CacheFile: cache, APIURL: server.URL}
	cached, err := Check(context.Background(), opts)
	if err != nil || !cached.FromCache || cached.LatestVersion != "1.0.0" {
		t.Fatalf("cached check = %+v err=%v", cached, err)
	}
	if atomic.LoadInt32(&calls) != 0 {
		t.Fatalf("cache-only check made %d API requests", calls)
	}

	fresh, err := Check(context.Background(), Options{
		CurrentVersion: "3.0.3", CacheFile: cache, APIURL: server.URL, ForceRefresh: true,
	})
	if err != nil || fresh.FromCache || fresh.LatestVersion != "9.9.9" || !fresh.Available {
		t.Fatalf("force-refresh check = %+v err=%v", fresh, err)
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("force-refresh API calls = %d, want 1", got)
	}
}

func TestCheckDisabledAndErrors(t *testing.T) {
	var calls int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer server.Close()
	result, err := Check(context.Background(), Options{CurrentVersion: "3.0.3", APIURL: server.URL, Disabled: true})
	if err != nil || result.Available || result.LatestVersion != "" {
		t.Fatalf("disabled result=%+v err=%v", result, err)
	}
	if atomic.LoadInt32(&calls) != 0 {
		t.Fatalf("disabled check made %d requests", calls)
	}
	if _, err := Check(context.Background(), Options{CurrentVersion: "3.0.3", APIURL: server.URL}); err == nil {
		t.Fatal("expected non-200 error")
	}
}
