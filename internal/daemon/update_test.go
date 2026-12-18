package daemon

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/expiol/pwnterm/internal/constants"
)

func getUpdateStatus(t *testing.T, baseURL, token string) updateCheckResponse {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, baseURL+"/api/v1/update", nil)
	if err != nil {
		t.Fatalf("build update request: %v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/v1/update: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update status = %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q", got)
	}
	var out updateCheckResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode update response: %v", err)
	}
	return out
}

func clearUpdateEnv(t *testing.T) {
	t.Helper()
	t.Setenv("PWNTERM_HOME", t.TempDir())
	t.Setenv("PWNTERM_NO_UPDATE_CHECK", "")
	t.Setenv("PWNTERM_UPDATE_CHECK", "")
	t.Setenv("PWNTERM_UPDATE_CHECK_URL", "")
}

func TestUpdateEndpointReportsCachedRelease(t *testing.T) {
	clearUpdateEnv(t)
	var calls int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tag_name": "v9.9.9",
			"html_url": "https://example.test/releases/v9.9.9",
		})
	}))
	defer api.Close()
	t.Setenv("PWNTERM_UPDATE_CHECK_URL", api.URL)

	srv, _, _ := newRuntimeWSTestServer(t)
	first := getUpdateStatus(t, srv.URL(), srv.AuthToken())
	if first.CurrentVersion != constants.Version || first.LatestVersion != "9.9.9" || !first.UpdateAvailable {
		t.Fatalf("first update status = %+v", first)
	}
	if first.URL != "https://example.test/releases/v9.9.9" || first.Error != "" || first.Disabled {
		t.Fatalf("first update status details = %+v", first)
	}
	if first.FromCache {
		t.Fatalf("first update status should not come from cache: %+v", first)
	}
	second := getUpdateStatus(t, srv.URL(), srv.AuthToken())
	if !second.UpdateAvailable || !second.FromCache {
		t.Fatalf("second update status = %+v", second)
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("release API calls = %d, want 1 (server memory cache)", got)
	}
}

func TestUpdateEndpointCanBeDisabled(t *testing.T) {
	clearUpdateEnv(t)
	var calls int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		_ = json.NewEncoder(w).Encode(map[string]any{"tag_name": "v9.9.9"})
	}))
	defer api.Close()
	t.Setenv("PWNTERM_NO_UPDATE_CHECK", "1")
	t.Setenv("PWNTERM_UPDATE_CHECK_URL", api.URL)

	srv, _, _ := newRuntimeWSTestServer(t)
	status := getUpdateStatus(t, srv.URL(), srv.AuthToken())
	if !status.Disabled || status.UpdateAvailable {
		t.Fatalf("disabled update status = %+v", status)
	}
	if got := atomic.LoadInt32(&calls); got != 0 {
		t.Fatalf("disabled update check made %d requests", got)
	}
}

func TestUpdateEndpointReportsErrorWithoutFailing(t *testing.T) {
	clearUpdateEnv(t)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer api.Close()
	t.Setenv("PWNTERM_UPDATE_CHECK_URL", api.URL)

	srv, _, _ := newRuntimeWSTestServer(t)
	status := getUpdateStatus(t, srv.URL(), srv.AuthToken())
	if status.UpdateAvailable || status.Error == "" {
		t.Fatalf("error update status = %+v", status)
	}
	if status.CurrentVersion != constants.Version {
		t.Fatalf("error status current version = %q", status.CurrentVersion)
	}
}
