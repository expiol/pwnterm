package tools

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
)

type seenHeaders struct {
	Authorization string
	Cookie        string
	SessionID     string
	AuthUser      string
	APIKey        string
	CSRF          string
	Test          string
}

func snapshotSeenHeaders(r *http.Request) seenHeaders {
	return seenHeaders{
		Authorization: r.Header.Get("Authorization"),
		Cookie:        r.Header.Get("Cookie"),
		SessionID:     r.Header.Get("X-Session-Id"),
		AuthUser:      r.Header.Get("X-Auth-User"),
		APIKey:        r.Header.Get("X-Api-Key"),
		CSRF:          r.Header.Get("X-CSRF-Token"),
		Test:          r.Header.Get("X-Test"),
	}
}

// TestHTTPRequestRoleArgAttributesCoverage covers the optional http_request
// role argument: a registered role attaches its identity and records
// identity_role; unauth strips credential/session headers; an omitted role
// records unauth only when no credential-like header is present (raw inline
// auth is left unattributed). The recorded rows must complete endpoint x role
// coverage cells.
func TestHTTPRequestRoleArgAttributesCoverage(t *testing.T) {
	ctx := context.Background()
	service := newPlatformTestStore(t)

	var mu sync.Mutex
	var seen []seenHeaders
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, snapshotSeenHeaders(r))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	defer target.Close()

	task, err := service.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "http role attribution", Scope: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Store().SetTaskSession(ctx, task.ID, "session-role"); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Store().UpsertIdentity(ctx, platform.Identity{
		TaskID: task.ID, RoleName: "admin", Kind: "bearer",
		Headers: map[string]string{"Authorization": "Bearer admin-token", "X-Auth-User": "admin"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Store().UpsertIdentity(ctx, platform.Identity{
		TaskID: task.ID, RoleName: "analyst", Kind: "bearer",
		Headers: map[string]string{"Authorization": "Bearer analyst-token"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Store().UpsertAsset(ctx, platform.Asset{
		TaskID: task.ID, Type: platform.AssetEndpoint, Value: "GET /api/v1/me",
	}); err != nil {
		t.Fatal(err)
	}

	var httpTool types.Tool
	for _, candidate := range NewPlatformTools(service, "session-role") {
		if candidate.Name() == toolHTTPRequest {
			httpTool = candidate
		}
	}
	if httpTool == nil {
		t.Fatal("http_request not registered")
	}
	call := func(args map[string]any) error {
		payload, _ := json.Marshal(args)
		_, cerr := httpTool.Call(ctx, payload, &types.ToolContext{ToolUseId: "tu-role"}, nil, nil, nil)
		return cerr
	}

	// 1) Registered role (case-insensitive label) attaches the identity.
	if err := call(map[string]any{"url": target.URL + "/api/v1/me", "role": "ADMIN"}); err != nil {
		t.Fatalf("role=ADMIN: %v", err)
	}
	// 2) Credential-stripped role removes every auth/session-shaped header,
	//    including custom X-Session-Id / X-Auth-User, but keeps harmless ones.
	if err := call(map[string]any{
		"url": target.URL + "/api/v1/me", "role": "UNAUTH",
		"headers": map[string]string{
			"Authorization": "Bearer raw-should-not-leak",
			"Cookie":        "sid=raw-cookie",
			"X-Session-Id":  "raw-session",
			"X-Auth-User":   "raw-user",
			"X-Api-Key":     "raw-key",
			"X-CSRF-Token":  "raw-csrf",
			"X-Test":        "keep-me",
		},
	}); err != nil {
		t.Fatalf("role=UNAUTH: %v", err)
	}
	// 3) No role, no credential header -> unauth.
	if err := call(map[string]any{"url": target.URL + "/api/v1/me", "headers": map[string]string{"X-Test": "plain"}}); err != nil {
		t.Fatalf("no role, plain request: %v", err)
	}
	// 4) No role, raw auth header -> unattributed (""), not guessed as a role.
	if err := call(map[string]any{"url": target.URL + "/api/v1/me", "headers": map[string]string{"Authorization": "Bearer inline-raw", "X-Test": "inline"}}); err != nil {
		t.Fatalf("no role, inline auth: %v", err)
	}
	// 5) Unknown role is rejected before sending, with no traffic row.
	err = call(map[string]any{"url": target.URL + "/api/v1/me", "role": "ghost"})
	if err == nil || !strings.Contains(err.Error(), "not registered") {
		t.Fatalf("unknown role should be rejected, got %v", err)
	}

	mu.Lock()
	gotSeen := append([]seenHeaders(nil), seen...)
	mu.Unlock()
	if len(gotSeen) != 4 {
		t.Fatalf("server saw %d requests, want 4 (unknown role must not send): %+v", len(gotSeen), gotSeen)
	}
	if gotSeen[0].Authorization != "Bearer admin-token" || gotSeen[0].AuthUser != "admin" {
		t.Fatalf("role=ADMIN did not attach identity headers: %+v", gotSeen[0])
	}
	if gotSeen[1].Authorization != "" || gotSeen[1].Cookie != "" || gotSeen[1].SessionID != "" ||
		gotSeen[1].AuthUser != "" || gotSeen[1].APIKey != "" || gotSeen[1].CSRF != "" {
		t.Fatalf("role=UNAUTH forwarded credential/session headers: %+v", gotSeen[1])
	}
	if gotSeen[1].Test != "keep-me" {
		t.Fatalf("role=UNAUTH dropped a harmless header: %+v", gotSeen[1])
	}
	if gotSeen[2].Authorization != "" || gotSeen[2].Test != "plain" {
		t.Fatalf("omitted role without auth should be a plain request: %+v", gotSeen[2])
	}
	if gotSeen[3].Authorization != "Bearer inline-raw" || gotSeen[3].Test != "inline" {
		t.Fatalf("omitted role with inline auth should send caller headers: %+v", gotSeen[3])
	}

	rows, err := service.Store().ListTrafficAll(ctx, task.ID, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 4 {
		t.Fatalf("traffic rows = %d, want 4: %+v", len(rows), rows)
	}
	roleCounts := map[string]int{}
	adminRow := platform.Traffic{}
	for _, row := range rows {
		roleCounts[row.IdentityRole]++
		if row.IdentityRole == "admin" {
			adminRow = row
		}
		if strings.Contains(row.RequestHeaders, "raw-should-not-leak") || strings.Contains(row.RequestHeaders, "raw-cookie") {
			t.Fatalf("unauth credential leaked into traffic headers: %q", row.RequestHeaders)
		}
	}
	if roleCounts["admin"] != 1 || roleCounts["unauth"] != 2 || roleCounts[""] != 1 {
		t.Fatalf("identity_role counts wrong: %v (rows=%+v)", roleCounts, rows)
	}
	if strings.Contains(adminRow.RequestHeaders, "admin-token") || !strings.Contains(adminRow.RequestHeaders, "Bearer <redacted>") {
		t.Fatalf("admin identity header must be persisted redacted: %q", adminRow.RequestHeaders)
	}

	coverage, err := service.Store().EndpointRoleCoverage(ctx, task.ID)
	if err != nil {
		t.Fatalf("EndpointRoleCoverage: %v", err)
	}
	if coverage.Total != 3 || coverage.Tested != 2 || coverage.Untested != 1 {
		t.Fatalf("http_request role attribution did not reach coverage: %+v", coverage)
	}
	if coverage.UnattributedTraffic != 1 {
		t.Fatalf("unattributed traffic = %d, want 1 (inline auth without role)", coverage.UnattributedTraffic)
	}
	tested := map[string]bool{}
	for _, cell := range coverage.TestedCells {
		tested[cell.Role] = true
	}
	if !tested["admin"] || !tested["unauth"] || tested["analyst"] {
		t.Fatalf("tested role cells wrong: %v", tested)
	}
}

// TestTrafficReplayMatrixUnauthStripsSessionHeadersAndNormalizesRole covers the
// v15 attribution hardening: UNAUTH (any casing) is recorded as the canonical
// "unauth" role and the unauth replay removes session-shaped custom headers as
// well as Authorization/Cookie/API-key.
func TestTrafficReplayMatrixUnauthStripsSessionHeadersAndNormalizesRole(t *testing.T) {
	ctx := context.Background()
	store, err := platform.Open(t.TempDir() + "/platform.db")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	svc := platform.NewService(store)

	var mu sync.Mutex
	var seen []seenHeaders
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, snapshotSeenHeaders(r))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	task, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "replay unauth header stripping", Scope: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	if err := store.SetTaskSession(ctx, task.ID, "sess_replay_strip"); err != nil {
		t.Fatalf("set session: %v", err)
	}
	if _, err := store.UpsertIdentity(ctx, platform.Identity{
		TaskID: task.ID, RoleName: "admin", Kind: "bearer",
		Headers: map[string]string{"Authorization": "Bearer admin-token", "X-Session-Id": "admin-session"},
	}); err != nil {
		t.Fatalf("upsert identity admin: %v", err)
	}

	set := &platformToolset{service: svc, sessionID: "sess_replay_strip"}
	var replay types.Tool
	for _, tool := range NewWorkbenchTools(set, nil) {
		if tool.Name() == toolTrafficReplayMatrix {
			replay = tool
		}
	}
	if replay == nil {
		t.Fatal("traffic_replay_matrix not registered")
	}
	args, _ := json.Marshal(map[string]any{
		"method": "GET",
		"url":    srv.URL + "/api/orders/101",
		"roles":  []string{"UNAUTH", "admin"},
		"headers": map[string]string{
			"Authorization": "Bearer raw-token",
			"Cookie":        "sid=raw-cookie",
			"X-Session-Id":  "raw-session",
			"X-Auth-User":   "raw-user",
			"X-Api-Key":     "raw-key",
			"X-CSRF-Token":  "raw-csrf",
			"X-Test":        "keep-me",
		},
	})
	if _, err := replay.Call(ctx, args, &types.ToolContext{ToolUseId: "tu_replay_strip"}, nil, nil, nil); err != nil {
		t.Fatalf("traffic_replay_matrix: %v", err)
	}

	mu.Lock()
	gotSeen := append([]seenHeaders(nil), seen...)
	mu.Unlock()
	if len(gotSeen) != 2 {
		t.Fatalf("server saw %d requests, want 2", len(gotSeen))
	}
	unauthSeen := gotSeen[0]
	if unauthSeen.Authorization != "" || unauthSeen.Cookie != "" || unauthSeen.SessionID != "" ||
		unauthSeen.AuthUser != "" || unauthSeen.APIKey != "" || unauthSeen.CSRF != "" {
		t.Fatalf("UNAUTH replay forwarded credential/session headers: %+v", unauthSeen)
	}
	if unauthSeen.Test != "keep-me" {
		t.Fatalf("UNAUTH replay dropped a harmless header: %+v", unauthSeen)
	}
	if gotSeen[1].Authorization != "Bearer admin-token" || gotSeen[1].SessionID != "admin-session" {
		t.Fatalf("admin replay did not attach identity headers: %+v", gotSeen[1])
	}

	rows, err := store.ListTrafficAll(ctx, task.ID, 100)
	if err != nil {
		t.Fatalf("list traffic: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("traffic rows = %d, want 2: %+v", len(rows), rows)
	}
	bySource := map[string]platform.Traffic{}
	for _, row := range rows {
		bySource[row.Source] = row
	}
	unauthRow, ok := bySource["replay:UNAUTH"]
	if !ok {
		t.Fatalf("missing replay:UNAUTH traffic row: %+v", rows)
	}
	if unauthRow.IdentityRole != "unauth" {
		t.Fatalf("UNAUTH replay identity_role = %q, want canonical unauth", unauthRow.IdentityRole)
	}
	if adminRow, ok := bySource["replay:admin"]; !ok || adminRow.IdentityRole != "admin" {
		t.Fatalf("admin replay row wrong: %+v", adminRow)
	}

	// Direct normalization and header-classification checks.
	for in, want := range map[string]string{
		"UNAUTH": "unauth", "Unauth": "unauth", "unauth": "unauth",
		"ANONYMOUS": "unauth", "anonymous": "unauth", "analyst": "analyst", "Admin": "Admin",
	} {
		if got := replayIdentityRole(in); got != want {
			t.Fatalf("replayIdentityRole(%q) = %q, want %q", in, got, want)
		}
	}
	for _, sensitive := range []string{"Authorization", "Cookie", "Proxy-Authorization", "X-Api-Key", "X-API-Key", "X-Auth-Token", "X-Session-Id", "X-Auth-User", "X-CSRF-Token"} {
		if !isUnauthCredentialHeader(sensitive) {
			t.Fatalf("header %q must be stripped for unauth", sensitive)
		}
	}
	for _, harmless := range []string{"Accept", "Content-Type", "X-Test", "User-Agent"} {
		if isUnauthCredentialHeader(harmless) {
			t.Fatalf("header %q must be preserved for unauth", harmless)
		}
	}
}
