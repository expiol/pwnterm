package platform

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestEvidenceBundleRedactsIdentitiesAndFreeText injects raw identity headers,
// cookies and secret-shaped free text, exports the bundle, and checks that:
//   - no identity secret appears in ANY zip entry;
//   - identities.json keeps its inventory structure but replaces values;
//   - the live database rows are not mutated;
//   - the redacted bundle still passes offline VerifyBundle;
//   - manifest.json and README.txt document the export redaction.
func TestEvidenceBundleRedactsIdentitiesAndFreeText(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	service := NewService(store)

	task, err := store.CreateTask(ctx, CreateTaskInput{
		Name:        "Identity Export Hygiene",
		Goal:        "Evaluate api.example.test with password=GOAL_SECRET_123",
		Description: "operator note token=TASK_DESC_SECRET_123",
		Scope:       []string{"api.example.test"},
	})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}

	// Identity 1: header_set carrying Authorization, API-key and a custom
	// credential header, plus raw cookies, a secret-like note and source.
	ident, err := store.UpsertIdentity(ctx, Identity{
		TaskID:   task.ID,
		RoleName: "admin",
		Kind:     "header_set",
		Headers: map[string]string{
			"Authorization": "Bearer IDENTITY_HEADER_SECRET_123",
			"X-Api-Key":     "IDENTITY_APIKEY_SECRET_123",
			"X-Custom-Auth": "IDENTITY_CUSTOM_SECRET_123",
			"Accept":        "application/json",
			"X-Empty":       "",
		},
		CookiesRaw: "sid=IDENTITY_COOKIE_SECRET_123; csrf=IDENTITY_CSRF_SECRET_123",
		Note:       "admin session password=IDENTITY_NOTE_SECRET_123",
		Source:     "import token=IDENTITY_SOURCE_SECRET_123",
		Valid:      true,
	})
	if err != nil {
		t.Fatalf("UpsertIdentity admin: %v", err)
	}
	// Identity 2: cookie-only identity for a non-privileged role.
	userIdent, err := store.UpsertIdentity(ctx, Identity{
		TaskID:     task.ID,
		RoleName:   "user",
		Kind:       "cookie",
		CookiesRaw: "sid=USER_COOKIE_SECRET_123",
		Source:     "operator import",
		Valid:      false,
	})
	if err != nil {
		t.Fatalf("UpsertIdentity user: %v", err)
	}

	// Activity title/detail and nested payload values carrying credentials.
	if _, err := store.AppendActivity(ctx, Activity{
		TaskID: task.ID,
		Kind:   ActivityTool,
		Title:  "login Authorization: Bearer ACTIVITY_TITLE_SECRET_123",
		Detail: "POST https://api.example.test/login?token=ACTIVITY_QUERY_SECRET_123 password=ACTIVITY_PASSWORD_SECRET_123",
		Payload: map[string]any{
			"url":   "https://api.example.test/cb?access_token=ACTIVITY_PAYLOAD_SECRET_123",
			"count": 3,
			"nested": map[string]any{
				"note": "Authorization: Bearer ACTIVITY_NESTED_SECRET_123",
			},
		},
	}); err != nil {
		t.Fatalf("AppendActivity: %v", err)
	}

	// Traffic: header/URL credentials are redacted by RedactTraffic; bodies are
	// intentionally preserved as captured evidence (documented limitation).
	if _, err := store.AddTraffic(ctx, Traffic{
		TaskID:          task.ID,
		Method:          "POST",
		URL:             "https://api.example.test/login?token=TRAFFIC_QUERY_SECRET_123",
		Host:            "api.example.test",
		Path:            "/login",
		StatusCode:      200,
		RequestHeaders:  "Content-Type: application/json\nAuthorization: Bearer TRAFFIC_HEADER_SECRET_123\nCookie: sid=TRAFFIC_COOKIE_SECRET_123",
		RequestBody:     `{"user":"admin","password":"TRAFFIC_BODY_PASSWORD_SECRET_123"}`,
		ResponseHeaders: "Content-Type: application/json\nSet-Cookie: sid=TRAFFIC_SET_COOKIE_SECRET_123",
		ResponseBody:    `{"token":"TRAFFIC_RESPONSE_BODY_SECRET_123"}`,
		Source:          "tool",
	}); err != nil {
		t.Fatalf("AddTraffic: %v", err)
	}

	// Session command/name/purpose and cleanup command/detail with secrets.
	if err := store.UpsertStoredSession(ctx, StoredSession{
		ID:          "sess_export_hygiene",
		TaskID:      task.ID,
		Backend:     "bash",
		TargetScope: "api.example.test",
		Name:        "admin login token=SESSION_NAME_SECRET_123",
		Purpose:     "replay password=SESSION_PURPOSE_SECRET_123",
		Command:     "curl -H 'Authorization: Bearer SESSION_COMMAND_SECRET_123' 'https://api.example.test/admin?token=SESSION_URL_SECRET_123'",
		Status:      "running",
	}); err != nil {
		t.Fatalf("UpsertStoredSession: %v", err)
	}
	if _, err := store.AddCleanupItem(ctx, CleanupItem{
		TaskID:     task.ID,
		Kind:       "file",
		Target:     "api.example.test",
		Detail:     "remove uploaded shell password=CLEANUP_DETAIL_SECRET_123",
		CleanupCmd: "curl -H 'Authorization: Bearer CLEANUP_CMD_SECRET_123' https://api.example.test/cleanup",
		Status:     "open",
	}); err != nil {
		t.Fatalf("AddCleanupItem: %v", err)
	}
	if _, err := store.RecordDetectionSignal(ctx, DetectionSignal{
		TaskID: task.ID, Source: "waf", Signal: "token=DETECTION_SIGNAL_SECRET_123",
		Target: "api.example.test", Confidence: 0.8, NoiseLevel: "medium",
	}); err != nil {
		t.Fatalf("RecordDetectionSignal: %v", err)
	}

	// Secrets that must NOT appear in any bundle entry. Identity values are the
	// primary security regression; the rest exercises the free-text audit.
	mustNotAppear := []string{
		// identity headers / cookies / note / source
		"IDENTITY_HEADER_SECRET_123", "IDENTITY_APIKEY_SECRET_123", "IDENTITY_CUSTOM_SECRET_123",
		"IDENTITY_COOKIE_SECRET_123", "IDENTITY_CSRF_SECRET_123",
		"IDENTITY_NOTE_SECRET_123", "IDENTITY_SOURCE_SECRET_123",
		"USER_COOKIE_SECRET_123",
		// task text (scope stays readable; the active RoE snapshot is preserved
		// byte-for-byte in roe.json so its manifest hash can be recomputed)
		"GOAL_SECRET_123", "TASK_DESC_SECRET_123",
		// activity text and payload
		"ACTIVITY_TITLE_SECRET_123", "ACTIVITY_QUERY_SECRET_123", "ACTIVITY_PASSWORD_SECRET_123",
		"ACTIVITY_PAYLOAD_SECRET_123", "ACTIVITY_NESTED_SECRET_123",
		// traffic URL/header credentials (bodies are documented as preserved)
		"TRAFFIC_QUERY_SECRET_123", "TRAFFIC_HEADER_SECRET_123", "TRAFFIC_COOKIE_SECRET_123",
		"TRAFFIC_SET_COOKIE_SECRET_123",
		// session text
		"SESSION_NAME_SECRET_123", "SESSION_PURPOSE_SECRET_123",
		"SESSION_COMMAND_SECRET_123", "SESSION_URL_SECRET_123",
		// cleanup / detection text
		"CLEANUP_DETAIL_SECRET_123", "CLEANUP_CMD_SECRET_123", "DETECTION_SIGNAL_SECRET_123",
	}

	_, bundle, err := service.ExportBundle(ctx, task.ID)
	if err != nil {
		t.Fatalf("ExportBundle: %v", err)
	}
	files := readBundleZip(t, bundle)

	// 1. The scan covers every zip entry, not just identities.json.
	for name, data := range files {
		for _, secret := range mustNotAppear {
			if bytes.Contains(data, []byte(secret)) {
				t.Fatalf("bundle entry %q leaked injected secret %q", name, secret)
			}
		}
	}

	// 2. identities.json keeps inventory structure but values are placeholders.
	// Decode into a generic shape first so we also catch accidental extra keys.
	var rawIdentities []map[string]any
	if err := json.Unmarshal(files["identities.json"], &rawIdentities); err != nil {
		t.Fatalf("decode identities.json: %v", err)
	}
	if len(rawIdentities) != 2 {
		t.Fatalf("identities.json entries = %d, want 2", len(rawIdentities))
	}
	var exported []Identity
	if err := json.Unmarshal(files["identities.json"], &exported); err != nil {
		t.Fatalf("decode identities.json into Identity: %v", err)
	}
	byRole := map[string]Identity{}
	for _, item := range exported {
		byRole[item.RoleName] = item
	}
	admin, ok := byRole["admin"]
	if !ok {
		t.Fatalf("admin identity missing from export: %+v", exported)
	}
	if admin.ID != ident.ID || admin.Kind != ident.Kind || !admin.Valid {
		t.Fatalf("admin identity structural fields lost: %+v (want id=%s kind=%s valid=true)", admin, ident.ID, ident.Kind)
	}
	if admin.CreatedAt.UnixMilli() != ident.CreatedAt.UnixMilli() || admin.UpdatedAt.UnixMilli() != ident.UpdatedAt.UnixMilli() {
		t.Fatalf("identity timestamps changed: got %v/%v want %v/%v", admin.CreatedAt, admin.UpdatedAt, ident.CreatedAt, ident.UpdatedAt)
	}
	wantHeaders := map[string]bool{"Authorization": true, "X-Api-Key": true, "X-Custom-Auth": true, "Accept": true, "X-Empty": true}
	if len(admin.Headers) != len(wantHeaders) {
		t.Fatalf("admin exported headers = %v, want names %v", admin.Headers, wantHeaders)
	}
	for name := range wantHeaders {
		value, exists := admin.Headers[name]
		if !exists {
			t.Fatalf("admin exported headers lost %q: %v", name, admin.Headers)
		}
		if name == "X-Empty" {
			if value != "" {
				t.Fatalf("empty header value should stay empty, got %q", value)
			}
			continue
		}
		if value != bundleRedactedMarker {
			t.Fatalf("header %q value = %q, want %q", name, value, bundleRedactedMarker)
		}
	}
	if admin.CookiesRaw != bundleRedactedMarker {
		t.Fatalf("cookiesRaw = %q, want %q", admin.CookiesRaw, bundleRedactedMarker)
	}
	if !strings.Contains(admin.Note, bundleRedactedMarker) || admin.Note == ident.Note {
		t.Fatalf("secret-like note was not redacted: %q", admin.Note)
	}
	if !strings.Contains(admin.Source, bundleRedactedMarker) || admin.Source == ident.Source {
		t.Fatalf("secret-like source was not redacted: %q", admin.Source)
	}
	user, ok := byRole["user"]
	if !ok {
		t.Fatalf("user identity missing from export: %+v", exported)
	}
	if user.ID != userIdent.ID || user.Kind != "cookie" || user.Valid {
		t.Fatalf("user identity structural fields lost: %+v", user)
	}
	if user.CookiesRaw != bundleRedactedMarker {
		t.Fatalf("user cookiesRaw = %q, want %q", user.CookiesRaw, bundleRedactedMarker)
	}
	if user.Source != "operator import" {
		t.Fatalf("non-secret source should be preserved, got %q", user.Source)
	}

	// 3. The live workspace rows are unchanged (redaction is export-only).
	live, err := store.ListIdentities(ctx, task.ID)
	if err != nil {
		t.Fatalf("ListIdentities live: %v", err)
	}
	liveByRole := map[string]Identity{}
	for _, item := range live {
		liveByRole[item.RoleName] = item
	}
	liveAdmin := liveByRole["admin"]
	if liveAdmin.Headers["Authorization"] != "Bearer IDENTITY_HEADER_SECRET_123" ||
		liveAdmin.Headers["X-Api-Key"] != "IDENTITY_APIKEY_SECRET_123" ||
		liveAdmin.CookiesRaw != ident.CookiesRaw || liveAdmin.Note != ident.Note {
		t.Fatalf("live identity row was mutated by export: %+v", liveAdmin)
	}
	if liveByRole["user"].CookiesRaw != "sid=USER_COOKIE_SECRET_123" {
		t.Fatalf("live user identity row was mutated by export: %+v", liveByRole["user"])
	}

	// 4. Activity/task/session/cleanup redaction is present in the JSON entries.
	var activities []Activity
	if err := json.Unmarshal(files["activity.json"], &activities); err != nil {
		t.Fatalf("decode activity.json: %v", err)
	}
	foundActivity := false
	for _, item := range activities {
		if item.Kind != ActivityTool || len(item.Payload) == 0 {
			continue
		}
		foundActivity = true
		if !strings.Contains(item.Title, bundleRedactedMarker) || !strings.Contains(item.Detail, bundleRedactedMarker) {
			t.Fatalf("activity title/detail not redacted: %+v", item)
		}
		if got, ok := item.Payload["count"].(float64); !ok || got != 3 {
			t.Fatalf("non-string activity payload value changed: %+v", item.Payload)
		}
		nested, ok := item.Payload["nested"].(map[string]any)
		if !ok || !strings.Contains(nested["note"].(string), bundleRedactedMarker) {
			t.Fatalf("nested activity payload not redacted: %+v", item.Payload)
		}
	}
	if !foundActivity {
		t.Fatalf("injected activity not found in activity.json: %+v", activities)
	}
	var exportedTask Task
	if err := json.Unmarshal(files["task.json"], &exportedTask); err != nil {
		t.Fatalf("decode task.json: %v", err)
	}
	for _, field := range []string{exportedTask.Goal, exportedTask.Description} {
		if !strings.Contains(field, bundleRedactedMarker) {
			t.Fatalf("task free text not redacted: %q", field)
		}
	}
	if len(exportedTask.Scope) != 1 || exportedTask.Scope[0] != "api.example.test" {
		t.Fatalf("non-secret task scope should be preserved: %v", exportedTask.Scope)
	}
	var sessionsDoc bundleSessionsDocument
	if err := json.Unmarshal(files["sessions.json"], &sessionsDoc); err != nil {
		t.Fatalf("decode sessions.json: %v", err)
	}
	if len(sessionsDoc.Sessions) != 1 {
		t.Fatalf("sessions.json sessions = %d, want 1", len(sessionsDoc.Sessions))
	}
	sess := sessionsDoc.Sessions[0]
	if sess.Name != "admin login token=<redacted>" || !strings.Contains(sess.Command, bundleRedactedMarker) || !strings.Contains(sess.Command, "token=REDACTED") {
		t.Fatalf("session command text not redacted: %+v", sess)
	}
	if !strings.Contains(sess.Purpose, bundleRedactedMarker) {
		t.Fatalf("session purpose not redacted: %q", sess.Purpose)
	}
	var cleanup []CleanupItem
	if err := json.Unmarshal(files["cleanup_manifest.json"], &cleanup); err != nil {
		t.Fatalf("decode cleanup_manifest.json: %v", err)
	}
	if len(cleanup) != 1 || !strings.Contains(cleanup[0].Detail, bundleRedactedMarker) || !strings.Contains(cleanup[0].CleanupCmd, bundleRedactedMarker) {
		t.Fatalf("cleanup text not redacted: %+v", cleanup)
	}
	var detections []DetectionSignal
	if err := json.Unmarshal(files["detections.json"], &detections); err != nil {
		t.Fatalf("decode detections.json: %v", err)
	}
	if len(detections) != 1 || !strings.Contains(detections[0].Signal, bundleRedactedMarker) {
		t.Fatalf("detection text not redacted: %+v", detections)
	}

	// Traffic headers/URL are redacted, while bodies stay captured (documented).
	var trafficList []Traffic
	if err := json.Unmarshal(files["traffic.json"], &trafficList); err != nil {
		t.Fatalf("decode traffic.json: %v", err)
	}
	if len(trafficList) != 1 {
		t.Fatalf("traffic.json entries = %d, want 1", len(trafficList))
	}
	if strings.Contains(trafficList[0].URL, "TRAFFIC_QUERY_SECRET_123") || strings.Contains(trafficList[0].RequestHeaders, "TRAFFIC_HEADER_SECRET_123") {
		t.Fatalf("traffic credentials not redacted: %+v", trafficList[0])
	}
	if !strings.Contains(trafficList[0].RequestBody, "TRAFFIC_BODY_PASSWORD_SECRET_123") ||
		!strings.Contains(trafficList[0].ResponseBody, "TRAFFIC_RESPONSE_BODY_SECRET_123") {
		t.Fatal("traffic bodies should be preserved as captured evidence (documented limitation)")
	}
	if !strings.Contains(trafficList[0].RequestHeaders, "Authorization: Bearer <redacted>") {
		t.Fatalf("traffic auth scheme/redaction marker lost: %q", trafficList[0].RequestHeaders)
	}

	// 5. Manifest/README document the redaction and the file is covered.
	var manifest evidenceBundleManifest
	if err := json.Unmarshal(files["manifest.json"], &manifest); err != nil {
		t.Fatalf("decode manifest.json: %v", err)
	}
	if !manifest.IdentitiesRedacted {
		t.Fatal("manifest.identitiesRedacted should be true")
	}
	if !strings.Contains(manifest.RedactionNote, "identities.json") || !strings.Contains(manifest.RedactionNote, "redacted") {
		t.Fatalf("manifest redactionNote missing identity redaction wording: %q", manifest.RedactionNote)
	}
	readme, ok := files["README.txt"]
	if !ok {
		t.Fatalf("bundle missing README.txt (have %v)", keysOf(files))
	}
	for _, want := range []string{"identities.json", "<redacted>", "NOT redacted", "verify-bundle", "cookiesRaw"} {
		if !strings.Contains(string(readme), want) {
			t.Fatalf("bundle README.txt missing %q", want)
		}
	}
	listed := map[string]bool{}
	for _, entry := range manifest.Files {
		listed[entry.Path] = true
		if entry.SHA256 != sha256Hex(files[entry.Path]) || entry.SizeBytes != len(files[entry.Path]) {
			t.Fatalf("manifest entry for %s does not match payload", entry.Path)
		}
	}
	if !listed["README.txt"] || !listed["identities.json"] {
		t.Fatalf("manifest is missing README.txt/identities.json: %v", listed)
	}

	// 6. Offline verification still passes on the redacted bundle.
	zipPath := filepath.Join(t.TempDir(), "redacted-bundle.zip")
	if err := os.WriteFile(zipPath, bundle, 0o600); err != nil {
		t.Fatalf("write bundle: %v", err)
	}
	report, err := VerifyBundle(zipPath)
	if err != nil {
		t.Fatalf("VerifyBundle(redacted bundle): %v (report=%+v)", err, report)
	}
	if !report.Valid || report.TaskID != task.ID || report.CheckedFiles == 0 {
		t.Fatalf("unexpected verification report: %+v", report)
	}
}
