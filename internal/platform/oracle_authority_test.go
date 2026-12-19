package platform

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestIdentityRoleMigrationV15AddsColumnAfterV14AndKeepsLegacyRows verifies the
// v15 traffic.identity_role migration is additive: a v14 database (simulated by
// dropping the new column/index/migration row) re-opens cleanly, old traffic
// rows read back with an empty identity role, and the new column is written and
// read through AddTraffic / ListTrafficAll / ListTraffic / GetTraffic.
func TestIdentityRoleMigrationV15AddsColumnAfterV14AndKeepsLegacyRows(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "platform.db")
	store, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "legacy traffic task", Scope: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	legacy, err := store.AddTraffic(ctx, Traffic{TaskID: task.ID, Method: "GET", URL: "http://127.0.0.1/legacy", Host: "127.0.0.1", StatusCode: 200, Source: "tool"})
	if err != nil {
		t.Fatalf("AddTraffic legacy: %v", err)
	}
	if legacy.IdentityRole != "" {
		t.Fatalf("new traffic default identity role = %q, want empty", legacy.IdentityRole)
	}
	// Simulate a database that stopped at schema v14.
	for _, stmt := range []string{
		`DROP INDEX IF EXISTS idx_traffic_task_role`,
		`ALTER TABLE traffic DROP COLUMN identity_role`,
		`DELETE FROM platform_migrations WHERE version = 15`,
	} {
		if _, err := store.DB().ExecContext(ctx, stmt); err != nil {
			_ = store.Close()
			t.Fatalf("simulate v14 schema (%s): %v", stmt, err)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close legacy store: %v", err)
	}

	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("reopen v14 DB (migrations v14 + v15): %v", err)
	}
	defer reopened.Close()

	// v14 must still be recorded and v15 must be applied after it.
	versions := map[int]bool{}
	rows, err := reopened.ReadDB().QueryContext(ctx, `SELECT version FROM platform_migrations`)
	if err != nil {
		t.Fatalf("read migrations: %v", err)
	}
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			t.Fatalf("scan migration: %v", err)
		}
		versions[v] = true
	}
	_ = rows.Close()
	if !versions[14] || !versions[15] {
		t.Fatalf("migration versions = %v, want 14 and 15 recorded", versions)
	}
	var idxCount int
	if err := reopened.ReadDB().QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_traffic_task_role'`).Scan(&idxCount); err != nil {
		t.Fatalf("check index: %v", err)
	}
	if idxCount != 1 {
		t.Fatalf("idx_traffic_task_role count = %d, want 1", idxCount)
	}

	// Legacy row predates identity attribution -> empty role.
	got, err := reopened.GetTraffic(ctx, legacy.ID)
	if err != nil {
		t.Fatalf("GetTraffic legacy: %v", err)
	}
	if got.IdentityRole != "" {
		t.Fatalf("legacy traffic identityRole = %q, want empty", got.IdentityRole)
	}

	// New oracle/replay traffic records the role and reads it back through every
	// scan path (INSERT + GetTraffic + ListTraffic + ListTrafficAll).
	written, err := reopened.AddTraffic(ctx, Traffic{
		TaskID: task.ID, Method: "GET", URL: "http://127.0.0.1/api/v1/invoices/1001",
		Host: "127.0.0.1", Path: "/api/v1/invoices/1001", StatusCode: 200,
		Source: "oracle:bola-diff", IdentityRole: "attacker",
	})
	if err != nil {
		t.Fatalf("AddTraffic with identity role: %v", err)
	}
	fromGet, err := reopened.GetTraffic(ctx, written.ID)
	if err != nil || fromGet.IdentityRole != "attacker" {
		t.Fatalf("GetTraffic identityRole = %q (err %v), want attacker", fromGet.IdentityRole, err)
	}
	listed, err := reopened.ListTraffic(ctx, TrafficFilter{TaskID: task.ID})
	if err != nil {
		t.Fatalf("ListTraffic: %v", err)
	}
	found := false
	for _, row := range listed {
		if row.ID == written.ID {
			found = true
			if row.IdentityRole != "attacker" || row.Source != "oracle:bola-diff" {
				t.Fatalf("ListTraffic row = %+v, want identityRole=attacker source=oracle:bola-diff", row)
			}
		}
	}
	if !found {
		t.Fatalf("written traffic %s missing from ListTraffic", written.ID)
	}
	all, err := reopened.ListTrafficAll(ctx, task.ID, 100)
	if err != nil {
		t.Fatalf("ListTrafficAll: %v", err)
	}
	found = false
	for _, row := range all {
		if row.ID == written.ID {
			found = true
			if row.IdentityRole != "attacker" {
				t.Fatalf("ListTrafficAll identityRole = %q, want attacker", row.IdentityRole)
			}
		}
	}
	if !found {
		t.Fatalf("written traffic %s missing from ListTrafficAll", written.ID)
	}
}

// TestIdentityRoleMigrationFollowsV14OnPreV32Database simulates a database that
// predates both v14 (proxy profiles) and v15 (identity role) and verifies the
// migrations apply in strict order (v14 then v15) without losing old rows.
func TestIdentityRoleMigrationFollowsV14OnPreV32Database(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "platform.db")
	store, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "pre-v3.2 task", Scope: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	legacy, err := store.AddTraffic(ctx, Traffic{TaskID: task.ID, Method: "GET", URL: "http://127.0.0.1/", Host: "127.0.0.1", StatusCode: 200, Source: "tool"})
	if err != nil {
		t.Fatalf("AddTraffic: %v", err)
	}
	for _, stmt := range []string{
		`DROP INDEX IF EXISTS idx_traffic_task_role`,
		`ALTER TABLE traffic DROP COLUMN identity_role`,
		`ALTER TABLE traffic DROP COLUMN proxy_profile`,
		`ALTER TABLE tasks DROP COLUMN default_proxy_profile`,
		`ALTER TABLE tasks DROP COLUMN allowed_proxy_profiles_json`,
		`DELETE FROM platform_migrations WHERE version IN (14, 15)`,
	} {
		if _, err := store.DB().ExecContext(ctx, stmt); err != nil {
			_ = store.Close()
			t.Fatalf("simulate pre-v3.2 schema (%s): %v", stmt, err)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close legacy store: %v", err)
	}

	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("reopen pre-v3.2 DB (migrations v14 then v15): %v", err)
	}
	defer reopened.Close()

	legacyTask, err := reopened.GetTask(ctx, task.ID)
	if err != nil {
		t.Fatalf("GetTask after migration: %v", err)
	}
	if legacyTask.DefaultProxyProfile != "" || len(legacyTask.AllowedProxyProfiles) != 0 {
		t.Fatalf("legacy task proxy binding not empty: %+v", legacyTask)
	}
	legacyTraffic, err := reopened.GetTraffic(ctx, legacy.ID)
	if err != nil {
		t.Fatalf("GetTraffic after migration: %v", err)
	}
	if legacyTraffic.ProxyProfile != "" || legacyTraffic.IdentityRole != "" {
		t.Fatalf("legacy traffic should have empty proxyProfile/identityRole: %+v", legacyTraffic)
	}

	// Both migrated columns are writable and readable together.
	def := "burp"
	if _, err := reopened.UpdateTask(ctx, task.ID, UpdateTaskInput{DefaultProxyProfile: &def}); err != nil {
		t.Fatalf("UpdateTask default proxy profile: %v", err)
	}
	tr, err := reopened.AddTraffic(ctx, Traffic{
		TaskID: task.ID, Method: "GET", URL: "http://127.0.0.1/x", Host: "127.0.0.1",
		StatusCode: 200, Source: "oracle:unauth-exposure", ProxyProfile: "burp", IdentityRole: "unauth",
	})
	if err != nil {
		t.Fatalf("AddTraffic with both columns: %v", err)
	}
	got, err := reopened.GetTraffic(ctx, tr.ID)
	if err != nil || got.ProxyProfile != "burp" || got.IdentityRole != "unauth" {
		t.Fatalf("GetTraffic = %+v (err %v), want proxyProfile=burp identityRole=unauth", got, err)
	}
}

// TestDeterministicRuleMethodWhitelistRejectsCustomAndUnknown is the P0 Oracle
// authority test: only the three built-in oracle methods can carry trusted
// deterministic_rule authority, their Details must be a full digest-bound
// oracle receipt with a matching taskId and all-passing assertions for a
// verified result, and custom-http / unknown methods or tampered/empty-shell
// receipts are rejected without writing a row.
func TestDeterministicRuleMethodWhitelistRejectsCustomAndUnknown(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "oracle whitelist"})
	if err != nil {
		t.Fatal(err)
	}
	ev := addAuthorityEvidence(t, store, task.ID, "candidate proof")

	validUnauth := validOracleReceiptJSON(task.ID, true)
	failedUnauth := validOracleReceiptJSON(task.ID, false)
	validBola := bolaReceiptFixture(task.ID, true, nil)
	authEnforced := authBoundaryReceiptFixture(task.ID, true, nil)
	authBypass := authBoundaryReceiptFixture(task.ID, false, nil)
	// Tampered receipt: change a recorded status but keep the original digest.
	tampered := strings.Replace(validUnauth, `"statusCode":200`, `"statusCode":201`, 1)
	if tampered == validUnauth {
		t.Fatal("fixture tamper did not change the receipt")
	}
	// Correctly signed receipts that are semantically invalid in one dimension.
	badVersion := oracleReceiptFixture(task.ID, true, func(r *oracleReceipt) { r.Version = 2 })
	wrongTask := oracleReceiptFixture("tsk_other_task", true, nil)
	noAssertions := oracleReceiptFixture(task.ID, true, func(r *oracleReceipt) { r.Assertions = nil })
	failingAssertion := oracleReceiptFixture(task.ID, true, func(r *oracleReceipt) { r.Assertions[0].Pass = false })
	allPassInsufficient := oracleReceiptFixture(task.ID, true, func(r *oracleReceipt) { r.Verdict = OracleVerdictInsufficient })
	noProbes := oracleReceiptFixture(task.ID, true, func(r *oracleReceipt) { r.Requests = nil })
	noNegativeControl := oracleReceiptFixture(task.ID, true, func(r *oracleReceipt) { r.NegativeControl = nil })
	noNCAssertion := oracleReceiptFixture(task.ID, true, func(r *oracleReceipt) {
		r.Assertions = []oracleReceiptAssertion{{ID: "unauth_2xx", Pass: true}}
	})
	badNonce := oracleReceiptFixture(task.ID, true, func(r *oracleReceipt) { r.NegativeControl.Nonce = "NOTHEX" })
	writeMethod := oracleReceiptFixture(task.ID, true, func(r *oracleReceipt) {
		r.Method = "POST"
		for i := range r.Requests {
			r.Requests[i].Method = "POST"
		}
	})
	badVerdictAuth := authBoundaryReceiptFixture(task.ID, false, func(r *oracleReceipt) { r.Verdict = OracleVerdictVulnerable })
	unsigned := unsignedOracleReceiptJSON(task.ID, true, nil, "")
	forgedShell := `{"oracleId":"unauth-exposure","version":1,"verdict":"vulnerable"}`

	bad := []struct {
		name    string
		method  string
		result  string
		details string
		substr  string
	}{
		{"custom-http method", "oracle:custom-http:v1", "verified", validBola, "not a built-in oracle"},
		{"bare custom-http", "custom-http", "verified", validBola, "not a built-in oracle"},
		{"unknown oracle method", "oracle:bola-diff:v2", "verified", validBola, "not a built-in oracle"},
		{"empty method defaults to cross_artifact_check", "", "verified", validBola, "not a built-in oracle"},
		{"missing receipt", "oracle:bola-diff:v1", "verified", "", "requires the JSON oracle receipt"},
		{"invalid receipt json", "oracle:bola-diff:v1", "verified", "not-json", "must be the JSON oracle receipt"},
		{"receipt oracle mismatch", "oracle:bola-diff:v1", "verified", validUnauth, "receipt oracleId"},
		{"receipt wrong version", OracleMethod(OracleUnauthExposure), "verified", badVersion, "receipt version"},
		{"invalid verdict for oracle", OracleMethod(OracleAuthBoundary), "verified", badVerdictAuth, "not valid for oracle"},
		{"verified with insufficient verdict", OracleMethod(OracleUnauthExposure), "verified", failedUnauth, "requires a positive oracle verdict"},
		{"insufficient with vulnerable verdict", OracleMethod(OracleUnauthExposure), "insufficient", validUnauth, "conflicts with positive oracle verdict"},
		{"contradicted with vulnerable verdict", OracleMethod(OracleUnauthExposure), "contradicted", validUnauth, "conflicts with positive oracle verdict"},
		{"bypass observed cannot verify", OracleMethod(OracleAuthBoundary), "verified", authBypass, "requires a positive oracle verdict"},
		{"tampered receipt digest", OracleMethod(OracleUnauthExposure), "verified", tampered, "digest is missing or invalid"},
		{"missing receipt digest", OracleMethod(OracleUnauthExposure), "verified", unsigned, "digest is missing or invalid"},
		{"wrong taskId", OracleMethod(OracleUnauthExposure), "verified", wrongTask, "does not match verification task"},
		{"empty-shell receipt", OracleMethod(OracleUnauthExposure), "verified", forgedShell, "does not match verification task"},
		{"receipt with no assertions", OracleMethod(OracleUnauthExposure), "verified", noAssertions, "has no assertions"},
		{"verified receipt with a failing assertion", OracleMethod(OracleUnauthExposure), "verified", failingAssertion, "requires every assertion to pass"},
		{"insufficient verdict with all assertions passing", OracleMethod(OracleUnauthExposure), "insufficient", allPassInsufficient, "inconsistent with all"},
		{"receipt with no recorded probes", OracleMethod(OracleUnauthExposure), "verified", noProbes, "recorded probes"},
		{"receipt with no negative control", OracleMethod(OracleUnauthExposure), "verified", noNegativeControl, "negativeControl"},
		{"receipt missing negative_control assertion", OracleMethod(OracleUnauthExposure), "verified", noNCAssertion, "missing the negative_control assertion"},
		{"auth-boundary receipt missing admin_negative_control assertion", OracleMethod(OracleAuthBoundary), "verified", authBoundaryReceiptFixture(task.ID, true, func(r *oracleReceipt) {
			r.Assertions = []oracleReceiptAssertion{{ID: "admin_2xx", Pass: true}}
		}), "missing the admin_negative_control assertion"},
		{"receipt with invalid nonce", OracleMethod(OracleUnauthExposure), "verified", badNonce, "nonce"},
		{"receipt with write method", OracleMethod(OracleUnauthExposure), "verified", writeMethod, "not a read method"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			_, verr := store.RecordEvidenceVerification(ctx, EvidenceVerification{
				TaskID: task.ID, EvidenceID: ev.ID, VerifiedBy: VerifierDeterministicRule,
				Method: tc.method, Result: tc.result, Details: tc.details,
			})
			if verr == nil || !strings.Contains(verr.Error(), tc.substr) {
				t.Fatalf("RecordEvidenceVerification error = %v, want substring %q", verr, tc.substr)
			}
		})
	}
	// None of the rejected rows may have been stored, and the evidence must not
	// be verified.
	verifications, err := store.ListEvidenceVerifications(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(verifications) != 0 {
		t.Fatalf("rejected deterministic rows were persisted: %+v", verifications)
	}
	truth, err := store.EvaluateFindingVerification(ctx, Finding{ID: "fnd_none", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	if truth.Verified {
		t.Fatalf("evidence should not be verified after rejected rows: %+v", truth)
	}

	// Service-layer entry point rejects the same custom method before writing.
	svc := NewService(store)
	if _, serr := svc.RecordTrustedEvidenceVerification(ctx, EvidenceVerification{
		TaskID: task.ID, EvidenceID: ev.ID, VerifiedBy: VerifierDeterministicRule,
		Method: "oracle:custom-http:v1", Result: "verified",
		Details: validBola,
	}); serr == nil || !strings.Contains(serr.Error(), "not a built-in oracle") {
		t.Fatalf("service accepted custom-http oracle: %v", serr)
	}

	// A valid built-in oracle row is accepted and flips evidence status.
	if _, err := store.RecordEvidenceVerification(ctx, EvidenceVerification{
		TaskID: task.ID, EvidenceID: ev.ID, VerifiedBy: VerifierDeterministicRule,
		Method: OracleMethod(OracleBolaDiff), Result: "verified",
		Details: validBola,
	}); err != nil {
		t.Fatalf("valid oracle row rejected: %v", err)
	}
	if got := rawEvidenceStatus(t, store, ev.ID); got != "verified" {
		t.Fatalf("evidence verification_status = %q, want verified", got)
	}
	// The auth-boundary oracle's control verdict (boundary_enforced) is accepted
	// as a valid trusted control verification row too.
	if _, err := store.RecordEvidenceVerification(ctx, EvidenceVerification{
		TaskID: task.ID, EvidenceID: ev.ID, VerifiedBy: VerifierDeterministicRule,
		Method: OracleMethod(OracleAuthBoundary), Result: "verified",
		Details: authEnforced,
	}); err != nil {
		t.Fatalf("valid auth-boundary control row rejected: %v", err)
	}
	// A later trusted contradiction using a valid built-in oracle method +
	// non-positive receipt is still representable for operator-style corrections.
	if _, err := store.RecordEvidenceVerification(ctx, EvidenceVerification{
		TaskID: task.ID, EvidenceID: ev.ID, VerifiedBy: VerifierDeterministicRule,
		Method: OracleMethod(OracleUnauthExposure), Result: "contradicted",
		Details: failedUnauth,
	}); err != nil {
		t.Fatalf("trusted oracle contradiction rejected: %v", err)
	}
	if got := rawEvidenceStatus(t, store, ev.ID); got != "contradicted" {
		t.Fatalf("evidence verification_status = %q, want contradicted", got)
	}

	// verifier_agent (advisory) and operator rows are not method-whitelisted.
	if _, err := store.RecordEvidenceVerification(ctx, EvidenceVerification{
		TaskID: task.ID, EvidenceID: ev.ID, VerifiedBy: "verifier_agent",
		Method: "oracle:custom-http:v1", Result: "verified", Details: "advisory llm claim",
	}); err != nil {
		t.Fatalf("advisory verifier_agent row should still be recordable: %v", err)
	}
	if _, err := store.RecordEvidenceVerification(ctx, EvidenceVerification{
		TaskID: task.ID, EvidenceID: ev.ID, VerifiedBy: VerifierOperator,
		Method: "manual_review", Result: "verified", Details: "operator checked",
	}); err != nil {
		t.Fatalf("operator row with arbitrary method should be accepted: %v", err)
	}
	if got := rawEvidenceStatus(t, store, ev.ID); got != "verified" {
		t.Fatalf("operator verification should supersede contradiction: %q", got)
	}
}

func TestOracleEvidenceIDDeterministic(t *testing.T) {
	a := OracleEvidenceID("tsk_1", "fnd_1", OracleBolaDiff, "GET", "http://x/api/v1/invoices/1001")
	b := OracleEvidenceID("tsk_1", "fnd_1", OracleBolaDiff, "get", "http://x/api/v1/invoices/1001")
	if a != b {
		t.Fatalf("evidence id should ignore method case: %q vs %q", a, b)
	}
	if !strings.HasPrefix(a, "evd_or_") || len(a) != len("evd_or_")+24 {
		t.Fatalf("evidence id format = %q", a)
	}
	variants := []string{
		OracleEvidenceID("tsk_2", "fnd_1", OracleBolaDiff, "GET", "http://x/api/v1/invoices/1001"),
		OracleEvidenceID("tsk_1", "fnd_2", OracleBolaDiff, "GET", "http://x/api/v1/invoices/1001"),
		OracleEvidenceID("tsk_1", "fnd_1", OracleUnauthExposure, "GET", "http://x/api/v1/invoices/1001"),
		OracleEvidenceID("tsk_1", "fnd_1", OracleBolaDiff, "GET", "http://x/api/v1/invoices/1002"),
		OracleEvidenceID("tsk_1", "fnd_1", OracleBolaDiff, "HEAD", "http://x/api/v1/invoices/1001"),
	}
	for _, v := range variants {
		if v == a {
			t.Fatalf("evidence ids should differ across key components, got %q twice", v)
		}
	}
	// Auth-boundary control evidence is keyed without a finding.
	ctrl := OracleEvidenceID("tsk_1", "", OracleAuthBoundary, "GET", "http://x/api/v1/admin/users")
	if ctrl == a {
		t.Fatalf("auth-boundary control evidence id must differ from finding evidence")
	}
}

// TestUpsertOracleEvidenceReusesRowForSameFindingAndOracle verifies reruns reuse
// one evidence item per (task, finding, oracle, target): content/meta refresh,
// links survive, creation time is stable, and cross-task writes are refused.
func TestUpsertOracleEvidenceReusesRowForSameFindingAndOracle(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "oracle upsert"})
	if err != nil {
		t.Fatal(err)
	}
	finding, err := store.CreateFinding(ctx, Finding{TaskID: task.ID, Title: "BOLA", Severity: SeverityHigh, Status: FindingCandidate})
	if err != nil {
		t.Fatal(err)
	}
	evID := OracleEvidenceID(task.ID, finding.ID, OracleBolaDiff, "GET", "http://127.0.0.1/api/v1/invoices/1001")
	firstReceipt := `{"oracleId":"bola-diff","version":1,"verdict":"vulnerable"}`
	first := Evidence{
		ID: evID, TaskID: task.ID, FindingID: finding.ID, Kind: EvidenceAuthMatrix,
		Category: EvidenceCategoryFindingProof, Title: "oracle run 1", Claim: "first",
		Content: firstReceipt, SourceTool: OracleEvidenceSourcePrefix + OracleBolaDiff,
		Trust: TrustTarget,
		Meta: &EvidenceMeta{
			Matrix: &EvidenceMatrixMeta{Method: "GET", URL: "http://127.0.0.1/api/v1/invoices/1001", Summary: "first"},
			Oracle: json.RawMessage(firstReceipt),
		},
	}
	saved, err := store.UpsertOracleEvidence(ctx, first)
	if err != nil {
		t.Fatalf("first UpsertOracleEvidence: %v", err)
	}
	if saved.ID != evID {
		t.Fatalf("saved id = %q, want deterministic %q", saved.ID, evID)
	}
	if err := store.LinkEvidence(ctx, EvidenceLink{EvidenceID: evID, TargetKind: "finding", TargetID: finding.ID, Relation: "supports", CreatedBy: "run_oracle"}); err != nil {
		t.Fatal(err)
	}
	before, err := store.ListEvidence(ctx, task.ID, "", 50)
	if err != nil || len(before) != 1 {
		t.Fatalf("ListEvidence after first upsert = %d (err %v), want 1", len(before), err)
	}
	firstCreated := before[0].CreatedAt

	// Rerun after a fix: same id, new receipt content; one row only.
	secondReceipt := `{"oracleId":"bola-diff","version":1,"verdict":"insufficient"}`
	second := first
	second.Title = "oracle run 2"
	second.Claim = "second"
	second.Content = secondReceipt
	second.Meta = &EvidenceMeta{
		Matrix: &EvidenceMatrixMeta{Method: "GET", URL: "http://127.0.0.1/api/v1/invoices/1001", Summary: "second"},
		Oracle: json.RawMessage(secondReceipt),
	}
	if _, err := store.UpsertOracleEvidence(ctx, second); err != nil {
		t.Fatalf("second UpsertOracleEvidence: %v", err)
	}
	after, err := store.ListEvidence(ctx, task.ID, "", 50)
	if err != nil || len(after) != 1 {
		t.Fatalf("ListEvidence after rerun = %d (err %v), want 1 reused row", len(after), err)
	}
	if after[0].ID != evID || after[0].Title != "oracle run 2" || after[0].Content != secondReceipt {
		t.Fatalf("rerun did not refresh the reused evidence row: %+v", after[0])
	}
	if !after[0].CreatedAt.Equal(firstCreated) {
		t.Fatalf("rerun changed created_at: %v -> %v", firstCreated, after[0].CreatedAt)
	}
	if after[0].Meta == nil || after[0].Meta.Matrix == nil || after[0].Meta.Matrix.Summary != "second" || string(after[0].Meta.Oracle) != secondReceipt {
		t.Fatalf("rerun did not refresh matrix/oracle meta: %+v", after[0].Meta)
	}
	links, err := store.ListEvidenceLinksForTarget(ctx, "finding", finding.ID)
	if err != nil || len(links) != 1 || links[0].EvidenceID != evID {
		t.Fatalf("supports link should survive evidence reuse: %+v (err %v)", links, err)
	}

	// Another task may never overwrite this evidence id.
	otherTask, err := store.CreateTask(ctx, CreateTaskInput{Goal: "other task"})
	if err != nil {
		t.Fatal(err)
	}
	cross := first
	cross.TaskID = otherTask.ID
	cross.FindingID = ""
	if _, err := store.UpsertOracleEvidence(ctx, cross); err == nil || !strings.Contains(err.Error(), "belongs to another task") {
		t.Fatalf("cross-task upsert error = %v, want belongs-to-another-task", err)
	}
}

// TestReadTimeWhitelistIgnoresForgedLegacyDeterministicRow: even if a row with
// a non-whitelisted deterministic_rule method is injected directly into the
// ledger (legacy DB / tampered bundle), the read-time authority does not count
// it. Together with the write-time rejection this closes both paths.
func TestReadTimeWhitelistIgnoresForgedLegacyDeterministicRow(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "forged deterministic row"})
	if err != nil {
		t.Fatal(err)
	}
	finding, err := store.CreateFinding(ctx, Finding{TaskID: task.ID, Title: "Forged", Severity: SeverityHigh, Status: FindingCandidate})
	if err != nil {
		t.Fatal(err)
	}
	ev := addAuthorityEvidence(t, store, task.ID, "forged proof")
	linkFindingEvidence(t, store, finding.ID, ev.ID)

	forged := EvidenceVerification{
		ID: "ver_forged_custom", TaskID: task.ID, EvidenceID: ev.ID,
		VerifiedBy: VerifierDeterministicRule, Method: "oracle:custom-http:v1", Result: "verified",
		Details: `{"oracleId":"custom-http","version":1,"verdict":"vulnerable"}`,
	}
	if TrustedVerificationRow(forged) {
		t.Fatal("custom-http deterministic row must not be trusted at read time")
	}
	if _, err := store.DB().ExecContext(ctx, `INSERT INTO evidence_verifications
		(id, task_id, evidence_id, criterion_id, verifier_run_id, verified_by, method, result, details, created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?)`,
		forged.ID, forged.TaskID, forged.EvidenceID, "", "", forged.VerifiedBy, forged.Method,
		forged.Result, forged.Details, time.Now().UnixMilli()); err != nil {
		t.Fatalf("inject forged row: %v", err)
	}
	truth, err := store.EvaluateFindingVerification(ctx, finding)
	if err != nil {
		t.Fatal(err)
	}
	if truth.Verified || truth.Level != VerificationCandidate {
		t.Fatalf("forged deterministic_rule custom method must not verify at read time: %+v", truth)
	}
	if len(truth.UnverifiedEvidenceIDs) != 1 || truth.UnverifiedEvidenceIDs[0] != ev.ID {
		t.Fatalf("evidence should be reported unverified, got %+v", truth)
	}
	gate, err := store.EvaluateGoalGate(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gate.Allowed {
		t.Fatalf("goal gate must not allow a task whose only verified claim is a forged custom oracle row: %+v", gate)
	}
	// A valid built-in oracle row still supersedes and verifies.
	verifyEvidence(t, store, task.ID, ev.ID, "deterministic_rule", "verified")
	truth, _ = store.EvaluateFindingVerification(ctx, finding)
	if !truth.Verified {
		t.Fatalf("a valid built-in oracle row after the forged one should verify: %+v", truth)
	}
}
