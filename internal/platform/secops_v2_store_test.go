package platform

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestSecOpsV2Migration21AndIdentityLifecycle(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "platform.db")
	store, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()

	var appliedV21 int
	if err := store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM platform_migrations WHERE version = 21`).Scan(&appliedV21); err != nil {
		t.Fatalf("query platform_migrations v21: %v", err)
	}
	if appliedV21 != 1 {
		t.Fatalf("expected migration v21 applied once, got %d", appliedV21)
	}

	task, err := store.CreateTask(ctx, CreateTaskInput{
		Name:  "SecOps v2 Identity & Provenance",
		Goal:  "Verify identity canary lifecycle and provenance checks",
		Scope: []string{"api.acme.test"},
	})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}

	// 1. Create identity with canary + tenant + renewal recipe; default SessionVersion=1.
	ident, err := store.UpsertIdentity(ctx, Identity{
		TaskID:            task.ID,
		RoleName:          "tenant_a_user",
		Tenant:            "tenant_a",
		Kind:              "bearer",
		Headers:           map[string]string{"Authorization": "Bearer tok_v1"},
		CanaryURL:         "https://api.acme.test/api/v1/me",
		ExpectedStatus:    200,
		ExpectedMarker:    `"tenant":"tenant_a"`,
		RenewalRecipeJSON: `{"method":"POST","url":"https://api.acme.test/auth/refresh"}`,
		Valid:             true,
		Source:            "operator",
	})
	if err != nil {
		t.Fatalf("UpsertIdentity initial: %v", err)
	}
	if ident.SessionVersion != 1 {
		t.Fatalf("SessionVersion = %d, want 1", ident.SessionVersion)
	}
	if ident.Tenant != "tenant_a" || ident.CanaryURL != "https://api.acme.test/api/v1/me" || ident.ExpectedStatus != 200 {
		t.Fatalf("unexpected identity lifecycle metadata: %+v", ident)
	}
	if !ident.LastVerifiedAt.IsZero() {
		t.Fatalf("expected zero LastVerifiedAt before first check, got %v", ident.LastVerifiedAt)
	}

	// 2. RecordIdentityCheck: failed canary without session bump, then renewed with bump.
	expired, err := store.RecordIdentityCheck(ctx, task.ID, "tenant_a_user", false, false)
	if err != nil {
		t.Fatalf("RecordIdentityCheck(false, false): %v", err)
	}
	if expired.Valid || expired.SessionVersion != 1 || expired.LastVerifiedAt.IsZero() {
		t.Fatalf("unexpected post-expiry identity state: %+v", expired)
	}

	renewed, err := store.RecordIdentityCheck(ctx, task.ID, "tenant_a_user", true, true)
	if err != nil {
		t.Fatalf("RecordIdentityCheck(true, true): %v", err)
	}
	if !renewed.Valid || renewed.SessionVersion != 2 || renewed.LastVerifiedAt.IsZero() {
		t.Fatalf("unexpected post-renewal identity state: %+v", renewed)
	}

	// 3. Backward-compatible UpsertIdentity caller (legacy caller omitting new fields)
	// MUST preserve Tenant, CanaryURL, ExpectedStatus, ExpectedMarker, RenewalRecipeJSON,
	// SessionVersion, and LastVerifiedAt!
	updatedLegacy, err := store.UpsertIdentity(ctx, Identity{
		TaskID:   task.ID,
		RoleName: "tenant_a_user",
		Kind:     "bearer",
		Headers:  map[string]string{"Authorization": "Bearer tok_v2"},
		Valid:    true,
	})
	if err != nil {
		t.Fatalf("UpsertIdentity legacy caller: %v", err)
	}
	if updatedLegacy.Headers["Authorization"] != "Bearer tok_v2" {
		t.Fatalf("headers not updated: %+v", updatedLegacy.Headers)
	}
	if updatedLegacy.Tenant != "tenant_a" ||
		updatedLegacy.CanaryURL != "https://api.acme.test/api/v1/me" ||
		updatedLegacy.ExpectedStatus != 200 ||
		updatedLegacy.ExpectedMarker != `"tenant":"tenant_a"` ||
		updatedLegacy.RenewalRecipeJSON != `{"method":"POST","url":"https://api.acme.test/auth/refresh"}` ||
		updatedLegacy.SessionVersion != 2 ||
		updatedLegacy.LastVerifiedAt.IsZero() {
		t.Fatalf("legacy UpsertIdentity clobbered v21 lifecycle fields: %+v", updatedLegacy)
	}
}

func TestVerifyFactProvenance(t *testing.T) {
	ctx := context.Background()
	store, err := Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()

	taskA, err := store.CreateTask(ctx, CreateTaskInput{Goal: "Task A", Scope: []string{"a.example.test"}})
	if err != nil {
		t.Fatalf("CreateTask A: %v", err)
	}
	taskB, err := store.CreateTask(ctx, CreateTaskInput{Goal: "Task B", Scope: []string{"b.example.test"}})
	if err != nil {
		t.Fatalf("CreateTask B: %v", err)
	}

	// Empty evidenceRef -> unverified_claim without error.
	tier, ref, sum, err := store.VerifyFactProvenance(ctx, taskA.ID, "", "")
	if err != nil || tier != "unverified_claim" || ref != "" || sum != "" {
		t.Fatalf("empty ref: got (%q, %q, %q, %v), want (unverified_claim, '', '', nil)", tier, ref, sum, err)
	}

	// 1. Traffic provenance (positive, missing literal rejection, cross-task rejection).
	tr, err := store.RecordTraffic(ctx, Traffic{
		TaskID:          taskA.ID,
		Method:          "GET",
		URL:             "https://a.example.test/api/v1/admin/config",
		StatusCode:      200,
		ResponseHeaders: "Content-Type: application/json\nX-Debug-Cluster: prod-eu-west-1",
		ResponseBody:    `{"feature_flag":"internal_billing_v2","debug":true}`,
	})
	if err != nil {
		t.Fatalf("RecordTraffic: %v", err)
	}
	tier, ref, sum, err = store.VerifyFactProvenance(ctx, taskA.ID, tr.ID, "internal_billing_v2")
	if err != nil || tier != "verified_fact" || ref != tr.ID || len(sum) != 64 {
		t.Fatalf("VerifyFactProvenance traffic positive failed: tier=%q ref=%q sum=%q err=%v", tier, ref, sum, err)
	}
	if _, _, _, err := store.VerifyFactProvenance(ctx, taskA.ID, tr.ID, "FABRICATED_SECRET_KEY"); err == nil {
		t.Fatal("expected fabricated literal to be rejected on traffic provenance")
	}
	if _, _, _, err := store.VerifyFactProvenance(ctx, taskB.ID, tr.ID, "internal_billing_v2"); err == nil {
		t.Fatal("expected cross-task traffic provenance reference to be rejected")
	}

	// 2. Artifact provenance (cold CAS file).
	art, err := store.SaveArtifact(ctx, Artifact{
		TaskID:   taskA.ID,
		ToolName: "nmap",
		Kind:     "raw_output",
	}, []byte("PORT 6379/tcp open redis Redis keyspace 7.2.4"))
	if err != nil {
		t.Fatalf("SaveArtifact: %v", err)
	}
	tier, ref, sum, err = store.VerifyFactProvenance(ctx, taskA.ID, art.ID, "Redis keyspace 7.2.4")
	if err != nil || tier != "verified_fact" || ref != art.ID || len(sum) != 64 {
		t.Fatalf("VerifyFactProvenance artifact positive failed: tier=%q ref=%q sum=%q err=%v", tier, ref, sum, err)
	}
	if _, _, _, err := store.VerifyFactProvenance(ctx, taskA.ID, art.ID, "PostgreSQL 16.1"); err == nil {
		t.Fatal("expected absent literal on artifact to be rejected")
	}
	if _, _, _, err := store.VerifyFactProvenance(ctx, taskB.ID, art.ID, "Redis keyspace 7.2.4"); err == nil {
		t.Fatal("expected cross-task artifact reference to be rejected")
	}

	// 3. Evidence provenance (including oversized >16KiB CAS-offloaded evidence!).
	largePayload := strings.Repeat("header-line\n", 2000) + " tail_marker=CANARY_PROOF_99182"
	ev, err := store.AddEvidence(ctx, Evidence{
		TaskID:  taskA.ID,
		Kind:    EvidenceCommand,
		Title:   "Large command output",
		Content: largePayload,
		Trust:   TrustTarget,
	})
	if err != nil {
		t.Fatalf("AddEvidence: %v", err)
	}
	tier, ref, sum, err = store.VerifyFactProvenance(ctx, taskA.ID, ev.ID, "CANARY_PROOF_99182")
	if err != nil || tier != "verified_fact" || ref != ev.ID || len(sum) != 64 {
		t.Fatalf("VerifyFactProvenance large evidence failed: tier=%q ref=%q sum=%q err=%v", tier, ref, sum, err)
	}
	if _, _, _, err := store.VerifyFactProvenance(ctx, taskA.ID, ev.ID, "NON_EXISTENT_MARKER"); err == nil {
		t.Fatal("expected absent literal on evidence to be rejected")
	}
	if _, _, _, err := store.VerifyFactProvenance(ctx, taskB.ID, ev.ID, "CANARY_PROOF_99182"); err == nil {
		t.Fatal("expected cross-task evidence reference to be rejected")
	}
}

func TestTrafficResourceIDDataflowGraph(t *testing.T) {
	ctx := context.Background()
	store, err := Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()

	task, err := store.CreateTask(ctx, CreateTaskInput{
		Goal:  "Cross-role BOLA discovery",
		Scope: []string{"shop.example.test"},
	})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}

	if _, err := store.UpsertIdentity(ctx, Identity{TaskID: task.ID, RoleName: "alice", Tenant: "org_alpha", Kind: "bearer", Valid: true}); err != nil {
		t.Fatalf("UpsertIdentity alice: %v", err)
	}
	if _, err := store.UpsertIdentity(ctx, Identity{TaskID: task.ID, RoleName: "bob", Tenant: "org_beta", Kind: "bearer", Valid: true}); err != nil {
		t.Fatalf("UpsertIdentity bob: %v", err)
	}

	// Unit check on ExtractResourceIDsFromJSON: filters booleans/status words, infers types, caps at 32.
	extracted := ExtractResourceIDsFromJSON("https://shop.example.test/api/v1/orders", `{
		"data": {
			"orders": [
				{"id": "ord_9001", "customerId": "cust_77", "invoice_uuid": "550e8400-e29b-41d4-a716-446655440000", "valid": true, "paid": false},
				{"id": "ok", "uid": "pending", "order_id": ""}
			]
		}
	}`)
	if len(extracted) != 3 {
		t.Fatalf("expected 3 valid resource IDs extracted, got %d: %+v", len(extracted), extracted)
	}
	byField := map[string]ResourceObject{}
	for _, item := range extracted {
		byField[item.FieldName] = item
	}
	if byField["id"].ObjectType != "order" || byField["id"].ObservedID != "ord_9001" {
		t.Fatalf("unexpected id extraction: %+v", byField["id"])
	}
	if byField["customerId"].ObjectType != "customer" || byField["customerId"].ObservedID != "cust_77" {
		t.Fatalf("unexpected customerId extraction: %+v", byField["customerId"])
	}
	if byField["invoice_uuid"].ObjectType != "invoice" {
		t.Fatalf("unexpected invoice_uuid ObjectType: %+v", byField["invoice_uuid"])
	}

	// Record traffic for alice, bob, and unauth -> automatic extraction hook!
	trAlice, err := store.RecordTraffic(ctx, Traffic{
		TaskID:       task.ID,
		Method:       "GET",
		URL:          "https://shop.example.test/api/v1/orders",
		StatusCode:   200,
		IdentityRole: "alice",
		ResponseBody: `{"orders":[{"id":"ord_alice_101","organizationId":"org_alpha_1"},{"id":"ord_alice_102"}]}`,
	})
	if err != nil {
		t.Fatalf("RecordTraffic alice: %v", err)
	}
	_, err = store.RecordTraffic(ctx, Traffic{
		TaskID:       task.ID,
		Method:       "GET",
		URL:          "https://shop.example.test/api/v1/orders/202",
		StatusCode:   200,
		IdentityRole: "bob",
		ResponseBody: `{"id":"ord_bob_202","invoice_id":"inv_bob_88"}`,
	})
	if err != nil {
		t.Fatalf("RecordTraffic bob: %v", err)
	}
	_, err = store.RecordTraffic(ctx, Traffic{
		TaskID:       task.ID,
		Method:       "GET",
		URL:          "https://shop.example.test/api/v1/orders",
		StatusCode:   200,
		IdentityRole: "unauth",
		ResponseBody: `{"orders":[{"id":"ord_public_999"}]}`,
	})
	if err != nil {
		t.Fatalf("RecordTraffic unauth: %v", err)
	}

	aliceObjs, err := store.ListResourceObjects(ctx, task.ID, "alice", "order", 50)
	if err != nil {
		t.Fatalf("ListResourceObjects alice: %v", err)
	}
	if len(aliceObjs) != 2 {
		t.Fatalf("expected 2 alice order objects, got %d: %+v", len(aliceObjs), aliceObjs)
	}
	if aliceObjs[0].Tenant != "org_alpha" || aliceObjs[0].SourceTrafficID != trAlice.ID {
		t.Fatalf("expected tenant=org_alpha and trafficID=%s, got %+v", trAlice.ID, aliceObjs[0])
	}

	// CrossRoleCandidateIDs for bob asking for "order" candidates must return alice's orders,
	// excluding bob's own IDs and excluding "unauth"!
	forBob, err := store.CrossRoleCandidateIDs(ctx, task.ID, "bob", "order", 50)
	if err != nil {
		t.Fatalf("CrossRoleCandidateIDs for bob: %v", err)
	}
	if len(forBob) != 2 {
		t.Fatalf("expected 2 cross-role order IDs for bob, got %d: %+v", len(forBob), forBob)
	}
	for _, c := range forBob {
		if c.RoleName != "alice" {
			t.Fatalf("unexpected role %q in bob's cross-role candidates: %+v", c.RoleName, c)
		}
	}

	// CrossRoleCandidateIDs for alice matching field_name hint "invoice_id" must return bob's inv_bob_88.
	forAliceInv, err := store.CrossRoleCandidateIDs(ctx, task.ID, "alice", "invoice_id", 50)
	if err != nil {
		t.Fatalf("CrossRoleCandidateIDs for alice invoice_id: %v", err)
	}
	if len(forAliceInv) != 1 || forAliceInv[0].ObservedID != "inv_bob_88" || forAliceInv[0].RoleName != "bob" {
		t.Fatalf("expected bob's inv_bob_88 for alice, got %+v", forAliceInv)
	}
}

func TestSemVerAndDependencyVulnMatcher(t *testing.T) {
	cases := []struct {
		ver   string
		rng   string
		match bool
	}{
		{"4.17.20", "<4.17.21", true},
		{"4.17.21", "<4.17.21", false},
		{"v1.2", ">=1.2.0 <1.3.0", true},
		{"1.2.5", "^1.2.0", true},
		{"2.0.0", "^1.2.0", false},
		{"2.0.0-alpha.1", "^1.2.0", false},
		{"0.2.5", "^0.2.1", true},
		{"0.3.0", "^0.2.1", false},
		{"1.4.9", "~1.4.2", true},
		{"1.5.0", "~1.4.2", false},
		{"6.2.0", "<5.7.2 || >=6.0.0 <6.3.1 || >=7.0.0 <7.5.2", true},
		{"6.3.1", "<5.7.2 || >=6.0.0 <6.3.1 || >=7.0.0 <7.5.2", false},
		{"14.2.20", ">=11.1.4 <12.3.5 || >=13.0.0 <13.5.9 || >=14.0.0 <14.2.25 || >=15.0.0 <15.2.3", true},
		{"14.2.25", ">=11.1.4 <12.3.5 || >=13.0.0 <13.5.9 || >=14.0.0 <14.2.25 || >=15.0.0 <15.2.3", false},
		{"1.3.4", ">= 1.0.0, <= 1.4.0", true},
	}
	for _, tc := range cases {
		got, err := CheckSemVerRange(tc.ver, tc.rng)
		if err != nil {
			t.Fatalf("CheckSemVerRange(%q, %q) unexpected error: %v", tc.ver, tc.rng, err)
		}
		if got != tc.match {
			t.Fatalf("CheckSemVerRange(%q, %q) = %v, want %v", tc.ver, tc.rng, got, tc.match)
		}
	}
	if _, err := CheckSemVerRange("not-a-version", "<1.0.0"); err == nil {
		t.Fatal("expected invalid version error")
	}
	if _, err := CheckSemVerRange("1.0.0", "<1.0.0 || >=bad"); err == nil {
		t.Fatal("expected invalid OR branch error")
	}

	// Parse all 5 manifest formats.
	pkgDeps, err := ParseDependencyManifest("web/package.json", `{
		"dependencies": {"lodash": "^4.17.20", "next": "14.2.10", "safe-pkg": "workspace:*"},
		"devDependencies": {"minimist": "~1.2.5"}
	}`)
	if err != nil || len(pkgDeps) != 3 {
		t.Fatalf("ParseDependencyManifest package.json: got %d (%+v), err=%v", len(pkgDeps), pkgDeps, err)
	}

	lockDeps, err := ParseDependencyManifest("package-lock.json", `{
		"lockfileVersion": 3,
		"packages": {
			"": {"name": "demo", "version": "1.0.0"},
			"node_modules/jsonwebtoken": {"version": "8.5.1"},
			"node_modules/axios": {"version": "1.6.2"}
		}
	}`)
	if err != nil || len(lockDeps) != 2 {
		t.Fatalf("ParseDependencyManifest package-lock.json: got %d (%+v), err=%v", len(lockDeps), lockDeps, err)
	}

	goDeps, err := ParseDependencyManifest("go.mod", `
module example.com/app

go 1.24

require (
	golang.org/x/net v0.15.0
	golang.org/x/crypto v0.14.0 // indirect
)

replace golang.org/x/crypto => golang.org/x/crypto v0.21.0
`)
	if err != nil || len(goDeps) != 2 {
		t.Fatalf("ParseDependencyManifest go.mod: got %d (%+v), err=%v", len(goDeps), goDeps, err)
	}

	pyDeps, err := ParseDependencyManifest("requirements.txt", `
# App dependencies
PyYAML==5.3.1 ; python_version >= "3.8"
Jinja2[i18n]==3.1.2
urllib3==2.0.7
`)
	if err != nil || len(pyDeps) != 3 {
		t.Fatalf("ParseDependencyManifest requirements.txt: got %d (%+v), err=%v", len(pyDeps), pyDeps, err)
	}

	compDeps, err := ParseDependencyManifest("composer.lock", `{
		"packages": [{"name": "monolog/monolog", "version": "v2.8.0"}],
		"packages-dev": [{"name": "phpunit/phpunit", "version": "9.5.10"}]
	}`)
	if err != nil || len(compDeps) != 2 {
		t.Fatalf("ParseDependencyManifest composer.lock: got %d (%+v), err=%v", len(compDeps), compDeps, err)
	}

	// Store custom advisory for composer + evaluate combined dependencies with builtins.
	ctx := context.Background()
	store, err := Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()

	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "SCA evaluation", Scope: []string{"example.test"}})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}

	if len(BuiltinVulnAdvisories()) < 12 {
		t.Fatalf("expected at least 12 builtin advisories, got %d", len(BuiltinVulnAdvisories()))
	}

	nAdv, err := store.UpsertVulnAdvisories(ctx, task.ID, []VulnAdvisory{
		{
			AdvisoryID:     "CUSTOM-COMPOSER-001",
			Ecosystem:      EcosystemComposer,
			PackageName:    "monolog/monolog",
			AffectedRanges: []string{">=2.0.0 <2.9.0"},
			Severity:       SeverityMedium,
			Title:          "Custom test advisory for monolog",
			CVEID:          "CVE-2022-99999",
			FixedVersion:   "2.9.0",
		},
	})
	if err != nil || nAdv != 1 {
		t.Fatalf("UpsertVulnAdvisories: n=%d err=%v", nAdv, err)
	}

	var allDeps []DependencyItem
	allDeps = append(allDeps, pkgDeps...)
	allDeps = append(allDeps, lockDeps...)
	allDeps = append(allDeps, goDeps...)
	allDeps = append(allDeps, pyDeps...)
	allDeps = append(allDeps, compDeps...)

	matches, err := store.EvaluateDependencies(ctx, task.ID, allDeps, true)
	if err != nil {
		t.Fatalf("EvaluateDependencies: %v", err)
	}

	// Expected hits:
	// - npm: lodash 4.17.20, next 14.2.10, minimist 1.2.5, jsonwebtoken 8.5.1 (axios 1.6.2 is fixed!)
	// - go: golang.org/x/net 0.15.0 (golang.org/x/crypto was replaced to 0.21.0 so NOT vulnerable!)
	// - pypi: pyyaml 5.3.1, jinja2 3.1.2 (urllib3 2.0.7 is fixed!)
	// - composer: monolog/monolog 2.8.0 (custom task advisory!)
	wantCVEs := map[string]bool{
		"CVE-2021-23337": true, // lodash
		"CVE-2025-29927": true, // next
		"CVE-2021-44906": true, // minimist
		"CVE-2022-23529": true, // jsonwebtoken
		"CVE-2023-44487": true, // golang.org/x/net
		"CVE-2020-14343": true, // pyyaml
		"CVE-2024-22195": true, // jinja2
		"CVE-2022-99999": true, // custom monolog
	}
	if len(matches) != len(wantCVEs) {
		t.Fatalf("EvaluateDependencies matches = %d, want %d: %+v", len(matches), len(wantCVEs), matches)
	}
	for _, m := range matches {
		if !wantCVEs[m.CVEID] {
			t.Fatalf("unexpected vulnerability match: %+v", m)
		}
	}
}

func TestExtractResourceIDsFromJSONVisitedNodesCap(t *testing.T) {
	// Build a ~62 KiB JSON array of 20,000 empty objects (well under the 256 KiB byte cap)
	// with one ID at element 0 and another ID after maxJSONNodesVisited (index 5000).
	var b strings.Builder
	b.Grow(70 * 1024)
	b.WriteString(`[{"id":"ord_front_1"}`)
	for i := 1; i < 20000; i++ {
		if i == 5000 {
			b.WriteString(`,{"id":"ord_tail_unreachable"}`)
		} else {
			b.WriteString(`,{}`)
		}
	}
	b.WriteString(`]`)

	got := ExtractResourceIDsFromJSON("https://shop.example.test/api/v1/orders", b.String())
	if len(got) != 1 || got[0].ObservedID != "ord_front_1" {
		t.Fatalf("expected visitedNodes cap (%d) to short-circuit after ord_front_1; got=%+v", maxJSONNodesVisited, got)
	}
}
