package platform

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildTrafficEvidencePreservesProvenanceAndCanonicalDigest(t *testing.T) {
	base := Traffic{
		ID:              "trf_prov_1",
		TaskID:          "tsk_prov_1",
		Method:          "GET",
		URL:             "https://api.acme.com/v1/invoices/1001?token=SECRET_Q_1",
		Host:            "api.acme.com",
		Path:            "/v1/invoices/1001",
		StatusCode:      200,
		DurationMS:      42,
		RequestHeaders:  "Accept: application/json\nAuthorization: Bearer LIVE_BEARER_TOKEN_1",
		ResponseHeaders: "Content-Type: application/json",
		ResponseBody:    `{"id":1001,"owner":"alice"}`,
		Source:          "traffic_replay_matrix",
		RuntimeID:       "rt_worker_1",
		ViaRuntimeID:    "rt_jump_1",
	}
	evLegacy := BuildTrafficEvidence(base, EvidenceCategoryFindingProof, "BOLA replay", "Cross-tenant read", `"owner":"alice"`)

	withProv := base
	withProv.ProxyProfile = "  corp-burp  "
	withProv.IdentityRole = "  attacker_bob  "
	evProv := BuildTrafficEvidence(withProv, EvidenceCategoryFindingProof, "BOLA replay", "Cross-tenant read", `"owner":"alice"`)

	if evProv.Meta == nil || evProv.Meta.HTTP == nil {
		t.Fatal("expected structured EvidenceHTTPMeta")
	}
	if evProv.Meta.HTTP.ProxyProfile != "corp-burp" {
		t.Fatalf("ProxyProfile = %q, want %q", evProv.Meta.HTTP.ProxyProfile, "corp-burp")
	}
	if evProv.Meta.HTTP.IdentityRole != "attacker_bob" {
		t.Fatalf("IdentityRole = %q, want %q", evProv.Meta.HTTP.IdentityRole, "attacker_bob")
	}
	if evProv.Content != evLegacy.Content {
		t.Fatalf("CanonicalHTTPProofContent changed when ProxyProfile/IdentityRole were added:\ngot:  %q\nwant: %q", evProv.Content, evLegacy.Content)
	}
	if sha256Hex([]byte(evProv.Content)) != sha256Hex([]byte(evLegacy.Content)) {
		t.Fatal("SHA-256 digest of CanonicalHTTPProofContent must stay 100% identical")
	}
	if strings.Contains(evProv.Content, "LIVE_BEARER_TOKEN_1") || strings.Contains(evProv.Content, "SECRET_Q_1") {
		t.Fatalf("expected credentials redacted in canonical content: %s", evProv.Content)
	}
}

func TestGraphEvidenceDocumentMaterializationAndOracleAuthority(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)

	task, err := store.CreateTask(ctx, CreateTaskInput{
		Name:                 "Graph Evidence Test",
		Goal:                 "Verify BOLA and externalized evidence packets",
		Scope:                []string{"api.acme.com", "10.24.0.8"},
		DefaultProxyProfile:  "corp-proxy",
		AllowedProxyProfiles: []string{"corp-proxy"},
	})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}

	hostAsset, err := store.UpsertAsset(ctx, Asset{
		TaskID:     task.ID,
		Type:       AssetURL,
		Value:      "https://api.acme.com/api/v1/invoices/1001",
		URL:        "https://api.acme.com/api/v1/invoices/1001",
		RootDomain: "acme.com",
		Port:       443,
	})
	if err != nil {
		t.Fatalf("UpsertAsset: %v", err)
	}

	tr, err := store.AddTraffic(ctx, Traffic{
		TaskID:          task.ID,
		Method:          "GET",
		URL:             "https://api.acme.com/api/v1/invoices/1001",
		Host:            "api.acme.com",
		Path:            "/api/v1/invoices/1001",
		StatusCode:      200,
		DurationMS:      18,
		RequestHeaders:  "Authorization: Bearer SUPER_SECRET_JWT_999",
		ResponseHeaders: "Content-Type: application/json",
		ResponseBody:    `{"id":1001,"owner":"admin","amount":9500}`,
		ProxyProfile:    "corp-proxy",
		IdentityRole:    "analyst",
		RuntimeID:       "rt_recon",
		ViaRuntimeID:    "rt_relay",
	})
	if err != nil {
		t.Fatalf("AddTraffic: %v", err)
	}

	finding, err := store.CreateFinding(ctx, Finding{
		ID:       "fnd_oracle_fixture",
		TaskID:   task.ID,
		AssetID:  hostAsset.ID,
		Title:    "Cross-tenant BOLA on /api/v1/invoices/1001",
		Severity: SeverityHigh,
		Target:   "api.acme.com",
		URL:      "https://api.acme.com/api/v1/invoices/1001",
	})
	if err != nil {
		t.Fatalf("CreateFinding: %v", err)
	}

	evIn := BuildTrafficEvidence(tr, EvidenceCategoryFindingProof, "Invoice 1001 read as analyst", "Analyst read admin invoice", `"owner":"admin"`)
	evIn.FindingID = finding.ID
	evIn.RunID = "run_test_1"
	evIn.SessionID = "ses_test_1"
	ev, err := store.AddEvidence(ctx, evIn)
	if err != nil {
		t.Fatalf("AddEvidence: %v", err)
	}
	if err := store.LinkEvidence(ctx, EvidenceLink{
		EvidenceID: ev.ID,
		TargetKind: "finding",
		TargetID:   finding.ID,
		Relation:   EvidenceRelReproduces,
		Confidence: 0.95,
		CreatedBy:  "run_oracle",
	}); err != nil {
		t.Fatalf("LinkEvidence: %v", err)
	}

	// 1. Advisory verifier_agent row must NOT mark the evidence packet verified.
	if _, err := store.RecordEvidenceVerification(ctx, EvidenceVerification{
		TaskID:     task.ID,
		EvidenceID: ev.ID,
		VerifiedBy: "verifier_agent",
		Method:     "llm_review",
		Result:     "verified",
		Details:    "LLM thinks this looks vulnerable token=ADVISORY_SECRET_1",
	}); err != nil {
		t.Fatalf("RecordEvidenceVerification advisory: %v", err)
	}

	docCandidate, err := store.ReadEvidenceDocument(ctx, ev.ID)
	if err != nil {
		t.Fatalf("ReadEvidenceDocument candidate: %v", err)
	}
	if docCandidate.SchemaVersion != GraphEvidenceSchemaVersion {
		t.Fatalf("SchemaVersion = %q, want %q", docCandidate.SchemaVersion, GraphEvidenceSchemaVersion)
	}
	if docCandidate.Graph.ProxyProfile != "corp-proxy" || docCandidate.Graph.IdentityRole != "analyst" {
		t.Fatalf("unexpected graph provenance: %+v", docCandidate.Graph)
	}
	if docCandidate.Graph.FromRuntime != "rt_recon" || docCandidate.Graph.ViaRuntime != "rt_relay" {
		t.Fatalf("unexpected runtime hops: %+v", docCandidate.Graph)
	}
	if docCandidate.Graph.TargetHost != "api.acme.com" || docCandidate.Graph.TargetPort != 443 || docCandidate.Graph.TargetAssetID != hostAsset.ID {
		t.Fatalf("expected TargetHost=api.acme.com TargetPort=443 TargetAssetID=%s, got %+v", hostAsset.ID, docCandidate.Graph)
	}
	if docCandidate.Graph.Relation != EvidenceRelReproduces {
		t.Fatalf("Relation = %q, want %q", docCandidate.Graph.Relation, EvidenceRelReproduces)
	}
	if docCandidate.Verification.Truth.Verified {
		t.Fatalf("advisory verifier_agent must not verify evidence: %+v", docCandidate.Verification.Truth)
	}
	if len(docCandidate.Verification.Receipts) != 1 || docCandidate.Verification.Receipts[0].Trusted {
		t.Fatalf("expected 1 untrusted advisory receipt, got %+v", docCandidate.Verification.Receipts)
	}
	if strings.Contains(docCandidate.Verification.Receipts[0].Note, "ADVISORY_SECRET_1") {
		t.Fatalf("expected secret in advisory verification note to be redacted: %q", docCandidate.Verification.Receipts[0].Note)
	}

	// Verify disk materialization under engagements/<IssueKey>/evidence/<id>.json with 0600 mode.
	engDir, err := store.EngagementDir(ctx, task.ID)
	if err != nil {
		t.Fatalf("EngagementDir: %v", err)
	}
	diskPath := filepath.Join(engDir, "evidence", ev.ID+".json")
	info, err := os.Stat(diskPath)
	if err != nil {
		t.Fatalf("expected materialized evidence packet at %s: %v", diskPath, err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("evidence packet permissions = %o, want 0600", perm)
	}

	// 2. Record a genuine built-in deterministic oracle receipt; ReadEvidenceDocument must refresh & mark Verified=true.
	receiptJSON := bolaReceiptFixture(task.ID, true, nil)
	if _, err := store.RecordEvidenceVerification(ctx, EvidenceVerification{
		TaskID:     task.ID,
		EvidenceID: ev.ID,
		VerifiedBy: VerifierDeterministicRule,
		Method:     OracleMethod(OracleBolaDiff),
		Result:     "verified",
		Details:    receiptJSON,
	}); err != nil {
		t.Fatalf("RecordEvidenceVerification oracle: %v", err)
	}

	docVerified, err := store.ReadEvidenceDocument(ctx, ev.ID)
	if err != nil {
		t.Fatalf("ReadEvidenceDocument verified: %v", err)
	}
	if !docVerified.Verification.Truth.Verified || docVerified.Verification.Truth.VerifiedBy != VerifierDeterministicRule {
		t.Fatalf("expected deterministic_rule verified truth, got %+v", docVerified.Verification.Truth)
	}
	if len(docVerified.Verification.Receipts) != 2 {
		t.Fatalf("expected 2 receipts in chronological order, got %d", len(docVerified.Verification.Receipts))
	}
	trustedRec := docVerified.Verification.Receipts[1]
	if !trustedRec.Trusted || len(trustedRec.OracleReceipt) == 0 || trustedRec.Note != "" {
		t.Fatalf("expected trusted oracleReceipt JSON on second receipt, got %+v", trustedRec)
	}

	// 3. Large >16KiB evidence spills to CAS blob with ../../blobs/sha256/<ab>/<sha> relative path.
	largePayload := strings.Repeat("LARGE_PROOF_LINE_0123456789\n", 900)
	largeEv, err := store.AddEvidence(ctx, Evidence{
		TaskID:  task.ID,
		Kind:    EvidenceCommand,
		Title:   "Large command output",
		Content: largePayload,
		Host:    "10.24.0.8:6379",
		Trust:   TrustTarget,
	})
	if err != nil {
		t.Fatalf("AddEvidence large: %v", err)
	}
	if err := store.SyncEvidenceDocument(ctx, task.ID, largeEv.ID); err != nil {
		t.Fatalf("SyncEvidenceDocument large: %v", err)
	}
	largeDoc, err := store.ReadEvidenceDocument(ctx, largeEv.ID)
	if err != nil {
		t.Fatalf("ReadEvidenceDocument large: %v", err)
	}
	if largeDoc.Payload.Inline || largeDoc.Payload.BlobRef == "" {
		t.Fatalf("expected externalized CAS payload, got %+v", largeDoc.Payload)
	}
	wantRel := "../../blobs/sha256/" + largeDoc.Payload.BlobRef[:2] + "/" + largeDoc.Payload.BlobRef
	if largeDoc.Payload.BlobRelPath != wantRel {
		t.Fatalf("BlobRelPath = %q, want %q", largeDoc.Payload.BlobRelPath, wantRel)
	}
	resolvedBlob := filepath.Clean(filepath.Join(engDir, largeDoc.Payload.BlobRelPath))
	if _, err := os.Stat(resolvedBlob); err != nil {
		t.Fatalf("BlobRelPath %q did not resolve to real CAS blob (%s): %v", largeDoc.Payload.BlobRelPath, resolvedBlob, err)
	}

	// 4. SyncEvidenceDocument deletes the file if the evidence row is removed.
	if _, err := store.DB().ExecContext(ctx, `DELETE FROM evidence WHERE id = ?`, largeEv.ID); err != nil {
		t.Fatalf("delete evidence row: %v", err)
	}
	if err := store.SyncEvidenceDocument(ctx, task.ID, largeEv.ID); err != nil {
		t.Fatalf("SyncEvidenceDocument after delete: %v", err)
	}
	if _, err := os.Stat(filepath.Join(engDir, "evidence", largeEv.ID+".json")); !os.IsNotExist(err) {
		t.Fatalf("expected deleted evidence JSON file to be removed, stat err=%v", err)
	}
}

func TestTopologyFourZonesEndpointRollupAndBundleVerify(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	svc := NewService(store)

	// 0. Fleet-only fallback when workspace has zero tasks.
	emptySnap, err := store.BuildTopologySnapshot(ctx, "")
	if err != nil {
		t.Fatalf("BuildTopologySnapshot fleet-only: %v", err)
	}
	if !emptySnap.FleetOnly || len(emptySnap.Zones) != 4 || emptySnap.Zones[0].ID != ZoneControlPlane {
		t.Fatalf("unexpected fleet-only snapshot: %+v", emptySnap)
	}

	// Register remote worker (control_plane) and internal jumpbox relay (relays_and_proxies).
	if _, err := store.UpsertRuntime(ctx, RuntimeNode{
		ID:        "rt_recon_1",
		Name:      "recon-drone-1",
		Role:      "recon",
		Transport: "ws",
		Status:    "online",
		EgressIP:  "198.51.100.25",
	}); err != nil {
		t.Fatalf("UpsertRuntime recon: %v", err)
	}
	if _, err := store.UpsertRuntime(ctx, RuntimeNode{
		ID:            "rt_jumpbox",
		Name:          "corp-jumpbox",
		Role:          "relay",
		Transport:     "ssh-stdio",
		Status:        "online",
		InternalCIDRs: []string{"10.24.0.0/24"},
	}); err != nil {
		t.Fatalf("UpsertRuntime jumpbox: %v", err)
	}

	task, err := store.CreateTask(ctx, CreateTaskInput{
		Name:                 "Hybrid Topology Assessment",
		Goal:                 "Map external API and pivot via jumpbox to internal Redis",
		Scope:                []string{"api.acme.com", "staging.acme.com", "10.24.0.0/24"},
		BoardStatus:          BoardInProgress,
		DefaultProxyProfile:  "burp-egress",
		AllowedProxyProfiles: []string{"burp-egress"},
	})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}

	// Append topology.jsonl mutations and verify monotonic per-task Seq.
	ev1, err := store.RecordTopologyMutation(ctx, TopologyMutationEvent{
		TaskID: task.ID, Kind: "asset_discovered", Zone: ZoneExternalSurface, NodeID: "hst:api.acme.com",
	})
	if err != nil {
		t.Fatalf("RecordTopologyMutation 1: %v", err)
	}
	ev2, err := store.RecordTopologyMutation(ctx, TopologyMutationEvent{
		TaskID: task.IssueKey, Kind: "relay_pivot", Zone: ZoneInternalSubnets, Src: "rt:rt_jumpbox", Dst: "hst:10.24.0.8",
	})
	if err != nil {
		t.Fatalf("RecordTopologyMutation 2: %v", err)
	}
	if ev1.Seq != 1 || ev2.Seq != 2 {
		t.Fatalf("expected monotonic Seq 1,2; got %d,%d", ev1.Seq, ev2.Seq)
	}

	// External surface: public domain + 45 OpenAPI endpoints (must roll up into 1 endpoint_group!).
	apiAsset, err := store.UpsertAsset(ctx, Asset{
		TaskID:     task.ID,
		Type:       AssetDomain,
		Value:      "api.acme.com",
		RootDomain: "acme.com",
		IP:         "203.0.113.10",
		RuntimeID:  "rt_recon_1",
	})
	if err != nil {
		t.Fatalf("UpsertAsset api.acme.com: %v", err)
	}
	stagingAsset, err := store.UpsertAsset(ctx, Asset{
		TaskID:     task.ID,
		Type:       AssetDomain,
		Value:      "staging.acme.com",
		RootDomain: "acme.com",
		IP:         "203.0.113.11",
		RuntimeID:  "rt_recon_1",
	})
	if err != nil {
		t.Fatalf("UpsertAsset staging.acme.com: %v", err)
	}
	const openAPIRouteCount = 45
	for i := 0; i < openAPIRouteCount; i++ {
		u := fmt.Sprintf("https://api.acme.com/api/v1/resource-%03d", i)
		if _, err := store.UpsertAsset(ctx, Asset{
			TaskID: task.ID,
			Type:   AssetEndpoint,
			Value:  u,
			URL:    u,
		}); err != nil {
			t.Fatalf("UpsertAsset endpoint %d: %v", i, err)
		}
	}

	// Internal subnet: RFC1918 10.24.0.8:6379 reached via rt_jumpbox.
	redisAsset, err := store.UpsertAsset(ctx, Asset{
		TaskID:       task.ID,
		Type:         AssetService,
		Value:        "10.24.0.8:6379",
		IP:           "10.24.0.8",
		Port:         6379,
		Protocol:     "tcp",
		Service:      "redis",
		Version:      "7.2.4",
		RuntimeID:    "rt_recon_1",
		ViaRuntimeID: "rt_jumpbox",
	})
	if err != nil {
		t.Fatalf("UpsertAsset redis: %v", err)
	}

	if _, err := store.RecordRelayAudit(ctx, RelayAuditRecord{
		TaskID:       task.ID,
		SrcRuntimeID: "rt_recon_1",
		ViaRuntimeID: "rt_jumpbox",
		Target:       "10.24.0.8:6379",
		Outcome:      "allowed",
		BytesTX:      512,
		BytesRX:      2048,
	}); err != nil {
		t.Fatalf("RecordRelayAudit: %v", err)
	}

	// Traffic via burp-egress proxy with admin & analyst identities.
	trAPI, err := store.AddTraffic(ctx, Traffic{
		TaskID:       task.ID,
		Method:       "GET",
		URL:          "https://api.acme.com/api/v1/invoices/1001",
		Host:         "api.acme.com",
		Path:         "/api/v1/invoices/1001",
		StatusCode:   200,
		ResponseBody: `{"invoice":1001}`,
		ProxyProfile: "burp-egress",
		IdentityRole: "analyst",
		RuntimeID:    "rt_recon_1",
	})
	if err != nil {
		t.Fatalf("AddTraffic: %v", err)
	}

	// Active interactive session tunneling to internal Redis.
	if err := store.UpsertStoredSession(ctx, StoredSession{
		ID:           "ses_redis_1",
		TaskID:       task.ID,
		Backend:      "pty",
		TargetScope:  "10.24.0.8:6379",
		Name:         "redis-cli-pivot",
		Command:      "redis-cli -h 10.24.0.8 -p 6379 INFO",
		Status:       "running",
		RuntimeID:    "rt_recon_1",
		ViaRuntimeID: "rt_jumpbox",
	}); err != nil {
		t.Fatalf("UpsertStoredSession: %v", err)
	}
	if err := store.UpsertStoredListener(ctx, StoredListener{
		ID:        "lst_cb_1",
		TaskID:    task.ID,
		Protocol:  "tcp",
		BindAddr:  "0.0.0.0",
		Port:      9443,
		Status:    "open",
		RuntimeID: "rt_jumpbox",
	}); err != nil {
		t.Fatalf("UpsertStoredListener: %v", err)
	}

	// Finding 1 (Verified via deterministic oracle) on api.acme.com; Finding 2 (Unverified candidate) on staging.acme.com.
	verifiedFinding, err := store.CreateFinding(ctx, Finding{
		ID:       "fnd_oracle_fixture",
		TaskID:   task.ID,
		AssetID:  apiAsset.ID,
		Title:    "Verified BOLA on api.acme.com",
		Severity: SeverityCritical,
		Target:   "api.acme.com",
		URL:      "https://api.acme.com/api/v1/invoices/1001",
	})
	if err != nil {
		t.Fatalf("CreateFinding verified: %v", err)
	}
	candidateFinding, err := store.CreateFinding(ctx, Finding{
		TaskID:   task.ID,
		AssetID:  stagingAsset.ID,
		Title:    "Candidate SSRF hint on staging.acme.com",
		Severity: SeverityHigh,
		Target:   "staging.acme.com",
		URL:      "https://staging.acme.com/fetch",
	})
	if err != nil {
		t.Fatalf("CreateFinding candidate: %v", err)
	}

	evProof := BuildTrafficEvidence(trAPI, EvidenceCategoryFindingProof, "BOLA proof", "Cross-tenant read", "1001")
	evProof.FindingID = verifiedFinding.ID
	savedProof, err := store.AddEvidence(ctx, evProof)
	if err != nil {
		t.Fatalf("AddEvidence proof: %v", err)
	}
	if _, err := store.RecordEvidenceVerification(ctx, EvidenceVerification{
		TaskID:     task.ID,
		EvidenceID: savedProof.ID,
		VerifiedBy: VerifierDeterministicRule,
		Method:     OracleMethod(OracleBolaDiff),
		Result:     "verified",
		Details:    bolaReceiptFixture(task.ID, true, nil),
	}); err != nil {
		t.Fatalf("RecordEvidenceVerification: %v", err)
	}

	// Record an evidence-backed attack edge from api.acme.com -> 10.24.0.8:6379.
	if _, err := store.RecordAttackEdge(ctx, AttackEdge{
		TaskID:     task.ID,
		Src:        "api.acme.com",
		Dst:        redisAsset.Value,
		Rel:        EdgeReaches,
		EvidenceID: savedProof.ID,
		Confidence: 0.9,
		Verified:   true,
	}); err != nil {
		t.Fatalf("RecordAttackEdge: %v", err)
	}

	snap, err := store.SyncTopologySnapshot(ctx, task.IssueKey)
	if err != nil {
		t.Fatalf("SyncTopologySnapshot: %v", err)
	}
	if snap.SchemaVersion != TopologySchemaVersion || snap.TaskID != task.ID || snap.IssueKey != task.IssueKey {
		t.Fatalf("unexpected snapshot header: %+v", snap)
	}
	mutations, err := store.ListTopologyMutations(ctx, task.IssueKey)
	if err != nil {
		t.Fatalf("ListTopologyMutations: %v", err)
	}
	if len(mutations) < 10 || snap.LastEventSeq != int64(len(mutations)) {
		t.Fatalf("LastEventSeq = %d, len(mutations) = %d", snap.LastEventSeq, len(mutations))
	}
	seenKinds := map[string]bool{}
	for _, m := range mutations {
		seenKinds[m.Kind] = true
	}
	for _, wantKind := range []string{
		"asset_upserted", "relay_audit_recorded", "session_upserted",
		"listener_upserted", "finding_created", "evidence_added",
		"evidence_verified", "attack_edge_recorded",
	} {
		if !seenKinds[wantKind] {
			t.Fatalf("expected auto-emitted topology mutation kind %q in %v", wantKind, seenKinds)
		}
	}

	// Verify 4 strict zones in order 0..3.
	wantZones := []string{ZoneControlPlane, ZoneRelaysAndProxies, ZoneExternalSurface, ZoneInternalSubnets}
	if len(snap.Zones) != 4 {
		t.Fatalf("len(Zones) = %d, want 4", len(snap.Zones))
	}
	for i, wz := range wantZones {
		if snap.Zones[i].ID != wz || snap.Zones[i].Order != i {
			t.Fatalf("zone[%d] = %+v, want id=%s order=%d", i, snap.Zones[i], wz, i)
		}
	}

	nodeMap := map[string]TopologyNode{}
	for _, n := range snap.Nodes {
		nodeMap[n.ID] = n
	}

	// Zone 0: rt:local and rt:rt_recon_1
	if n, ok := nodeMap["rt:local"]; !ok || n.Zone != ZoneControlPlane {
		t.Fatalf("missing rt:local in control_plane: %+v", n)
	}
	if n, ok := nodeMap["rt:rt_recon_1"]; !ok || n.Zone != ZoneControlPlane {
		t.Fatalf("missing rt:rt_recon_1 in control_plane: %+v", n)
	}

	// Zone 1: rt:rt_jumpbox, prx:burp-egress, lst:lst_cb_1, ses:ses_redis_1
	if n, ok := nodeMap["rt:rt_jumpbox"]; !ok || n.Zone != ZoneRelaysAndProxies || n.Kind != "relay" {
		t.Fatalf("expected rt:rt_jumpbox relay in relays_and_proxies, got %+v", n)
	}
	if n, ok := nodeMap["prx:burp-egress"]; !ok || n.Zone != ZoneRelaysAndProxies || n.Kind != "proxy_profile" {
		t.Fatalf("expected prx:burp-egress in relays_and_proxies, got %+v", n)
	}
	if n, ok := nodeMap["ses:ses_redis_1"]; !ok || n.SessionCastRelPath != "sessions/ses_redis_1.cast" {
		t.Fatalf("expected ses:ses_redis_1 with sessions/ses_redis_1.cast, got %+v", n)
	}

	// Zone 2: hst:api.acme.com (Risk=critical, GroupID=grp:domain:acme.com, Metrics.EndpointCount=45)
	// + epg:api.acme.com (1 rolled-up endpoint_group instead of 45 nodes!)
	// + hst:staging.acme.com (Risk=candidate).
	apiNode, ok := nodeMap["hst:api.acme.com"]
	if !ok || apiNode.Zone != ZoneExternalSurface || apiNode.GroupID != "grp:domain:acme.com" {
		t.Fatalf("unexpected api.acme.com node: %+v", apiNode)
	}
	if apiNode.Risk != SeverityCritical {
		t.Fatalf("api.acme.com Risk = %q, want %q", apiNode.Risk, SeverityCritical)
	}
	if apiNode.TargetGateState == "" {
		t.Fatalf("expected TargetGateState on api.acme.com, got empty")
	}
	if apiNode.Metrics.EndpointCount != openAPIRouteCount {
		t.Fatalf("api.acme.com EndpointCount = %d, want %d", apiNode.Metrics.EndpointCount, openAPIRouteCount)
	}
	epgNode, ok := nodeMap["epg:api.acme.com"]
	if !ok || epgNode.Kind != "endpoint_group" || epgNode.Metrics.EndpointCount != openAPIRouteCount {
		t.Fatalf("expected single rolled-up endpoint_group node with %d routes, got %+v", openAPIRouteCount, epgNode)
	}
	if len(snap.Nodes) > 25 {
		t.Fatalf("endpoint hairball regression: got %d topology nodes for %d OpenAPI endpoints", len(snap.Nodes), openAPIRouteCount)
	}

	stagingNode, ok := nodeMap["hst:staging.acme.com"]
	if !ok || stagingNode.Risk != "candidate" {
		t.Fatalf("staging.acme.com (only unverified candidate finding) Risk = %q, want candidate", stagingNode.Risk)
	}

	// Finding nodes distinguish Verified=true vs candidate.
	if vfNode, ok := nodeMap["fnd:"+verifiedFinding.ID]; !ok || !vfNode.Verified || vfNode.VerificationLevel != VerificationVerified {
		t.Fatalf("expected verified finding node, got %+v", vfNode)
	}
	if cfNode, ok := nodeMap["fnd:"+candidateFinding.ID]; !ok || cfNode.Verified || cfNode.VerificationLevel != VerificationCandidate {
		t.Fatalf("expected candidate finding node, got %+v", cfNode)
	}

	// Zone 3: hst:10.24.0.8 (10.24.0.8:6379 redis) under grp:cidr:10.24.0.0/24.
	redisNode, ok := nodeMap["hst:10.24.0.8"]
	if !ok || redisNode.Zone != ZoneInternalSubnets || redisNode.GroupID != "grp:cidr:10.24.0.0/24" || redisNode.Port != 6379 {
		t.Fatalf("expected internal Redis node in internal_subnets grp:cidr:10.24.0.0/24, got %+v", redisNode)
	}

	// Check evidence- and session-linked edges.
	edgeKinds := map[string]bool{}
	foundProbedWithRole := false
	foundSessionTunnelToRedis := false
	foundVerifiedFindingEdge := false
	foundVerifiedAttackEdge := false
	for _, e := range snap.Edges {
		edgeKinds[e.Kind] = true
		if e.Kind == "probed" && e.Src == "prx:burp-egress" && e.Dst == "hst:api.acme.com" {
			if e.TrafficCount >= 1 && len(e.IdentityRoles) == 1 && e.IdentityRoles[0] == "analyst" {
				foundProbedWithRole = true
			}
		}
		if e.Kind == "session_tunnel" && e.Src == "ses:ses_redis_1" && e.Dst == "hst:10.24.0.8" && e.SessionCastRelPath == "sessions/ses_redis_1.cast" {
			foundSessionTunnelToRedis = true
		}
		if e.Kind == "proves_finding" && e.Src == "hst:api.acme.com" && e.Dst == "fnd:"+verifiedFinding.ID && e.Verified && len(e.EvidenceIDs) > 0 {
			foundVerifiedFindingEdge = true
		}
		if e.Kind == "attack_edge" && e.Src == "hst:api.acme.com" && e.Dst == "hst:10.24.0.8" && e.Verified {
			foundVerifiedAttackEdge = true
		}
	}
	for _, wantKind := range []string{"control_link", "relay_route", "advertises_cidr", "probed", "session_tunnel", "proves_finding", "attack_edge"} {
		if !edgeKinds[wantKind] {
			t.Fatalf("missing expected edge kind %q (have %v)", wantKind, edgeKinds)
		}
	}
	if !foundProbedWithRole {
		t.Fatal("missing probed edge prx:burp-egress -> hst:api.acme.com with analyst identity role")
	}
	if !foundSessionTunnelToRedis {
		t.Fatal("missing session_tunnel edge ses:ses_redis_1 -> hst:10.24.0.8 with cast path")
	}
	if !foundVerifiedFindingEdge {
		t.Fatal("missing verified proves_finding edge hst:api.acme.com -> fnd")
	}
	if !foundVerifiedAttackEdge || len(snap.AttackPaths) == 0 {
		t.Fatalf("expected verified attack_edge and projected AttackPaths, got verifiedEdge=%v paths=%d", foundVerifiedAttackEdge, len(snap.AttackPaths))
	}

	// Verify topology.json was materialized on disk under engagements/PWN-1/topology.json.
	engDir, _ := store.EngagementDir(ctx, task.ID)
	if _, err := os.Stat(filepath.Join(engDir, "topology.json")); err != nil {
		t.Fatalf("expected materialized topology.json: %v", err)
	}

	// Also add an externalized >16KiB evidence record so ExportBundle tests BlobRelPath rewrite ("blobs/<sha>").
	bigEv, err := store.AddEvidence(ctx, Evidence{
		TaskID:  task.ID,
		Kind:    EvidenceCommand,
		Title:   "Redis INFO dump",
		Content: strings.Repeat("redis_version:7.2.4\n", 1100),
		Host:    "10.24.0.8:6379",
		Trust:   TrustTarget,
	})
	if err != nil {
		t.Fatalf("AddEvidence bigEv: %v", err)
	}

	// ExportBundle + offline VerifyBundle round-trip!
	_, zipBytes, err := svc.ExportBundle(ctx, task.ID)
	if err != nil {
		t.Fatalf("ExportBundle: %v", err)
	}
	zipPath := filepath.Join(t.TempDir(), "bundle.zip")
	if err := os.WriteFile(zipPath, zipBytes, 0o600); err != nil {
		t.Fatalf("write bundle zip: %v", err)
	}
	verifyRep, err := VerifyBundle(zipPath)
	if err != nil || !verifyRep.Valid {
		t.Fatalf("VerifyBundle failed: err=%v report=%+v", err, verifyRep)
	}

	bundledFiles := readBundleZip(t, zipBytes)
	rawTopo, ok := bundledFiles["topology.json"]
	if !ok {
		t.Fatal("bundle missing topology.json")
	}
	var bundledTopo TopologySnapshot
	if err := json.Unmarshal(rawTopo, &bundledTopo); err != nil || bundledTopo.SchemaVersion != TopologySchemaVersion {
		t.Fatalf("invalid bundled topology.json: err=%v schema=%q", err, bundledTopo.SchemaVersion)
	}

	rawProofDoc, ok := bundledFiles["evidence/"+savedProof.ID+".json"]
	if !ok {
		t.Fatalf("bundle missing evidence/%s.json", savedProof.ID)
	}
	var bundledProofDoc GraphEvidenceDocument
	if err := json.Unmarshal(rawProofDoc, &bundledProofDoc); err != nil {
		t.Fatalf("decode bundled proof doc: %v", err)
	}
	if !bundledProofDoc.Verification.Truth.Verified || bundledProofDoc.Graph.ProxyProfile != "burp-egress" {
		t.Fatalf("unexpected bundled proof doc: %+v", bundledProofDoc)
	}

	rawBigDoc, ok := bundledFiles["evidence/"+bigEv.ID+".json"]
	if !ok {
		t.Fatalf("bundle missing evidence/%s.json", bigEv.ID)
	}
	var bundledBigDoc GraphEvidenceDocument
	if err := json.Unmarshal(rawBigDoc, &bundledBigDoc); err != nil {
		t.Fatalf("decode bundled big doc: %v", err)
	}
	wantBundleBlobPath := "blobs/" + strings.ToLower(bigEv.BlobRef)
	if bundledBigDoc.Payload.BlobRelPath != wantBundleBlobPath {
		t.Fatalf("bundled BlobRelPath = %q, want %q", bundledBigDoc.Payload.BlobRelPath, wantBundleBlobPath)
	}
	if _, exists := bundledFiles[wantBundleBlobPath]; !exists {
		t.Fatalf("bundled BlobRelPath %q missing from archive", wantBundleBlobPath)
	}
}
