package platform

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSchemaV20MigrationTrafficFTSBinarySpillAndBackfill(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "platform.db")
	store, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()

	task, err := store.CreateTask(ctx, CreateTaskInput{
		Goal:  "v20 FTS5 and binary CAS spill test",
		Scope: []string{"127.0.0.1"},
	})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}

	// 1. Multi-byte UTF-8 crossing the 4096-byte sample boundary must NOT be flagged binary.
	multiBytePrefix := strings.Repeat("a", 4094) + "你好世界" // 3-byte UTF-8 rune split right across byte 4096
	if isBinaryPayload(multiBytePrefix) {
		t.Fatalf("valid UTF-8 split across 4096-byte sample boundary was falsely classified as binary")
	}
	if !isBinaryPayload("hello\x00world") {
		t.Fatalf("NUL byte payload must be classified as binary")
	}
	if !isBinaryPayload(string([]byte{0xff, 0xfe, 0xfd})) {
		t.Fatalf("invalid UTF-8 payload must be classified as binary")
	}
	if !isBinaryPayload(strings.Repeat("\x01\x02", 20) + "ok") {
		t.Fatalf(">30%% control-char payload must be classified as binary")
	}

	// 2. Large non-binary text (> 256 KiB) spills to CAS blob, indexes first 256 KiB in FTS5,
	// keeps bounded preview inline in SQLite, and transparently restores full text via GetTraffic.
	uniqueNeedle := "X-GraphQL-Introspection-Token-Alpha9921"
	tailMarker := "TAIL_BEYOND_256K_MARKER_8812"
	largeText := `{"marker":"` + uniqueNeedle + `","pad":"` + strings.Repeat("Z", 270*1024) + `","tail":"` + tailMarker + `"}`
	addedText, err := store.AddTraffic(ctx, Traffic{
		TaskID:          task.ID,
		Method:          "POST",
		URL:             "http://127.0.0.1:8080/graphql",
		Host:            "127.0.0.1:8080",
		Path:            "/graphql",
		StatusCode:      200,
		RequestHeaders:  "Content-Type: application/json\nX-Custom-Trace: trace_xyz_771",
		RequestBody:     `{"query":"{ viewer { email } }"}`,
		ResponseHeaders: "Content-Type: application/json",
		ResponseBody:    largeText,
		RuntimeID:       "rt_node_west",
	})
	if err != nil {
		t.Fatalf("AddTraffic large text: %v", err)
	}
	if addedText.IsBinary {
		t.Fatalf("large JSON text should not be marked IsBinary")
	}
	if addedText.ResponseBlobRef == "" {
		t.Fatalf("expected >256KiB response to spill to CAS ResponseBlobRef")
	}
	if len(addedText.ResponseBody) > InlineBlobMaxBytes+16 {
		t.Fatalf("inline ResponseBody was not bounded: got %d bytes", len(addedText.ResponseBody))
	}

	// GetTraffic transparently restores the full >256 KiB non-binary text from CAS.
	restored, err := store.GetTraffic(ctx, addedText.ID)
	if err != nil {
		t.Fatalf("GetTraffic large text: %v", err)
	}
	if restored.ResponseBody != largeText || !strings.Contains(restored.ResponseBody, tailMarker) {
		t.Fatalf("GetTraffic did not restore full text from ResponseBlobRef (len=%d, want %d)", len(restored.ResponseBody), len(largeText))
	}

	// 3. Binary response (> 16 KiB) spills to CAS blob and indexes "" for body in traffic_fts.
	binaryBody := append([]byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRBINARY_SECRET_TOKEN_7788"), bytes.Repeat([]byte{0x00, 0x11, 0x22, 0xff}, 5000)...)
	addedBin, err := store.AddTraffic(ctx, Traffic{
		TaskID:          task.ID,
		Method:          "GET",
		URL:             "http://127.0.0.1:8080/static/logo.png",
		Host:            "127.0.0.1:8080",
		Path:            "/static/logo.png",
		StatusCode:      200,
		ResponseHeaders: "Content-Type: image/png\nX-Asset-Tag: png_asset_header_55",
		ResponseBody:    string(binaryBody),
	})
	if err != nil {
		t.Fatalf("AddTraffic binary: %v", err)
	}
	if !addedBin.IsBinary || addedBin.ResponseBlobRef == "" {
		t.Fatalf("binary >16KiB traffic must set IsBinary=true and ResponseBlobRef: %+v", addedBin)
	}
	gotBin, err := store.GetTraffic(ctx, addedBin.ID)
	if err != nil {
		t.Fatalf("GetTraffic binary: %v", err)
	}
	if !gotBin.IsBinary || gotBin.ResponseBlobRef != addedBin.ResponseBlobRef {
		t.Fatalf("GetTraffic binary metadata mismatch: %+v", gotBin)
	}
	if len(gotBin.ResponseBody) > 256 {
		t.Fatalf("GetTraffic must not inline binary blob bytes into ResponseBody string: len=%d", len(gotBin.ResponseBody))
	}

	// 4. FTS5 Trigram search (>= 3 chars) matches body text, headers, URL, quotes, and metadata (runtime_id/host),
	// while NOT matching substrings inside binary bodies.
	hits, err := store.ListTraffic(ctx, TrafficFilter{TaskID: task.ID, Query: "Introspection-Token-Alpha9921"})
	if err != nil || len(hits) != 1 || hits[0].ID != addedText.ID {
		t.Fatalf("FTS5 body trigram search = %+v (err=%v), want [%s]", hits, err, addedText.ID)
	}
	// Literal double-quote escaping in FTS5 phrase search:
	quoteHits, err := store.ListTraffic(ctx, TrafficFilter{TaskID: task.ID, Query: `"marker":"` + uniqueNeedle + `"`})
	if err != nil || len(quoteHits) != 1 || quoteHits[0].ID != addedText.ID {
		t.Fatalf("FTS5 escaped quote phrase search = %+v (err=%v), want [%s]", quoteHits, err, addedText.ID)
	}
	// Metadata field (runtime_id) search combined with FTS5:
	metaHits, err := store.ListTraffic(ctx, TrafficFilter{TaskID: task.ID, Query: "rt_node_west"})
	if err != nil || len(metaHits) != 1 || metaHits[0].ID != addedText.ID {
		t.Fatalf("metadata runtime_id search = %+v (err=%v), want [%s]", metaHits, err, addedText.ID)
	}
	// Binary body substring must NOT be indexed in traffic_fts, whereas binary response headers ARE indexed:
	binBodyHits, err := store.ListTraffic(ctx, TrafficFilter{TaskID: task.ID, Query: "BINARY_SECRET_TOKEN_7788"})
	if err != nil || len(binBodyHits) != 0 {
		t.Fatalf("binary body content should not be indexed in traffic_fts, got %+v (err=%v)", binBodyHits, err)
	}
	binHdrHits, err := store.ListTraffic(ctx, TrafficFilter{TaskID: task.ID, Query: "png_asset_header_55"})
	if err != nil || len(binHdrHits) != 1 || binHdrHits[0].ID != addedBin.ID {
		t.Fatalf("binary traffic headers should still be searchable in traffic_fts, got %+v (err=%v)", binHdrHits, err)
	}
	// < 3 char fallback to LIKE:
	shortHits, err := store.ListTraffic(ctx, TrafficFilter{TaskID: task.ID, Query: "gq"})
	if err != nil {
		t.Fatalf("<3 char LIKE fallback failed: %v", err)
	}
	_ = shortHits
	shortURLHits, err := store.ListTraffic(ctx, TrafficFilter{TaskID: task.ID, Query: "ql"})
	if err != nil || len(shortURLHits) != 1 || shortURLHits[0].ID != addedText.ID {
		t.Fatalf("<3 char LIKE fallback on 'ql' = %+v (err=%v), want [%s]", shortURLHits, err, addedText.ID)
	}

	// 5. DeleteTraffic cleans up traffic_fts as well.
	if err := store.DeleteTraffic(ctx, addedText.ID, ""); err != nil {
		t.Fatalf("DeleteTraffic: %v", err)
	}
	var ftsRemaining int
	if err := store.ReadDB().QueryRowContext(ctx, `SELECT COUNT(*) FROM traffic_fts WHERE traffic_id = ?`, addedText.ID).Scan(&ftsRemaining); err != nil {
		t.Fatalf("count traffic_fts: %v", err)
	}
	if ftsRemaining != 0 {
		t.Fatalf("traffic_fts row leaked after DeleteTraffic: count=%d", ftsRemaining)
	}
}

func TestSupersedeFactRetiresPendingHypotheses(t *testing.T) {
	ctx := context.Background()
	store, err := Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()

	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "fact lifecycle test", Scope: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	oldFact, err := store.UpsertGraphNode(ctx, GraphNode{
		TaskID:  task.ID,
		Kind:    NodeFact,
		Title:   "API uses HS256 JWT without signature check",
		Status:  "active",
		Payload: map[string]any{"detail": "initial hypothesis assumption"},
	})
	if err != nil {
		t.Fatalf("UpsertGraphNode: %v", err)
	}

	citingPending, err := store.CreateHypothesis(ctx, Hypothesis{
		TaskID:     task.ID,
		Title:      "Forge unsigned JWT using " + oldFact.ID,
		Rationale:  "Based on fact " + oldFact.ID + " observed during recon",
		Status:     HypothesisPending,
		Checkpoint: map[string]any{"source_fact": oldFact.ID},
	})
	if err != nil {
		t.Fatalf("CreateHypothesis citing: %v", err)
	}
	unrelatedPending, err := store.CreateHypothesis(ctx, Hypothesis{
		TaskID:    task.ID,
		Title:     "Check /metrics exposure",
		Rationale: "Independent check",
		Status:    HypothesisPending,
	})
	if err != nil {
		t.Fatalf("CreateHypothesis unrelated: %v", err)
	}

	newFact, err := store.SupersedeFact(ctx, task.ID, oldFact.ID,
		"API strictly verifies RS256 signatures via JWKS",
		"Confirmed negative control with tampered signature -> 401",
		"initial observation was a dev mock header")
	if err != nil {
		t.Fatalf("SupersedeFact: %v", err)
	}
	if newFact.ID == "" || newFact.ID == oldFact.ID {
		t.Fatalf("unexpected newFact: %+v", newFact)
	}

	graph, err := store.GetGraph(ctx, task.ID)
	if err != nil {
		t.Fatalf("GetGraph: %v", err)
	}
	foundOld := false
	for _, n := range graph.Nodes {
		if n.ID == oldFact.ID {
			foundOld = true
			if n.Status != "superseded" || n.Payload["supersededBy"] != newFact.ID {
				t.Fatalf("old fact node not marked superseded: %+v", n)
			}
		}
	}
	if !foundOld {
		t.Fatalf("old fact node missing from graph")
	}

	retired, err := store.GetHypothesis(ctx, citingPending.ID)
	if err != nil {
		t.Fatalf("GetHypothesis citing: %v", err)
	}
	if retired.Status != HypothesisFalsified || !strings.Contains(retired.Conclusion, oldFact.ID) {
		t.Fatalf("citing pending hypothesis should be retired/falsified, got: %+v", retired)
	}

	kept, err := store.GetHypothesis(ctx, unrelatedPending.ID)
	if err != nil {
		t.Fatalf("GetHypothesis unrelated: %v", err)
	}
	if kept.Status != HypothesisPending {
		t.Fatalf("unrelated pending hypothesis status = %q, want pending", kept.Status)
	}
}

func TestOASTReceiverHMACRedactionExpiryAndOracleReceiptValidation(t *testing.T) {
	ctx := context.Background()
	store, err := Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()

	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "OAST HMAC callback test", Scope: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	finding, err := store.CreateFinding(ctx, Finding{
		TaskID:   task.ID,
		Title:    "Blind webhook SSRF candidate",
		Severity: SeverityHigh,
		Status:   FindingCandidate,
		URL:      "http://127.0.0.1:8080/api/webhooks/test",
	})
	if err != nil {
		t.Fatalf("CreateFinding: %v", err)
	}

	inter1, err := store.AllocateOASTInteraction(ctx, AllocateOASTInput{
		TaskID:     task.ID,
		FindingID:  finding.ID,
		Label:      "ssrf-probe-1",
		TTLSeconds: 60,
	})
	if err != nil {
		t.Fatalf("AllocateOASTInteraction 1: %v", err)
	}
	inter2, err := store.AllocateOASTInteraction(ctx, AllocateOASTInput{
		TaskID:     task.ID,
		Label:      "late-probe",
		TTLSeconds: 1,
	})
	if err != nil {
		t.Fatalf("AllocateOASTInteraction 2: %v", err)
	}
	// Task listener reuse: both allocations share the same loopback port.
	if inter1.ListenAddr != inter2.ListenAddr {
		t.Fatalf("expected task listener reuse: %s vs %s", inter1.ListenAddr, inter2.ListenAddr)
	}

	client := &http.Client{Timeout: 3 * time.Second}

	// 1. Forged HMAC signature must be rejected (403) and never recorded.
	forgedURL := "http://" + inter1.ListenAddr + "/cb/" + inter1.Token + "/0000000000000000"
	resp, err := client.Get(forgedURL)
	if err != nil {
		t.Fatalf("GET forged callback: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("forged HMAC status = %d, want 403", resp.StatusCode)
	}
	events, err := store.ListOASTEvents(ctx, task.ID, inter1.ID)
	if err != nil || len(events) != 0 {
		t.Fatalf("forged callback must not record an event: %+v (err=%v)", events, err)
	}

	// 2. Valid HMAC callback with sensitive Authorization & Cookie headers:
	// headersSummary redacts secrets while raw wire bytes are stored intact in CAS.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, inter1.CallbackURL+"?api_key=leak123", strings.NewReader(`{"ping":"oob"}`))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer super_secret_jwt_999")
	req.Header.Set("Cookie", "sid=secret_cookie_val; HttpOnly")
	req.Header.Set("X-Webhook-Source", "internal-worker")

	resp2, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST valid callback: %v", err)
	}
	_, _ = io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("valid HMAC status = %d, want 200", resp2.StatusCode)
	}

	_, polled, err := store.PollOASTEvents(ctx, task.ID, inter1.ID, time.Second)
	if err != nil || len(polled) != 1 {
		t.Fatalf("PollOASTEvents = %+v (err=%v), want 1 event", polled, err)
	}
	ev := polled[0]
	if !ev.HMACValid || ev.Late {
		t.Fatalf("expected timely HMAC-valid event, got %+v", ev)
	}
	if strings.Contains(ev.HeadersSummary, "super_secret_jwt_999") || strings.Contains(ev.HeadersSummary, "secret_cookie_val") {
		t.Fatalf("Authorization/Cookie leaked in HeadersSummary:\n%s", ev.HeadersSummary)
	}
	if strings.Contains(ev.Path, "leak123") {
		t.Fatalf("sensitive query parameter leaked in event Path: %s", ev.Path)
	}
	rawBlob, err := store.GetBlob(ctx, ev.RawWireBlobRef)
	if err != nil || len(rawBlob) == 0 || !bytes.Contains(rawBlob, []byte(`{"ping":"oob"}`)) {
		t.Fatalf("raw wire CAS blob missing or incomplete (len=%d err=%v)", len(rawBlob), err)
	}

	// 3. Callback arriving after TTL expiry is flagged Late=true.
	time.Sleep(1150 * time.Millisecond)
	resp3, err := client.Get(inter2.CallbackURL)
	if err != nil {
		t.Fatalf("GET late callback: %v", err)
	}
	_, _ = io.ReadAll(resp3.Body)
	_ = resp3.Body.Close()
	_, lateEvents, err := store.PollOASTEvents(ctx, task.ID, inter2.ID, time.Second)
	if err != nil || len(lateEvents) != 1 || !lateEvents[0].Late {
		t.Fatalf("expected late callback to be flagged Late=true, got %+v (err=%v)", lateEvents, err)
	}

	// 4. ValidateOracleVerification accepts a well-formed OracleOASTCallback receipt
	// and promotes the candidate finding via Service.RecordTrustedEvidenceVerification.
	receipt := oracleReceipt{
		OracleID:  OracleOASTCallback,
		Version:   OracleReceiptVersion,
		TaskID:    task.ID,
		FindingID: finding.ID,
		Method:    "GET",
		URL:       finding.URL,
		Verdict:   OracleVerdictVulnerable,
		Assertions: []oracleReceiptAssertion{
			{ID: "interaction_registered", Pass: true},
			{ID: "finding_binding_matches", Pass: true},
			{ID: "callback_received", Pass: true},
			{ID: "hmac_signature_valid", Pass: true},
			{ID: "raw_wire_blob_verified", Pass: true},
		},
		Requests: []oracleReceiptRequest{
			{
				ID:         "oast_callback",
				Purpose:    "callback",
				Role:       "unauth",
				Method:     "POST",
				URL:        inter1.CallbackURL,
				StatusCode: 200,
				BodyBytes:  int(ev.ByteSize),
				BodySHA256: ev.RawSHA256,
			},
		},
		Params: oracleReceiptParams{
			InteractionID: inter1.ID,
		},
	}
	receipt.Digest = oracleReceiptDigest(receipt)
	rawReceipt, _ := json.Marshal(receipt)

	evRow, err := store.UpsertOracleEvidence(ctx, Evidence{
		ID:         OracleEvidenceID(task.ID, finding.ID, OracleOASTCallback, "GET:"+inter1.ID, finding.URL),
		TaskID:     task.ID,
		FindingID:  finding.ID,
		Kind:       EvidenceHTTP,
		Category:   EvidenceCategoryFindingProof,
		Title:      "OAST callback proof",
		Content:    string(rawReceipt),
		SourceTool: OracleEvidenceSourcePrefix + OracleOASTCallback,
		Trust:      TrustTarget,
	})
	if err != nil {
		t.Fatalf("UpsertOracleEvidence: %v", err)
	}
	if err := store.LinkEvidence(ctx, EvidenceLink{
		EvidenceID: evRow.ID, TargetKind: "finding", TargetID: finding.ID, Relation: "supports", CreatedBy: "run_oracle:oast-callback",
	}); err != nil {
		t.Fatalf("LinkEvidence: %v", err)
	}

	svc := NewService(store)
	outcome, err := svc.RecordTrustedEvidenceVerification(ctx, EvidenceVerification{
		TaskID:     task.ID,
		EvidenceID: evRow.ID,
		VerifiedBy: VerifierDeterministicRule,
		Method:     OracleMethod(OracleOASTCallback),
		Result:     "verified",
		Details:    string(rawReceipt),
	})
	if err != nil {
		t.Fatalf("RecordTrustedEvidenceVerification(oast-callback): %v", err)
	}
	if outcome.Verification.ID == "" {
		t.Fatalf("missing verification id")
	}
	updatedFinding, err := store.GetFinding(ctx, finding.ID)
	if err != nil || updatedFinding.Status != FindingConfirmed {
		t.Fatalf("finding status after oast-callback verification = %q (err=%v), want confirmed", updatedFinding.Status, err)
	}
}
