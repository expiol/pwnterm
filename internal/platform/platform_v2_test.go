package platform

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPlatform20WALConcurrencyAndCASBlobs(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	// Include space in path to verify URL-escaped file DSN works properly.
	dbPath := filepath.Join(dir, "space dir", "platform.db")

	store, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()

	// Reader pool must reject writes via query_only(1).
	if _, err := store.ReadDB().ExecContext(ctx, `INSERT INTO workspace_counters(name, val) VALUES('ro_test', 1)`); err == nil {
		t.Fatal("expected readerDB query_only(1) to reject INSERT")
	}

	// CAS Blob deduplication, permissions, slice reading, and tamper detection.
	payload := bytes.Repeat([]byte("PWNTERM-2.0-CAS-BLOB-"), 1200) // >16 KiB
	ref1, sha1, err := store.PutBlob(ctx, payload)
	if err != nil {
		t.Fatalf("PutBlob 1: %v", err)
	}
	ref2, sha2, err := store.PutBlob(ctx, payload)
	if err != nil {
		t.Fatalf("PutBlob 2: %v", err)
	}
	if ref1 != ref2 || sha1 != sha2 || ref1 == "" {
		t.Fatalf("CAS dedup mismatch: %s vs %s", ref1, ref2)
	}
	slice, total, err := store.ReadBlobSlice(ctx, ref1, 8, 12)
	if err != nil || string(slice) != "2.0-CAS-BLOB" || total != int64(len(payload)) {
		t.Fatalf("ReadBlobSlice = %q (total %d, err %v)", string(slice), total, err)
	}

	task, err := store.CreateTask(ctx, CreateTaskInput{
		Goal:  "Verify WAL concurrent readers and serialized writer",
		Scope: []string{"*.acme.test"},
	})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}

	// Large evidence auto-offloads >16 KiB content to CAS blob.
	ev, err := store.AddEvidence(ctx, Evidence{
		TaskID:     task.ID,
		Kind:       EvidenceHTTP,
		Title:      "Large HTTP capture",
		Content:    string(payload),
		SourceTool: "http_request",
		Host:       "api.acme.test",
	})
	if err != nil {
		t.Fatalf("AddEvidence large: %v", err)
	}
	if ev.BlobRef == "" || len(ev.Content) >= len(payload) {
		t.Fatalf("expected large evidence to offload to CAS blob; blobRef=%q len=%d", ev.BlobRef, len(ev.Content))
	}

	// Hammer concurrent writes + concurrent readerDB reads simultaneously.
	run, err := store.CreateRun(ctx, Run{TaskID: task.ID, Kind: RunKindMain, ModelID: "deepseek-flash"})
	if err != nil {
		t.Fatalf("CreateRun: %v", err)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 32)
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 15; i++ {
				if _, err := store.AppendRunEvent(ctx, RunEvent{
					RunID:      run.ID,
					Type:       RunEventToolCall,
					Tool:       "http_request",
					StopReason: "tool_use",
					Data:       `{"step":1}`,
				}); err != nil {
					errCh <- err
					return
				}
			}
		}(w)
	}
	for r := 0; r < 6; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				if _, err := store.BuildSituationBoard(ctx, task.ID); err != nil {
					errCh <- err
					return
				}
				if _, err := store.ListRunEvents(ctx, run.ID, 1, 50); err != nil {
					errCh <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatalf("concurrent WAL read/write error: %v", e)
	}

	events, err := store.ListRunEvents(ctx, run.ID, 1, 200)
	if err != nil || len(events) != 60 {
		t.Fatalf("events count = %d (err %v), want 60", len(events), err)
	}
	for idx, evItem := range events {
		if evItem.Seq != int64(idx+1) {
			t.Fatalf("non-monotonic seq at %d: got %d", idx, evItem.Seq)
		}
	}
}

func TestRoENoHardDenyTimeWindowsAndClassifier(t *testing.T) {
	ctx := context.Background()
	store, err := Open(filepath.Join(t.TempDir(), "roe.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()

	task, err := store.CreateTask(ctx, CreateTaskInput{
		Goal:  "RoE enforcement matrix",
		Scope: []string{"*.acme.test", "10.10.0.0/24"},
	})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}

	baseRoE := DefaultConservativeRoE(task.IssueKey, []string{"*.acme.test", "10.10.0.0/24"}, []string{"pay.acme.test"})
	baseRoE.Targets.Ports = []int{80, 443}
	baseRoE.Targets.ForbiddenSystems = []string{"medical-core"}
	baseRoE.TimeWindows = []RoETimeWindow{
		{Days: []string{"Mon", "Tue", "Wed", "Thu", "Fri"}, Start: "22:00", End: "06:00", TZ: "UTC"},
	}

	// 1. Model proposal stays draft and does NOT take effect until operator approves!
	draftRoE := baseRoE
	draftRoE.Techniques.Allow = append(draftRoE.Techniques.Allow, TechniqueDoS, TechniqueDestructive)
	proposal, err := store.ProposeRoE(ctx, task.ID, draftRoE, "model")
	if err != nil {
		t.Fatalf("ProposeRoE: %v", err)
	}
	if proposal.Status != RoEStatusDraft {
		t.Fatalf("proposal status = %q, want draft_proposal", proposal.Status)
	}
	activeBefore, err := store.GetActiveRoE(ctx, task.ID)
	if err != nil {
		t.Fatalf("GetActiveRoE: %v", err)
	}
	// Monday 23:30 UTC (inside cross-midnight window)
	inWindow := time.Date(2026, 12, 14, 23, 30, 0, 0, time.UTC)
	// DoS must still be denied before proposal approval!
	dosCls := ClassifyShellCommand("hping3 --flood api.acme.test")
	if dosCls.Technique != TechniqueDoS {
		t.Fatalf("classified hping3 = %q, want dos", dosCls.Technique)
	}
	if dec := activeBefore.RoE.EvaluateAction(dosCls, inWindow); dec.Outcome != DecisionDeny {
		t.Fatalf("unapproved draft RoE leaked DoS permission: %+v", dec)
	}

	// 2. Operator ratifies proposal -> DoS & Destructive are now allowed (no permanent hardDeny),
	//    but high-risk gating still requires explicit interactive operator approval (DecisionAsk)!
	ratified, err := store.ApproveRoEProposal(ctx, proposal.ID, "operator@acme.test")
	if err != nil {
		t.Fatalf("ApproveRoEProposal: %v", err)
	}
	if dec := ratified.RoE.EvaluateAction(dosCls, inWindow); dec.Outcome != DecisionAsk {
		t.Fatalf("operator-enabled DoS outcome = %q (reason=%s), want ask (no permanent hardDeny, explicit approval required)", dec.Outcome, dec.Reason)
	}

	// 3. Cross-midnight window check: Tuesday 04:15 UTC (from Monday 22:00) is ALLOWED;
	//    Tuesday 14:00 UTC is DENIED with WaitingWindow=true and non-nil ResumeAfter!
	tueEarly := time.Date(2026, 12, 15, 4, 15, 0, 0, time.UTC)
	if dec := ratified.RoE.EvaluateNetworkTarget("https://api.acme.test/v1", net.ParseIP("10.10.0.12"), 443, nil, tueEarly); dec.Outcome != DecisionAllow {
		t.Fatalf("cross-midnight early morning should allow: %+v", dec)
	}
	tueAfternoon := time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)
	outDec := ratified.RoE.EvaluateNetworkTarget("https://api.acme.test/v1", net.ParseIP("10.10.0.12"), 443, nil, tueAfternoon)
	if outDec.Outcome != DecisionDeny || !outDec.WaitingWindow || outDec.ResumeAfter == nil {
		t.Fatalf("outside window decision = %+v, want deny + waitingWindow + resumeAfter", outDec)
	}

	// 4. Forbidden systems, excluded host, and unauthorized port checks.
	if dec := ratified.RoE.EvaluateNetworkTarget("https://pay.acme.test", nil, 443, nil, inWindow); dec.Outcome != DecisionDeny || dec.RuleID != "roe.targets.exclude" {
		t.Fatalf("excluded host not blocked: %+v", dec)
	}
	if dec := ratified.RoE.EvaluateNetworkTarget("https://app.acme.test", nil, 443, []string{"medical-core"}, inWindow); dec.Outcome != DecisionDeny || dec.RuleID != "roe.targets.forbidden_system" {
		t.Fatalf("forbidden system tag not blocked: %+v", dec)
	}
	if dec := ratified.RoE.EvaluateNetworkTarget("https://api.acme.test:8443", nil, 8443, nil, inWindow); dec.Outcome != DecisionDeny || dec.RuleID != "roe.targets.port_denied" {
		t.Fatalf("unauthorized port 8443 not blocked: %+v", dec)
	}

	// 5. Raw-socket / inline script scope_unverifiable detection.
	pyCls := ClassifyShellCommand(`python3 -c "import socket; s=socket.socket(); s.connect(('1.2.3.4', 80))"`)
	if !pyCls.ScopeUnverifiable {
		t.Fatalf("expected inline python socket script to mark ScopeUnverifiable")
	}
	if dec := ratified.RoE.EvaluateAction(pyCls, inWindow); dec.Outcome != DecisionAsk || dec.RuleID != "roe.scope_unverifiable" {
		t.Fatalf("inline script should trigger roe.scope_unverifiable ask: %+v", dec)
	}
}

func TestCriteriaHardGateCheckpointsLeasesAndAttackPaths(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "kernel.db")
	store, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()

	task, err := store.CreateTask(ctx, CreateTaskInput{
		Goal:  "Verify BOLA access control and admin pivot",
		Scope: []string{"api.acme.test"},
	})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}

	// 1. Criteria cannot be marked verified without real supporting evidence!
	_, err = store.UpsertCriterion(ctx, Criterion{
		ID:        "crt_bola",
		TaskID:    task.ID,
		Statement: "Demonstrate cross-tenant BOLA read with HTTP response proof",
		Required:  true,
		Status:    CriterionVerified,
	}, "model")
	if !errors.Is(err, ErrCriterionUnverified) {
		t.Fatalf("expected ErrCriterionUnverified when marking verified without evidence, got: %v", err)
	}

	c1, err := store.UpsertCriterion(ctx, Criterion{
		ID:        "crt_bola",
		TaskID:    task.ID,
		Statement: "Demonstrate cross-tenant BOLA read with HTTP response proof",
		Required:  true,
		Status:    CriterionUnmet,
	}, "operator")
	if err != nil {
		t.Fatalf("create unmet criterion: %v", err)
	}
	gate1, err := store.EvaluateGoalGate(ctx, task.ID)
	if err != nil || gate1.Allowed || gate1.RecommendedStatus != ResultSubtypePartial {
		t.Fatalf("gate before evidence = %+v (err %v), want Allowed=false", gate1, err)
	}

	ev, err := store.AddEvidence(ctx, Evidence{
		TaskID:     task.ID,
		Kind:       EvidenceHTTP,
		Title:      "Tenant-B order JSON returned to Tenant-A token",
		Content:    `{"orderId":"ord_99","owner":"tenant-b"}`,
		SourceTool: "traffic_replay_matrix",
		Host:       "api.acme.test",
	})
	if err != nil {
		t.Fatalf("AddEvidence: %v", err)
	}
	// Trusted authority is required before a criterion can count as verified:
	// evidence existence alone (model-authored text) is not enough.
	if _, err := store.RecordEvidenceVerification(ctx, EvidenceVerification{
		TaskID: task.ID, EvidenceID: ev.ID, VerifiedBy: "operator", Method: "manual", Result: "verified",
	}); err != nil {
		t.Fatalf("RecordEvidenceVerification operator: %v", err)
	}
	c1.Status = CriterionVerified
	c1.EvidenceIDs = []string{ev.ID}
	if _, err := store.UpsertCriterion(ctx, c1, "model"); err != nil {
		t.Fatalf("verify criterion with evidence: %v", err)
	}
	gate2, err := store.EvaluateGoalGate(ctx, task.ID)
	if err != nil || !gate2.Allowed || gate2.RecommendedStatus != ResultSubtypeVerified {
		t.Fatalf("gate after evidence = %+v (err %v), want Allowed=true/verified", gate2, err)
	}

	// A trusted verification contradiction automatically demotes the verified
	// criterion back to partial. (Untrusted verifier_agent rows are advisory and
	// covered by the verification_truth tests.)
	if _, err := store.RecordEvidenceVerification(ctx, EvidenceVerification{
		TaskID:      task.ID,
		EvidenceID:  ev.ID,
		CriterionID: c1.ID,
		VerifiedBy:  "deterministic_rule",
		Method:      OracleMethod(OracleUnauthExposure),
		Result:      "contradicted",
		Details:     validOracleReceiptJSON(task.ID, false),
	}); err != nil {
		t.Fatalf("RecordEvidenceVerification: %v", err)
	}
	gate3, err := store.EvaluateGoalGate(ctx, task.ID)
	if err != nil || gate3.Allowed {
		t.Fatalf("contradicted criterion must block goal gate: %+v", gate3)
	}

	// 2. Checkpoint size cap & corrupt checkpoint automatic fallback.
	run, err := store.CreateRun(ctx, Run{TaskID: task.ID, Kind: RunKindMain})
	if err != nil {
		t.Fatalf("CreateRun: %v", err)
	}
	oversized := `{"pad":"` + strings.Repeat("A", MaxCheckpointSummaryBytes+10) + `"}`
	if _, err := store.SaveRunCheckpoint(ctx, RunCheckpoint{RunID: run.ID, Seq: 1, SummaryJSON: oversized}, 5); !errors.Is(err, ErrCheckpointTooLarge) {
		t.Fatalf("expected ErrCheckpointTooLarge, got %v", err)
	}
	goodCP, err := store.SaveRunCheckpoint(ctx, RunCheckpoint{
		RunID:       run.ID,
		Seq:         5,
		SummaryJSON: `{"verified":["none"],"next":"re-test"}`,
		WorldRev:    3,
	}, 5)
	if err != nil {
		t.Fatalf("SaveRunCheckpoint good: %v", err)
	}
	// Inject a corrupted checkpoint line at seq 9 directly into the run's JSONL
	// checkpoints stream to test automatic fallback to goodCP.
	cpPath, err := store.runCheckpointsFilePath(ctx, task.ID, run.ID)
	if err != nil {
		t.Fatalf("runCheckpointsFilePath: %v", err)
	}
	corruptLine := `{"id":"chk_corrupt","runId":"` + run.ID + `","seq":9,"surfaceStartSeq":1,"summaryJson":"{not-valid-json"}` + "\n"
	if err := store.appendRawBytes(cpPath, []byte(corruptLine)); err != nil {
		t.Fatalf("inject corrupt checkpoint: %v", err)
	}
	recovered, fellBack, warnings, err := store.LatestValidCheckpoint(ctx, run.ID)
	if err != nil || !fellBack || recovered.ID != goodCP.ID || len(warnings) == 0 {
		t.Fatalf("LatestValidCheckpoint = (%+v, fellBack=%v, warnings=%v, err=%v)", recovered, fellBack, warnings, err)
	}

	// 3. Lease mutual exclusion and TTL takeover.
	t0 := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	if _, err := store.AcquireLease(ctx, "task:"+task.ID, "worker-1", run.ID, 30*time.Second, t0); err != nil {
		t.Fatalf("AcquireLease worker-1: %v", err)
	}
	if _, err := store.AcquireLease(ctx, "task:"+task.ID, "worker-2", "run_other", 30*time.Second, t0.Add(10*time.Second)); !errors.Is(err, ErrLeaseHeld) {
		t.Fatalf("expected ErrLeaseHeld for worker-2 before expiry, got %v", err)
	}
	if _, err := store.AcquireLease(ctx, "task:"+task.ID, "worker-2", "run_other", 30*time.Second, t0.Add(35*time.Second)); err != nil {
		t.Fatalf("expected worker-2 takeover after TTL expiry to succeed, got %v", err)
	}

	// 4. Directed Attack Path BFS (cycle-safe, distinguishes verified vs unverified gap).
	// Dynamic authority: a hop only counts as verified when its evidence is
	// verified by a trusted deterministic_rule/operator record. ev above was
	// contradicted, so seed a separately operator-verified proof for hop 1.
	evHop, err := store.AddEvidence(ctx, Evidence{
		TaskID: task.ID, Kind: EvidenceHTTP, Title: "Operator-verified entry proof",
		Content: `{"token":"user_a"}`, SourceTool: "traffic_replay_matrix", Host: "api.acme.test",
	})
	if err != nil {
		t.Fatalf("AddEvidence hop: %v", err)
	}
	if _, err := store.RecordEvidenceVerification(ctx, EvidenceVerification{
		TaskID: task.ID, EvidenceID: evHop.ID, VerifiedBy: "operator", Method: "manual", Result: "verified",
	}); err != nil {
		t.Fatalf("RecordEvidenceVerification hop: %v", err)
	}
	_, _ = store.RecordAttackEdge(ctx, AttackEdge{TaskID: task.ID, Src: "asset:entry", Dst: "id:user_token", Rel: EdgeYields, EvidenceID: evHop.ID, Confidence: 0.95, Verified: true})
	_, _ = store.RecordAttackEdge(ctx, AttackEdge{TaskID: task.ID, Src: "id:user_token", Dst: "svc:admin_api", Rel: EdgeExploits, Confidence: 0.6, Verified: false})
	_, _ = store.RecordAttackEdge(ctx, AttackEdge{TaskID: task.ID, Src: "svc:admin_api", Dst: "asset:entry", Rel: EdgeReaches, Confidence: 0.5, Verified: false}) // cycle
	paths, err := store.QueryAttackPaths(ctx, task.ID, "asset:entry", "svc:admin_api", 5, 10)
	if err != nil || len(paths) != 1 {
		t.Fatalf("QueryAttackPaths = %+v (err %v), want 1 path", paths, err)
	}
	if paths[0].FullyVerified || !strings.Contains(paths[0].UnverifiedGap, "svc:admin_api") {
		t.Fatalf("expected unverified hop gap to be flagged: %+v", paths[0])
	}
	if !paths[0].Hops[0].Verified {
		t.Fatalf("operator-verified first hop should be dynamically verified: %+v", paths[0].Hops[0])
	}
}

func TestArchiveLegacyPre20DB(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "platform.db")
	raw := rawPlatformDB(t, dbPath)
	if err := applyMigration(context.Background(), raw, migrationByVersion(t, 1)); err != nil {
		t.Fatalf("seed v1: %v", err)
	}
	_ = raw.Close()

	archived, err := ArchiveLegacyPre20DB(dbPath)
	if err != nil {
		t.Fatalf("ArchiveLegacyPre20DB: %v", err)
	}
	if archived == "" {
		t.Fatal("expected pre-2.0 DB to be archived")
	}
	if _, err := os.Stat(archived); err != nil {
		t.Fatalf("archived backup missing at %s: %v", archived, err)
	}
	if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
		t.Fatalf("expected original path to be cleared for clean 2.0 init")
	}
	// Fresh 2.0 Open on dbPath succeeds and subsequent ArchiveLegacyPre20DB is a no-op.
	store, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open fresh 2.0: %v", err)
	}
	_ = store.Close()
	archivedAgain, err := ArchiveLegacyPre20DB(dbPath)
	if err != nil || archivedAgain != "" {
		t.Fatalf("expected 2.0 DB not to be re-archived: %q, %v", archivedAgain, err)
	}
}

func TestActionClassificationJSONRoundTrip(t *testing.T) {
	cls := ClassifyToolAction("http_request", json.RawMessage(`{"method":"POST","url":"https://api.acme.test:8443/v1/transfer"}`))
	if cls.Technique != TechniqueControlledPoC || len(cls.Targets) != 1 || cls.Targets[0] != "api.acme.test" || len(cls.Ports) != 1 || cls.Ports[0] != 8443 {
		t.Fatalf("unexpected http_request classification: %+v", cls)
	}
}
