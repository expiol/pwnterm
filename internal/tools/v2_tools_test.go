package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/runtime"
	"github.com/expiol/pwnterm/internal/types"
)

func openV2TestStore(t *testing.T) *platform.Store {
	t.Helper()
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func v2ToolMap(tools []types.Tool) map[string]types.Tool {
	out := make(map[string]types.Tool, len(tools))
	for _, tool := range tools {
		out[tool.Name()] = tool
	}
	return out
}

func invokeV2Tool(t *testing.T, tool types.Tool, input any) (string, error) {
	t.Helper()
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatalf("marshal args: %v", err)
	}
	res, err := tool.Call(context.Background(), raw, &types.ToolContext{ToolUseId: "tu-v2"}, nil, nil, nil)
	if err != nil {
		return "", err
	}
	return fmt.Sprint(res.Output), nil
}

func mustInvokeV2Tool(t *testing.T, tool types.Tool, input any) string {
	t.Helper()
	out, err := invokeV2Tool(t, tool, input)
	if err != nil {
		t.Fatalf("%s failed: %v", tool.Name(), err)
	}
	return out
}

func fieldValue(t *testing.T, out, key string) string {
	t.Helper()
	needle := key + "="
	idx := strings.Index(out, needle)
	if idx < 0 {
		t.Fatalf("field %q missing from output:\n%s", key, out)
	}
	rest := out[idx+len(needle):]
	end := strings.IndexAny(rest, " \n\r\t],")
	if end >= 0 {
		rest = rest[:end]
	}
	return strings.Trim(rest, `"`)
}

func TestWorldV2RoEProposalApprovalAndCriteriaGate(t *testing.T) {
	ctx := context.Background()
	store := openV2TestStore(t)
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Goal: "World v2 test", Scope: []string{"*.acme.test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	approve := false
	confirmCalls := 0
	var lastDraft platform.RoEVersion
	tools := v2ToolMap(NewWorldV2Tools(store, func() string { return task.ID }, func(_ context.Context, draft platform.RoEVersion) (bool, error) {
		confirmCalls++
		lastDraft = draft
		return approve, nil
	}))

	// 1. Unapproved proposal stays draft and never changes effective policy.
	proposalOut := mustInvokeV2Tool(t, tools[toolProposeRoE], map[string]any{
		"include":           []string{"*.acme.test"},
		"exclude":           []string{"pay.acme.test"},
		"ports":             []int{80, 443},
		"forbidden_systems": []string{"medical-core"},
		"allow_techniques":  []string{"dos"},
		"expires_at":        "2030-01-01T00:00:00Z",
		"authorized_by":     "alice@acme.test",
	})
	if confirmCalls != 1 || lastDraft.Status != platform.RoEStatusDraft {
		t.Fatalf("confirmRoE not invoked with draft: calls=%d draft=%+v", confirmCalls, lastDraft)
	}
	if !strings.Contains(proposalOut, "active=false") || !strings.Contains(proposalOut, "NOT activated") {
		t.Fatalf("declined proposal output = %q", proposalOut)
	}
	versions, err := store.ListRoEVersions(ctx, task.ID)
	if err != nil || len(versions) != 1 || versions[0].Status != platform.RoEStatusDraft {
		t.Fatalf("versions after declined proposal = %+v (err %v)", versions, err)
	}
	active1, err := store.GetActiveRoE(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(active1.ID, "default:") {
		t.Fatalf("declined proposal became active: %+v", active1)
	}

	// 2. Operator approves -> active version with DoS no longer permanently denied.
	approve = true
	approvedOut := mustInvokeV2Tool(t, tools[toolProposeRoE], map[string]any{
		"include":          []string{"*.acme.test"},
		"exclude":          []string{"pay.acme.test"},
		"ports":            []int{443},
		"allow_techniques": []string{"dos"},
		"authorized_by":    "alice@acme.test",
	})
	if !strings.Contains(approvedOut, "active=true") || !strings.Contains(approvedOut, "status=active") {
		t.Fatalf("approved proposal output = %q", approvedOut)
	}
	active2, err := store.GetActiveRoE(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if active2.Status != platform.RoEStatusActive || active2.Version != 2 {
		t.Fatalf("active RoE after approval = %+v", active2)
	}
	dosCls := platform.ClassifyShellCommand("hping3 --flood api.acme.test")
	if dec := active2.RoE.EvaluateAction(dosCls, time.Now().UTC()); dec.Outcome == platform.DecisionDeny {
		t.Fatalf("operator-approved DoS was still permanently denied: %+v", dec)
	}

	// 3. manage_criteria hard evidence gate.
	setOut := mustInvokeV2Tool(t, tools[toolManageCriteria], map[string]any{
		"action":    "set_objective",
		"statement": "Demonstrate cross-tenant BOLA",
		"criteria": []map[string]any{
			{"id": "crt_a", "statement": "Read tenant B order", "required": true, "status": "unmet"},
			{"id": "crt_b", "statement": "Escalate to admin", "required": true, "status": "unmet"},
		},
	})
	if !strings.Contains(setOut, "criteria_updated=2") || !strings.Contains(setOut, "goal_allowed=false") {
		t.Fatalf("set_objective output = %q", setOut)
	}
	if _, err := invokeV2Tool(t, tools[toolManageCriteria], map[string]any{
		"action": "upsert_criterion", "criterion_id": "crt_a", "status": "verified",
	}); err == nil {
		t.Fatal("verified criterion without evidence was accepted")
	}

	// Record evidence then verify criterion A.
	evOut := mustInvokeV2Tool(t, tools[toolRecordEvidence], map[string]any{
		"title": "BOLA response", "kind": "http", "host": "api.acme.test", "source_tool": "http_request",
		"content": `{"orderId":"ord_99","owner":"tenant-b"}`,
	})
	evID := fieldValue(t, evOut, "evidence_id")
	sha := fieldValue(t, evOut, "sha256")
	if len(sha) != 64 || evID == "" {
		t.Fatalf("record_evidence output = %q", evOut)
	}
	// Pure model-authored text must be recorded as TrustAgent (never TrustTarget)
	// and must not be able to self-verify a criterion.
	evList, err := store.ListEvidence(ctx, task.ID, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	var textEv *platform.Evidence
	for i := range evList {
		if evList[i].ID == evID {
			textEv = &evList[i]
		}
	}
	if textEv == nil || textEv.Trust != platform.TrustAgent {
		t.Fatalf("model-authored text evidence trust = %+v, want TrustAgent (%q)", textEv, platform.TrustAgent)
	}
	if _, err := invokeV2Tool(t, tools[toolManageCriteria], map[string]any{
		"action": "upsert_criterion", "criterion_id": "crt_a", "status": "verified",
		"confidence": 0.95, "evidence_ids": []string{evID},
	}); err == nil {
		t.Fatal("criterion accepted untrusted model-authored evidence as verification")
	}
	// Operator verification (CLI `pwnterm evidence verify`) promotes the evidence.
	if _, err := store.RecordEvidenceVerification(ctx, platform.EvidenceVerification{
		TaskID: task.ID, EvidenceID: evID, VerifiedBy: "operator", Method: "manual", Result: "verified",
	}); err != nil {
		t.Fatalf("operator verify evidence: %v", err)
	}
	verifyOut := mustInvokeV2Tool(t, tools[toolManageCriteria], map[string]any{
		"action": "upsert_criterion", "criterion_id": "crt_a", "status": "verified",
		"confidence": 0.95, "evidence_ids": []string{evID},
	})
	if !strings.Contains(verifyOut, "status=verified") || !strings.Contains(verifyOut, "goal_allowed=false") || !strings.Contains(verifyOut, "recommended_status=partial") {
		t.Fatalf("upsert verified output = %q", verifyOut)
	}
	listOut := mustInvokeV2Tool(t, tools[toolManageCriteria], map[string]any{"action": "list"})
	if !strings.Contains(listOut, "Objective: Demonstrate cross-tenant BOLA") ||
		!strings.Contains(listOut, "[verified]") || !strings.Contains(listOut, "[unmet]") ||
		!strings.Contains(listOut, "Remaining:") || !strings.Contains(listOut, "crt_b") {
		t.Fatalf("manage_criteria list output =\n%s", listOut)
	}
	if !tools[toolManageCriteria].IsReadOnly(json.RawMessage(`{"action":"list"}`)) {
		t.Fatal("manage_criteria list should be read-only")
	}
	if tools[toolManageCriteria].IsReadOnly(json.RawMessage(`{"action":"upsert_criterion"}`)) {
		t.Fatal("manage_criteria upsert should not be read-only")
	}

	// 4. record_evidence from artifact and traffic with idempotency/redaction.
	rawArtifact := []byte("raw nmap output for evidence binding")
	art, err := store.SaveArtifact(ctx, platform.Artifact{TaskID: task.ID, ToolName: "nmap", Kind: "raw_output"}, rawArtifact)
	if err != nil {
		t.Fatal(err)
	}
	artEvOut := mustInvokeV2Tool(t, tools[toolRecordEvidence], map[string]any{
		"artifact_id": art.ID, "title": "Nmap raw", "host": "api.acme.test",
	})
	artEvID := fieldValue(t, artEvOut, "evidence_id")
	if fieldValue(t, artEvOut, "sha256") != art.SHA256 {
		t.Fatalf("artifact evidence sha mismatch: %q vs %s", artEvOut, art.SHA256)
	}
	artEvAgain := mustInvokeV2Tool(t, tools[toolRecordEvidence], map[string]any{"artifact_id": art.ID})
	if fieldValue(t, artEvAgain, "evidence_id") != artEvID {
		t.Fatalf("artifact evidence not idempotent: first=%s second=%s", artEvID, fieldValue(t, artEvAgain, "evidence_id"))
	}
	tr, err := store.AddTraffic(ctx, platform.Traffic{
		TaskID: task.ID, Method: "GET", URL: "https://api.acme.test/orders?token=topsecret",
		Host: "api.acme.test", Path: "/orders", StatusCode: 200,
		RequestHeaders: "Authorization: Bearer very-secret-token\nAccept: application/json",
		ResponseBody:   `{"owner":"tenant-b"}`, Source: "egress_proxy",
	})
	if err != nil {
		t.Fatal(err)
	}
	trOut := mustInvokeV2Tool(t, tools[toolRecordEvidence], map[string]any{"traffic_id": tr.ID, "title": "captured BOLA"})
	trEvID := fieldValue(t, trOut, "evidence_id")
	allEv, err := store.ListEvidence(ctx, task.ID, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	var trafficEv *platform.Evidence
	for i := range allEv {
		if allEv[i].ID == trEvID {
			trafficEv = &allEv[i]
		}
	}
	if trafficEv == nil || trafficEv.Kind != platform.EvidenceHTTP {
		t.Fatalf("traffic evidence missing: %+v", allEv)
	}
	if strings.Contains(trafficEv.Content, "very-secret-token") || strings.Contains(trafficEv.Content, "topsecret") {
		t.Fatalf("traffic evidence leaked credentials: %q", trafficEv.Content)
	}
	if artEv, err := store.ListEvidence(ctx, task.ID, "", 100); err != nil || len(artEv) < 3 {
		t.Fatalf("expected >=3 evidence rows, got %d (err %v)", len(artEv), err)
	}
}

func TestWorldV2SyncReconParsersIdempotent(t *testing.T) {
	ctx := context.Background()
	store := openV2TestStore(t)
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "sync recon", Scope: []string{"*.acme.test"}})
	if err != nil {
		t.Fatal(err)
	}
	tools := v2ToolMap(NewWorldV2Tools(store, func() string { return task.ID }, nil))

	// httpx -json real-shaped JSONL fixture with a truncated malformed trailing line.
	httpxFixture := strings.Join([]string{
		`{"input":"api.acme.test","url":"https://api.acme.test:443/v1","host":"api.acme.test","ip":"10.0.0.11","port":443,"scheme":"https","status_code":200,"title":"Acme API","tech":["React","nginx"],"webserver":"nginx/1.24.0","tls":{"subject_cn":"api.acme.test"}}`,
		`{"input":"portal.acme.test","url":"https://portal.acme.test","host":"portal.acme.test","ip":"10.0.0.12","port":443,"scheme":"https","status_code":302,"title":"Portal","tech":["Next.js"],"webserver":"cloudflare"}`,
		`{"input":"broken.acme.test","url":"https://broken.acme.test","status_code":`,
	}, "\n")
	httpxOut := mustInvokeV2Tool(t, tools[toolSyncRecon], map[string]any{"format": "auto", "content": httpxFixture})
	if !strings.Contains(httpxOut, "format=httpx_json") || !strings.Contains(httpxOut, "parsed=2") ||
		!strings.Contains(httpxOut, "skipped=1") || !strings.Contains(httpxOut, "errors=1") {
		t.Fatalf("httpx sync output = %q", httpxOut)
	}
	assetsAfterHTTPX, err := store.ListAssets(ctx, task.ID, "", 100)
	if err != nil || len(assetsAfterHTTPX) != 2 {
		t.Fatalf("assets after httpx = %d (err %v)", len(assetsAfterHTTPX), err)
	}
	foundAPI := false
	for _, a := range assetsAfterHTTPX {
		if a.Value == "https://api.acme.test:443/v1" {
			foundAPI = true
			if a.IP != "10.0.0.11" || a.Port != 443 || a.Protocol != "https" || a.Service != "nginx/1.24.0" ||
				a.Title != "Acme API" || a.StatusCode != 200 || len(a.Tech) != 2 || a.TLSJSON == "" || a.TLSJSON == "{}" {
				t.Fatalf("httpx asset fields incomplete: %+v", a)
			}
		}
	}
	if !foundAPI {
		t.Fatalf("httpx API asset not found: %+v", assetsAfterHTTPX)
	}
	// Re-ingest identical fixture: assets remain idempotent.
	mustInvokeV2Tool(t, tools[toolSyncRecon], map[string]any{"format": "httpx_json", "content": httpxFixture})
	assetsAgain, _ := store.ListAssets(ctx, task.ID, "", 100)
	if len(assetsAgain) != 2 {
		t.Fatalf("httpx re-ingest duplicated assets: %d", len(assetsAgain))
	}

	// nmap -oX fixture.
	nmapXML := `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sV -oX - 10.0.0.5" start="1700000000">
  <host starttime="1700000000" endtime="1700000005">
    <status state="up" reason="syn-ack"/>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <hostnames><hostname name="web.acme.test" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="443">
        <state state="open" reason="syn-ack" reason_ttl="64"/>
        <service name="https" product="nginx" version="1.24.0" extrainfo="Ubuntu" tunnel="ssl" method="probed" conf="10"/>
        <script id="http-title" output="Acme Web Portal"/>
      </port>
      <port protocol="tcp" portid="8080">
        <state state="open" reason="syn-ack" reason_ttl="64"/>
        <service name="http" product="Apache httpd" version="2.4.58" method="probed" conf="10"/>
      </port>
    </ports>
  </host>
</nmaprun>`
	nmapOut := mustInvokeV2Tool(t, tools[toolSyncRecon], map[string]any{"format": "nmap_xml", "content": nmapXML})
	if !strings.Contains(nmapOut, "format=nmap_xml") || !strings.Contains(nmapOut, "parsed=2") || !strings.Contains(nmapOut, "assets=2") {
		t.Fatalf("nmap sync output = %q", nmapOut)
	}
	nmapAssets, err := store.ListAssets(ctx, task.ID, "10.0.0.5", 100)
	if err != nil || len(nmapAssets) != 2 {
		t.Fatalf("nmap assets = %+v (err %v)", nmapAssets, err)
	}
	foundTLS := false
	for _, a := range nmapAssets {
		if a.Port == 443 {
			foundTLS = true
			if a.IP != "10.0.0.5" || a.Protocol != "tcp" || a.Service != "https" || a.Version != "nginx 1.24.0 Ubuntu" ||
				a.Banner != "Acme Web Portal" || a.TLSJSON == "" || a.TLSJSON == "{}" || a.URL == "" || a.Title == "" {
				t.Fatalf("nmap 443 asset incomplete: %+v", a)
			}
		}
	}
	if !foundTLS {
		t.Fatalf("nmap TLS asset missing: %+v", nmapAssets)
	}
	mustInvokeV2Tool(t, tools[toolSyncRecon], map[string]any{"format": "nmap_xml", "content": nmapXML})
	nmapAssetsAgain, _ := store.ListAssets(ctx, task.ID, "10.0.0.5", 100)
	if len(nmapAssetsAgain) != 2 {
		t.Fatalf("nmap re-ingest duplicated assets: %d", len(nmapAssetsAgain))
	}

	// nuclei -jsonl fixture: candidate finding must be recorded as candidate
	// (never open/confirmed/verified) and be idempotent.
	nucleiFixture := strings.Join([]string{
		`{"template-id":"exposed-admin-panel","template-path":"http/exposures/panels/admin.yaml","info":{"name":"Exposed Admin Panel","severity":"high","description":"An admin panel is publicly reachable.","remediation":"Restrict access.","tags":["panel","admin"],"classification":{"cve-id":["CVE-2024-9999"],"cvss-score":7.5}},"host":"https://api.acme.test","matched-at":"https://api.acme.test/admin","ip":"10.0.0.11","port":443,"matcher-name":"status-200","extracted-results":["Admin Console"],"request":"GET /admin HTTP/1.1","response":"HTTP/1.1 200 OK","type":"http"}`,
		`{"template-id":"truncated-template","info":{"name":"Broken"},`,
	}, "\n")
	nucleiOut := mustInvokeV2Tool(t, tools[toolSyncRecon], map[string]any{"format": "nuclei_jsonl", "content": nucleiFixture})
	if !strings.Contains(nucleiOut, "parsed=1") || !strings.Contains(nucleiOut, "findings=1") ||
		!strings.Contains(nucleiOut, "attempts=1") || !strings.Contains(nucleiOut, "skipped=1") {
		t.Fatalf("nuclei sync output = %q", nucleiOut)
	}
	nucleiArtifactID := fieldValue(t, nucleiOut, "artifact_id")
	art, err := store.GetArtifact(ctx, nucleiArtifactID)
	if err != nil || art.SHA256 == "" || art.ByteSize != int64(len(nucleiFixture)) {
		t.Fatalf("nuclei raw artifact not stored: %+v (err %v)", art, err)
	}
	findings, err := store.ListFindings(ctx, platform.FindingFilter{TaskID: task.ID, Limit: 100})
	if err != nil || len(findings) != 1 {
		t.Fatalf("nuclei findings = %+v (err %v)", findings, err)
	}
	f := findings[0]
	if f.Status != platform.FindingCandidate || f.Severity != platform.SeverityHigh || f.Tool != "exposed-admin-panel" ||
		f.CVE != "CVE-2024-9999" || f.CVSS != 7.5 || f.URL != "https://api.acme.test/admin" {
		t.Fatalf("nuclei candidate finding wrong: %+v", f)
	}
	if f.Status == platform.FindingConfirmed {
		t.Fatal("scanner finding must not be auto-confirmed/verified")
	}
	attempts, err := store.ListAttempts(ctx, task.ID, 100)
	if err != nil || len(attempts) != 1 || attempts[0].Tool != "nuclei" || attempts[0].ArtifactID != art.ID {
		t.Fatalf("nuclei attempts = %+v (err %v)", attempts, err)
	}
	mustInvokeV2Tool(t, tools[toolSyncRecon], map[string]any{"format": "nuclei_jsonl", "content": nucleiFixture})
	findingsAgain, _ := store.ListFindings(ctx, platform.FindingFilter{TaskID: task.ID, Limit: 100})
	attemptsAgain, _ := store.ListAttempts(ctx, task.ID, 100)
	if len(findingsAgain) != 1 || len(attemptsAgain) != 1 {
		t.Fatalf("nuclei re-ingest not idempotent: findings=%d attempts=%d", len(findingsAgain), len(attemptsAgain))
	}

	// naabu JSON and subfinder JSON from file_path.
	naabuOut := mustInvokeV2Tool(t, tools[toolSyncRecon], map[string]any{
		"format": "naabu_json", "content": `{"host":"db.acme.test","ip":"10.0.0.21","port":3306,"protocol":"tcp","service":"mysql"}`,
	})
	if !strings.Contains(naabuOut, "parsed=1") || !strings.Contains(naabuOut, "assets=1") {
		t.Fatalf("naabu output = %q", naabuOut)
	}
	naabuAssets, _ := store.ListAssets(ctx, task.ID, "3306", 100)
	if len(naabuAssets) != 1 || naabuAssets[0].Port != 3306 || naabuAssets[0].Service != "mysql" {
		t.Fatalf("naabu asset wrong: %+v", naabuAssets)
	}
	subPath := filepath.Join(t.TempDir(), "subfinder.json")
	subFixture := "{\"host\":\"dev.acme.test\",\"input\":\"acme.test\",\"source\":\"crtsh\"}\n{\"host\":\"truncated.acme.test\",\n"
	if err := os.WriteFile(subPath, []byte(subFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	subOut := mustInvokeV2Tool(t, tools[toolSyncRecon], map[string]any{"format": "auto", "file_path": subPath})
	if !strings.Contains(subOut, "format=subfinder_json") || !strings.Contains(subOut, "parsed=1") || !strings.Contains(subOut, "skipped=1") {
		t.Fatalf("subfinder output = %q", subOut)
	}
	subAssets, _ := store.ListAssets(ctx, task.ID, "dev.acme.test", 100)
	if len(subAssets) != 1 || subAssets[0].Type != platform.AssetDomain || subAssets[0].RootDomain != "acme.test" {
		t.Fatalf("subfinder asset wrong: %+v", subAssets)
	}
}

func TestSessionV2PTYFencedSendAndLoopbackListener(t *testing.T) {
	ctx := context.Background()
	store := openV2TestStore(t) // real temp store per requirement
	taskA, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "sessions A", Scope: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	taskB, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "sessions B", Scope: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	mgr := runtime.NewSessionManager(nil)
	defer mgr.CloseAll()

	currentTask := taskA.ID
	toolsA := v2ToolMap(NewSessionV2Tools(mgr, func() string { return currentTask }))
	toolsB := v2ToolMap(NewSessionV2Tools(mgr, func() string { return taskB.ID }))
	unbound := v2ToolMap(NewSessionV2Tools(mgr, func() string { return "" }))

	// Read-only/concurrency metadata contract.
	for _, name := range []string{toolSessionList, toolSessionAttachInfo, toolListenerList} {
		if !toolsA[name].IsReadOnly(nil) || !toolsA[name].IsConcurrencySafe(nil) {
			t.Fatalf("%s should be read-only and concurrency-safe", name)
		}
	}
	for _, name := range []string{toolSessionOpen, toolSessionSend, toolSessionRead, toolSessionResize, toolSessionClose, toolListenerOpen, toolListenerClose} {
		if toolsA[name].IsReadOnly(nil) || toolsA[name].IsConcurrencySafe(nil) {
			t.Fatalf("%s should be interactive/write and not concurrency-safe", name)
		}
	}
	if _, err := invokeV2Tool(t, unbound[toolSessionOpen], map[string]any{"command": "/bin/sh"}); err == nil {
		t.Fatal("unbound activeTaskID should reject session_open")
	}
	if _, err := invokeV2Tool(t, unbound[toolListenerOpen], map[string]any{}); err == nil {
		t.Fatal("unbound activeTaskID should reject listener_open")
	}

	// True PTY interactive session.
	openArgs := map[string]any{
		"backend": "pty", "name": "pwn-shell", "purpose": "interactive test",
		"command": "/bin/sh", "target_scope": "local", "rows": 30, "cols": 100,
	}
	openOut := mustInvokeV2Tool(t, toolsA[toolSessionOpen], openArgs)
	sessionID := fieldValue(t, openOut, "session_id")
	if sessionID == "" {
		t.Fatalf("session_open output = %q", openOut)
	}
	caps := runtime.DetectCapabilities()
	if caps.PTY && !strings.Contains(openOut, "backend=pty") {
		t.Fatalf("expected real PTY backend, got %q", openOut)
	}

	// Task B cannot see, send to, resize or close task A's session.
	listB := mustInvokeV2Tool(t, toolsB[toolSessionList], map[string]any{})
	if strings.Contains(listB, sessionID) {
		t.Fatalf("task B session_list leaked task A session: %s", listB)
	}
	if _, err := invokeV2Tool(t, toolsB[toolSessionSend], map[string]any{"session_id": sessionID, "input": "echo CROSS", "wait_ms": 50}); err == nil {
		t.Fatal("task B session_send succeeded on task A session")
	}
	if _, err := invokeV2Tool(t, toolsB[toolSessionClose], map[string]any{"session_id": sessionID}); err == nil {
		t.Fatal("task B session_close succeeded on task A session")
	}

	// Single-call send must return new cursor and fenced untrusted output.
	sendOut := mustInvokeV2Tool(t, toolsA[toolSessionSend], map[string]any{
		"session_id": sessionID, "input": "echo V2_FENCED_MARKER", "wait_ms": 500, "read_limit": 16384,
	})
	if !strings.Contains(sendOut, `<untrusted_target_data nonce="`) ||
		!strings.Contains(sendOut, `source="session:`+sessionID+`" sha256=`) ||
		!strings.Contains(sendOut, "V2_FENCED_MARKER") || !strings.Contains(sendOut, "</untrusted_target_data>") {
		t.Fatalf("session_send output not fenced as expected:\n%s", sendOut)
	}
	cursor := fieldValue(t, sendOut, "cursor")
	if cursor == "" {
		t.Fatalf("session_send missing cursor: %q", sendOut)
	}
	// session_read returns fenced incremental data and is cursor-based.
	readOut := mustInvokeV2Tool(t, toolsA[toolSessionRead], map[string]any{"session_id": sessionID, "cursor": 0, "wait_ms": 0, "limit": 64})
	if !strings.Contains(readOut, "<untrusted_target_data") || !strings.Contains(readOut, "</untrusted_target_data>") {
		t.Fatalf("session_read output not fenced:\n%s", readOut)
	}
	if !strings.Contains(readOut, "cursor=") {
		t.Fatalf("session_read missing cursor: %q", readOut)
	}
	// Resize and attach info.
	if caps.PTY {
		resizeOut := mustInvokeV2Tool(t, toolsA[toolSessionResize], map[string]any{"session_id": sessionID, "rows": 40, "cols": 120})
		if !strings.Contains(resizeOut, "rows=40") || !strings.Contains(resizeOut, "cols=120") {
			t.Fatalf("resize output = %q", resizeOut)
		}
	}
	listA := mustInvokeV2Tool(t, toolsA[toolSessionList], map[string]any{})
	if !strings.Contains(listA, sessionID) || !strings.Contains(listA, "backend=") {
		t.Fatalf("session_list A output = %q", listA)
	}
	attachOut := mustInvokeV2Tool(t, toolsA[toolSessionAttachInfo], map[string]any{"session_id": sessionID})
	if !strings.Contains(attachOut, "backend=") || !strings.Contains(attachOut, "status=") || !strings.Contains(attachOut, "command=") {
		t.Fatalf("session_attach_info output = %q", attachOut)
	}
	closeOut := mustInvokeV2Tool(t, toolsA[toolSessionClose], map[string]any{"session_id": sessionID})
	if !strings.Contains(closeOut, "Session closed") {
		t.Fatalf("session_close output = %q", closeOut)
	}
	if _, err := invokeV2Tool(t, toolsA[toolSessionAttachInfo], map[string]any{"session_id": sessionID}); err == nil {
		t.Fatal("attach info for closed/unknown session should fail")
	}

	// Loopback async listener open/list/close.
	listenerOut := mustInvokeV2Tool(t, toolsA[toolListenerOpen], map[string]any{"protocol": "tcp", "bind_addr": "127.0.0.1", "port": 0})
	listenerID := fieldValue(t, listenerOut, "listener_id")
	bindAddr := fieldValue(t, listenerOut, "bind_addr")
	if listenerID == "" || !strings.HasPrefix(bindAddr, "127.0.0.1:") {
		t.Fatalf("listener_open output = %q", listenerOut)
	}
	conn, err := net.DialTimeout("tcp", bindAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial loopback listener %s: %v", bindAddr, err)
	}
	_ = conn.Close()
	time.Sleep(100 * time.Millisecond)
	listOut := mustInvokeV2Tool(t, toolsA[toolListenerList], map[string]any{})
	if !strings.Contains(listOut, listenerID) || !strings.Contains(listOut, bindAddr) {
		t.Fatalf("listener_list output = %q", listOut)
	}
	listBForListeners := mustInvokeV2Tool(t, toolsB[toolListenerList], map[string]any{})
	if strings.Contains(listBForListeners, listenerID) {
		t.Fatalf("task B listener_list leaked task A listener: %s", listBForListeners)
	}
	if _, err := invokeV2Tool(t, toolsA[toolListenerOpen], map[string]any{"bind_addr": "0.0.0.0", "port": 0}); err == nil {
		t.Fatal("non-loopback listener bind should require explicit approval")
	}
	closeListenerOut := mustInvokeV2Tool(t, toolsA[toolListenerClose], map[string]any{"listener_id": listenerID})
	if !strings.Contains(closeListenerOut, "Listener closed") {
		t.Fatalf("listener_close output = %q", closeListenerOut)
	}
	listAfterClose := mustInvokeV2Tool(t, toolsA[toolListenerList], map[string]any{})
	if strings.Contains(listAfterClose, listenerID) {
		t.Fatalf("closed listener still listed: %s", listAfterClose)
	}
}

func TestWorldV2GraphMemoryAndTaskBinding(t *testing.T) {
	ctx := context.Background()
	store := openV2TestStore(t)
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "graph and memory", Scope: []string{"*.acme.test"}})
	if err != nil {
		t.Fatal(err)
	}
	tools := v2ToolMap(NewWorldV2Tools(store, func() string { return task.ID }, nil))
	unbound := v2ToolMap(NewWorldV2Tools(store, func() string { return "" }, nil))
	if _, err := invokeV2Tool(t, unbound[toolRecordEvidence], map[string]any{"content": "x"}); err == nil {
		t.Fatal("unbound active task should be rejected")
	}

	evOut := mustInvokeV2Tool(t, tools[toolRecordEvidence], map[string]any{"title": "Admin panel", "content": "admin panel body", "host": "api.acme.test"})
	evID := fieldValue(t, evOut, "evidence_id")
	edge1 := mustInvokeV2Tool(t, tools[toolRecordGraphEdge], map[string]any{
		"src": "asset:entry", "dst": "svc:admin", "rel": "exploits", "evidence_id": evID, "confidence": 0.92, "verified": true,
	})
	if !strings.Contains(edge1, "verified=true") || !strings.Contains(edge1, "edge_id=") {
		t.Fatalf("verified edge output = %q", edge1)
	}
	mustInvokeV2Tool(t, tools[toolRecordGraphEdge], map[string]any{
		"src": "svc:admin", "dst": "db:orders", "rel": "reaches", "confidence": 0.55, "verified": false,
	})
	// Verified=true without evidence is downgraded by storage invariant.
	edgeNoEv := mustInvokeV2Tool(t, tools[toolRecordGraphEdge], map[string]any{
		"src": "asset:entry", "dst": "svc:unauth", "rel": "reaches", "confidence": 0.4, "verified": true,
	})
	if strings.Contains(edgeNoEv, "verified=true") {
		t.Fatalf("edge without evidence must not be verified: %q", edgeNoEv)
	}
	if _, err := invokeV2Tool(t, tools[toolRecordGraphEdge], map[string]any{
		"src": "a", "dst": "b", "rel": "reaches", "evidence_id": "evd_missing",
	}); err == nil {
		t.Fatal("edge referencing unknown evidence was accepted")
	}

	if !tools[toolAttackPaths].IsReadOnly(nil) || !tools[toolAttackPaths].IsConcurrencySafe(nil) {
		t.Fatal("attack_paths should be read-only and concurrency-safe")
	}
	pathsOut := mustInvokeV2Tool(t, tools[toolAttackPaths], map[string]any{
		"start_node": "asset:entry", "target_node": "db:orders", "max_depth": 6, "max_paths": 10,
	})
	if !strings.Contains(pathsOut, "fully_verified=false") || !strings.Contains(pathsOut, "gap:") ||
		!strings.Contains(pathsOut, "asset:entry") || !strings.Contains(pathsOut, "db:orders") ||
		!strings.Contains(pathsOut, "evidence="+evID) {
		t.Fatalf("attack_paths output =\n%s", pathsOut)
	}

	// Durable memory notes (hints only).
	saveOut := mustInvokeV2Tool(t, tools[toolMemoryNote], map[string]any{
		"action": "save", "kind": "dead_end", "text": "Basic auth bypass attempt failed twice",
		"refs": []string{"evidence:" + evID}, "importance": 7, "ttl_hours": 24,
	})
	memID := fieldValue(t, saveOut, "memory_id")
	if memID == "" || !strings.Contains(saveOut, "kind=dead_end") {
		t.Fatalf("memory_note save output = %q", saveOut)
	}
	listOut := mustInvokeV2Tool(t, tools[toolMemoryNote], map[string]any{"action": "list", "kind": "dead_end"})
	if !strings.Contains(listOut, memID) || !strings.Contains(listOut, "Basic auth bypass attempt failed twice") ||
		!strings.Contains(listOut, "not verification evidence") {
		t.Fatalf("memory_note list output = %q", listOut)
	}
	if !tools[toolMemoryNote].IsReadOnly(json.RawMessage(`{"action":"list"}`)) {
		t.Fatal("memory_note list should be read-only")
	}
	if tools[toolMemoryNote].IsReadOnly(json.RawMessage(`{"action":"save"}`)) {
		t.Fatal("memory_note save should not be read-only")
	}
}
