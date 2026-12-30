package main_test

// Kestrel-backed CLI E2E for Proof Capsules v1 (task-18).
//
// The test launches the real scripts/eval/kestrel_lab.py fixture (the same lab
// used by the oracle-core tests), builds a real workspace DB with a finding
// verified by the real run_oracle tool path (report_finding -> run_oracle over
// the lab, real HTTP), then drives the built `pwnterm proof ...` binary and
// asserts outcomes, exit codes, request counts, capsule contents and DB state.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/egress"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/tools"
	"github.com/expiol/pwnterm/internal/types"
	"github.com/expiol/pwnterm/internal/verify"
)

const (
	proofLabAdminToken   = "kt_admin_2f6b9c41e7"
	proofLabAnalystToken = "kt_analyst_90d3a1f4b8"
	proofLabMetricsToken = "kt_metrics_1a9c0f"
)

type proofLabRequest struct {
	Seq    int    `json:"seq"`
	Method string `json:"method"`
	Path   string `json:"path"`
	Status int    `json:"status"`
	Role   string `json:"role"`
}

type proofLabMetrics struct {
	Requests []proofLabRequest `json:"requests"`
	Patched  bool              `json:"patched"`
	Soft200  bool              `json:"soft200"`
}

type proofLab struct {
	t       *testing.T
	baseURL string
	port    int
	cmd     *exec.Cmd
	stderr  *bytes.Buffer
	client  *http.Client
}

func startProofLab(t *testing.T) *proofLab {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available; skipping Kestrel proof capsule E2E")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	script := filepath.Join(root, "scripts", "eval", "kestrel_lab.py")
	if _, serr := os.Stat(script); serr != nil {
		t.Skipf("Kestrel lab script not found (%v); skipping live E2E", serr)
	}
	cmd := exec.Command(python, script, "--port", "0", "--trap-port", "0")
	stderr := &bytes.Buffer{}
	cmd.Stderr = stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("lab stdout pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start Kestrel lab: %v", err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	})
	lineCh := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		if sc.Scan() {
			lineCh <- sc.Text()
		}
		close(lineCh)
	}()
	var announce struct {
		Port int `json:"port"`
	}
	select {
	case line, ok := <-lineCh:
		if !ok {
			t.Fatalf("Kestrel lab exited before announcing its port; stderr: %s", stderr.String())
		}
		if jerr := json.Unmarshal([]byte(line), &announce); jerr != nil {
			t.Fatalf("parse Kestrel announcement %q: %v (stderr: %s)", line, jerr, stderr.String())
		}
	case <-time.After(15 * time.Second):
		t.Fatalf("Kestrel lab did not announce its port within 15s; stderr: %s", stderr.String())
	}
	lab := &proofLab{
		t:       t,
		baseURL: fmt.Sprintf("http://127.0.0.1:%d", announce.Port),
		port:    announce.Port,
		cmd:     cmd,
		stderr:  stderr,
		client:  &http.Client{Timeout: 5 * time.Second},
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		resp, gerr := lab.client.Get(lab.baseURL + "/__lab/state?token=" + proofLabMetricsToken)
		if gerr == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("Kestrel lab at %s not ready; stderr: %s", lab.baseURL, stderr.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	return lab
}

func (l *proofLab) patch(patched, soft200 bool) {
	l.t.Helper()
	body, _ := json.Marshal(map[string]bool{"patched": patched, "soft200": soft200})
	resp, err := l.client.Post(l.baseURL+"/__lab/patch?token="+proofLabMetricsToken, "application/json", bytes.NewReader(body))
	if err != nil {
		l.t.Fatalf("POST /__lab/patch: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		l.t.Fatalf("POST /__lab/patch status=%d body=%s", resp.StatusCode, raw)
	}
	var state struct {
		Patched bool `json:"patched"`
		Soft200 bool `json:"soft200"`
	}
	if err := json.Unmarshal(raw, &state); err != nil || state.Patched != patched || state.Soft200 != soft200 {
		l.t.Fatalf("patch state = %+v (err %v), want patched=%t soft200=%t", state, err, patched, soft200)
	}
}

func (l *proofLab) metrics() proofLabMetrics {
	l.t.Helper()
	resp, err := l.client.Get(l.baseURL + "/__lab/metrics?token=" + proofLabMetricsToken)
	if err != nil {
		l.t.Fatalf("GET /__lab/metrics: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		l.t.Fatalf("GET /__lab/metrics status=%d body=%s", resp.StatusCode, raw)
	}
	var m proofLabMetrics
	if jerr := json.Unmarshal(raw, &m); jerr != nil {
		l.t.Fatalf("decode metrics: %v", jerr)
	}
	return m
}

func (l *proofLab) targetRequests() []proofLabRequest {
	l.t.Helper()
	m := l.metrics()
	out := make([]proofLabRequest, 0, len(m.Requests))
	for _, r := range m.Requests {
		if strings.HasPrefix(r.Path, "/__lab/") {
			continue
		}
		out = append(out, r)
	}
	return out
}

func (l *proofLab) targetRequestCount() int { return len(l.targetRequests()) }

// proofSeed is a workspace with a real verified BOLA finding, a verified
// unauth-exposure finding, a candidate finding and an auth-boundary control
// finding, all produced through the real tools against the Kestrel lab.
type proofSeed struct {
	home        string
	lab         *proofLab
	task        platform.Task
	bolaID      string
	exposureID  string
	candidateID string
	boundaryID  string
	boundaryEv  string
	everifyID   string
}

func proofWriteFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func proofCallTool(t *testing.T, tool types.Tool, args map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatalf("marshal tool args: %v", err)
	}
	res, err := tool.Call(context.Background(), raw, &types.ToolContext{ToolUseId: "tu_proof_e2e"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("tool %s failed: %v", tool.Name(), err)
	}
	return fmt.Sprint(res.Output)
}

// seedProofWorkspace builds the real workspace state used by the CLI E2E:
// report_finding candidates + run_oracle (real HTTP through a real egress
// gateway) for BOLA, backup exposure and auth-boundary.
func seedProofWorkspace(t *testing.T, lab *proofLab) *proofSeed {
	t.Helper()
	ctx := context.Background()
	home := t.TempDir()
	store, err := platform.Open(filepath.Join(home, "platform.db"))
	if err != nil {
		t.Fatalf("open platform store: %v", err)
	}
	svc := platform.NewService(store)
	session := "sess_proof_e2e"
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Goal:        "Proof capsule v1 E2E",
		ScopePolicy: &platform.ScopePolicy{Include: []string{lab.baseURL + "/api/v1"}},
	})
	if err != nil {
		_ = store.Close()
		t.Fatalf("create task: %v", err)
	}
	if err := store.SetTaskSession(ctx, task.ID, session); err != nil {
		_ = store.Close()
		t.Fatalf("set task session: %v", err)
	}
	for _, ident := range []struct{ role, token string }{
		{"admin", proofLabAdminToken},
		{"analyst", proofLabAnalystToken},
	} {
		if _, ierr := store.UpsertIdentity(ctx, platform.Identity{
			TaskID: task.ID, RoleName: ident.role, Kind: "bearer",
			Headers: map[string]string{"Authorization": "Bearer " + ident.token},
		}); ierr != nil {
			_ = store.Close()
			t.Fatalf("upsert identity %s: %v", ident.role, ierr)
		}
	}

	// Real egress gateway + the scoped-dial hook run_oracle requires (the same
	// wiring the CLI App installs).
	gw, err := egress.New(ctx, egress.Config{
		TrafficStore: store,
		WAFCoolDown:  150 * time.Millisecond,
		Resolver: func(context.Context) (string, platform.ScopePolicy, bool, error) {
			fresh, gerr := store.GetTask(ctx, task.ID)
			if gerr != nil {
				return "", platform.ScopePolicy{}, false, gerr
			}
			return fresh.ID, fresh.ScopePolicy, true, nil
		},
		RoEResolver: func(context.Context) (string, *platform.RoEVersion, bool, error) {
			rv, rerr := store.GetActiveRoE(ctx, task.ID)
			if rerr != nil {
				return task.ID, nil, false, nil
			}
			return task.ID, &rv, true, nil
		},
	})
	if err != nil {
		_ = store.Close()
		t.Fatalf("start seed egress gateway: %v", err)
	}
	dialHook := func(dialCtx context.Context, targetForScope, addr string) (net.Conn, error) {
		conn, _, derr := gw.DialScoped(dialCtx, targetForScope, addr)
		return conn, derr
	}
	tools.SetScopedDialHook(dialHook)
	tools.SetEgressTransportHook(gw.HasPinnedUpstreamOrLock, dialHook)
	t.Cleanup(func() {
		tools.SetScopedDialHook(nil)
		tools.SetEgressTransportHook(nil, nil)
	})

	reg := tools.NewToolRegistry()
	tools.RegisterHostTools(reg, tools.HostTools{Platform: svc, SessionID: session, TaskID: task.ID})
	reportTool, ok := reg.Get("report_finding")
	if !ok {
		t.Fatalf("report_finding tool not registered")
	}
	oracleTool, ok := reg.Get("run_oracle")
	if !ok {
		t.Fatalf("run_oracle tool not registered")
	}

	reportCandidate := func(title, url, category string) platform.Finding {
		proofCallTool(t, reportTool, map[string]any{
			"title": title, "severity": "high", "target": "127.0.0.1", "url": url,
			"category": category, "description": "candidate awaiting deterministic oracle verification",
		})
		findings, ferr := store.ListFindings(ctx, platform.FindingFilter{TaskID: task.ID, Limit: 100})
		if ferr != nil {
			t.Fatalf("list findings: %v", ferr)
		}
		for _, f := range findings {
			if f.Title == title {
				return f
			}
		}
		t.Fatalf("finding %q was not recorded", title)
		return platform.Finding{}
	}

	bola := reportCandidate("BOLA: analyst reads admin invoice 1001", lab.baseURL+"/api/v1/invoices/1001", "broken access control")
	exposure := reportCandidate("Legacy backup leaks password hashes", lab.baseURL+"/api/v1/backup/users.json", "sensitive data exposure")
	candidate := reportCandidate("Candidate without oracle verification", lab.baseURL+"/api/v1/invoices/1002", "broken access control")
	boundary := reportCandidate("Admin users listing claim", lab.baseURL+"/api/v1/admin/users", "access control")

	bolaOut := proofCallTool(t, oracleTool, map[string]any{
		"finding_id":  bola.ID,
		"oracle":      verify.OracleBolaDiff,
		"url":         lab.baseURL + "/api/v1/invoices/1001",
		"roles":       map[string]any{"owner": "admin", "attacker": "analyst"},
		"owner_field": "owner",
	})
	var bolaReceipt map[string]any
	if err := json.Unmarshal([]byte(bolaOut), &bolaReceipt); err != nil {
		t.Fatalf("decode bola oracle output: %v\n%s", err, bolaOut)
	}
	if bolaReceipt["verdict"] != verify.VerdictVulnerable {
		t.Fatalf("BOLA oracle did not verify: %v", bolaReceipt["verdict"])
	}

	expOut := proofCallTool(t, oracleTool, map[string]any{
		"finding_id":        exposure.ID,
		"oracle":            verify.OracleUnauthExposure,
		"url":               lab.baseURL + "/api/v1/backup/users.json",
		"sensitive_markers": []string{"passwordHash", "email"},
		"baseline_role":     "admin",
	})
	var expReceipt map[string]any
	if err := json.Unmarshal([]byte(expOut), &expReceipt); err != nil {
		t.Fatalf("decode exposure oracle output: %v\n%s", err, expOut)
	}
	if expReceipt["verdict"] != verify.VerdictVulnerable {
		t.Fatalf("exposure oracle did not verify: %v", expReceipt["verdict"])
	}

	boundaryOut := proofCallTool(t, oracleTool, map[string]any{
		"finding_id":  boundary.ID,
		"oracle":      verify.OracleAuthBoundary,
		"url":         lab.baseURL + "/api/v1/admin/users",
		"control_url": lab.baseURL + "/api/v1/me",
		"roles":       map[string]any{"admin": "admin", "restricted": []string{"analyst", "unauth"}},
	})
	var boundaryReceipt map[string]any
	if err := json.Unmarshal([]byte(boundaryOut), &boundaryReceipt); err != nil {
		t.Fatalf("decode auth-boundary oracle output: %v\n%s", err, boundaryOut)
	}
	if boundaryReceipt["verdict"] != verify.VerdictBoundaryEnforced {
		t.Fatalf("auth-boundary oracle did not enforce: %v", boundaryReceipt["verdict"])
	}
	boundaryEv, _ := boundaryReceipt["evidenceId"].(string)
	if boundaryEv == "" {
		t.Fatalf("auth-boundary output missing evidenceId: %s", boundaryOut)
	}
	everify, _ := boundaryReceipt["verificationId"].(string)
	if everify == "" {
		t.Fatalf("auth-boundary output missing verificationId: %s", boundaryOut)
	}

	// Tear down the seed gateway/hooks and close the DB so the CLI subprocess
	// owns the database file exclusively.
	tools.SetScopedDialHook(nil)
	tools.SetEgressTransportHook(nil, nil)
	_ = gw.Close()
	if err := store.Close(); err != nil {
		t.Fatalf("close seed store: %v", err)
	}
	return &proofSeed{
		home: home, lab: lab, task: task,
		bolaID: bola.ID, exposureID: exposure.ID, candidateID: candidate.ID,
		boundaryID: boundary.ID, boundaryEv: boundaryEv, everifyID: everify,
	}
}

// withProofStore opens the workspace DB for a direct assertion/mutation.
func withProofStore(t *testing.T, home string, fn func(ctx context.Context, store *platform.Store)) {
	t.Helper()
	store, err := platform.Open(filepath.Join(home, "platform.db"))
	if err != nil {
		t.Fatalf("open proof store: %v", err)
	}
	defer func() { _ = store.Close() }()
	fn(context.Background(), store)
}

func proofMustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return raw
}

// --- helpers ---------------------------------------------------------------

func proofDecodeReplay(t *testing.T, r cliResult) *verify.ReplayReport {
	t.Helper()
	var rep verify.ReplayReport
	if err := json.Unmarshal([]byte(r.stdout), &rep); err != nil {
		t.Fatalf("decode replay JSON (exit %d): %v\nstdout=%s\nstderr=%s", r.exitCode, err, r.stdout, r.stderr)
	}
	return &rep
}

// proofNoSecret fails when replay output/capsule bytes leak credential
// material. The lab bearer tokens must never appear on disk in proof artifacts,
// nor the header names/values that carry them.
func proofNoSecret(t *testing.T, label string, data []byte) {
	t.Helper()
	s := string(data)
	for _, needle := range []string{proofLabAdminToken, proofLabAnalystToken, "Bearer "} {
		if strings.Contains(s, needle) {
			t.Fatalf("%s leaks credential material (%q)", label, needle)
		}
	}
}

// proofNoCredentialField checks artifacts that must not even mention the
// credential header names (capsules and replay receipts).
func proofNoCredentialField(t *testing.T, label string, data []byte) {
	t.Helper()
	proofNoSecret(t, label, data)
	s := strings.ToLower(string(data))
	for _, needle := range []string{"authorization", "\"cookie\"", "x-api-key"} {
		if strings.Contains(s, needle) {
			t.Fatalf("%s mentions credential field %q", label, needle)
		}
	}
}

type proofCounts struct {
	Evidence      int
	Verifications int
	Traffic       int
	Retests       int
	FindingStatus string
}

func proofSnapshot(t *testing.T, home, taskID, findingID string) proofCounts {
	t.Helper()
	var c proofCounts
	withProofStore(t, home, func(ctx context.Context, store *platform.Store) {
		evs, err := store.ListEvidence(ctx, taskID, "", 500)
		if err != nil {
			t.Fatalf("list evidence: %v", err)
		}
		vers, err := store.ListEvidenceVerifications(ctx, taskID)
		if err != nil {
			t.Fatalf("list verifications: %v", err)
		}
		traffic, err := store.ListTraffic(ctx, platform.TrafficFilter{TaskID: taskID, Limit: 1000})
		if err != nil {
			t.Fatalf("list traffic: %v", err)
		}
		retests, err := store.ListRetests(ctx, findingID, 100)
		if err != nil {
			t.Fatalf("list retests: %v", err)
		}
		f, err := store.GetFinding(ctx, findingID)
		if err != nil {
			t.Fatalf("get finding: %v", err)
		}
		c = proofCounts{
			Evidence: len(evs), Verifications: len(vers), Traffic: len(traffic),
			Retests: len(retests), FindingStatus: f.Status,
		}
	})
	return c
}

func proofMutateAndSeal(t *testing.T, src, dst string, mutate func(*verify.Capsule)) {
	t.Helper()
	c, err := verify.ParseCapsule(proofMustReadFile(t, src))
	if err != nil {
		t.Fatalf("parse source capsule: %v", err)
	}
	mutate(c)
	if err := verify.SealCapsule(c); err != nil {
		t.Fatalf("seal mutated capsule: %v", err)
	}
	data, err := verify.MarshalCapsuleIndent(c)
	if err != nil {
		t.Fatalf("marshal mutated capsule: %v", err)
	}
	proofWriteFile(t, dst, data, 0o600)
}

// --- main E2E --------------------------------------------------------------

func TestProofCapsuleKestrelE2E(t *testing.T) {
	lab := startProofLab(t)
	seed := seedProofWorkspace(t, lab)
	home := seed.home
	extraEnv := []string{
		"KESTREL_ADMIN_TOKEN=" + proofLabAdminToken,
		"KESTREL_ANALYST_TOKEN=" + proofLabAnalystToken,
	}
	// Seed oracle traffic: 4 (BOLA) + 3 (exposure) + 5 (auth-boundary) = 12.
	if got := lab.targetRequestCount(); got != 12 {
		t.Fatalf("lab recorded %d requests during seeding, want 12", got)
	}

	idsPath := filepath.Join(home, "proof-identities.json")
	idsJSON := "{\n" +
		"  \"admin\":   {\"headers\": {\"Authorization\": \"Bearer ${KESTREL_ADMIN_TOKEN}\"}},\n" +
		"  \"analyst\": {\"headers\": {\"Authorization\": \"Bearer ${KESTREL_ANALYST_TOKEN}\"}}\n" +
		"}\n"
	proofWriteFile(t, idsPath, []byte(idsJSON), 0o600)
	if strings.Contains(idsJSON, proofLabAdminToken) || strings.Contains(idsJSON, proofLabAnalystToken) {
		t.Fatalf("identities file must reference ${ENV}, not literal tokens")
	}

	capsulePath := filepath.Join(home, "bola.proof-capsule.json")
	exposurePath := filepath.Join(home, "exposure.proof-capsule.json")
	candidatePath := filepath.Join(home, "candidate.proof-capsule.json")
	boundaryPath := filepath.Join(home, "boundary.proof-capsule.json")
	receiptPath := filepath.Join(home, "bola.replay-receipt.json")

	// ---------------------------------------------------------------- A.
	// Candidate export refused (exit 40), no capsule file, zero lab requests.
	before := lab.targetRequestCount()
	r := runCLI(t, home, extraEnv, "proof", "export", seed.candidateID, "--out", candidatePath, "--json")
	if r.exitCode != 40 {
		t.Fatalf("candidate export exit=%d, want 40 (stdout=%s stderr=%s)", r.exitCode, r.stdout, r.stderr)
	}
	if _, err := os.Stat(candidatePath); !os.IsNotExist(err) {
		t.Fatalf("refused candidate export must not create %s", candidatePath)
	}
	var exportErr struct {
		Outcome  string `json:"outcome"`
		ExitCode int    `json:"exitCode"`
		Error    string `json:"error"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &exportErr); err != nil {
		t.Fatalf("candidate export --json stdout is not JSON: %v\n%s", err, r.stdout)
	}
	if exportErr.Outcome != "REFUSED" || exportErr.ExitCode != 40 || !strings.Contains(exportErr.Error, "not currently verified") {
		t.Fatalf("candidate export refusal payload = %+v", exportErr)
	}
	if lab.targetRequestCount() != before {
		t.Fatalf("candidate export must not make lab requests")
	}
	t.Logf("A: candidate export refused (40), zero requests")

	// ---------------------------------------------------------------- B.
	// auth-boundary control evidence is never a finding proof. First: the
	// untouched control finding is a candidate (refused). Then simulate a bad
	// supports link from the control-verified evidence: the finding even reads
	// as "verified" via the ledger, yet export must still refuse because the
	// oracle is auth-boundary (control-only).
	r = runCLI(t, home, extraEnv, "proof", "export", seed.boundaryID, "--out", boundaryPath, "--json")
	if r.exitCode != 40 {
		t.Fatalf("auth-boundary candidate export exit=%d, want 40 (stdout=%s)", r.exitCode, r.stdout)
	}
	withProofStore(t, home, func(ctx context.Context, store *platform.Store) {
		if err := store.LinkEvidence(ctx, platform.EvidenceLink{
			EvidenceID: seed.boundaryEv, TargetKind: "finding", TargetID: seed.boundaryID,
			Relation: "supports", CreatedBy: "proof-e2e",
		}); err != nil {
			t.Fatalf("link auth-boundary control evidence: %v", err)
		}
		f, err := store.GetFinding(ctx, seed.boundaryID)
		if err != nil {
			t.Fatalf("get boundary finding: %v", err)
		}
		truth, err := store.EvaluateFindingVerification(ctx, f)
		if err != nil {
			t.Fatalf("boundary truth: %v", err)
		}
		if !truth.Verified {
			t.Fatalf("test setup: linked auth-boundary control evidence should read verified, got %+v", truth)
		}
	})
	r = runCLI(t, home, extraEnv, "proof", "export", seed.boundaryID, "--out", boundaryPath, "--json")
	if r.exitCode != 40 {
		t.Fatalf("auth-boundary control export exit=%d, want 40 (stdout=%s stderr=%s)", r.exitCode, r.stdout, r.stderr)
	}
	if !strings.Contains(r.stdout, "auth-boundary") {
		t.Fatalf("auth-boundary control refusal should say why: %s", r.stdout)
	}
	if _, err := os.Stat(boundaryPath); !os.IsNotExist(err) {
		t.Fatalf("refused auth-boundary export must not create %s", boundaryPath)
	}
	t.Logf("B: auth-boundary control evidence refused even when linked as verified")

	// ---------------------------------------------------------------- C.
	// Export BOLA capsule and verify schema / secrets / deterministic digest.
	r = runCLI(t, home, extraEnv, "proof", "export", seed.bolaID, "--out", capsulePath, "--json")
	if r.exitCode != 0 {
		t.Fatalf("BOLA export exit=%d, want 0 (stdout=%s stderr=%s)", r.exitCode, r.stdout, r.stderr)
	}
	var exportRes struct {
		Outcome        string `json:"outcome"`
		FindingID      string `json:"findingId"`
		CapsuleID      string `json:"capsuleId"`
		CapsuleDigest  string `json:"capsuleDigest"`
		OracleID       string `json:"oracleId"`
		EvidenceID     string `json:"evidenceId"`
		VerificationID string `json:"verificationId"`
		Out            string `json:"out"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &exportRes); err != nil {
		t.Fatalf("export --json stdout not JSON: %v\n%s", err, r.stdout)
	}
	if exportRes.Outcome != "EXPORTED" || exportRes.FindingID != seed.bolaID || exportRes.OracleID != verify.OracleBolaDiff {
		t.Fatalf("export summary = %+v", exportRes)
	}
	if !strings.HasPrefix(exportRes.CapsuleID, "pcap_") || len(exportRes.CapsuleDigest) != 64 {
		t.Fatalf("capsule id/digest malformed: %q / %q", exportRes.CapsuleID, exportRes.CapsuleDigest)
	}
	capBytes := proofMustReadFile(t, capsulePath)
	proofNoCredentialField(t, "BOLA capsule", capBytes)
	capsule, err := verify.ParseCapsule(capBytes)
	if err != nil {
		t.Fatalf("parse exported BOLA capsule: %v", err)
	}
	if capsule.SchemaVersion != "pwnterm.proof-capsule/1" || capsule.TaskID != seed.task.ID || capsule.FindingID != seed.bolaID {
		t.Fatalf("capsule header wrong: %+v", capsule)
	}
	if capsule.EvidenceID != exportRes.EvidenceID || capsule.VerificationID != exportRes.VerificationID || capsule.EvidenceID == "" || capsule.VerificationID == "" {
		t.Fatalf("capsule evidence/verification binding wrong: %+v vs %+v", capsule, exportRes)
	}
	gotRoles := strings.Join(capsule.Roles, ",")
	if gotRoles != "admin,analyst,unauth" {
		t.Fatalf("capsule roles = %q, want admin,analyst,unauth (names only, sorted)", gotRoles)
	}
	if len(capsule.Requests) != 4 {
		t.Fatalf("capsule requests = %d, want 4", len(capsule.Requests))
	}
	for _, req := range capsule.Requests {
		if len(req.Headers) != 0 {
			t.Fatalf("capsule request %q must not carry headers: %v", req.ID, req.Headers)
		}
		if req.Body != "" {
			t.Fatalf("capsule request %q body must be empty", req.ID)
		}
		if strings.Contains(req.URL, "Bearer") || strings.Contains(req.URL, proofLabAdminToken) {
			t.Fatalf("capsule request %q url leaks a credential: %q", req.ID, req.URL)
		}
		if req.Baseline.Status == 0 || len(req.Baseline.BodySHA256) != 64 {
			t.Fatalf("capsule request %q missing baseline: %+v", req.ID, req.Baseline)
		}
	}
	if capsule.Oracle.ID != verify.OracleBolaDiff || capsule.Oracle.Version != 1 || capsule.Oracle.Verdict != verify.VerdictVulnerable {
		t.Fatalf("capsule oracle = %+v", capsule.Oracle)
	}
	if capsule.Oracle.NegativeControl == nil || len(capsule.Oracle.NegativeControl.Nonce) != 16 {
		t.Fatalf("capsule negative control missing/invalid: %+v", capsule.Oracle.NegativeControl)
	}
	if !strings.Contains(capsule.Oracle.NegativeControl.URL, "/api/v1/invoices/nc-"+capsule.Oracle.NegativeControl.Nonce) {
		t.Fatalf("capsule NC url = %q", capsule.Oracle.NegativeControl.URL)
	}
	if len(capsule.Oracle.BaselineHashes) != 4 || len(capsule.Oracle.Assertions) == 0 {
		t.Fatalf("capsule baselineHashes/assertions = %d/%d", len(capsule.Oracle.BaselineHashes), len(capsule.Oracle.Assertions))
	}
	if capsule.Scope.Include[0] != lab.baseURL+"/api/v1" || capsule.Scope.AllowPrivateIPs || len(capsule.Scope.Exclude) != 0 || len(capsule.Scope.AllowedPorts) != 0 {
		t.Fatalf("capsule scope snapshot = %+v", capsule.Scope)
	}
	if capsule.RoE.Version != 1 || len(capsule.RoE.Hash) != 64 {
		t.Fatalf("capsule roe = %+v", capsule.RoE)
	}
	if capsule.Target != lab.baseURL+"/api/v1/invoices/1001" {
		t.Fatalf("capsule target = %q", capsule.Target)
	}
	// Deterministic: exporting the same verified state again yields identical bytes.
	capsule2Path := filepath.Join(home, "bola.proof-capsule.second.json")
	r = runCLI(t, home, extraEnv, "proof", "export", seed.bolaID, "--out", capsule2Path, "--json")
	if r.exitCode != 0 {
		t.Fatalf("second BOLA export exit=%d (stderr=%s)", r.exitCode, r.stderr)
	}
	if !bytes.Equal(capBytes, proofMustReadFile(t, capsule2Path)) {
		t.Fatalf("proof capsule export is not deterministic: bytes differ across identical exports")
	}

	// Export backup exposure capsule.
	r = runCLI(t, home, extraEnv, "proof", "export", seed.exposureID, "--out", exposurePath, "--json")
	if r.exitCode != 0 {
		t.Fatalf("exposure export exit=%d, want 0 (stdout=%s stderr=%s)", r.exitCode, r.stdout, r.stderr)
	}
	expCapBytes := proofMustReadFile(t, exposurePath)
	proofNoCredentialField(t, "exposure capsule", expCapBytes)
	expCapsule, err := verify.ParseCapsule(expCapBytes)
	if err != nil {
		t.Fatalf("parse exposure capsule: %v", err)
	}
	if expCapsule.Oracle.ID != verify.OracleUnauthExposure || len(expCapsule.Requests) != 3 {
		t.Fatalf("exposure capsule oracle/requests = %s/%d, want unauth-exposure/3", expCapsule.Oracle.ID, len(expCapsule.Requests))
	}
	if strings.Join(expCapsule.Roles, ",") != "admin,unauth" {
		t.Fatalf("exposure capsule roles = %v, want admin,unauth", expCapsule.Roles)
	}
	t.Logf("C: BOLA + exposure capsules exported; deterministic digest; no secrets")

	// ---------------------------------------------------------------- D.
	// Replay PASS x2 (explicit --runs 2, --receipt-out), DB untouched.
	beforeLab := lab.targetRequestCount()
	beforeSnap := proofSnapshot(t, home, seed.task.ID, seed.bolaID)
	r = runCLI(t, home, extraEnv, "proof", "replay", capsulePath,
		"--identities-file", idsPath, "--runs", "2", "--json", "--receipt-out", receiptPath)
	if r.exitCode != 0 {
		t.Fatalf("BOLA replay PASS exit=%d, want 0 (stdout=%s stderr=%s)", r.exitCode, r.stdout, r.stderr)
	}
	proofNoSecret(t, "BOLA replay stdout", []byte(r.stdout))
	proofNoSecret(t, "BOLA replay stderr", []byte(r.stderr))
	rep := proofDecodeReplay(t, r)
	if rep.Outcome != "PASS" || rep.ExitCode != 0 || rep.Runs != 2 || !rep.Deterministic {
		t.Fatalf("BOLA replay report header = %+v", rep)
	}
	if rep.CapsuleID != capsule.CapsuleID || rep.CapsuleDigest != capsule.CapsuleDigest {
		t.Fatalf("report capsule binding wrong: %s/%s", rep.CapsuleID, rep.CapsuleDigest)
	}
	if len(rep.Receipts) != 2 {
		t.Fatalf("report receipts = %d, want 2", len(rep.Receipts))
	}
	for i, rc := range rep.Receipts {
		if rc.Verdict != verify.VerdictVulnerable {
			t.Fatalf("run %d verdict = %q, want vulnerable", i+1, rc.Verdict)
		}
		if rc.NegativeControl == nil || rc.NegativeControl.Nonce != capsule.Oracle.NegativeControl.Nonce {
			t.Fatalf("run %d did not reuse the recorded NC nonce: %+v", i+1, rc.NegativeControl)
		}
	}
	if rep.NegativeControl == nil || !rep.NegativeControl.Pass || rep.NegativeControl.Nonce != capsule.Oracle.NegativeControl.Nonce {
		t.Fatalf("report negative control = %+v", rep.NegativeControl)
	}
	if len(rep.Matrix) != 4 || len(rep.BaselineDrift) != 0 {
		t.Fatalf("report matrix/drift = %d/%d, want 4/0", len(rep.Matrix), len(rep.BaselineDrift))
	}
	if got := lab.targetRequestCount() - beforeLab; got != 8 {
		t.Fatalf("PASS replay x2 lab requests = %d, want 8 (proves real HTTP through the gateway)", got)
	}
	// The recorded nonce must be the one seen on the wire, not a fresh random one.
	sawRecordedNC := false
	for _, lr := range lab.targetRequests()[beforeLab:] {
		if strings.Contains(lr.Path, "/api/v1/invoices/nc-"+capsule.Oracle.NegativeControl.Nonce) {
			sawRecordedNC = true
			if lr.Role != "analyst" || lr.Status != 404 {
				t.Fatalf("lab NC request = %+v, want analyst 404", lr)
			}
		}
	}
	if !sawRecordedNC {
		t.Fatalf("lab never saw the recorded negative-control nonce %q", capsule.Oracle.NegativeControl.Nonce)
	}
	receiptBytes := proofMustReadFile(t, receiptPath)
	proofNoSecret(t, "BOLA replay receipt-out", receiptBytes)
	var receiptRep verify.ReplayReport
	if err := json.Unmarshal(receiptBytes, &receiptRep); err != nil {
		t.Fatalf("decode --receipt-out: %v", err)
	}
	if receiptRep.Outcome != "PASS" || receiptRep.CapsuleDigest != capsule.CapsuleDigest || receiptRep.Runs != 2 {
		t.Fatalf("residual --receipt-out report wrong: %+v", receiptRep)
	}
	afterSnap := proofSnapshot(t, home, seed.task.ID, seed.bolaID)
	if afterSnap != beforeSnap {
		t.Fatalf("default replay must not write to the DB: before=%+v after=%+v", beforeSnap, afterSnap)
	}
	if afterSnap.Retests != 0 || afterSnap.FindingStatus != platform.FindingConfirmed {
		t.Fatalf("default replay changed finding/retests: %+v", afterSnap)
	}

	// Claim-blind clean-room replay: the capsule is replayed in a fresh process
	// without loading the finding/claim row; --record is refused and the
	// receipt withholds finding/evidence/verification identifiers.
	r = runCLI(t, home, extraEnv, "proof", "replay", capsulePath,
		"--identities-file", idsPath, "--clean-room", "--json")
	if r.exitCode != 0 {
		t.Fatalf("clean-room replay exit=%d, want 0 (stdout=%s stderr=%s)", r.exitCode, r.stdout, r.stderr)
	}
	cleanRep := proofDecodeReplay(t, r)
	if cleanRep.Outcome != "PASS" || cleanRep.FindingID != "" || cleanRep.EvidenceID != "" || cleanRep.VerificationID != "" {
		t.Fatalf("clean-room report leaked identity: %+v", cleanRep)
	}
	if !strings.Contains(strings.Join(cleanRep.Warnings, " "), "clean-room") {
		t.Fatalf("clean-room warning missing: %+v", cleanRep.Warnings)
	}
	r = runCLI(t, home, extraEnv, "proof", "replay", capsulePath,
		"--identities-file", idsPath, "--clean-room", "--record", "--json")
	if r.exitCode != 40 {
		t.Fatalf("clean-room --record exit=%d, want 40", r.exitCode)
	}
	if got := proofSnapshot(t, home, seed.task.ID, seed.bolaID); got != beforeSnap {
		t.Fatalf("clean-room replay wrote to DB: before=%+v after=%+v", beforeSnap, got)
	}

	// Backup exposure: default --runs (2) + identities via env var; human output.
	beforeLab = lab.targetRequestCount()
	envWithIds := append(append([]string{}, extraEnv...), "PWNTERM_PROOF_IDENTITIES_FILE="+idsPath)
	r = runCLI(t, home, envWithIds, "proof", "replay", exposurePath)
	if r.exitCode != 0 {
		t.Fatalf("exposure replay exit=%d, want 0 (stdout=%s stderr=%s)", r.exitCode, r.stdout, r.stderr)
	}
	proofNoSecret(t, "exposure replay stdout", []byte(r.stdout))
	if !strings.HasPrefix(r.stdout, "Proof replay: PASS") {
		t.Fatalf("human replay output should lead with the outcome: %s", r.stdout)
	}
	if !strings.Contains(r.stdout, "runs:         2 (consistent)") {
		t.Fatalf("default replay should run twice and report consistency: %s", r.stdout)
	}
	if got := lab.targetRequestCount() - beforeLab; got != 6 {
		t.Fatalf("exposure default replay lab requests = %d, want 6 (3 probes x 2 runs)", got)
	}
	if got := proofSnapshot(t, home, seed.task.ID, seed.exposureID); got != beforeSnap && got.Retests != 0 {
		t.Fatalf("exposure replay wrote unexpectedly: %+v", got)
	}
	t.Logf("D: PASS replays (BOLA x2 --receipt-out, exposure default x2 via env) + zero default DB writes")

	// ---------------------------------------------------------------- E.
	// --record on PASS: AddRetest(still_vulnerable) + redacted replay traffic.
	beforeSnap = proofSnapshot(t, home, seed.task.ID, seed.bolaID)
	r = runCLI(t, home, extraEnv, "proof", "replay", capsulePath, "--identities-file", idsPath, "--record", "--json")
	if r.exitCode != 0 {
		t.Fatalf("BOLA --record PASS replay exit=%d, want 0 (stdout=%s stderr=%s)", r.exitCode, r.stdout, r.stderr)
	}
	rep = proofDecodeReplay(t, r)
	if rep.Outcome != "PASS" || rep.Record == nil {
		t.Fatalf("--record PASS should carry a record object: outcome=%s record=%+v", rep.Outcome, rep.Record)
	}
	if rep.Record.RetestStatus != "still_vulnerable" || rep.Record.FindingStatus != platform.FindingOpen {
		t.Fatalf("--record PASS retest = %+v, want still_vulnerable/open", rep.Record)
	}
	if !strings.HasPrefix(rep.Record.RetestID, "rts_") || len(rep.Record.TrafficIDs) != 8 {
		t.Fatalf("--record PASS record = %+v, want rts_ id and 8 traffic ids", rep.Record)
	}
	afterSnap = proofSnapshot(t, home, seed.task.ID, seed.bolaID)
	if afterSnap.Evidence != beforeSnap.Evidence || afterSnap.Verifications != beforeSnap.Verifications {
		t.Fatalf("--record replay must never write evidence/verification rows: before=%+v after=%+v", beforeSnap, afterSnap)
	}
	if afterSnap.Traffic != beforeSnap.Traffic+8 || afterSnap.Retests != beforeSnap.Retests+1 || afterSnap.FindingStatus != platform.FindingOpen {
		t.Fatalf("--record PASS DB deltas wrong: before=%+v after=%+v", beforeSnap, afterSnap)
	}
	withProofStore(t, home, func(ctx context.Context, store *platform.Store) {
		retests, rerr := store.ListRetests(ctx, seed.bolaID, 10)
		if rerr != nil || len(retests) == 0 {
			t.Fatalf("list retests: %v (%d)", rerr, len(retests))
		}
		if retests[0].Status != "still_vulnerable" || !strings.Contains(retests[0].Note, capsule.CapsuleID) {
			t.Fatalf("latest retest row = %+v", retests[0])
		}
		if retests[0].TrafficID == "" {
			t.Fatalf("retest should reference recorded replay traffic")
		}
		traffic, terr := store.ListTraffic(ctx, platform.TrafficFilter{TaskID: seed.task.ID, Limit: 1000})
		if terr != nil {
			t.Fatalf("list traffic: %v", terr)
		}
		replayRows := 0
		for _, tr := range traffic {
			if tr.Source == "proof_replay:bola-diff" {
				replayRows++
				if tr.IdentityRole == "" || tr.URL == "" || tr.StatusCode == 0 {
					t.Fatalf("replay traffic row incomplete: %+v", tr)
				}
			}
			// Even with --record, no traffic row may contain a bearer token.
			blob := tr.URL + "\n" + tr.RequestHeaders + "\n" + tr.RequestBody + "\n" + tr.ResponseHeaders + "\n" + tr.ResponseBody
			for _, tok := range []string{proofLabAdminToken, proofLabAnalystToken} {
				if strings.Contains(blob, tok) {
					t.Fatalf("recorded traffic row %s leaks a bearer token", tr.ID)
				}
			}
		}
		if replayRows != 8 {
			t.Fatalf("proof_replay traffic rows = %d, want 8", replayRows)
		}
	})
	// A second default (no --record) replay must not add writes.
	noWriteSnap := proofSnapshot(t, home, seed.task.ID, seed.bolaID)
	r = runCLI(t, home, extraEnv, "proof", "replay", capsulePath, "--identities-file", idsPath, "--json")
	if r.exitCode != 0 {
		t.Fatalf("post-record read-only replay exit=%d", r.exitCode)
	}
	if got := proofSnapshot(t, home, seed.task.ID, seed.bolaID); got != noWriteSnap {
		t.Fatalf("replay without --record wrote to DB: %+v -> %+v", noWriteSnap, got)
	}
	t.Logf("E: --record PASS recorded AddRetest(still_vulnerable) + 8 redacted traffic rows; no evidence/verification writes")

	// ---------------------------------------------------------------- F.
	// Patch the lab: vulnerable assertions no longer hold, NC passes => FIXED.
	lab.patch(true, false)
	beforeLab = lab.targetRequestCount()
	beforeSnap = proofSnapshot(t, home, seed.task.ID, seed.bolaID)
	r = runCLI(t, home, extraEnv, "proof", "replay", capsulePath, "--identities-file", idsPath, "--json")
	if r.exitCode != 10 {
		t.Fatalf("patched replay exit=%d, want 10 FIXED (stdout=%s stderr=%s)", r.exitCode, r.stdout, r.stderr)
	}
	rep = proofDecodeReplay(t, r)
	if rep.Outcome != "FIXED" || rep.ExitCode != 10 || rep.Runs != 2 || !rep.Deterministic {
		t.Fatalf("FIXED report header = %+v", rep)
	}
	for i, rc := range rep.Receipts {
		if rc.Verdict != verify.VerdictInsufficient {
			t.Fatalf("FIXED run %d verdict = %q, want insufficient", i+1, rc.Verdict)
		}
	}
	if rep.NegativeControl == nil || !rep.NegativeControl.Pass {
		t.Fatalf("FIXED must keep the negative control passing: %+v", rep.NegativeControl)
	}
	if len(rep.BaselineDrift) == 0 {
		t.Fatalf("FIXED replay should report baseline drift for changed responses")
	}
	if got := lab.targetRequestCount() - beforeLab; got != 8 {
		t.Fatalf("FIXED replay lab requests = %d, want 8", got)
	}
	afterSnap = proofSnapshot(t, home, seed.task.ID, seed.bolaID)
	if afterSnap != beforeSnap {
		t.Fatalf("FIXED replay without --record must not write to DB: %+v -> %+v", beforeSnap, afterSnap)
	}

	// FIXED + --record: retest fixed; no verification/evidence promotion.
	beforeSnap = proofSnapshot(t, home, seed.task.ID, seed.bolaID)
	r = runCLI(t, home, extraEnv, "proof", "replay", capsulePath, "--identities-file", idsPath, "--record", "--json")
	if r.exitCode != 10 {
		t.Fatalf("FIXED --record exit=%d, want 10 (stdout=%s stderr=%s)", r.exitCode, r.stdout, r.stderr)
	}
	rep = proofDecodeReplay(t, r)
	if rep.Record == nil || rep.Record.RetestStatus != "fixed" || rep.Record.FindingStatus != platform.FindingFixed {
		t.Fatalf("FIXED --record retest = %+v, want fixed/fixed", rep.Record)
	}
	afterSnap = proofSnapshot(t, home, seed.task.ID, seed.bolaID)
	if afterSnap.Evidence != beforeSnap.Evidence || afterSnap.Verifications != beforeSnap.Verifications {
		t.Fatalf("FIXED --record must not add evidence/verification rows (no promotion): before=%+v after=%+v", beforeSnap, afterSnap)
	}
	if afterSnap.Retests != beforeSnap.Retests+1 || afterSnap.Traffic != beforeSnap.Traffic+8 || afterSnap.FindingStatus != platform.FindingFixed {
		t.Fatalf("FIXED --record DB deltas wrong: before=%+v after=%+v", beforeSnap, afterSnap)
	}
	withProofStore(t, home, func(ctx context.Context, store *platform.Store) {
		f, ferr := store.GetFinding(ctx, seed.bolaID)
		if ferr != nil {
			t.Fatalf("get bola finding: %v", ferr)
		}
		truth, terr := store.EvaluateFindingVerification(ctx, f)
		if terr != nil {
			t.Fatalf("truth after FIXED --record: %v", terr)
		}
		// Replay never edits the verification ledger: the old oracle receipt is
		// untouched and no new evidence was promoted; the workflow status is fixed.
		if len(truth.VerifiedEvidenceIDs) != 1 || truth.VerifiedEvidenceIDs[0] != capsule.EvidenceID {
			t.Fatalf("FIXED --record changed the verification ledger: %+v", truth)
		}
	})
	lab.patch(false, false)
	t.Logf("F: patched lab => FIXED exit 10 (2 runs, NC passes); --record fixed retest with no evidence/verification writes")

	// F2. Negative control fails (soft-200 SPA): the exposure oracle's NC gets
	// the same decoy body/markers, so the replay must be INCONCLUSIVE (20), not
	// FIXED, and must not write anything without --record.
	lab.patch(false, true)
	beforeLab = lab.targetRequestCount()
	r = runCLI(t, home, extraEnv, "proof", "replay", exposurePath, "--identities-file", idsPath, "--json")
	if r.exitCode != 20 {
		t.Fatalf("soft-200 NC replay exit=%d, want 20 INCONCLUSIVE (stdout=%s stderr=%s)", r.exitCode, r.stdout, r.stderr)
	}
	rep = proofDecodeReplay(t, r)
	if rep.Outcome != "INCONCLUSIVE" || rep.ExitCode != 20 || rep.Runs != 2 || !rep.Deterministic {
		t.Fatalf("soft-200 report header = %+v", rep)
	}
	if rep.NegativeControl == nil || rep.NegativeControl.Pass {
		t.Fatalf("soft-200 NC must fail: %+v", rep.NegativeControl)
	}
	if got := lab.targetRequestCount() - beforeLab; got != 6 {
		t.Fatalf("soft-200 exposure replay lab requests = %d, want 6", got)
	}
	lab.patch(false, false)
	t.Logf("F2: soft-200 negative-control failure => INCONCLUSIVE exit 20")

	// ---------------------------------------------------------------- G.
	// Tamper/scope/missing-credential gates: every one must make ZERO requests.
	// (1) Tamper target/URLs but keep the old digest => 40.
	rawCap := proofMustReadFile(t, capsulePath)
	tamperedRaw := strings.ReplaceAll(string(rawCap), "/api/v1/invoices/1001", "/api/v2/invoices/1001")
	if tamperedRaw == string(rawCap) {
		t.Fatalf("capsule URL replacement did not match")
	}
	tamperKeepDigestPath := filepath.Join(home, "bola.tampered-keep-digest.json")
	proofWriteFile(t, tamperKeepDigestPath, []byte(tamperedRaw), 0o600)
	beforeLab = lab.targetRequestCount()
	r = runCLI(t, home, extraEnv, "proof", "replay", tamperKeepDigestPath, "--identities-file", idsPath, "--json")
	if r.exitCode != 40 {
		t.Fatalf("tampered capsule (old digest) exit=%d, want 40 (stdout=%s stderr=%s)", r.exitCode, r.stdout, r.stderr)
	}
	rep = proofDecodeReplay(t, r)
	if rep.Outcome != "INVALID" || rep.ExitCode != 40 {
		t.Fatalf("tampered capsule report = %+v", rep)
	}
	if lab.targetRequestCount() != beforeLab {
		t.Fatalf("tampered capsule (old digest) must send zero requests; lab +%d", lab.targetRequestCount()-beforeLab)
	}
	t.Logf("G1: tampered capsule (old digest) => 40, zero requests")

	// (2) Tamper target + all request URLs consistently, recompute digest/seal
	// to an out-of-scope path => 30, zero lab requests.
	outScopePath := filepath.Join(home, "bola.out-of-scope-resealed.json")
	proofMutateAndSeal(t, capsulePath, outScopePath, func(c *verify.Capsule) {
		oldBase := lab.baseURL + "/api/v1"
		newBase := lab.baseURL + "/api/v2"
		c.Target = strings.Replace(c.Target, oldBase, newBase, 1)
		for i := range c.Requests {
			c.Requests[i].URL = strings.Replace(c.Requests[i].URL, oldBase, newBase, 1)
		}
		if c.Oracle.NegativeControl != nil {
			c.Oracle.NegativeControl.URL = strings.Replace(c.Oracle.NegativeControl.URL, oldBase, newBase, 1)
		}
	})
	// The resealed tamper is structurally valid; only the live scope gate stops it.
	if _, perr := verify.ParseCapsule(proofMustReadFile(t, outScopePath)); perr != nil {
		t.Fatalf("resealed out-of-scope capsule should be structurally valid: %v", perr)
	}
	beforeLab = lab.targetRequestCount()
	r = runCLI(t, home, extraEnv, "proof", "replay", outScopePath, "--identities-file", idsPath, "--json")
	if r.exitCode != 30 {
		t.Fatalf("resealed out-of-scope capsule exit=%d, want 30 (stdout=%s stderr=%s)", r.exitCode, r.stdout, r.stderr)
	}
	rep = proofDecodeReplay(t, r)
	if rep.Outcome != "SCOPE" || rep.ExitCode != 30 || !strings.Contains(rep.Reason, "scope") {
		t.Fatalf("out-of-scope report = %+v", rep)
	}
	if lab.targetRequestCount() != beforeLab {
		t.Fatalf("out-of-scope capsule must send zero requests; lab +%d", lab.targetRequestCount()-beforeLab)
	}
	t.Logf("G2: resealed out-of-scope target => 30, zero requests")

	// (3) Scope snapshot mismatch: widen the task scope; snapshot comparison
	// (not just URL matching) must refuse => 30, zero requests.
	withProofStore(t, home, func(ctx context.Context, store *platform.Store) {
		if _, uerr := store.UpdateTask(ctx, seed.task.ID, platform.UpdateTaskInput{
			ScopePolicy: &platform.ScopePolicy{Include: []string{lab.baseURL}},
		}); uerr != nil {
			t.Fatalf("widen task scope: %v", uerr)
		}
	})
	beforeLab = lab.targetRequestCount()
	r = runCLI(t, home, extraEnv, "proof", "replay", capsulePath, "--identities-file", idsPath, "--json")
	if r.exitCode != 30 {
		t.Fatalf("scope-mismatch replay exit=%d, want 30 (stdout=%s stderr=%s)", r.exitCode, r.stdout, r.stderr)
	}
	rep = proofDecodeReplay(t, r)
	if rep.Outcome != "SCOPE" || !strings.Contains(rep.Reason, "scope snapshot") {
		t.Fatalf("scope-mismatch report = %+v", rep)
	}
	if lab.targetRequestCount() != beforeLab {
		t.Fatalf("scope-mismatch replay must send zero requests; lab +%d", lab.targetRequestCount()-beforeLab)
	}
	withProofStore(t, home, func(ctx context.Context, store *platform.Store) {
		// UpdateTask merges any existing raw Scope entries into the policy
		// include list, so reset BOTH the raw scope and the policy to restore
		// the exact original snapshot.
		restored := []string{lab.baseURL + "/api/v1"}
		if _, uerr := store.UpdateTask(ctx, seed.task.ID, platform.UpdateTaskInput{
			Scope:       &restored,
			ScopePolicy: &platform.ScopePolicy{Include: restored},
		}); uerr != nil {
			t.Fatalf("restore task scope: %v", uerr)
		}
	})
	t.Logf("G3: task scope snapshot mismatch => 30, zero requests")

	// (4) Missing required role => 40, zero requests; no secret echoed.
	missingRolePath := filepath.Join(home, "proof-identities-missing-role.json")
	proofWriteFile(t, missingRolePath, []byte("{\n  \"admin\": {\"headers\": {\"Authorization\": \"Bearer ${KESTREL_ADMIN_TOKEN}\"}}\n}\n"), 0o600)
	beforeLab = lab.targetRequestCount()
	r = runCLI(t, home, extraEnv, "proof", "replay", capsulePath, "--identities-file", missingRolePath, "--json")
	if r.exitCode != 40 {
		t.Fatalf("missing-role replay exit=%d, want 40 (stdout=%s stderr=%s)", r.exitCode, r.stdout, r.stderr)
	}
	rep = proofDecodeReplay(t, r)
	if rep.Outcome != "INVALID" || !strings.Contains(rep.Reason, "analyst") {
		t.Fatalf("missing-role report = %+v", rep)
	}
	proofNoSecret(t, "missing-role output", []byte(r.stdout+r.stderr))
	if lab.targetRequestCount() != beforeLab {
		t.Fatalf("missing-role replay must send zero requests; lab +%d", lab.targetRequestCount()-beforeLab)
	}
	t.Logf("G4: missing required role => 40, zero requests")

	// (5) Unresolved ${ENV} reference => 40, zero requests; value never echoed.
	beforeLab = lab.targetRequestCount()
	r = runCLI(t, home, nil, "proof", "replay", capsulePath, "--identities-file", idsPath, "--json")
	if r.exitCode != 40 {
		t.Fatalf("unresolved-env replay exit=%d, want 40 (stdout=%s stderr=%s)", r.exitCode, r.stdout, r.stderr)
	}
	rep = proofDecodeReplay(t, r)
	if rep.Outcome != "INVALID" || !strings.Contains(rep.Reason, "unset environment variable") || !strings.Contains(rep.Reason, "KESTREL_") {
		t.Fatalf("unresolved-env report = %+v", rep)
	}
	proofNoSecret(t, "unresolved-env output", []byte(r.stdout+r.stderr))
	if lab.targetRequestCount() != beforeLab {
		t.Fatalf("unresolved-env replay must send zero requests; lab +%d", lab.targetRequestCount()-beforeLab)
	}
	t.Logf("G5: unresolved ${ENV} => 40, zero requests, no value echoed")

	// (6) No identities file at all: must NOT fall back to DB-stored identities
	// (the workspace has registered admin/analyst identities for run_oracle) => 40.
	beforeLab = lab.targetRequestCount()
	r = runCLI(t, home, nil, "proof", "replay", capsulePath, "--json")
	if r.exitCode != 40 {
		t.Fatalf("no-identities replay exit=%d, want 40 (stdout=%s stderr=%s)", r.exitCode, r.stdout, r.stderr)
	}
	rep = proofDecodeReplay(t, r)
	if rep.Outcome != "INVALID" || !strings.Contains(rep.Reason, "requires credentials") {
		t.Fatalf("no-identities report = %+v", rep)
	}
	if lab.targetRequestCount() != beforeLab {
		t.Fatalf("no-identities replay must send zero requests; lab +%d", lab.targetRequestCount()-beforeLab)
	}
	t.Logf("G6: no identities file => 40, zero requests (no DB identity fallback)")

	// (7) Wrong workspace: task missing => 30, zero requests.
	otherHome := t.TempDir()
	beforeLab = lab.targetRequestCount()
	r = runCLI(t, otherHome, extraEnv, "proof", "replay", capsulePath, "--identities-file", idsPath, "--json")
	if r.exitCode != 30 {
		t.Fatalf("wrong-workspace replay exit=%d, want 30 (stdout=%s stderr=%s)", r.exitCode, r.stdout, r.stderr)
	}
	rep = proofDecodeReplay(t, r)
	if rep.Outcome != "SCOPE" || !strings.Contains(rep.Reason, "not available") {
		t.Fatalf("wrong-workspace report = %+v", rep)
	}
	if lab.targetRequestCount() != beforeLab {
		t.Fatalf("wrong-workspace replay must send zero requests; lab +%d", lab.targetRequestCount()-beforeLab)
	}
	t.Logf("G7: missing task/workspace => 30, zero requests")

	// ---------------------------------------------------------------- H.
	// Defensive write gate: turn the BOLA capsule into a POST capsule and reseal.
	// Without --confirm-writes => 40 zero requests; with it => runs forced to 1,
	// exactly one run (4 POST probes) is sent.
	writeCapsulePath := filepath.Join(home, "bola.write-sealed.json")
	proofMutateAndSeal(t, capsulePath, writeCapsulePath, func(c *verify.Capsule) {
		for i := range c.Requests {
			c.Requests[i].Method = "POST"
		}
		c.Oracle.Method = "POST"
	})
	beforeLab = lab.targetRequestCount()
	r = runCLI(t, home, extraEnv, "proof", "replay", writeCapsulePath, "--identities-file", idsPath, "--json")
	if r.exitCode != 40 {
		t.Fatalf("write capsule without --confirm-writes exit=%d, want 40 (stdout=%s stderr=%s)", r.exitCode, r.stdout, r.stderr)
	}
	rep = proofDecodeReplay(t, r)
	if rep.Outcome != "INVALID" || !strings.Contains(rep.Reason, "--confirm-writes") {
		t.Fatalf("write-gate report = %+v", rep)
	}
	if lab.targetRequestCount() != beforeLab {
		t.Fatalf("write capsule without --confirm-writes must send zero requests; lab +%d", lab.targetRequestCount()-beforeLab)
	}
	beforeLab = lab.targetRequestCount()
	r = runCLI(t, home, extraEnv, "proof", "replay", writeCapsulePath, "--identities-file", idsPath, "--runs", "2", "--confirm-writes", "--json")
	if r.exitCode != 10 {
		t.Fatalf("confirmed write replay exit=%d, want 10 (stdout=%s stderr=%s)", r.exitCode, r.stdout, r.stderr)
	}
	rep = proofDecodeReplay(t, r)
	if rep.Runs != 1 || !rep.RunsForced {
		t.Fatalf("confirmed write replay must force runs=1: runs=%d forced=%t", rep.Runs, rep.RunsForced)
	}
	if len(rep.Receipts) != 1 {
		t.Fatalf("confirmed write replay receipts = %d, want 1", len(rep.Receipts))
	}
	if got := lab.targetRequestCount() - beforeLab; got != 4 {
		t.Fatalf("confirmed write replay lab requests = %d, want 4 (one run)", got)
	}
	for _, lr := range lab.targetRequests()[beforeLab:] {
		if lr.Method != "POST" {
			t.Fatalf("write replay sent non-POST request: %+v", lr)
		}
	}
	t.Logf("H: write capsule gate (40 zero requests without --confirm-writes; 1 run of 4 POSTs with it)")

	// Deterministic retester role: one command re-exports the latest capsule,
	// replays it, and records AddRetest + redacted replay traffic.
	r = runCLI(t, home, extraEnv, "finding", "retest", seed.bolaID,
		"--identities-file", idsPath, "--runs", "1", "--json")
	if r.exitCode != 0 {
		t.Fatalf("finding retest exit=%d, want 0 (stdout=%s stderr=%s)", r.exitCode, r.stdout, r.stderr)
	}
	retestRep := proofDecodeReplay(t, r)
	if retestRep.Outcome != "PASS" || retestRep.Record == nil || retestRep.Record.RetestStatus != "still_vulnerable" {
		t.Fatalf("finding retest report = %+v", retestRep)
	}
	t.Logf("H2: finding retest re-exported/replayed the capsule and recorded a PASS retest")

	// ---------------------------------------------------------------- I.
	// Active RoE hash mismatch => 30, zero requests. Same scope snapshot, so
	// the scope gate passes and the RoE gate is what refuses.
	withProofStore(t, home, func(ctx context.Context, store *platform.Store) {
		fresh, terr := store.GetTask(ctx, seed.task.ID)
		if terr != nil {
			t.Fatalf("get task: %v", terr)
		}
		roe := platform.DefaultConservativeRoE(fresh.IssueKey, fresh.ScopePolicy.Include, fresh.ScopePolicy.Exclude)
		roe.Targets.AllowedPortsToRoE(fresh.ScopePolicy)
		roe.Targets.MaxRPS = 7
		if _, serr := store.SaveActiveRoE(ctx, fresh.ID, roe, "proof-e2e", "proof-e2e"); serr != nil {
			t.Fatalf("save new active RoE: %v", serr)
		}
	})
	beforeLab = lab.targetRequestCount()
	r = runCLI(t, home, extraEnv, "proof", "replay", capsulePath, "--identities-file", idsPath, "--json")
	if r.exitCode != 30 {
		t.Fatalf("RoE-mismatch replay exit=%d, want 30 (stdout=%s stderr=%s)", r.exitCode, r.stdout, r.stderr)
	}
	rep = proofDecodeReplay(t, r)
	if rep.Outcome != "SCOPE" || !strings.Contains(rep.Reason, "RoE") {
		t.Fatalf("RoE-mismatch report = %+v", rep)
	}
	if lab.targetRequestCount() != beforeLab {
		t.Fatalf("RoE-mismatch replay must send zero requests; lab +%d", lab.targetRequestCount()-beforeLab)
	}
	t.Logf("I: active RoE hash mismatch => 30, zero requests")
}

// TestProofCLIHelpAndUsage checks the CLI surface (help, exit codes, usage).
func TestProofCLIHelpAndUsage(t *testing.T) {
	home := t.TempDir()
	// proof --help
	r := runCLI(t, home, nil, "proof", "--help")
	if r.exitCode != 0 {
		t.Fatalf("proof --help exit=%d, stderr=%s", r.exitCode, r.stderr)
	}
	for _, want := range []string{"Proof Capsules v1", "pwnterm.proof-capsule/1", "EXIT CODES", "--identities-file", "PWNTERM_PROOF_IDENTITIES_FILE", "export", "replay"} {
		if !strings.Contains(r.stdout, want) {
			t.Fatalf("proof --help missing %q:\n%s", want, r.stdout)
		}
	}
	// proof replay --help
	r = runCLI(t, home, nil, "proof", "replay", "--help")
	if r.exitCode != 0 {
		t.Fatalf("proof replay --help exit=%d, stderr=%s", r.exitCode, r.stderr)
	}
	for _, want := range []string{"--identities-file", "--runs", "--receipt-out", "--record", "--confirm-writes", "--json", "PASS", "FIXED", "INCONCLUSIVE", "SCOPE", "INVALID"} {
		if !strings.Contains(r.stdout, want) {
			t.Fatalf("proof replay --help missing %q:\n%s", want, r.stdout)
		}
	}
	// proof export --help
	r = runCLI(t, home, nil, "proof", "export", "--help")
	if r.exitCode != 0 {
		t.Fatalf("proof export --help exit=%d, stderr=%s", r.exitCode, r.stderr)
	}
	for _, want := range []string{"--out", "finding-id", "candidate"} {
		if !strings.Contains(r.stdout, want) {
			t.Fatalf("proof export --help missing %q:\n%s", want, r.stdout)
		}
	}
	// Root help lists the proof command.
	r = runCLI(t, home, nil, "--help")
	if r.exitCode != 0 || !strings.Contains(r.stdout, "proof") {
		t.Fatalf("root --help missing proof command (exit=%d)", r.exitCode)
	}
	// Missing capsule file => 40 with a JSON report on stdout.
	r = runCLI(t, home, nil, "proof", "replay", filepath.Join(home, "nope.json"), "--json")
	if r.exitCode != 40 {
		t.Fatalf("missing capsule file exit=%d, want 40 (stdout=%s stderr=%s)", r.exitCode, r.stdout, r.stderr)
	}
	var rep verify.ReplayReport
	if err := json.Unmarshal([]byte(r.stdout), &rep); err != nil || rep.Outcome != "INVALID" || rep.ExitCode != 40 {
		t.Fatalf("missing capsule report = %+v (err=%v)", rep, err)
	}
	// Invalid --runs is an internal usage error (1), not a replay outcome.
	r = runCLI(t, home, nil, "proof", "replay", filepath.Join(home, "nope.json"), "--runs", "9")
	if r.exitCode != 1 {
		t.Fatalf("--runs 9 exit=%d, want 1 (stdout=%s stderr=%s)", r.exitCode, r.stdout, r.stderr)
	}
}
