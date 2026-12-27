package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
)

type modifyingMockLiveCLI struct {
	*mockLiveCLI
	modifiedInput string
	rejectReason  string
}

func (m *modifyingMockLiveCLI) ResolveApprovalPromptWithInput(promptID, choice, modifiedInput string) error {
	_, pending, _, _ := m.buf.State()
	if pending == nil || pending.ID != promptID {
		return ErrApprovalPromptNotPending
	}
	if m.rejectReason != "" {
		return errors.New(m.rejectReason)
	}
	m.mu.Lock()
	m.approved = choice
	m.modifiedInput = modifiedInput
	m.mu.Unlock()
	m.buf.SetPendingApproval(nil)
	return nil
}

func (m *modifyingMockLiveCLI) ValidateModifiedToolInput(_ context.Context, _ string, raw json.RawMessage) error {
	if strings.Contains(strings.ToLower(string(raw)), ".pwnterm") || strings.Contains(strings.ToLower(string(raw)), ".ssh") {
		return errors.New("blocked sensitive host path in modifiedInput")
	}
	return nil
}

func TestDaemonSARIFReportAndEditAndAllowApprovalEndpoints(t *testing.T) {
	live := &modifyingMockLiveCLI{mockLiveCLI: newMockLiveCLI()}
	srv, store, client, tok := newHardeningServer(t, func(cfg *Config) {
		cfg.LiveController = live
	})
	base := srv.URL()
	if code := loginForTest(t, client, base, tok); code != http.StatusOK {
		t.Fatalf("login = %d", code)
	}
	ctx := context.Background()

	// 1. Verify /api/v1/tasks/{ref}/report?format=sarif
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Name:  "Daemon SARIF & Edit Approval",
		Goal:  "Verify daemon SARIF endpoint and modifiedInput approval handlers",
		Scope: []string{"api.acme.test"},
	})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	fnd, err := store.CreateFinding(ctx, platform.Finding{
		TaskID:   task.ID,
		Title:    "Verified Auth Bypass",
		Severity: platform.SeverityCritical,
		Category: "CWE-287",
		Target:   "api.acme.test",
	})
	if err != nil {
		t.Fatalf("CreateFinding: %v", err)
	}
	ev, err := store.AddEvidence(ctx, platform.Evidence{
		TaskID:    task.ID,
		FindingID: fnd.ID,
		Kind:      platform.EvidenceHTTP,
		Title:     "Auth bypass proof",
		Content:   "HTTP/1.1 200 OK",
		Trust:     platform.TrustTarget,
	})
	if err != nil {
		t.Fatalf("AddEvidence: %v", err)
	}
	if _, err := store.RecordEvidenceVerification(ctx, platform.EvidenceVerification{
		TaskID:     task.ID,
		EvidenceID: ev.ID,
		VerifiedBy: platform.VerifierOperator,
		Method:     "manual",
		Result:     "verified",
	}); err != nil {
		t.Fatalf("RecordEvidenceVerification: %v", err)
	}

	resp, raw := doJSON(t, client, http.MethodGet, base+"/api/v1/tasks/"+task.IssueKey+"/report?format=sarif", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET report?format=sarif = %d (%s)", resp.StatusCode, raw)
	}
	if !strings.Contains(resp.Header.Get("Content-Type"), "application/sarif+json") {
		t.Fatalf("Content-Type = %q, want application/sarif+json", resp.Header.Get("Content-Type"))
	}
	if !strings.Contains(raw, `"version": "2.1.0"`) || !strings.Contains(raw, "PWNTERM-CWE-287") {
		t.Fatalf("unexpected SARIF body:\n%s", raw)
	}

	// 2. Live CLI Edit & Allow (/api/v1/cli/approve with modifiedInput)
	live.buf.SetPendingApproval(&PendingApprovalPrompt{
		ID:        "apv_edit_1",
		ToolName:  "Bash",
		ToolInput: `{"command":"nmap -p- api.acme.test"}`,
		Detail:    "nmap -p- api.acme.test",
		Reason:    "Confirm scan command",
	})

	// 2a. Malformed JSON must return 400 and leave prompt pending.
	badBody, _ := json.Marshal(map[string]any{
		"promptId":      "apv_edit_1",
		"choice":        "y",
		"modifiedInput": "{bad json",
	})
	resp, _ = doJSON(t, client, http.MethodPost, base+"/api/v1/cli/approve", string(badBody), map[string]string{"Content-Type": "application/json"})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("malformed modifiedInput = %d, want 400", resp.StatusCode)
	}

	// 2b. Precheck rejection must return 400 and leave prompt pending.
	live.rejectReason = "access to ~/.pwnterm is blocked"
	blockedBody, _ := json.Marshal(map[string]any{
		"promptId":      "apv_edit_1",
		"choice":        "y",
		"modifiedInput": `{"command":"cat ~/.pwnterm/config.json"}`,
	})
	resp, raw = doJSON(t, client, http.MethodPost, base+"/api/v1/cli/approve", string(blockedBody), map[string]string{"Content-Type": "application/json"})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(raw, ".pwnterm") {
		t.Fatalf("blocked modifiedInput = %d (%s), want 400", resp.StatusCode, raw)
	}

	// 2c. Valid safe modifiedInput succeeds and downgrades session-allow "a" -> one-off "y".
	live.rejectReason = ""
	okBody, _ := json.Marshal(map[string]any{
		"promptId":      "apv_edit_1",
		"choice":        "a",
		"modifiedInput": "{\n  \"command\": \"nmap -p 80,443 api.acme.test\"\n}",
	})
	resp, raw = doJSON(t, client, http.MethodPost, base+"/api/v1/cli/approve", string(okBody), map[string]string{"Content-Type": "application/json"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid modifiedInput = %d (%s), want 200", resp.StatusCode, raw)
	}
	live.mu.Lock()
	gotChoice := live.approved
	gotMod := live.modifiedInput
	live.mu.Unlock()
	if gotChoice != "y" || gotMod != `{"command":"nmap -p 80,443 api.acme.test"}` {
		t.Fatalf("resolved choice=%q modifiedInput=%q", gotChoice, gotMod)
	}

	// 3. Frozen branch approval (/api/v1/approvals/{id}/decide) with modifiedInput.
	hyp, err := store.CreateHypothesis(ctx, platform.Hypothesis{
		TaskID:    task.ID,
		Title:     "High-risk state probe",
		RiskLevel: platform.RiskL3HighImpact,
	})
	if err != nil {
		t.Fatalf("CreateHypothesis: %v", err)
	}
	_, frozenApv, err := store.FreezeHypothesisForApproval(ctx, hyp.ID, map[string]any{
		"step":          1,
		"pending_tool":  "http_request",
		"pending_input": `{"method":"DELETE","url":"https://api.acme.test/api/v1/users/1"}`,
	}, platform.Approval{
		TaskID:     task.ID,
		ToolName:   "http_request",
		ToolInput:  `{"method":"DELETE","url":"https://api.acme.test/api/v1/users/1"}`,
		RiskLevel:  platform.RiskL3HighImpact,
		RiskReason: "Destructive verb",
	})
	if err != nil {
		t.Fatalf("FreezeHypothesisForApproval: %v", err)
	}

	// Sensitive path in modifiedInput must be rejected before resolving frozen approval.
	sensDecide, _ := json.Marshal(map[string]any{
		"decision":      "approved",
		"modifiedInput": `{"path":"~/.ssh/id_rsa"}`,
	})
	resp, _ = doJSON(t, client, http.MethodPost, base+"/api/v1/approvals/"+frozenApv.ID+"/decide", string(sensDecide), map[string]string{"Content-Type": "application/json"})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("sensitive path decideApproval = %d, want 400", resp.StatusCode)
	}

	validDecide, _ := json.Marshal(map[string]any{
		"decision":      "approved",
		"modifiedInput": `{"method":"GET","url":"https://api.acme.test/api/v1/users/1"}`,
	})
	resp, raw = doJSON(t, client, http.MethodPost, base+"/api/v1/approvals/"+frozenApv.ID+"/decide", string(validDecide), map[string]string{"Content-Type": "application/json"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid decideApproval = %d (%s), want 200", resp.StatusCode, raw)
	}
	updatedApv, err := store.GetApproval(ctx, frozenApv.ID)
	if err != nil {
		t.Fatalf("GetApproval: %v", err)
	}
	if updatedApv.ToolInput != `{"method":"GET","url":"https://api.acme.test/api/v1/users/1"}` {
		t.Fatalf("updated approval toolInput = %q", updatedApv.ToolInput)
	}
	resumedHyp, herr := store.GetHypothesis(ctx, hyp.ID)
	if herr != nil {
		t.Fatalf("GetHypothesis: %v", herr)
	}
	if resumedHyp.Checkpoint["modified_input"] != `{"method":"GET","url":"https://api.acme.test/api/v1/users/1"}` ||
		resumedHyp.Checkpoint["approved_tool_name"] != "http_request" {
		t.Fatalf("expected atomic modified_input & approved_tool_name in checkpoint, got %+v", resumedHyp.Checkpoint)
	}
}

func TestDaemonModifiedInputFailsClosedWithoutModifierOrPrechecker(t *testing.T) {
	// LiveController without ApprovalInputModifier / ToolInputPrechecker MUST fail closed (400),
	// never falling back to approving the original unedited dangerous tool input.
	plainLive := newMockLiveCLI()
	srv, store, client, tok := newHardeningServer(t, func(cfg *Config) {
		cfg.LiveController = plainLive
	})
	base := srv.URL()
	if code := loginForTest(t, client, base, tok); code != http.StatusOK {
		t.Fatalf("login = %d", code)
	}
	plainLive.buf.SetPendingApproval(&PendingApprovalPrompt{
		ID:        "apv_plain_1",
		ToolName:  "Bash",
		ToolInput: `{"command":"rm -rf /tmp/demo"}`,
	})
	modBody, _ := json.Marshal(map[string]any{
		"promptId":      "apv_plain_1",
		"choice":        "y",
		"modifiedInput": `{"command":"ls /tmp/demo"}`,
	})
	resp, _ := doJSON(t, client, http.MethodPost, base+"/api/v1/cli/approve", string(modBody), map[string]string{"Content-Type": "application/json"})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 fail-closed when ApprovalInputModifier is absent, got %d", resp.StatusCode)
	}
	if snap := plainLive.Snapshot(); snap.PendingPrompt == nil || snap.PendingPrompt.ID != "apv_plain_1" {
		t.Fatal("pending prompt was unexpectedly consumed when ApprovalInputModifier was unavailable")
	}

	ctx := context.Background()
	task, _ := store.CreateTask(ctx, platform.CreateTaskInput{Name: "NoPrecheck", Goal: "Fail closed", Scope: []string{"api.acme.test"}})
	hyp, _ := store.CreateHypothesis(ctx, platform.Hypothesis{TaskID: task.ID, Title: "L3", RiskLevel: platform.RiskL3HighImpact})
	_, frozenApv, _ := store.FreezeHypothesisForApproval(ctx, hyp.ID, map[string]any{"pending_input": `{"a":1}`}, platform.Approval{
		TaskID: task.ID, ToolName: "http_request", ToolInput: `{"a":1}`, RiskLevel: platform.RiskL3HighImpact,
	})
	decideBody, _ := json.Marshal(map[string]any{
		"decision":      "approved",
		"modifiedInput": `{"a":2}`,
	})
	resp, _ = doJSON(t, client, http.MethodPost, base+"/api/v1/approvals/"+frozenApv.ID+"/decide", string(decideBody), map[string]string{"Content-Type": "application/json"})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 fail-closed when InputPrechecker is absent, got %d", resp.StatusCode)
	}
}
