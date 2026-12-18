package platform

import (
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"
)

func TestScopePolicyExcludeAndDialIP(t *testing.T) {
	ctx := context.Background()
	store, err := Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	task, err := store.CreateTask(ctx, CreateTaskInput{
		Name:  "Bug Bounty Scope",
		Goal:  "Assess app.example.com",
		Scope: []string{"*.example.com", "!pay.example.com", "!api.example.com/admin", "!*/logout*"},
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}

	if ok, reason := EvaluateScope(task.ScopePolicy, "https://api.example.com/v1/users"); !ok {
		t.Fatalf("expected api.example.com allowed, got false (%s)", reason)
	}
	if ok, _ := EvaluateScope(task.ScopePolicy, "https://api.example.com/admin/users"); ok {
		t.Fatalf("expected scheme-less host/path exclusion api.example.com/admin to block /admin/users")
	}
	localPolicy := ScopePolicy{Include: []string{"localhost:8080"}, Exclude: []string{"localhost:8080/admin"}}
	if ok, reason := EvaluateScope(localPolicy, "http://localhost:8080/api/v1/keys"); !ok {
		t.Fatalf("expected localhost:8080/api/v1/keys allowed despite !localhost:8080/admin, got false (%s)", reason)
	}
	if ok, _ := EvaluateScope(localPolicy, "http://localhost:8080/admin/purge"); ok {
		t.Fatalf("expected localhost:8080/admin/purge to be blocked")
	}
	if ok, _ := EvaluateScope(task.ScopePolicy, "https://pay.example.com/checkout"); ok {
		t.Fatalf("expected excluded subdomain pay.example.com to be blocked")
	}
	if ok, _ := EvaluateScope(task.ScopePolicy, "https://app.example.com/auth/logout?next=/"); ok {
		t.Fatalf("expected excluded logout path to be blocked")
	}
	if ok, _ := EvaluateScope(task.ScopePolicy, "https://evil.org/"); ok {
		t.Fatalf("expected out-of-scope domain to be blocked")
	}

	// DNS rebinding / metadata pivot checks when scope is only *.example.com
	if ok, _ := ValidateDialIP(task.ScopePolicy, "rebind.example.com", net.ParseIP("169.254.169.254")); ok {
		t.Fatalf("expected cloud metadata IP to be blocked")
	}
	if ok, _ := ValidateDialIP(task.ScopePolicy, "rebind.example.com", net.ParseIP("127.0.0.1")); ok {
		t.Fatalf("expected loopback rebinding to be blocked when 127.0.0.1 is not in scope")
	}
	if ok, reason := ValidateDialIP(task.ScopePolicy, "api.example.com", net.ParseIP("93.184.216.34")); !ok {
		t.Fatalf("expected public IP allowed, got %s", reason)
	}
}

func TestWorldGraphLifecycle(t *testing.T) {
	ctx := context.Background()
	store, err := Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	task, err := store.CreateTask(ctx, CreateTaskInput{
		Goal:  "Verify multi-tenant access controls",
		Scope: []string{"app.acme.test"},
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}

	// 1. Identities
	_, err = store.UpsertIdentity(ctx, Identity{
		TaskID:   task.ID,
		RoleName: "user_a",
		Kind:     "bearer",
		Headers:  map[string]string{"Authorization": "Bearer secret-a"},
		Valid:    true,
	})
	if err != nil {
		t.Fatalf("upsert identity: %v", err)
	}

	// 2. Hypotheses claim -> freeze for approval -> resolve
	h1, err := store.CreateHypothesis(ctx, Hypothesis{
		TaskID:    task.ID,
		Domain:    "web",
		Title:     "Test order export IDOR",
		Priority:  60,
		RiskLevel: RiskL1LowActive,
	})
	if err != nil {
		t.Fatalf("create h1: %v", err)
	}
	h2, err := store.CreateHypothesis(ctx, Hypothesis{
		TaskID:    task.ID,
		Domain:    "web",
		Title:     "Verify webhook SSRF callback",
		Priority:  80,
		RiskLevel: RiskL3HighImpact,
	})
	if err != nil {
		t.Fatalf("create h2: %v", err)
	}

	claimed, ok, err := store.ClaimNextHypothesis(ctx, task.ID)
	if err != nil || !ok || claimed.ID != h2.ID {
		t.Fatalf("expected highest priority h2 claimed first, got ok=%v id=%s err=%v", ok, claimed.ID, err)
	}

	frozen, approval, err := store.FreezeHypothesisForApproval(ctx, h2.ID, map[string]any{"turn": 3}, Approval{
		ToolUseID:  "tu_ssrf_1",
		ToolName:   "http_request",
		ToolInput:  `{"url":"https://app.acme.test/webhook"}`,
		RiskLevel:  RiskL3HighImpact,
		RiskReason: "Triggers outbound webhook mutation",
	})
	if err != nil || frozen.Status != HypothesisWaitingApproval {
		t.Fatalf("freeze failed: status=%s err=%v", frozen.Status, err)
	}

	// While h2 is frozen waiting for human approval, another worker claims h1 without blocking!
	nextClaim, ok, err := store.ClaimNextHypothesis(ctx, task.ID)
	if err != nil || !ok || nextClaim.ID != h1.ID {
		t.Fatalf("expected non-blocking claim of h1 while h2 awaits approval, got ok=%v id=%s", ok, nextClaim.ID)
	}

	// Operator approves h2 -> re-queued with boosted priority
	_, resumed, err := store.ResolveHypothesisApproval(ctx, approval.ID, ApprovalApproved, "telegram:@op", "use safe OAST endpoint")
	if err != nil || resumed == nil || resumed.Status != HypothesisPending || resumed.Priority < 90 {
		t.Fatalf("expected resumed hypothesis pending at priority>=90, got %+v err=%v", resumed, err)
	}

	// 3. Artifacts cold storage
	rawScan := strings.Repeat("{\"host\":\"api.acme.test\",\"status\":200}\n", 500)
	art, err := store.SaveArtifact(ctx, Artifact{
		TaskID:           task.ID,
		ToolName:         "httpx",
		DistilledSummary: "1 live host discovered: api.acme.test (200)",
	}, []byte(rawScan))
	if err != nil {
		t.Fatalf("save artifact: %v", err)
	}
	slice, _, err := store.ReadArtifactSlice(ctx, art.ID, 0, 64)
	if err != nil || !strings.Contains(slice, "api.acme.test") {
		t.Fatalf("read artifact slice failed: %q err=%v", slice, err)
	}

	// 4. Steering inbox
	if _, err := store.PushSteering(ctx, task.ID, "telegram", "operator", "Focus on /api/v2/billing endpoints"); err != nil {
		t.Fatalf("push steering: %v", err)
	}
	board, err := store.BuildSituationBoard(ctx, task.ID)
	if err != nil || board.PendingSteering != 1 || len(board.IdentityRoles) != 1 {
		t.Fatalf("unexpected situation board: %+v err=%v", board, err)
	}
	msgs, err := store.ConsumePendingSteering(ctx, task.ID)
	if err != nil || len(msgs) != 1 {
		t.Fatalf("consume steering: len=%d err=%v", len(msgs), err)
	}
}

func TestWildcardScopeDoesNotAuthorizeMetadataOrPrivateIPs(t *testing.T) {
	wildcard := ScopePolicy{Include: []string{"*"}}
	for _, ip := range []string{"169.254.169.254", "100.100.100.200", "127.0.0.1", "10.0.0.5", "192.168.1.9"} {
		parsed := net.ParseIP(ip)
		if ok, reason := ValidateDialIP(wildcard, "anything.example", parsed); ok {
			t.Errorf("wildcard scope allowed %s (%s)", ip, reason)
		}
	}
	// Metadata stays blocked even when a wildcard plus the literal metadata IP
	// are both present without AllowPrivateIPs, and even with AllowPrivateIPs
	// unless the exact IP is included.
	explicitMetaNoPolicy := ScopePolicy{Include: []string{"*", "169.254.169.254"}}
	if ok, _ := ValidateDialIP(explicitMetaNoPolicy, "anything.example", net.ParseIP("169.254.169.254")); ok {
		t.Error("metadata IP allowed without AllowPrivateIPs policy")
	}
	allowPrivateWildcard := ScopePolicy{Include: []string{"*"}, AllowPrivateIPs: true}
	if ok, _ := ValidateDialIP(allowPrivateWildcard, "anything.example", net.ParseIP("169.254.169.254")); ok {
		t.Error("metadata IP allowed by AllowPrivateIPs + wildcard without explicit metadata include")
	}
	if ok, reason := ValidateDialIP(allowPrivateWildcard, "lab.internal", net.ParseIP("10.0.0.5")); !ok {
		t.Errorf("AllowPrivateIPs + wildcard should permit private IPs, got %s", reason)
	}
	// An explicit metadata include plus AllowPrivateIPs is the only way through.
	explicitMeta := ScopePolicy{Include: []string{"169.254.169.254"}, AllowPrivateIPs: true}
	if ok, reason := ValidateDialIP(explicitMeta, "169.254.169.254", net.ParseIP("169.254.169.254")); !ok {
		t.Errorf("explicit metadata allow should pass with AllowPrivateIPs, got %s", reason)
	}
}

func TestExplicitTaskIDAndIssueKeyValidation(t *testing.T) {
	ctx := context.Background()
	store, err := Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	badIDs := []string{
		`x' onmouseover='alert(1)`,
		`"><script>alert(1)</script>`,
		"bad\nid",
		"bad id",
		strings.Repeat("a", 65),
	}
	for _, id := range badIDs {
		if _, err := store.CreateTask(ctx, CreateTaskInput{Goal: "g", ExplicitID: id}); err == nil {
			t.Errorf("CreateTask accepted malicious ExplicitID %q", id)
		}
	}
	if _, err := store.CreateTask(ctx, CreateTaskInput{Goal: "g", ExplicitIssueKey: "PWN-1<script>"}); err == nil {
		t.Error("CreateTask accepted malicious ExplicitIssueKey")
	}
	good, err := store.CreateTask(ctx, CreateTaskInput{Goal: "g", ExplicitID: "tsk_custom-1.2:abc", ExplicitIssueNumber: 42, ExplicitIssueKey: "PWN-42"})
	if err != nil {
		t.Fatalf("CreateTask rejected safe ExplicitID/IssueKey: %v", err)
	}
	if good.ID != "tsk_custom-1.2:abc" || good.IssueKey != "PWN-42" {
		t.Fatalf("created task = id %q issue %q", good.ID, good.IssueKey)
	}
}
