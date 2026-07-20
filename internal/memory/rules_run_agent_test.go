package memory

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"autopentest-go/internal/api"
	"autopentest-go/internal/storage"
)

type stubMemoryWriteAgent struct {
	result MemoryExtractionResult
	err    error
}

func (a stubMemoryWriteAgent) Propose(context.Context, MemoryExtractionRequest) (MemoryExtractionResult, error) {
	return a.result, a.err
}

type stubEvidenceWriteAgent struct {
	result EvidenceExtractionResult
	err    error
}

func (a stubEvidenceWriteAgent) ProposeEvidence(context.Context, EvidenceExtractionRequest) (EvidenceExtractionResult, error) {
	return a.result, a.err
}

func TestRuleStoreLoadsGlobalRepoAndPathRulesInOrder(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	nested := filepath.Join(repo, "internal", "memory")
	mustWriteFile(t, filepath.Join(home, "rules", "global.md"), "global rule")
	mustWriteFile(t, filepath.Join(repo, ".git", "keep"), "")
	projectRules := storage.New(home).Project(repo).RulesDir
	mustWriteFile(t, filepath.Join(projectRules, "project.md"), "project rule")
	mustWriteFile(t, filepath.Join(repo, "AGENTS.md"), "repo agents rule")
	mustWriteFile(t, filepath.Join(repo, "internal", "AGENTS.md"), "internal agents rule")
	mustWriteFile(t, filepath.Join(nested, "AGENTS.md"), "nested agents rule")

	store := &filesystemRuleStore{counter: fixedTokenCounter{}, homeDir: home}
	bundle, err := store.LoadRules(context.Background(), RuleLoadRequest{Cwd: nested, TokenBudget: 200})
	if err != nil {
		t.Fatalf("LoadRules() error = %v", err)
	}
	text := bundle.Text
	wantOrder := []string{"global rule", "project rule", "repo agents rule", "internal agents rule", "nested agents rule"}
	last := -1
	for _, want := range wantOrder {
		idx := strings.Index(text, want)
		if idx < 0 {
			t.Fatalf("rules text missing %q: %q", want, text)
		}
		if idx <= last {
			t.Fatalf("rules out of order around %q: %q", want, text)
		}
		last = idx
	}
}

func TestRuleStoreLoadsInlineSettingsRules(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	mustWriteFile(t, filepath.Join(home, "rules", "global.md"), "global rule")
	mustWriteFile(t, filepath.Join(repo, ".git", "keep"), "")
	mustWriteFile(t, filepath.Join(repo, "AGENTS.md"), "repo agents rule")

	store := &filesystemRuleStore{counter: fixedTokenCounter{}, homeDir: home}
	bundle, err := store.LoadRules(context.Background(), RuleLoadRequest{
		Cwd:         repo,
		TokenBudget: 200,
		InlineRules: "settings rule",
	})
	if err != nil {
		t.Fatalf("LoadRules() error = %v", err)
	}
	text := bundle.Text
	wantOrder := []string{"global rule", "settings rule", "repo agents rule"}
	last := -1
	for _, want := range wantOrder {
		idx := strings.Index(text, want)
		if idx < 0 {
			t.Fatalf("rules text missing %q: %q", want, text)
		}
		if idx <= last {
			t.Fatalf("rules out of order around %q: %q", want, text)
		}
		last = idx
	}
	if len(bundle.Files) != 3 || bundle.Files[1].Source != RuleSourceSettings {
		t.Fatalf("files = %#v, want settings rule between global and repo", bundle.Files)
	}
}

func TestRuleStoreBudgetTruncatesSafely(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	mustWriteFile(t, filepath.Join(repo, ".git", "keep"), "")
	mustWriteFile(t, filepath.Join(repo, "AGENTS.md"), strings.Repeat("word ", 80))

	store := &filesystemRuleStore{counter: fixedTokenCounter{}, homeDir: filepath.Join(root, "home")}
	bundle, err := store.LoadRules(context.Background(), RuleLoadRequest{Cwd: repo, TokenBudget: 20})
	if err != nil {
		t.Fatalf("LoadRules() error = %v", err)
	}
	if !bundle.Degraded || !strings.Contains(bundle.Reason, "truncated") {
		t.Fatalf("bundle = %#v, want truncated degraded rule bundle", bundle)
	}
	if bundle.TokenEstimate > 28 {
		t.Fatalf("token estimate = %d, want close to budget", bundle.TokenEstimate)
	}
}

func TestSaveCompactSummaryDoesNotWriteDurableMemory(t *testing.T) {
	service := newServiceForTest(t)
	sessionID := service.StartSession().ID
	if err := service.SaveCompactSummary(context.Background(), sessionID, "Older transcript summary", 5000, 1200); err != nil {
		t.Fatalf("SaveCompactSummary() error = %v", err)
	}
	memories, err := service.store.ListMemories(context.Background(), sessionID)
	if err != nil {
		t.Fatalf("ListMemories() error = %v", err)
	}
	if len(memories) != 0 {
		t.Fatalf("memories = %#v, want compact summary kept out of durable memory", memories)
	}
}

func TestTaskRunDigestCompactsLargeToolOutputs(t *testing.T) {
	manager := newTaskRunMemoryManager(fixedTokenCounter{})
	run, err := manager.StartRun(context.Background(), StartRunRequest{SessionID: "session-run", TurnID: "turn-1", Goal: "audit project"})
	if err != nil {
		t.Fatalf("StartRun() error = %v", err)
	}
	_ = manager.AddObservation(context.Background(), run.ID, RunObservation{Type: ObservationToolCall, ToolName: "Read", ToolInput: "internal/memory/extractor.go", Text: "Read"})
	_ = manager.AddObservation(context.Background(), run.ID, RunObservation{
		Type:     ObservationToolResult,
		ToolName: "Read",
		Text:     "1| package memory\n2| func RecordToolEvidence() {}\n3| func digestFromChatMessages() {}\n4| // code",
	})
	_ = manager.AddObservation(context.Background(), run.ID, RunObservation{
		Type:      ObservationToolResult,
		ToolName:  "nmap",
		ToolInput: "nmap -p 80 192.168.31.1",
		Text:      "80/tcp open http",
	})
	digest, err := manager.BuildDigest(context.Background(), run.ID)
	if err != nil {
		t.Fatalf("BuildDigest() error = %v", err)
	}
	if strings.Contains(digest.Text, "package memory") {
		t.Fatalf("raw source output leaked into digest: %q", digest.Text)
	}
	if !strings.Contains(digest.Text, "raw output omitted") {
		t.Fatalf("raw output omission not recorded: %q", digest.Text)
	}
	if !strings.Contains(digest.Text, "80/tcp open") {
		t.Fatalf("security finding missing from digest: %q", digest.Text)
	}
}

func TestAgenticMemoryWriterAppliesPolicyDedupeAndAudit(t *testing.T) {
	service := newServiceForTest(t)
	sessionID := service.StartSession().ID
	service.memoryAgent = stubMemoryWriteAgent{result: MemoryExtractionResult{Actions: []MemoryWriteAction{
		{
			Action:     memoryActionUpsert,
			Category:   MemorySecurityFinding,
			Text:       "192.168.31.1:80 is open HTTP",
			Evidence:   "nmap: 80/tcp open http",
			Confidence: 0.82,
		},
		{
			Action:     memoryActionUpsert,
			Category:   MemorySecurityFinding,
			Text:       "low confidence should be rejected",
			Evidence:   "weak evidence",
			Confidence: 0.2,
		},
	}}}

	result, err := service.GenerateMemoriesFromRun(context.Background(), MemoryExtractionRequest{
		SessionID: sessionID,
		Cwd:       "/repo",
		Digest: TaskRunDigest{
			RunID:       "run-1",
			SessionID:   sessionID,
			TurnID:      "turn-1",
			Findings:    []string{"80/tcp open http"},
			FinalAnswer: "192.168.31.1 port 80 is open.",
		},
	})
	if err != nil {
		t.Fatalf("GenerateMemoriesFromRun() error = %v", err)
	}
	if len(result.Accepted) != 1 || result.Accepted[0].Category != MemorySecurityFinding {
		t.Fatalf("accepted = %#v, want one security finding", result.Accepted)
	}
	if len(result.Rejected) != 1 || !strings.Contains(result.Rejected[0].Reason, "confidence") {
		t.Fatalf("rejected = %#v, want confidence rejection", result.Rejected)
	}
	service.memoryAgent = stubMemoryWriteAgent{result: MemoryExtractionResult{Actions: []MemoryWriteAction{{
		Action:     memoryActionUpsert,
		Category:   MemorySecurityFinding,
		Text:       "192.168.31.1:80 is open HTTP",
		Evidence:   "follow-up confirmed",
		Confidence: 0.9,
	}}}}
	_, err = service.GenerateMemoriesFromRun(context.Background(), MemoryExtractionRequest{SessionID: sessionID})
	if err != nil {
		t.Fatalf("GenerateMemoriesFromRun(dedupe) error = %v", err)
	}
	memories, err := service.store.ListMemories(context.Background(), sessionID)
	if err != nil {
		t.Fatalf("ListMemories() error = %v", err)
	}
	if len(memories) != 1 {
		t.Fatalf("memories = %#v, want deduped single memory", memories)
	}
	var auditCount int
	if err := service.db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM memory_audit WHERE action IN ('proposal', 'accepted', 'rejected')`).Scan(&auditCount); err != nil {
		t.Fatalf("audit query error = %v", err)
	}
	if auditCount == 0 {
		t.Fatal("memory audit records missing")
	}
}

func TestAgenticMemoryWriterInfersScopes(t *testing.T) {
	service := newServiceForTest(t)
	sessionID := service.StartSession().ID
	service.memoryAgent = stubMemoryWriteAgent{result: MemoryExtractionResult{Actions: []MemoryWriteAction{
		{
			Action:     memoryActionUpsert,
			Category:   MemoryUserPreference,
			Text:       "Prefer concise summaries",
			Evidence:   "user said prefer concise",
			Confidence: 0.9,
		},
		{
			Action:     memoryActionUpsert,
			Category:   MemoryEnvironmentFact,
			Text:       "Project uses Wails and SQLite",
			Evidence:   "go.mod and schema inspected",
			Confidence: 0.9,
		},
		{
			Action:     memoryActionUpsert,
			Category:   MemoryWorkflowState,
			Text:       "Next step is to run memory tests",
			Evidence:   "plan remains unfinished",
			Confidence: 0.9,
		},
	}}}

	result, err := service.GenerateMemoriesFromRun(context.Background(), MemoryExtractionRequest{
		SessionID: sessionID,
		Cwd:       "/repo",
	})
	if err != nil {
		t.Fatalf("GenerateMemoriesFromRun() error = %v", err)
	}
	if len(result.Accepted) != 3 {
		t.Fatalf("accepted = %#v, want three scoped memories", result.Accepted)
	}
	scopes := map[string]string{}
	for _, entry := range result.Accepted {
		scopes[entry.Category] = entry.Scope
	}
	if scopes[MemoryUserPreference] != MemoryScopeGlobal ||
		scopes[MemoryEnvironmentFact] != MemoryScopeProject ||
		scopes[MemoryWorkflowState] != MemoryScopeSession {
		t.Fatalf("scopes = %#v", scopes)
	}
}

func TestContextPreparerRefreshesManagedContext(t *testing.T) {
	service := newServiceForTest(t)
	sessionID := service.StartSession().ID
	_, err := service.UpsertMemory(context.Background(), Entry{
		Category:        MemoryUserPreference,
		Text:            "Prefer concise security summaries",
		Confidence:      0.9,
		SourceSessionID: sessionID,
	}, "batch-context")
	if err != nil {
		t.Fatalf("UpsertMemory() error = %v", err)
	}
	prepared, err := service.PrepareContext(context.Background(), PrepareContextRequest{
		SessionID: sessionID,
		Query:     "How should I summarize?",
		Messages: []api.Message{
			{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: "<memory_context>\nstale memory\n</memory_context>"}}},
			{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: "<run_state>\nstale run\n</run_state>"}}},
			{Role: "assistant", Content: []api.ContentBlock{{Type: "text", Text: "older assistant"}}},
			{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: "current request"}}},
		},
		Rules:     RuleBundle{Text: "<human_rules>\nnew rule\n</human_rules>"},
		RunDigest: TaskRunDigest{Text: "<run_state>\nnew run\n</run_state>"},
		Budget:    TokenBudget{MaxContextTokens: 200, MemoryBudgetTokens: 80, RecentWindowTokens: 80},
	})
	if err != nil {
		t.Fatalf("PrepareContext() error = %v", err)
	}
	text := messagesText(prepared.Messages)
	if strings.Contains(text, "stale memory") || strings.Contains(text, "stale run") {
		t.Fatalf("managed context was not refreshed: %q", text)
	}
	if !strings.Contains(text, "new rule") || !strings.Contains(text, "new run") || !strings.Contains(text, "Prefer concise") {
		t.Fatalf("prepared context missing rules/run/memory: %q", text)
	}
}

func mustWriteFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatalf("MkdirAll(%s) error = %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatalf("WriteFile(%s) error = %v", path, err)
	}
}
