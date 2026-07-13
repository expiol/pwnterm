package memory

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"autopentest-go/internal/api"

	"github.com/ncruces/go-sqlite3/driver"
	"github.com/ncruces/go-sqlite3/ext/fts5"
)

func newServiceForTest(t *testing.T) *Service {
	t.Helper()
	service, err := NewService(ServiceConfig{
		Path:     filepath.Join(t.TempDir(), "memory.db"),
		Settings: DefaultSettings(),
	})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	t.Cleanup(func() {
		_ = service.Close()
	})
	return service
}

func TestRerankProviderReordersTopMemories(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Documents []string `json:"documents"`
		}
		_ = json.NewDecoder(r.Body).Decode(&request)
		if len(request.Documents) < 2 {
			t.Fatalf("rerank documents = %d, want at least 2", len(request.Documents))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"results": []map[string]any{
				{"index": 1, "relevance_score": 0.99},
				{"index": 0, "relevance_score": 0.5},
			},
		})
	}))
	defer server.Close()

	service, err := NewService(ServiceConfig{
		Path: filepath.Join(t.TempDir(), "memory.db"),
		Settings: Settings{
			Enabled:             true,
			UseMemories:         true,
			AutoGenerate:        true,
			VectorBackend:       VectorBackendSQLite,
			EmbeddingProvider:   EmbeddingProviderBuiltin,
			EmbeddingDimensions: DefaultEmbeddingDimensions,
			RerankEnabled:       true,
			RerankProvider:      EmbeddingProviderOpenAICompatible,
			RerankBaseURL:       server.URL,
			RerankModel:         "mock-reranker",
			SummarizerProvider:  EmbeddingProviderMain,
			MaxInjectedTokens:   DefaultMaxInjectedTokens,
		},
	})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	defer service.Close()
	sessionID := service.StartSession().ID
	_, _ = service.UpsertMemory(context.Background(), Entry{
		ID:              "00000000-0000-4000-8000-000000000001",
		Text:            "Use nuclei for web checks",
		Category:        "tooling",
		Confidence:      0.8,
		SourceSessionID: sessionID,
	}, "batch-rerank")
	_, _ = service.UpsertMemory(context.Background(), Entry{
		ID:              "00000000-0000-4000-8000-000000000002",
		Text:            "Use semgrep for static code review",
		Category:        "tooling",
		Confidence:      0.8,
		SourceSessionID: sessionID,
	}, "batch-rerank")
	bundle, err := service.BuildContextBundle(context.Background(), BuildContextRequest{SessionID: sessionID, Query: "use security tooling"})
	if err != nil {
		t.Fatalf("BuildContextBundle() error = %v", err)
	}
	if len(bundle.Memories) < 2 || !strings.Contains(bundle.Memories[0].Text, "semgrep") {
		t.Fatalf("reranked memories = %#v, want semgrep first", bundle.Memories)
	}
}

func TestResolveSummarizerClientConfig(t *testing.T) {
	tests := []struct {
		name     string
		settings Settings
		want     summarizerClientConfig
	}{
		{
			name: "main provider",
			settings: Settings{
				Enabled:             true,
				UseMemories:         true,
				AutoGenerate:        true,
				VectorBackend:       VectorBackendSQLite,
				EmbeddingProvider:   EmbeddingProviderBuiltin,
				EmbeddingDimensions: DefaultEmbeddingDimensions,
				SummarizerProvider:  EmbeddingProviderMain,
				MaxInjectedTokens:   DefaultMaxInjectedTokens,
				MainProvider:        api.ProviderAnthropic,
				MainBaseURL:         api.DefaultAnthropicBaseURL,
				MainAPIKey:          "main-key",
				MainModel:           "claude-sonnet",
			},
			want: summarizerClientConfig{
				Provider: api.ProviderAnthropic,
				BaseURL:  api.DefaultAnthropicBaseURL,
				APIKey:   "main-key",
				Model:    "claude-sonnet",
			},
		},
		{
			name: "ollama",
			settings: Settings{
				Enabled:             true,
				UseMemories:         true,
				AutoGenerate:        true,
				VectorBackend:       VectorBackendSQLite,
				EmbeddingProvider:   EmbeddingProviderOllama,
				EmbeddingBaseURL:    "http://localhost:11434",
				EmbeddingDimensions: DefaultEmbeddingDimensions,
				SummarizerProvider:  EmbeddingProviderOllama,
				SummarizerModel:     "llama3.1",
				MaxInjectedTokens:   DefaultMaxInjectedTokens,
				MainProvider:        api.ProviderAnthropic,
				MainBaseURL:         api.DefaultAnthropicBaseURL,
				MainAPIKey:          "main-key",
				MainModel:           "claude-sonnet",
			},
			want: summarizerClientConfig{
				Provider: api.ProviderOpenAI,
				BaseURL:  "http://localhost:11434/v1",
				APIKey:   "",
				Model:    "llama3.1",
			},
		},
		{
			name: "openai compatible explicit",
			settings: Settings{
				Enabled:             true,
				UseMemories:         true,
				AutoGenerate:        true,
				VectorBackend:       VectorBackendSQLite,
				EmbeddingProvider:   EmbeddingProviderBuiltin,
				EmbeddingBaseURL:    "https://memory.example/v1",
				EmbeddingAPIKey:     "memory-key",
				EmbeddingDimensions: DefaultEmbeddingDimensions,
				SummarizerProvider:  EmbeddingProviderOpenAICompatible,
				SummarizerModel:     "memory-chat",
				MaxInjectedTokens:   DefaultMaxInjectedTokens,
				MainProvider:        api.ProviderAnthropic,
				MainBaseURL:         api.DefaultAnthropicBaseURL,
				MainAPIKey:          "main-key",
				MainModel:           "claude-sonnet",
			},
			want: summarizerClientConfig{
				Provider: api.ProviderOpenAI,
				BaseURL:  "https://memory.example/v1",
				APIKey:   "memory-key",
				Model:    "memory-chat",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := resolveSummarizerClientConfig(tt.settings)
			if got != tt.want {
				t.Fatalf("config = %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestSessionScopedMemoryRetrieval(t *testing.T) {
	service := newServiceForTest(t)
	ctx := context.Background()
	sessionA := service.StartSession().ID
	sessionB := service.StartSession().ID
	keep, err := service.UpsertMemory(ctx, Entry{
		Category:        "tooling",
		Text:            "Use nuclei templates for authorized web vulnerability checks in this session",
		Confidence:      0.8,
		SourceSessionID: sessionA,
	}, "batch-keep")
	if err != nil {
		t.Fatalf("UpsertMemory(keep) error = %v", err)
	}
	other, err := service.UpsertMemory(ctx, Entry{
		Category:        "tooling",
		Text:            "Use semgrep for static code review in another session",
		Confidence:      0.7,
		SourceSessionID: sessionB,
	}, "batch-other")
	if err != nil {
		t.Fatalf("UpsertMemory(other) error = %v", err)
	}
	bundle, err := service.BuildContextBundle(ctx, BuildContextRequest{
		SessionID: sessionA,
		Query:     "Which scanner should I use for authorized vulnerability checks?",
	})
	if err != nil {
		t.Fatalf("BuildContextBundle() error = %v", err)
	}
	if !strings.Contains(bundle.Text, keep.Text) {
		t.Fatalf("retrieved context = %q, want %q", bundle.Text, keep.Text)
	}
	if strings.Contains(bundle.Text, other.Text) {
		t.Fatalf("retrieved cross-session memory = %q", bundle.Text)
	}
}

func TestProjectAndGlobalMemoriesAreVisibleAcrossSessionsByScope(t *testing.T) {
	service := newServiceForTest(t)
	ctx := context.Background()
	sessionA := service.StartSession().ID
	sessionB := service.StartSession().ID
	projectRoot := filepath.Join(t.TempDir(), "repo")
	nested := filepath.Join(projectRoot, "internal", "memory")

	projectMemory, err := service.UpsertMemory(ctx, Entry{
		Scope:           MemoryScopeProject,
		Category:        MemoryEnvironmentFact,
		Text:            "Project uses Wails with SQLite-backed memory",
		Confidence:      0.9,
		SourceSessionID: sessionA,
		Cwd:             projectRoot,
	}, "batch-project")
	if err != nil {
		t.Fatalf("UpsertMemory(project) error = %v", err)
	}
	globalMemory, err := service.UpsertMemory(ctx, Entry{
		Scope:      MemoryScopeGlobal,
		Category:   MemoryUserPreference,
		Text:       "Prefer concise security summaries",
		Confidence: 0.9,
	}, "batch-global")
	if err != nil {
		t.Fatalf("UpsertMemory(global) error = %v", err)
	}
	otherProject, err := service.UpsertMemory(ctx, Entry{
		Scope:           MemoryScopeProject,
		Category:        MemoryEnvironmentFact,
		Text:            "Other project uses a separate architecture",
		Confidence:      0.9,
		SourceSessionID: sessionA,
		Cwd:             filepath.Join(t.TempDir(), "other"),
	}, "batch-other-project")
	if err != nil {
		t.Fatalf("UpsertMemory(other project) error = %v", err)
	}

	bundle, err := service.BuildContextBundle(ctx, BuildContextRequest{
		SessionID: sessionB,
		Query:     "How should I summarize this Wails SQLite project?",
		Cwd:       nested,
		Messages: []api.Message{
			{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: "current"}}},
		},
		Budget: TokenBudget{MaxContextTokens: 400, MemoryBudgetTokens: 160, RecentWindowTokens: 100},
	})
	if err != nil {
		t.Fatalf("BuildContextBundle() error = %v", err)
	}
	if !strings.Contains(bundle.Text, projectMemory.Text) {
		t.Fatalf("project memory not retrieved: %q", bundle.Text)
	}
	if !strings.Contains(bundle.Text, globalMemory.Text) {
		t.Fatalf("global memory not retrieved: %q", bundle.Text)
	}
	if strings.Contains(bundle.Text, otherProject.Text) {
		t.Fatalf("unrelated project memory retrieved: %q", bundle.Text)
	}
}

func TestMemoryRedactionAndFeatureProbe(t *testing.T) {
	service := newServiceForTest(t)
	status := service.FeatureStatus()
	if !status.SQLite || !status.FTS5 || !status.LocalVector {
		t.Fatalf("feature status = %#v, want sqlite/fts/vector available", status)
	}
	sessionID := service.StartSession().ID
	entry, err := service.UpsertMemory(context.Background(), Entry{
		Text:            "Prefer short reports; api_key = abcdefghijklmnop should not be stored",
		SourceSessionID: sessionID,
	}, "batch-redact")
	if err != nil {
		t.Fatalf("UpsertMemory() error = %v", err)
	}
	if strings.Contains(entry.Text, "abcdefghijklmnop") || entry.RedactionStatus != "redacted" {
		t.Fatalf("entry not redacted: %#v", entry)
	}
	memories, err := service.ListMemories()
	if err != nil {
		t.Fatalf("ListMemories() error = %v", err)
	}
	if len(memories) != 1 || strings.Contains(memories[0].Text, "abcdefghijklmnop") {
		t.Fatalf("persisted memories not redacted: %#v", memories)
	}
}

func TestTranscriptPersistenceRedactsSensitiveContent(t *testing.T) {
	service := newServiceForTest(t)
	secretPayload := "redacted-test-secret-000000"
	apiSecret := "apiKey: " + secretPayload
	chatSecret := "token = " + secretPayload
	user := api.Message{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: apiSecret}}}
	sessionID, _, err := service.BeginUserTurnForSession("", user, user)
	if err != nil {
		t.Fatalf("BeginUserTurnForSession() error = %v", err)
	}
	if _, err := service.PersistDisplayEventForSession(sessionID, ChatMessage{
		Type:      "tool",
		ID:        "tool-1",
		Role:      "tool",
		Content:   chatSecret,
		ToolInput: `{"api_key":"redacted-test-secret-000000"}`,
		Timestamp: 1,
	}); err != nil {
		t.Fatalf("PersistDisplayEventForSession() error = %v", err)
	}
	loaded, err := service.LoadSession(sessionID)
	if err != nil {
		t.Fatalf("LoadSession() error = %v", err)
	}
	combined := messagesText(loaded.APIMessages)
	for _, message := range loaded.Messages {
		combined += "\n" + message.Content + "\n" + message.ToolInput
	}
	if strings.Contains(combined, secretPayload) {
		t.Fatalf("secret leaked into persisted transcript: %q", combined)
	}
	if !strings.Contains(combined, "[REDACTED_SECRET]") {
		t.Fatalf("redaction marker missing from persisted transcript: %q", combined)
	}
}

func TestLargeToolResultsAreStoredAsArtifacts(t *testing.T) {
	service := newServiceForTest(t)
	large := strings.Repeat("tool-output-", 2000)
	toolMessage := api.Message{Role: "user", Content: []api.ContentBlock{{
		Type:      "tool_result",
		ToolUseID: "call_1",
		Content:   large,
	}}}
	sessionID := service.StartSession().ID
	if err := service.AppendAPIMessagesForSession(sessionID, toolMessage); err != nil {
		t.Fatalf("AppendAPIMessagesForSession() error = %v", err)
	}
	if _, err := service.PersistDisplayEventForSession(sessionID, ChatMessage{
		Type:      "tool",
		ID:        "tool-1",
		Role:      "tool",
		ToolName:  "Read",
		ToolUseID: "call_1",
		Content:   large,
		Timestamp: 1,
	}); err != nil {
		t.Fatalf("PersistDisplayEventForSession() error = %v", err)
	}

	loaded, err := service.LoadSession(sessionID)
	if err != nil {
		t.Fatalf("LoadSession() error = %v", err)
	}
	if len(loaded.APIMessages) != 1 {
		t.Fatalf("api messages = %d, want 1", len(loaded.APIMessages))
	}
	apiContent, _ := loaded.APIMessages[0].Content[0].Content.(string)
	if len([]rune(apiContent)) >= len([]rune(large)) {
		t.Fatalf("api content was not previewed: got %d want < %d", len([]rune(apiContent)), len([]rune(large)))
	}
	if !strings.Contains(apiContent, "tool result truncated") {
		t.Fatalf("api preview missing truncation notice: %q", apiContent)
	}
	if len(loaded.Messages) != 1 || !loaded.Messages[0].ContentTruncated || loaded.Messages[0].ArtifactID == "" {
		t.Fatalf("chat message missing artifact metadata: %#v", loaded.Messages)
	}
	if len([]rune(loaded.Messages[0].Content)) >= len([]rune(large)) {
		t.Fatalf("chat content was not previewed")
	}
	artifact, err := service.LoadMessageArtifact(sessionID, loaded.Messages[0].ArtifactID)
	if err != nil {
		t.Fatalf("LoadMessageArtifact() error = %v", err)
	}
	if artifact.Content != large || artifact.OriginalChars != len([]rune(large)) {
		t.Fatalf("artifact = %#v, want original content", artifact)
	}

	var artifactCount int
	if err := service.db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM message_artifacts WHERE session_id = ?`, sessionID).Scan(&artifactCount); err != nil {
		t.Fatalf("artifact count query error = %v", err)
	}
	if artifactCount != 2 {
		t.Fatalf("artifact count = %d, want chat + api artifacts", artifactCount)
	}
}

func TestExistingLargeToolMessagesMigrateToArtifacts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "memory.db")
	db, err := driver.Open("file:"+filepath.ToSlash(path), fts5.Register)
	if err != nil {
		t.Fatalf("open sqlite error = %v", err)
	}
	large := strings.Repeat("legacy-output-", 1800)
	createLegacyLargeToolSession(t, db, "session-legacy-artifact", large)
	if err := db.Close(); err != nil {
		t.Fatalf("close seed db error = %v", err)
	}

	service, err := NewService(ServiceConfig{Path: path, Settings: DefaultSettings()})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	defer service.Close()

	loaded, err := service.LoadSession("session-legacy-artifact")
	if err != nil {
		t.Fatalf("LoadSession() error = %v", err)
	}
	if len(loaded.Messages) != 1 || !loaded.Messages[0].ContentTruncated || loaded.Messages[0].ArtifactID == "" {
		t.Fatalf("migrated chat message missing artifact metadata: %#v", loaded.Messages)
	}
	if len([]rune(loaded.Messages[0].Content)) >= len([]rune(large)) {
		t.Fatalf("migrated content was not previewed")
	}
	artifact, err := service.LoadMessageArtifact("session-legacy-artifact", loaded.Messages[0].ArtifactID)
	if err != nil {
		t.Fatalf("LoadMessageArtifact() error = %v", err)
	}
	if artifact.Content != large {
		t.Fatalf("artifact content length = %d, want original %d", len(artifact.Content), len(large))
	}
}

func createLegacyLargeToolSession(t *testing.T, db *sql.DB, sessionID, content string) {
	t.Helper()
	stmts := []string{
		`CREATE TABLE sessions (
			id TEXT PRIMARY KEY,
			title TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			status TEXT NOT NULL DEFAULT 'active',
			cwd TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE TABLE messages (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			session_id TEXT NOT NULL,
			turn_id TEXT NOT NULL DEFAULT '',
			kind TEXT NOT NULL,
			role TEXT NOT NULL DEFAULT '',
			message_type TEXT NOT NULL DEFAULT '',
			message_id TEXT NOT NULL DEFAULT '',
			content TEXT NOT NULL DEFAULT '',
			api_json TEXT NOT NULL DEFAULT '',
			chat_json TEXT NOT NULL DEFAULT '',
			tool_name TEXT NOT NULL DEFAULT '',
			tool_use_id TEXT NOT NULL DEFAULT '',
			is_error INTEGER NOT NULL DEFAULT 0,
			timestamp INTEGER NOT NULL
		)`,
		`CREATE VIRTUAL TABLE message_fts USING fts5(
			session_id UNINDEXED,
			message_id UNINDEXED,
			content,
			tokenize='unicode61'
		)`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("seed schema error = %v", err)
		}
	}
	message := ChatMessage{
		Type:      "tool",
		ID:        "tool-legacy",
		SessionID: sessionID,
		TurnID:    "turn-legacy",
		Role:      "tool",
		ToolName:  "Read",
		ToolUseID: "call_legacy",
		Content:   content,
		Timestamp: 1,
	}
	raw, _ := json.Marshal(message)
	if _, err := db.Exec(`INSERT INTO sessions(id, created_at, updated_at) VALUES(?, 1, 1)`, sessionID); err != nil {
		t.Fatalf("seed session error = %v", err)
	}
	if _, err := db.Exec(`INSERT INTO messages(session_id, turn_id, kind, role, message_type, message_id, content, chat_json, tool_name, tool_use_id, timestamp)
		VALUES(?, 'turn-legacy', 'chat', 'tool', 'tool', 'tool-legacy', ?, ?, 'Read', 'call_legacy', 1)`, sessionID, content, string(raw)); err != nil {
		t.Fatalf("seed message error = %v", err)
	}
	if _, err := db.Exec(`INSERT INTO message_fts(session_id, message_id, content) VALUES(?, 'tool-legacy', ?)`, sessionID, content); err != nil {
		t.Fatalf("seed fts error = %v", err)
	}
}

func TestEvidenceExtractionFromSecurityToolResults(t *testing.T) {
	service := newServiceForTest(t)
	sessionID := service.StartSession().ID
	_, ok, err := service.RecordToolEvidence(sessionID, "turn-1", "nuclei", `{"target":"https://example.test"}`, "[critical] CVE-2026-0001 matched on https://example.test/admin", false)
	if err != nil {
		t.Fatalf("RecordToolEvidence() error = %v", err)
	}
	if !ok {
		t.Fatal("RecordToolEvidence() ok=false, want true for nuclei CVE match")
	}
	_, ok, err = service.RecordToolEvidence(sessionID, "turn-1", "Bash", "", "planning next scan, no evidence yet", false)
	if err != nil {
		t.Fatalf("RecordToolEvidence(non-evidence) error = %v", err)
	}
	if ok {
		t.Fatal("RecordToolEvidence() ok=true for non-evidence text")
	}
	_, ok, err = service.RecordToolEvidence(sessionID, "turn-1", "Bash", "sed -n '170,190p' internal/memory/evidence.go", "181: evidenceStatusPattern = regexp.MustCompile(`HTTP 200`)", false)
	if err != nil {
		t.Fatalf("RecordToolEvidence(code line) error = %v", err)
	}
	if ok {
		t.Fatal("RecordToolEvidence() ok=true for source code line")
	}
	_, ok, err = service.RecordToolEvidence(sessionID, "turn-1", "Bash", "rg \"open port|xss|sqli\" internal/memory/evidence.go", `explicit := []string{
			"open port", "unauthorized access", "directory listing", "xss", "sqli", "rce",
		}`, false)
	if err != nil {
		t.Fatalf("RecordToolEvidence(keyword source) error = %v", err)
	}
	if ok {
		t.Fatal("RecordToolEvidence() ok=true for security keyword source list")
	}
	_, ok, err = service.RecordToolEvidence(sessionID, "turn-1", "Bash", "find . -maxdepth 2 -type f", "./internal/memory/evidence.go\n./internal/memory/extractor.go\n./frontend/src/main.js", false)
	if err != nil {
		t.Fatalf("RecordToolEvidence(file list) error = %v", err)
	}
	if ok {
		t.Fatal("RecordToolEvidence() ok=true for file listing")
	}
	_, ok, err = service.RecordToolEvidence(sessionID, "turn-1", "Bash", "nmap -p 80,443 example.test", "80/tcp open http\n443/tcp open https", false)
	if err != nil {
		t.Fatalf("RecordToolEvidence(nmap) error = %v", err)
	}
	if !ok {
		t.Fatal("RecordToolEvidence() ok=false, want true for nmap open ports")
	}
	_, ok, err = service.RecordToolEvidence(sessionID, "turn-1", "Bash", "ffuf -u http://192.168.31.1/FUZZ -w paths.txt", "api [Status: 200, Size: 34]\nadmin [Status: 200, Size: 34]\nbackup [Status: 200, Size: 34]\nconfig [Status: 200, Size: 34]\nshell [Status: 200, Size: 34]\ncmd [Status: 200, Size: 34]\nweb [Status: 200, Size: 34]\nlogin [Status: 200, Size: 34]\n{\"code\":401,\"msg\":\"Invalid token\"}", false)
	if err != nil {
		t.Fatalf("RecordToolEvidence(ffuf noise) error = %v", err)
	}
	if ok {
		t.Fatal("RecordToolEvidence() ok=true for catch-all ffuf noise")
	}
	items, err := service.ListEvidence(sessionID)
	if err != nil {
		t.Fatalf("ListEvidence() error = %v", err)
	}
	if len(items) != 2 {
		t.Fatalf("evidence = %#v, want CVE and nmap evidence only", items)
	}
	// Assert by content rather than positional order: two records saved within
	// the same run can share a millisecond timestamp, so their relative order is
	// not a stable contract.
	var cve, nmap *EvidenceEntry
	for i := range items {
		lower := strings.ToLower(items[i].Evidence)
		switch {
		case strings.Contains(lower, "cve-2026-0001"):
			cve = &items[i]
		case strings.Contains(lower, "80/tcp open"):
			nmap = &items[i]
		}
	}
	if cve == nil || cve.Target != "https://example.test/admin" {
		t.Fatalf("missing CVE evidence with URL target: %#v", items)
	}
	if nmap == nil || nmap.Target != "port 80" {
		t.Fatalf("missing nmap open-port evidence: %#v", items)
	}
}

func TestAgenticEvidenceExtractionSavesSummariesNotRawNoise(t *testing.T) {
	service := newServiceForTest(t)
	sessionID := service.StartSession().ID
	service.evidenceAgent = stubEvidenceWriteAgent{result: EvidenceExtractionResult{Items: []EvidenceProposal{
		{
			Title:      "Router API requires authentication",
			Evidence:   "Multiple luci API probes on 192.168.31.1:8080 returned code=401 Invalid token; unknown paths showed the same catch-all response, so enumeration hits were not distinct exposed endpoints.",
			Severity:   "info",
			Target:     "192.168.31.1:8080",
			Path:       "/cgi-bin/luci/api/",
			ToolName:   "ffuf,curl",
			Source:     "agent_summary",
			Confidence: 0.86,
		},
		{
			Title:      "Low confidence item",
			Evidence:   "maybe something happened",
			Severity:   "info",
			Confidence: 0.2,
		},
	}}}

	result, err := service.GenerateEvidenceFromRun(context.Background(), EvidenceExtractionRequest{
		SessionID: sessionID,
		Digest: TaskRunDigest{
			RunID:       "run-1",
			SessionID:   sessionID,
			TurnID:      "turn-1",
			Checked:     []string{"ffuf: api [Status: 200, Size: 34] admin [Status: 200, Size: 34] shell [Status: 200, Size: 34]"},
			Findings:    []string{"curl: /cgi-bin/luci/api/xqnetwork/wan_info returned 401 Invalid token and requires stok authentication"},
			FinalAnswer: "所有 /cgi-bin/luci/api 路径返回 401 Invalid token，说明需要 stok；这些不是不同漏洞命中。",
		},
		MaxItems: 4,
	})
	if err != nil {
		t.Fatalf("GenerateEvidenceFromRun() error = %v", err)
	}
	if len(result.Accepted) != 1 {
		t.Fatalf("accepted = %#v, want one summarized evidence item", result.Accepted)
	}
	if len(result.Rejected) != 1 || !strings.Contains(result.Rejected[0].Reason, "confidence") {
		t.Fatalf("rejected = %#v, want low confidence rejection", result.Rejected)
	}
	items, err := service.ListEvidence(sessionID)
	if err != nil {
		t.Fatalf("ListEvidence() error = %v", err)
	}
	if len(items) != 1 {
		t.Fatalf("evidence items = %#v, want one", items)
	}
	if strings.Contains(items[0].Evidence, "[Status: 200") {
		t.Fatalf("raw enumeration leaked into evidence: %#v", items[0])
	}
	if !strings.Contains(items[0].Evidence, "Invalid token") || items[0].Target != "192.168.31.1:8080" {
		t.Fatalf("summary evidence = %#v, want auth summary with target", items[0])
	}

	result, err = service.GenerateEvidenceFromRun(context.Background(), EvidenceExtractionRequest{
		SessionID: sessionID,
		Digest:    TaskRunDigest{RunID: "run-1", SessionID: sessionID, TurnID: "turn-1"},
		MaxItems:  4,
	})
	if err != nil {
		t.Fatalf("GenerateEvidenceFromRun(dedupe) error = %v", err)
	}
	if len(result.Accepted) != 0 {
		t.Fatalf("accepted duplicate = %#v, want none", result.Accepted)
	}
}

func TestEvidenceExtractionFallsBackToDigestFindings(t *testing.T) {
	service := newServiceForTest(t)
	sessionID := service.StartSession().ID
	service.evidenceAgent = nil

	result, err := service.GenerateEvidenceFromRun(context.Background(), EvidenceExtractionRequest{
		SessionID: sessionID,
		Digest: TaskRunDigest{
			RunID:     "run-2",
			SessionID: sessionID,
			TurnID:    "turn-2",
			Findings:  []string{"nmap: 53/tcp open domain on 192.168.31.1"},
		},
	})
	if err != nil {
		t.Fatalf("GenerateEvidenceFromRun() error = %v", err)
	}
	if len(result.Accepted) != 1 {
		t.Fatalf("accepted = %#v, want fallback evidence", result.Accepted)
	}
	if !strings.Contains(result.Accepted[0].Evidence, "53/tcp open") {
		t.Fatalf("fallback evidence = %#v", result.Accepted[0])
	}
}

func TestEvidenceExtractionFallsBackToGroundedAuthFacts(t *testing.T) {
	service := newServiceForTest(t)
	sessionID := service.StartSession().ID
	service.evidenceAgent = nil

	result, err := service.GenerateEvidenceFromRun(context.Background(), EvidenceExtractionRequest{
		SessionID: sessionID,
		Digest: TaskRunDigest{
			RunID:     "run-3",
			SessionID: sessionID,
			TurnID:    "turn-3",
			Checked: []string{
				"ffuf: api [Status: 200, Size: 34] admin [Status: 200, Size: 34] shell [Status: 200, Size: 34] cmd [Status: 200, Size: 34]",
			},
			Findings: []string{"curl: /cgi-bin/luci/api/xqnetwork/wan_info returned 401 Invalid token and requires stok authentication"},
		},
	})
	if err != nil {
		t.Fatalf("GenerateEvidenceFromRun() error = %v", err)
	}
	if len(result.Accepted) != 1 {
		t.Fatalf("accepted = %#v, want one checked auth fact", result.Accepted)
	}
	if strings.Contains(result.Accepted[0].Evidence, "[Status: 200") || !strings.Contains(result.Accepted[0].Evidence, "Invalid token") {
		t.Fatalf("checked fallback evidence = %#v", result.Accepted[0])
	}
}

func TestDigestFromChatMessagesSkipsRawToolOutputAsMemory(t *testing.T) {
	digest := digestFromChatMessages("session-test", []ChatMessage{
		{
			Role:    "user",
			TurnID:  "turn-1",
			Content: "记住：本会话默认只保留简短结论。",
		},
		{
			Role:     "tool",
			ToolName: "Read",
			TurnID:   "turn-1",
			Content:  "1| package memory\n2| func RecordToolEvidence() {}\n3| func extractCandidates() {}\n4| // vulnerability text in source",
		},
		{
			Role:     "tool",
			ToolName: "Bash",
			TurnID:   "turn-1",
			Content:  "./internal/memory/evidence.go\n./internal/memory/extractor.go\n./frontend/src/main.js\n./frontend/src/style.css",
		},
		{
			Role:    "assistant",
			TurnID:  "turn-1",
			Content: "已实现：采用每个会话一个目录保存当前会话上下文，后续轮次只注入本会话的简短记忆。",
		},
	})

	if digest.SessionID != "session-test" || digest.TurnID != "turn-1" {
		t.Fatalf("digest identity = %#v, want session/turn preserved", digest)
	}
	if strings.Contains(digest.Text, "package memory") {
		t.Fatalf("source dump leaked into digest text: %q", digest.Text)
	}
	if !strings.Contains(digest.Text, "已实现") {
		t.Fatalf("assistant conclusion missing from digest: %q", digest.Text)
	}
}

func TestServiceSessionLifecycleAndDeltaMerge(t *testing.T) {
	manager := newServiceForTest(t)

	user := api.Message{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: "hello"}}}
	_, got, err := manager.BeginUserTurnForSession("", user, user)
	if err != nil {
		t.Fatalf("BeginUserTurnForSession() error = %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("BeginUserTurn() messages = %d, want 1", len(got))
	}
	if _, err := manager.PersistDisplayEvent(ChatMessage{Type: "message", ID: "u1", Role: "user", Content: "hello", Timestamp: 1}); err != nil {
		t.Fatalf("PersistDisplayEvent(user) error = %v", err)
	}
	if _, err := manager.PersistDisplayEvent(ChatMessage{Type: "assistant_start", ID: "a1", Role: "assistant", Timestamp: 2}); err != nil {
		t.Fatalf("PersistDisplayEvent(start) error = %v", err)
	}
	if _, err := manager.PersistDisplayEvent(ChatMessage{Type: "delta", ID: "a1", Role: "assistant", Content: "he", Timestamp: 3}); err != nil {
		t.Fatalf("PersistDisplayEvent(delta1) error = %v", err)
	}
	if _, err := manager.PersistDisplayEvent(ChatMessage{Type: "delta", ID: "a1", Role: "assistant", Content: "llo", Timestamp: 4}); err != nil {
		t.Fatalf("PersistDisplayEvent(delta2) error = %v", err)
	}
	if _, err := manager.PersistDisplayEvent(ChatMessage{Type: "message", ID: "a1", Role: "assistant", Content: "hello", Timestamp: 5}); err != nil {
		t.Fatalf("PersistDisplayEvent(final assistant) error = %v", err)
	}

	sessions, err := manager.ListSessions()
	if err != nil {
		t.Fatalf("ListSessions() error = %v", err)
	}
	if len(sessions) != 1 {
		t.Fatalf("sessions = %#v, want one", sessions)
	}
	loaded, err := manager.LoadSession(sessions[0].ID)
	if err != nil {
		t.Fatalf("LoadSession() error = %v", err)
	}
	if len(loaded.Messages) != 2 {
		t.Fatalf("messages = %#v, want user + assistant", loaded.Messages)
	}
	if loaded.Messages[1].Content != "hello" {
		t.Fatalf("assistant content = %q, want merged delta", loaded.Messages[1].Content)
	}
	for _, message := range loaded.Messages {
		if message.Type == "assistant_start" {
			t.Fatalf("assistant_start persisted: %#v", loaded.Messages)
		}
	}
	if err := manager.DeleteSession(sessions[0].ID); err != nil {
		t.Fatalf("DeleteSession() error = %v", err)
	}
	sessions, err = manager.ListSessions()
	if err != nil {
		t.Fatalf("ListSessions() after delete error = %v", err)
	}
	if len(sessions) != 0 {
		t.Fatalf("sessions after delete = %#v, want empty", sessions)
	}
}

func TestLoadSessionReturnsLiveCachedDeltas(t *testing.T) {
	manager := newServiceForTest(t)
	sessionID, err := manager.PersistDisplayEventForSession("session-live-delta", ChatMessage{
		Type:      "message",
		ID:        "user-1",
		Role:      "user",
		Content:   "hello",
		Timestamp: 1,
	})
	if err != nil {
		t.Fatalf("PersistDisplayEventForSession(user) error = %v", err)
	}
	if _, err := manager.PersistDisplayEventForSession(sessionID, ChatMessage{
		Type:      "delta",
		ID:        "assistant-1",
		Role:      "assistant",
		Content:   "first ",
		Timestamp: 2,
	}); err != nil {
		t.Fatalf("PersistDisplayEventForSession(delta1) error = %v", err)
	}
	if _, err := manager.PersistDisplayEventForSession(sessionID, ChatMessage{
		Type:      "delta",
		ID:        "assistant-1",
		Role:      "assistant",
		Content:   "second",
		Timestamp: 3,
	}); err != nil {
		t.Fatalf("PersistDisplayEventForSession(delta2) error = %v", err)
	}

	loaded, err := manager.LoadSession(sessionID)
	if err != nil {
		t.Fatalf("LoadSession() error = %v", err)
	}
	if len(loaded.Messages) != 2 {
		t.Fatalf("messages = %#v, want user + live assistant delta", loaded.Messages)
	}
	if loaded.Messages[1].Content != "first second" {
		t.Fatalf("assistant content = %q, want live cached delta content", loaded.Messages[1].Content)
	}
}

func TestTruncateSessionFromMessageRemovesEditedTurnHistory(t *testing.T) {
	manager := newServiceForTest(t)
	sessionID := "session-rerun-truncate"
	firstAPI := api.Message{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: "first"}}}
	secondAPI := api.Message{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: "second"}}}
	if _, _, err := manager.BeginUserTurnForSession(sessionID, firstAPI, firstAPI); err != nil {
		t.Fatalf("BeginUserTurnForSession(first) error = %v", err)
	}
	if _, err := manager.PersistDisplayEventForSession(sessionID, ChatMessage{
		Type:      "message",
		ID:        "turn-1-user",
		TurnID:    "turn-1",
		Role:      "user",
		Content:   "first",
		Timestamp: 1,
	}); err != nil {
		t.Fatalf("PersistDisplayEventForSession(first user) error = %v", err)
	}
	if _, err := manager.PersistDisplayEventForSession(sessionID, ChatMessage{
		Type:      "message",
		ID:        "turn-1-assistant",
		TurnID:    "turn-1",
		Role:      "assistant",
		Content:   "first answer",
		Timestamp: 2,
	}); err != nil {
		t.Fatalf("PersistDisplayEventForSession(first assistant) error = %v", err)
	}
	if _, _, err := manager.BeginUserTurnForSession(sessionID, secondAPI, secondAPI); err != nil {
		t.Fatalf("BeginUserTurnForSession(second) error = %v", err)
	}
	if _, err := manager.PersistDisplayEventForSession(sessionID, ChatMessage{
		Type:      "message",
		ID:        "turn-2-user",
		TurnID:    "turn-2",
		Role:      "user",
		Content:   "second",
		Timestamp: 3,
	}); err != nil {
		t.Fatalf("PersistDisplayEventForSession(second user) error = %v", err)
	}
	if _, err := manager.PersistDisplayEventForSession(sessionID, ChatMessage{
		Type:      "message",
		ID:        "turn-2-assistant",
		TurnID:    "turn-2",
		Role:      "assistant",
		Content:   "old second answer",
		Timestamp: 4,
	}); err != nil {
		t.Fatalf("PersistDisplayEventForSession(second assistant) error = %v", err)
	}
	if _, err := manager.AddTokenUsage(sessionID, TokenUsageEvent{TurnID: "turn-2", InputTokens: 3, OutputTokens: 4, Timestamp: time.Now().UnixMilli()}); err != nil {
		t.Fatalf("AddTokenUsage() error = %v", err)
	}

	if err := manager.TruncateSessionFromMessage(sessionID, "turn-2-user"); err != nil {
		t.Fatalf("TruncateSessionFromMessage() error = %v", err)
	}

	loaded, err := manager.LoadSession(sessionID)
	if err != nil {
		t.Fatalf("LoadSession() error = %v", err)
	}
	if len(loaded.Messages) != 2 {
		t.Fatalf("messages = %#v, want first turn only", loaded.Messages)
	}
	if loaded.Messages[0].Content != "first" || loaded.Messages[1].Content != "first answer" {
		t.Fatalf("messages = %#v, want first turn preserved", loaded.Messages)
	}
	if len(loaded.APIMessages) != 1 || !strings.Contains(apiMessageText(loaded.APIMessages[0]), "first") {
		t.Fatalf("api messages = %#v, want first user context only", loaded.APIMessages)
	}
	if strings.Contains(apiMessageText(loaded.APIMessages[0]), "second") {
		t.Fatalf("api messages retained edited turn: %#v", loaded.APIMessages)
	}
	if loaded.Usage.TotalTokens != 0 {
		t.Fatalf("usage = %#v, want edited turn usage removed", loaded.Usage)
	}
}

func TestTokenUsagePersistsAndSummarizes(t *testing.T) {
	manager := newServiceForTest(t)
	session := manager.StartSession()
	timestamp := time.Date(2026, 6, 20, 9, 30, 0, 0, time.Local).UnixMilli()

	usage, err := manager.AddTokenUsage(session.ID, TokenUsageEvent{
		Timestamp:    timestamp,
		TurnID:       "turn-1",
		Provider:     "openai",
		Model:        "gpt-4o-mini",
		InputTokens:  120,
		OutputTokens: 30,
	})
	if err != nil {
		t.Fatalf("AddTokenUsage() error = %v", err)
	}
	if usage.TotalTokens != 150 || usage.InputTokens != 120 || usage.OutputTokens != 30 {
		t.Fatalf("usage = %#v, want 120/30/150", usage)
	}

	loaded, err := manager.LoadSession(session.ID)
	if err != nil {
		t.Fatalf("LoadSession() error = %v", err)
	}
	if loaded.Usage.TotalTokens != 150 || len(loaded.TokenEvents) != 1 {
		t.Fatalf("loaded usage = %#v events=%#v", loaded.Usage, loaded.TokenEvents)
	}

	summary, err := manager.UsageSummary(time.Date(2026, 6, 20, 18, 0, 0, 0, time.Local))
	if err != nil {
		t.Fatalf("UsageSummary() error = %v", err)
	}
	if summary.Total.TotalTokens != 150 || summary.Today.TotalTokens != 150 {
		t.Fatalf("summary = %#v, want today/total 150", summary)
	}
	if summary.Sessions != 1 || summary.Turns != 1 || summary.Requests != 1 {
		t.Fatalf("summary counts = sessions:%d turns:%d requests:%d", summary.Sessions, summary.Turns, summary.Requests)
	}
	if len(summary.Days) != 1 || summary.Days[0].Date != "2026-06-20" || summary.Days[0].TotalTokens != 150 {
		t.Fatalf("summary days = %#v", summary.Days)
	}

	if err := manager.DeleteSession(session.ID); err != nil {
		t.Fatalf("DeleteSession() error = %v", err)
	}
	summary, err = manager.UsageSummary(time.Date(2026, 6, 20, 18, 0, 0, 0, time.Local))
	if err != nil {
		t.Fatalf("UsageSummary() after delete error = %v", err)
	}
	if summary.Total.TotalTokens != 150 || summary.Sessions != 1 {
		t.Fatalf("summary after delete = %#v, want usage retained", summary)
	}
}
