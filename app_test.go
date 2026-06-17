package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"claude-code-go/internal/types"
	"claude-code-go/pkg/api"
)

func TestDesktopAppSaveSettingsPersistsAndNormalizes(t *testing.T) {
	tmp := t.TempDir()
	app := NewDesktopApp()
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
	app := NewDesktopApp()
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
	app := NewDesktopApp()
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

func TestCleanPersistedChatMessagesRemovesAssistantStart(t *testing.T) {
	got := cleanPersistedChatMessages([]ChatMessage{
		{Type: "message", Role: "user", Content: "hi"},
		{Type: "assistant_start", Role: "assistant"},
		{Type: "result", Role: "system", Content: "done"},
	})
	if len(got) != 2 {
		t.Fatalf("cleaned messages = %#v, want two", got)
	}
	for _, message := range got {
		if message.Type == "assistant_start" {
			t.Fatalf("assistant_start was not removed: %#v", got)
		}
	}
}

func TestPermissionRulesPersistAndDeny(t *testing.T) {
	tmp := t.TempDir()
	app := NewDesktopApp()
	app.settingsPath = filepath.Join(tmp, "settings.json")
	app.auditPath = filepath.Join(tmp, "audit.log")
	app.toolsDir = filepath.Join(tmp, "tools")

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

	decision, err := app.checkToolPermission(context.Background(), "turn", "tool", "Bash", json.RawMessage(`{"command":"rm file.txt"}`))
	if err != nil {
		t.Fatalf("checkToolPermission() error = %v", err)
	}
	if decision == nil || decision.Behavior != types.PermissionBehaviorDeny {
		t.Fatalf("decision = %#v, want deny", decision)
	}
}

func TestSessionPermissionRuleDoesNotPersist(t *testing.T) {
	tmp := t.TempDir()
	app := NewDesktopApp()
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
	app := NewDesktopApp()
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

func TestFullAccessAllowsHighRiskCommand(t *testing.T) {
	tmp := t.TempDir()
	app := NewDesktopApp()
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

	decision, err := app.checkToolPermission(context.Background(), "turn", "tool", "Bash", json.RawMessage(`{"command":"sudo rm -rf /tmp/autopentest-test"}`))
	if err != nil {
		t.Fatalf("checkToolPermission() error = %v", err)
	}
	if decision == nil || decision.Behavior != types.PermissionBehaviorAllow {
		t.Fatalf("decision = %#v, want allow", decision)
	}
}

func TestToolRepositoryPathMustStayInsideToolsDir(t *testing.T) {
	tmp := t.TempDir()
	toolsDir := filepath.Join(tmp, "tools")
	inside := filepath.Join(toolsDir, "builtin-ffuf")
	outside := filepath.Join(tmp, "outside")

	if !isPathInsideDir(inside, toolsDir) {
		t.Fatalf("isPathInsideDir(%q, %q) = false, want true", inside, toolsDir)
	}
	if isPathInsideDir(toolsDir, toolsDir) {
		t.Fatalf("isPathInsideDir(%q, %q) = true, want false", toolsDir, toolsDir)
	}
	if isPathInsideDir(outside, toolsDir) {
		t.Fatalf("isPathInsideDir(%q, %q) = true, want false", outside, toolsDir)
	}
	if isPathInsideDir(filepath.Join(toolsDir, "..", "outside"), toolsDir) {
		t.Fatal("path traversal was accepted")
	}
}

func TestUniqueStringsPreservesFirstNonEmptyValues(t *testing.T) {
	got := uniqueStrings("master", "", "main", "master", "  main  ", "develop")
	want := []string{"master", "main", "develop"}
	if len(got) != len(want) {
		t.Fatalf("uniqueStrings() = %#v, want %#v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("uniqueStrings()[%d] = %q, want %q; full = %#v", i, got[i], want[i], got)
		}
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
	if !strings.Contains(got, "authorized penetration-testing planner") {
		t.Fatalf("system prompt missing attack instructions: %s", got)
	}
}
