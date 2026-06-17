package main

import (
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	urlpath "path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"claude-code-go/internal/query"
	"claude-code-go/internal/tools"
	"claude-code-go/internal/types"
	"claude-code-go/internal/utils"
	"claude-code-go/pkg/api"

	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

const (
	defaultMaxToolTurnsPerMessage = 60
	minMaxToolTurnsPerMessage     = 4
	maxMaxToolTurnsPerMessage     = 120
	maxTurnsModeAuto              = "auto"
	maxTurnsModeFixed             = "fixed"
	turnPlannerTimeout            = 12 * time.Second
)

const (
	desktopPermissionModeAsk     = "ask"
	desktopPermissionModeApprove = "approve"
	desktopPermissionModeFull    = "full"
)

// DesktopApp is the Wails backend bound to the frontend.
type DesktopApp struct {
	ctx          context.Context
	mu           sync.Mutex
	settings     AppSettings
	settingsPath string
	historyDir   string
	auditPath    string
	toolsDir     string
	currentID    string
	engine       *query.QueryEngine
	messages     []api.Message
	chatMessages []ChatMessage
	cancelStream context.CancelFunc
	streamActive bool

	permissionManager      *utils.PermissionManager
	sessionPermissionRules []DesktopPermissionRule
	pendingPermissions     map[string]chan DesktopPermissionDecision
}

// AppSettings contains model API settings controlled from the desktop UI.
type AppSettings struct {
	Provider                string                  `json:"provider"`
	BaseURL                 string                  `json:"baseUrl"`
	APIKey                  string                  `json:"apiKey"`
	Model                   string                  `json:"model"`
	MaxTurns                int                     `json:"maxTurns"`
	MaxTurnsMode            string                  `json:"maxTurnsMode"`
	Cwd                     string                  `json:"cwd"`
	Language                string                  `json:"language"`
	PermissionMode          string                  `json:"permissionMode"`
	SandboxMode             string                  `json:"sandboxMode"`
	DangerousCommandConfirm bool                    `json:"dangerousCommandConfirm"`
	PermissionRules         []DesktopPermissionRule `json:"permissionRules,omitempty"`
	ToolRepositories        []ToolRepository        `json:"toolRepositories,omitempty"`
}

// DesktopPermissionRule is a UI/persistence friendly permission rule.
type DesktopPermissionRule struct {
	ID          string `json:"id,omitempty"`
	Source      string `json:"source"`
	Behavior    string `json:"behavior"`
	ToolName    string `json:"toolName"`
	RuleContent string `json:"ruleContent,omitempty"`
	CreatedAt   int64  `json:"createdAt,omitempty"`
}

// DesktopPermissionRequest is sent to the frontend when a tool needs approval.
type DesktopPermissionRequest struct {
	ID          string `json:"id"`
	TurnID      string `json:"turnId,omitempty"`
	ToolUseID   string `json:"toolUseId,omitempty"`
	ToolName    string `json:"toolName"`
	ToolInput   string `json:"toolInput"`
	RuleContent string `json:"ruleContent,omitempty"`
	Message     string `json:"message,omitempty"`
	RiskLevel   string `json:"riskLevel,omitempty"`
	RiskReason  string `json:"riskReason,omitempty"`
	Dangerous   bool   `json:"dangerous"`
	Timestamp   int64  `json:"timestamp"`
}

// DesktopPermissionDecision is returned by the frontend for a pending request.
type DesktopPermissionDecision struct {
	RequestID string `json:"requestId"`
	Decision  string `json:"decision"`
	Scope     string `json:"scope,omitempty"`
	Feedback  string `json:"feedback,omitempty"`
}

// ToolRepository represents a user-installed external security tool repository.
type ToolRepository struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Repository  string `json:"repository"`
	LocalPath   string `json:"localPath,omitempty"`
	IconPath    string `json:"iconPath,omitempty"`
	IconData    string `json:"iconData,omitempty"`
	Category    string `json:"category,omitempty"`
	Enabled     bool   `json:"enabled"`
	Installed   bool   `json:"installed"`
	BuiltIn     bool   `json:"builtIn,omitempty"`
	Description string `json:"description,omitempty"`
	LastUpdated int64  `json:"lastUpdated,omitempty"`
	Error       string `json:"error,omitempty"`
}

// ToolRepositoryProgressEvent is emitted while a repository is being cloned,
// updated, or persisted so the settings UI can show live progress.
type ToolRepositoryProgressEvent struct {
	ID         string          `json:"id"`
	Phase      string          `json:"phase"`
	Message    string          `json:"message"`
	Running    bool            `json:"running"`
	Repository *ToolRepository `json:"repository,omitempty"`
	Error      string          `json:"error,omitempty"`
	Timestamp  int64           `json:"timestamp"`
}

// ToolRepositoryInput is used when adding a new external tool repository.
type ToolRepositoryInput struct {
	Name       string `json:"name"`
	Repository string `json:"repository"`
}

type desktopAuditEvent struct {
	Timestamp int64  `json:"timestamp"`
	Type      string `json:"type"`
	SessionID string `json:"sessionId,omitempty"`
	TurnID    string `json:"turnId,omitempty"`
	ToolUseID string `json:"toolUseId,omitempty"`
	ToolName  string `json:"toolName,omitempty"`
	ToolInput string `json:"toolInput,omitempty"`
	Decision  string `json:"decision,omitempty"`
	Behavior  string `json:"behavior,omitempty"`
	RiskLevel string `json:"riskLevel,omitempty"`
	Reason    string `json:"reason,omitempty"`
	Source    string `json:"source,omitempty"`
	Duration  int64  `json:"duration,omitempty"`
	Error     string `json:"error,omitempty"`
}

// ChatMessage is a frontend-friendly conversation event.
type ChatMessage struct {
	Type      string `json:"type"`
	ID        string `json:"id,omitempty"`
	SessionID string `json:"sessionId,omitempty"`
	TurnID    string `json:"turnId,omitempty"`
	Role      string `json:"role,omitempty"`
	Content   string `json:"content"`
	ToolName  string `json:"toolName,omitempty"`
	ToolInput string `json:"toolInput,omitempty"`
	Phase     string `json:"phase,omitempty"`
	Mode      string `json:"mode,omitempty"`
	Duration  int64  `json:"duration,omitempty"`
	Timestamp int64  `json:"timestamp"`
}

// ChatResponse is returned after the backend finishes one user turn.
type ChatResponse struct {
	Messages []ChatMessage `json:"messages"`
	Usage    query.Usage   `json:"usage"`
}

// ChatSessionSummary is shown in the desktop history list.
type ChatSessionSummary struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	UpdatedAt int64  `json:"updatedAt"`
	Count     int    `json:"count"`
}

// ChatSession is the persisted frontend/backend conversation state.
type ChatSession struct {
	ID          string        `json:"id"`
	Title       string        `json:"title"`
	CreatedAt   int64         `json:"createdAt"`
	UpdatedAt   int64         `json:"updatedAt"`
	Messages    []ChatMessage `json:"messages"`
	APIMessages []api.Message `json:"apiMessages"`
}

type toolTurnPlan struct {
	MaxTurns int    `json:"maxTurns"`
	Reason   string `json:"reason"`
}

// NewDesktopApp creates the Wails backend.
func NewDesktopApp() *DesktopApp {
	path, err := desktopSettingsPath()
	if err != nil {
		path = "autopentest-go-settings.json"
	}
	historyDir := filepath.Join(filepath.Dir(path), "history")
	toolsDir := filepath.Join(filepath.Dir(path), "tools")
	return &DesktopApp{
		settings:           defaultSettings(),
		settingsPath:       path,
		historyDir:         historyDir,
		auditPath:          filepath.Join(filepath.Dir(path), "audit.log"),
		toolsDir:           toolsDir,
		permissionManager:  utils.NewPermissionManager(),
		pendingPermissions: make(map[string]chan DesktopPermissionDecision),
	}
}

// Startup stores the Wails runtime context and loads settings.
func (a *DesktopApp) Startup(ctx context.Context) {
	a.ctx = ctx
	if settings, err := a.loadSettings(); err == nil {
		a.settings = settings
	}
	a.mu.Lock()
	a.configurePermissionManagerLocked()
	a.mu.Unlock()
}

// GetSettings returns the current API settings.
func (a *DesktopApp) GetSettings() AppSettings {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.withResolvedDefaults(a.settings)
}

// SaveSettings persists API settings and rebuilds the query engine.
func (a *DesktopApp) SaveSettings(settings AppSettings) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	normalized := a.withResolvedDefaults(settings)
	if normalized.Provider == "" {
		return fmt.Errorf("provider is required")
	}
	if normalized.Model == "" {
		return fmt.Errorf("model is required")
	}
	normalized.MaxTurns = normalizeMaxToolTurns(normalized.MaxTurns)
	normalized.MaxTurnsMode = normalizeMaxTurnsMode(normalized.MaxTurnsMode)
	if normalized.Cwd == "" {
		cwd, _ := os.Getwd()
		normalized.Cwd = cwd
	}
	projectRules, sessionRules := splitPermissionRulesByScope(normalized.PermissionRules)
	normalized.PermissionRules = normalizeDesktopPermissionRules(projectRules, "project")
	a.sessionPermissionRules = normalizeDesktopPermissionRules(sessionRules, "session")
	normalized.ToolRepositories = normalizeToolRepositories(normalized.ToolRepositories, a.toolsDir)

	a.settings = normalized
	a.configurePermissionManagerLocked()
	a.engine = nil
	a.messages = nil
	a.chatMessages = nil
	a.currentID = ""
	return a.saveSettings(normalized)
}

// SendMessage runs one chat turn through the configured model API.
func (a *DesktopApp) SendMessage(prompt string) (ChatResponse, error) {
	if strings.TrimSpace(prompt) == "" {
		return ChatResponse{}, fmt.Errorf("message is required")
	}

	engine, err := a.getEngine()
	if err != nil {
		return ChatResponse{}, err
	}

	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	output, err := engine.SubmitMessage(ctx, prompt)
	if err != nil {
		return ChatResponse{}, err
	}

	var response ChatResponse
	for event := range output {
		switch msg := event.(type) {
		case query.SDKMessage:
			response.Messages = append(response.Messages, sdkMessageToChatMessages(msg)...)
		case query.ResultMessage:
			response.Usage = msg.Usage
			response.Messages = append(response.Messages, ChatMessage{
				Type:      "result",
				Content:   resultSummary(msg),
				Duration:  msg.DurationMs,
				Timestamp: time.Now().UnixMilli(),
			})
		}
	}
	return response, nil
}

// SendMessageStream starts one chat turn and streams events to the frontend.
func (a *DesktopApp) SendMessageStream(prompt string) (string, error) {
	if strings.TrimSpace(prompt) == "" {
		return "", fmt.Errorf("message is required")
	}

	turnID := fmt.Sprintf("turn-%d", time.Now().UnixNano())
	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	streamCtx, cancel := context.WithCancel(ctx)

	a.mu.Lock()
	if a.streamActive {
		a.mu.Unlock()
		cancel()
		return "", fmt.Errorf("another message is already running")
	}
	a.cancelStream = cancel
	a.streamActive = true
	a.mu.Unlock()

	go func() {
		terminalMessage, err := a.runStreamTurn(streamCtx, turnID, prompt)
		a.finishStream()
		if err != nil {
			a.emitChatEvent(ChatMessage{
				Type:      "error",
				ID:        turnID + "-error",
				TurnID:    turnID,
				Role:      "system",
				Content:   err.Error(),
				Timestamp: time.Now().UnixMilli(),
			})
			return
		}
		if terminalMessage != nil {
			a.emitChatEvent(*terminalMessage)
		}
	}()

	return turnID, nil
}

func (a *DesktopApp) finishStream() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cancelStream = nil
	a.streamActive = false
}

// StopStreaming cancels the active streaming turn.
func (a *DesktopApp) StopStreaming() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cancelStream != nil {
		a.cancelStream()
		a.cancelStream = nil
	}
	a.streamActive = false
	return nil
}

// ResetConversation clears the current in-memory conversation.
func (a *DesktopApp) ResetConversation() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cancelStream != nil {
		a.cancelStream()
		a.cancelStream = nil
	}
	a.streamActive = false
	a.engine = nil
	a.messages = nil
	a.chatMessages = nil
	a.currentID = ""
	return nil
}

// ListSessions returns saved chat sessions ordered by latest activity.
func (a *DesktopApp) ListSessions() ([]ChatSessionSummary, error) {
	return a.listSessions()
}

// LoadSession restores a saved chat session into the active conversation.
func (a *DesktopApp) LoadSession(id string) (ChatSession, error) {
	session, err := a.readSession(id)
	if err != nil {
		return ChatSession{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cancelStream != nil {
		a.cancelStream()
		a.cancelStream = nil
	}
	a.streamActive = false
	a.engine = nil
	a.currentID = session.ID
	a.chatMessages = append([]ChatMessage(nil), session.Messages...)
	a.messages = append([]api.Message(nil), session.APIMessages...)
	return session, nil
}

// DeleteSession removes a saved chat session.
func (a *DesktopApp) DeleteSession(id string) error {
	if !validSessionID(id) {
		return fmt.Errorf("invalid session id")
	}
	a.mu.Lock()
	if a.currentID == id {
		a.currentID = ""
		a.messages = nil
		a.chatMessages = nil
		a.engine = nil
	}
	a.mu.Unlock()
	if err := os.Remove(a.sessionPath(id)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// TestConnection validates the current settings with a tiny request.
func (a *DesktopApp) TestConnection(settings AppSettings) (string, error) {
	normalized := a.withResolvedDefaults(settings)
	client := api.NewClient(api.Config{
		Provider: normalized.Provider,
		APIKey:   normalized.APIKey,
		BaseURL:  normalized.BaseURL,
	})
	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	req := api.MessageRequest{
		Model:     normalized.Model,
		MaxTokens: 32,
		Messages: []api.Message{
			{
				Role: "user",
				Content: []api.ContentBlock{
					{Type: "text", Text: "Reply with pong."},
				},
			},
		},
	}
	resp, err := client.CreateMessage(ctx, req)
	if err != nil {
		return "", err
	}
	text := responseText(resp)
	if text == "" {
		text = "connection ok"
	}
	return text, nil
}

// GetPermissionRules returns project and session permission rules.
func (a *DesktopApp) GetPermissionRules() []DesktopPermissionRule {
	a.mu.Lock()
	defer a.mu.Unlock()

	rules := make([]DesktopPermissionRule, 0, len(a.settings.PermissionRules)+len(a.sessionPermissionRules))
	rules = append(rules, a.settings.PermissionRules...)
	rules = append(rules, a.sessionPermissionRules...)
	return normalizeDesktopPermissionRules(rules, "project")
}

// SavePermissionRules replaces persisted project-level permission rules.
func (a *DesktopApp) SavePermissionRules(rules []DesktopPermissionRule) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	projectRules := make([]DesktopPermissionRule, 0, len(rules))
	for _, rule := range rules {
		source := normalizedRuleSource(rule.Source, "project")
		if source == "session" {
			continue
		}
		rule.Source = source
		projectRules = append(projectRules, rule)
	}
	a.settings.PermissionRules = normalizeDesktopPermissionRules(projectRules, "project")
	a.configurePermissionManagerLocked()
	return a.saveSettings(a.settings)
}

// RespondPermission resolves a pending permission request from the frontend.
func (a *DesktopApp) RespondPermission(decision DesktopPermissionDecision) error {
	if decision.RequestID == "" {
		return fmt.Errorf("permission request id is required")
	}
	decision.Decision = strings.ToLower(strings.TrimSpace(decision.Decision))
	if decision.Decision != "allow" && decision.Decision != "deny" {
		return fmt.Errorf("permission decision must be allow or deny")
	}
	decision.Scope = strings.ToLower(strings.TrimSpace(decision.Scope))
	if decision.Scope == "" {
		decision.Scope = "once"
	}
	decision.Feedback = strings.TrimSpace(decision.Feedback)

	a.mu.Lock()
	ch, ok := a.pendingPermissions[decision.RequestID]
	a.mu.Unlock()
	if !ok {
		return fmt.Errorf("permission request is no longer pending")
	}

	select {
	case ch <- decision:
		return nil
	default:
		return fmt.Errorf("permission request already resolved")
	}
}

// AddToolRepository downloads and registers a user-provided Go/security tool repository.
func (a *DesktopApp) AddToolRepository(input ToolRepositoryInput) (ToolRepository, error) {
	repoURL := strings.TrimSpace(input.Repository)
	if repoURL == "" {
		return ToolRepository{}, fmt.Errorf("repository URL is required")
	}
	if !isAllowedToolRepository(repoURL) {
		return ToolRepository{}, fmt.Errorf("only http(s), ssh, git, or local repository paths are supported")
	}

	name := strings.TrimSpace(input.Name)
	if name == "" {
		name = repoNameFromURL(repoURL)
	}
	id := stableRepoID(name, repoURL)
	localPath := filepath.Join(a.toolsDir, id)
	repo := ToolRepository{
		ID:         id,
		Name:       name,
		Repository: repoURL,
		LocalPath:  localPath,
		Category:   "Custom",
		Enabled:    true,
	}

	a.emitToolRepositoryProgress(repo.ID, "prepare", "准备下载工具仓库...", true, nil, nil)
	if err := a.installOrUpdateToolRepositoryWithProgress(&repo, a.toolRepositoryProgressEmitter(repo.ID)); err != nil {
		repo.Error = err.Error()
	} else {
		repo.Installed = true
		repo.LastUpdated = time.Now().UnixMilli()
	}

	a.mu.Lock()
	repositories := upsertToolRepository(a.settings.ToolRepositories, repo)
	a.settings.ToolRepositories = normalizeToolRepositories(repositories, a.toolsDir)
	if err := a.saveSettings(a.settings); err != nil {
		a.mu.Unlock()
		return ToolRepository{}, err
	}
	a.mu.Unlock()
	if repo.Error != "" {
		a.emitToolRepositoryProgress(repo.ID, "error", "工具仓库下载失败", false, &repo, errors.New(repo.Error))
	} else {
		a.emitToolRepositoryProgress(repo.ID, "complete", "工具仓库已添加", false, &repo, nil)
	}
	return repo, nil
}

// SetToolRepositoryEnabled toggles an installed external tool repository.
func (a *DesktopApp) SetToolRepositoryEnabled(id string, enabled bool) (ToolRepository, error) {
	a.mu.Lock()
	index := -1
	for i := range a.settings.ToolRepositories {
		if a.settings.ToolRepositories[i].ID == id {
			index = i
			break
		}
	}
	if index == -1 {
		a.mu.Unlock()
		return ToolRepository{}, fmt.Errorf("tool repository not found")
	}
	repo := a.settings.ToolRepositories[index]
	repo.Enabled = enabled
	a.settings.ToolRepositories[index] = repo
	if !enabled {
		err := a.saveSettings(a.settings)
		a.mu.Unlock()
		if err == nil {
			a.emitToolRepositoryProgress(repo.ID, "complete", "工具插件已关闭", false, &repo, nil)
		}
		return repo, err
	}
	a.mu.Unlock()

	a.emitToolRepositoryProgress(repo.ID, "prepare", "准备启用工具插件...", true, nil, nil)
	if !repo.Installed {
		if err := a.installOrUpdateToolRepositoryWithProgress(&repo, a.toolRepositoryProgressEmitter(repo.ID)); err != nil {
			repo.Error = err.Error()
			repo.Installed = false
		} else {
			repo.Error = ""
			repo.Installed = true
			repo.LastUpdated = time.Now().UnixMilli()
		}
	} else {
		repo.Error = ""
		a.emitToolRepositoryProgress(repo.ID, "state", "正在保存启用状态...", true, nil, nil)
	}

	a.mu.Lock()
	for i := range a.settings.ToolRepositories {
		if a.settings.ToolRepositories[i].ID == id {
			a.settings.ToolRepositories[i] = repo
			break
		}
	}
	err := a.saveSettings(a.settings)
	a.mu.Unlock()
	if err != nil {
		return repo, err
	}
	if repo.Error != "" {
		a.emitToolRepositoryProgress(repo.ID, "error", "工具插件安装失败", false, &repo, errors.New(repo.Error))
	} else {
		a.emitToolRepositoryProgress(repo.ID, "complete", "工具插件已启用", false, &repo, nil)
	}
	return repo, nil
}

// RemoveToolRepository unregisters an external tool repository.
func (a *DesktopApp) RemoveToolRepository(id string) error {
	a.mu.Lock()
	var removed *ToolRepository
	next := make([]ToolRepository, 0, len(a.settings.ToolRepositories))
	for _, repo := range a.settings.ToolRepositories {
		if repo.ID == id {
			copyRepo := repo
			removed = &copyRepo
			continue
		}
		next = append(next, repo)
	}
	if removed == nil {
		a.mu.Unlock()
		return fmt.Errorf("tool repository not found")
	}
	a.settings.ToolRepositories = next
	err := a.saveSettings(a.settings)
	a.mu.Unlock()
	if err != nil {
		return err
	}
	if removed.BuiltIn {
		return nil
	}
	if removed.LocalPath != "" {
		_ = os.RemoveAll(removed.LocalPath)
	}
	return nil
}

// RefreshToolRepository pulls the latest changes for a registered repository.
func (a *DesktopApp) RefreshToolRepository(id string) (ToolRepository, error) {
	a.mu.Lock()
	index := -1
	for i := range a.settings.ToolRepositories {
		if a.settings.ToolRepositories[i].ID == id {
			index = i
			break
		}
	}
	if index == -1 {
		a.mu.Unlock()
		return ToolRepository{}, fmt.Errorf("tool repository not found")
	}
	repo := a.settings.ToolRepositories[index]
	a.mu.Unlock()

	a.emitToolRepositoryProgress(repo.ID, "prepare", "准备更新工具仓库...", true, nil, nil)
	if err := a.installOrUpdateToolRepositoryWithProgress(&repo, a.toolRepositoryProgressEmitter(repo.ID)); err != nil {
		repo.Error = err.Error()
		repo.Installed = false
	} else {
		repo.Error = ""
		repo.Installed = true
		repo.LastUpdated = time.Now().UnixMilli()
	}

	a.mu.Lock()
	a.settings.ToolRepositories[index] = repo
	err := a.saveSettings(a.settings)
	a.mu.Unlock()
	if err == nil {
		if repo.Error != "" {
			a.emitToolRepositoryProgress(repo.ID, "error", "工具仓库更新失败", false, &repo, errors.New(repo.Error))
		} else {
			a.emitToolRepositoryProgress(repo.ID, "complete", "工具仓库已更新", false, &repo, nil)
		}
	}
	return repo, err
}

func (a *DesktopApp) getEngine() (*query.QueryEngine, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.engine != nil {
		return a.engine, nil
	}

	settings := a.withResolvedDefaults(a.settings)
	registry := tools.NewToolRegistry()
	client := api.NewClient(api.Config{
		Provider: settings.Provider,
		APIKey:   settings.APIKey,
		BaseURL:  settings.BaseURL,
	})
	a.engine = query.NewQueryEngine(query.QueryEngineConfig{
		Cwd:         settings.Cwd,
		Tools:       registry.List(),
		MaxTurns:    settings.MaxTurns,
		APIClient:   client,
		APIProvider: settings.Provider,
		CanUseTool: func(ctx context.Context, toolName string, input json.RawMessage) (*types.PermissionDecision, error) {
			return a.checkToolPermission(ctx, "", "", toolName, input)
		},
		OnToolCall: func(event query.ToolCallEvent) {
			a.appendAuditEvent(desktopAuditEvent{
				Timestamp: time.Now().UnixMilli(),
				Type:      "tool_call",
				ToolUseID: event.ToolUseID,
				ToolName:  event.ToolName,
				ToolInput: event.ToolInput,
				Decision:  event.Decision,
				Duration:  event.DurationMs,
				Error:     event.Error,
			})
		},
		GetAppState: func() *types.AppState {
			return &types.AppState{MainLoopModel: settings.Model}
		},
		UserSpecifiedModel: settings.Model,
	})
	return a.engine, nil
}

func (a *DesktopApp) runStreamTurn(ctx context.Context, turnID, prompt string) (*ChatMessage, error) {
	start := time.Now()
	settings := a.GetSettings()
	mode, modelPrompt := parseDesktopPromptMode(prompt)
	registry := tools.NewToolRegistry()
	client := api.NewClient(api.Config{
		Provider: settings.Provider,
		APIKey:   settings.APIKey,
		BaseURL:  settings.BaseURL,
	})

	userMessage := api.Message{
		Role: "user",
		Content: []api.ContentBlock{
			{Type: "text", Text: modelPrompt},
		},
	}

	a.mu.Lock()
	a.messages = append(a.messages, userMessage)
	messages := append([]api.Message(nil), a.messages...)
	a.mu.Unlock()

	a.emitChatEvent(ChatMessage{
		Type:      "message",
		ID:        turnID + "-user",
		TurnID:    turnID,
		Role:      "user",
		Content:   prompt,
		Timestamp: time.Now().UnixMilli(),
	})

	maxTurns, maxTurnsReason := a.resolveStreamMaxTurns(ctx, client, settings, mode, modelPrompt)
	if maxTurnsReason != "" {
		a.emitChatEvent(ChatMessage{
			Type:      "system",
			ID:        turnID + "-turn-budget",
			TurnID:    turnID,
			Role:      "system",
			Content:   maxTurnsReason,
			Phase:     "planning",
			Timestamp: time.Now().UnixMilli(),
		})
	}

	for turn := 0; turn < maxTurns; turn++ {
		assistantID := fmt.Sprintf("%s-assistant-%d", turnID, turn)
		var text strings.Builder
		var toolBlocks []api.ContentBlock
		stopReason := ""
		a.emitChatEvent(ChatMessage{
			Type:      "assistant_start",
			ID:        assistantID,
			TurnID:    turnID,
			Role:      "assistant",
			Phase:     fmt.Sprintf("turn-%d", turn+1),
			Mode:      mode.Name,
			Timestamp: time.Now().UnixMilli(),
		})

		req := api.MessageRequest{
			Model:     settings.Model,
			MaxTokens: 4096,
			Messages:  messages,
			System:    desktopSystemPrompt(settings, mode),
			Tools:     desktopToolsForAPI(registry.List()),
		}

		err := client.StreamChunks(ctx, req, func(chunk api.StreamChunk) error {
			switch chunk.Type {
			case "text_delta":
				if chunk.Text == "" {
					return nil
				}
				text.WriteString(chunk.Text)
				a.emitChatEvent(ChatMessage{
					Type:      "delta",
					ID:        assistantID,
					TurnID:    turnID,
					Role:      "assistant",
					Content:   chunk.Text,
					Timestamp: time.Now().UnixMilli(),
				})
			case "tool_use":
				block := api.ContentBlock{
					Type:  "tool_use",
					ID:    chunk.ToolID,
					Name:  chunk.ToolName,
					Input: chunk.ToolInput,
				}
				toolBlocks = append(toolBlocks, block)
				a.emitChatEvent(ChatMessage{
					Type:      "tool_call",
					ID:        fmt.Sprintf("%s-tool-call-%s", turnID, chunk.ToolID),
					TurnID:    turnID,
					Role:      "assistant",
					ToolName:  chunk.ToolName,
					ToolInput: string(chunk.ToolInput),
					Content:   fmt.Sprintf("Calling %s", chunk.ToolName),
					Phase:     fmt.Sprintf("turn-%d", turn+1),
					Timestamp: time.Now().UnixMilli(),
				})
			case "stop":
				if chunk.StopReason != "" {
					stopReason = chunk.StopReason
				}
			}
			return nil
		})
		if err := normalizeStreamError(ctx, err); err != nil {
			return nil, err
		}

		assistantBlocks := make([]api.ContentBlock, 0, 1+len(toolBlocks))
		if text.Len() > 0 {
			assistantBlocks = append(assistantBlocks, api.ContentBlock{Type: "text", Text: text.String()})
		}
		assistantBlocks = append(assistantBlocks, toolBlocks...)
		if len(assistantBlocks) > 0 {
			assistantMsg := api.Message{Role: "assistant", Content: assistantBlocks}
			messages = append(messages, assistantMsg)
			a.mu.Lock()
			a.messages = append(a.messages, assistantMsg)
			a.mu.Unlock()
		}

		if len(toolBlocks) == 0 {
			return &ChatMessage{
				Type:      "result",
				ID:        turnID + "-result",
				TurnID:    turnID,
				Role:      "system",
				Content:   streamResultSummary(turn+1, stopReason),
				Phase:     "done",
				Duration:  time.Since(start).Milliseconds(),
				Timestamp: time.Now().UnixMilli(),
			}, nil
		}

		toolMessages := a.executeStreamTools(ctx, turnID, registry, toolBlocks)
		messages = append(messages, toolMessages...)
		a.mu.Lock()
		a.messages = append(a.messages, toolMessages...)
		a.mu.Unlock()
	}

	limitText := fmt.Sprintf("本次消息的工具调用轮次上限（%d 轮）已用完。请不要再调用工具，基于已经得到的工具结果和已知上下文给出最终答复；如果信息不足，请说明结论边界和建议的下一步。", maxTurns)
	finalMessages := append([]api.Message(nil), messages...)
	finalMessages = append(finalMessages, api.Message{
		Role: "user",
		Content: []api.ContentBlock{
			{Type: "text", Text: limitText},
		},
	})

	assistantID := fmt.Sprintf("%s-assistant-final", turnID)
	var text strings.Builder
	stopReason := "tool_limit"
	a.emitChatEvent(ChatMessage{
		Type:      "assistant_start",
		ID:        assistantID,
		TurnID:    turnID,
		Role:      "assistant",
		Phase:     "final",
		Mode:      mode.Name,
		Timestamp: time.Now().UnixMilli(),
	})

	req := api.MessageRequest{
		Model:     settings.Model,
		MaxTokens: 4096,
		Messages:  finalMessages,
		System:    desktopSystemPrompt(settings, mode),
	}
	err := client.StreamChunks(ctx, req, func(chunk api.StreamChunk) error {
		switch chunk.Type {
		case "text_delta":
			if chunk.Text == "" {
				return nil
			}
			text.WriteString(chunk.Text)
			a.emitChatEvent(ChatMessage{
				Type:      "delta",
				ID:        assistantID,
				TurnID:    turnID,
				Role:      "assistant",
				Content:   chunk.Text,
				Timestamp: time.Now().UnixMilli(),
			})
		case "stop":
			if chunk.StopReason != "" {
				stopReason = chunk.StopReason
			}
		}
		return nil
	})
	if err := normalizeStreamError(ctx, err); err != nil {
		return nil, err
	}

	if strings.TrimSpace(text.String()) == "" && ctx.Err() == nil {
		response, fallbackErr := client.CreateMessage(ctx, api.MessageRequest{
			Model:     settings.Model,
			MaxTokens: 4096,
			Messages:  finalMessages,
			System:    desktopSystemPrompt(settings, mode),
		})
		if fallbackErr == nil {
			if response.StopReason != "" {
				stopReason = response.StopReason
			}
			text.WriteString(responseText(response))
		}
	}

	finalText := text.String()
	if strings.TrimSpace(finalText) != "" {
		assistantMsg := api.Message{
			Role: "assistant",
			Content: []api.ContentBlock{
				{Type: "text", Text: finalText},
			},
		}
		a.mu.Lock()
		a.messages = append(a.messages, assistantMsg)
		a.mu.Unlock()
		a.emitChatEvent(ChatMessage{
			Type:      "message",
			ID:        assistantID,
			TurnID:    turnID,
			Role:      "assistant",
			Content:   finalText,
			Timestamp: time.Now().UnixMilli(),
		})
	}

	summary := fmt.Sprintf("验证完成：%d 轮 · 工具轮次已达上限", maxTurns)
	if strings.TrimSpace(finalText) != "" {
		summary += "，已基于现有结果总结"
	} else {
		summary += "，模型未返回最终文本"
	}
	if stopReason != "" && stopReason != "end_turn" && stopReason != "stop" {
		summary = fmt.Sprintf("%s · %s", summary, stopReason)
	}
	return &ChatMessage{
		Type:      "result",
		ID:        turnID + "-result",
		TurnID:    turnID,
		Role:      "system",
		Content:   summary,
		Phase:     "done",
		Duration:  time.Since(start).Milliseconds(),
		Timestamp: time.Now().UnixMilli(),
	}, nil
}

func (a *DesktopApp) executeStreamTools(ctx context.Context, turnID string, registry *tools.Registry, blocks []api.ContentBlock) []api.Message {
	settings := a.GetSettings()
	results := make([]api.Message, 0, len(blocks))
	for _, block := range blocks {
		toolStart := time.Now()
		content := ""
		toolError := ""
		tool, ok := registry.Get(block.Name)
		if !ok {
			content = fmt.Sprintf("Unknown tool: %s", block.Name)
			toolError = content
		} else {
			decision, err := a.checkToolPermission(ctx, turnID, block.ID, block.Name, block.Input)
			if err != nil {
				content = err.Error()
				toolError = content
			} else if decision != nil && decision.Behavior == types.PermissionBehaviorDeny {
				content = nonEmpty(decision.Message, fmt.Sprintf("Permission denied for %s", block.Name))
				toolError = content
			}
			if content != "" {
				a.emitChatEvent(ChatMessage{
					Type:      "tool",
					ID:        fmt.Sprintf("%s-tool-%s", turnID, block.ID),
					TurnID:    turnID,
					Role:      "tool",
					ToolName:  block.Name,
					ToolInput: string(block.Input),
					Content:   content,
					Timestamp: time.Now().UnixMilli(),
				})

				results = append(results, api.Message{
					Role: "user",
					Content: []api.ContentBlock{
						{
							Type:      "tool_result",
							ToolUseID: block.ID,
							Content:   content,
						},
					},
				})
				a.appendAuditEvent(desktopAuditEvent{
					Timestamp: time.Now().UnixMilli(),
					Type:      "tool_call",
					TurnID:    turnID,
					ToolUseID: block.ID,
					ToolName:  block.Name,
					ToolInput: string(block.Input),
					Decision:  "skipped",
					Duration:  time.Since(toolStart).Milliseconds(),
					Error:     toolError,
				})
				continue
			}
			toolCtx := &types.ToolContext{
				ToolUseId: block.ID,
				Options: types.ToolOptions{
					Cwd: settings.Cwd,
				},
			}
			result, err := tool.Call(ctx, block.Input, toolCtx, nil, nil, nil)
			if err != nil {
				content = err.Error()
				toolError = content
			} else if result != nil && result.Error != nil {
				content = result.Error.Error()
				toolError = content
			} else if result != nil {
				content = fmt.Sprintf("%v", result.Output)
			}
		}

		a.emitChatEvent(ChatMessage{
			Type:      "tool",
			ID:        fmt.Sprintf("%s-tool-%s", turnID, block.ID),
			TurnID:    turnID,
			Role:      "tool",
			ToolName:  block.Name,
			ToolInput: string(block.Input),
			Content:   content,
			Timestamp: time.Now().UnixMilli(),
		})

		results = append(results, api.Message{
			Role: "user",
			Content: []api.ContentBlock{
				{
					Type:      "tool_result",
					ToolUseID: block.ID,
					Content:   content,
				},
			},
		})
		a.appendAuditEvent(desktopAuditEvent{
			Timestamp: time.Now().UnixMilli(),
			Type:      "tool_call",
			TurnID:    turnID,
			ToolUseID: block.ID,
			ToolName:  block.Name,
			ToolInput: string(block.Input),
			Decision:  "executed",
			Duration:  time.Since(toolStart).Milliseconds(),
			Error:     toolError,
		})
	}
	return results
}

func (a *DesktopApp) checkToolPermission(ctx context.Context, turnID, toolUseID, toolName string, input json.RawMessage) (*types.PermissionDecision, error) {
	ruleContent := permissionRuleContent(toolName, input)
	riskLevel, riskReason := a.classifyToolRisk(toolName, input)
	settings := a.GetSettings()
	start := time.Now()

	audit := desktopAuditEvent{
		Timestamp: time.Now().UnixMilli(),
		Type:      "permission_decision",
		TurnID:    turnID,
		ToolUseID: toolUseID,
		ToolName:  toolName,
		ToolInput: string(input),
		RiskLevel: string(riskLevel),
		Reason:    riskReason,
	}
	defer func() {
		audit.Duration = time.Since(start).Milliseconds()
		a.appendAuditEvent(audit)
	}()

	if settings.PermissionMode == desktopPermissionModeFull {
		audit.Decision = "allow"
		audit.Behavior = string(types.PermissionBehaviorAllow)
		audit.Source = "full_access"
		return &types.PermissionDecision{Behavior: types.PermissionBehaviorAllow}, nil
	}

	if err := a.validateToolScope(toolName, input); err != nil {
		audit.Decision = "deny"
		audit.Behavior = string(types.PermissionBehaviorDeny)
		audit.Source = "sandbox"
		audit.Error = err.Error()
		return &types.PermissionDecision{
			Behavior: types.PermissionBehaviorDeny,
			Message:  err.Error(),
		}, nil
	}

	toolCtx := &types.ToolContext{ToolUseId: toolUseID}
	a.mu.Lock()
	if a.permissionManager == nil {
		a.configurePermissionManagerLocked()
	}
	manager := a.permissionManager
	a.mu.Unlock()

	permission, err := manager.CheckPermission(ctx, toolName, input, toolCtx)
	if err != nil {
		audit.Decision = "deny"
		audit.Behavior = string(types.PermissionBehaviorDeny)
		audit.Source = "manager_error"
		audit.Error = err.Error()
		return nil, err
	}
	if permission != nil {
		audit.Behavior = string(permission.Behavior)
		if permission.DecisionReason != nil && permission.DecisionReason.Type != "" {
			audit.Source = permission.DecisionReason.Type
		}
	}

	if permission != nil && permission.Behavior == types.PermissionBehaviorDeny {
		audit.Decision = "deny"
		return &types.PermissionDecision{
			Behavior:       types.PermissionBehaviorDeny,
			Message:        nonEmpty(permission.Message, fmt.Sprintf("Permission denied for %s", toolName)),
			DecisionReason: permission.DecisionReason,
		}, nil
	}

	requiresPrompt := permission == nil || permission.Behavior == types.PermissionBehaviorAsk
	if settings.PermissionMode == desktopPermissionModeApprove {
		requiresPrompt = riskLevel == types.RiskLevelHigh
		audit.Source = "approve_for_me"
	}
	if riskLevel == types.RiskLevelHigh && settings.DangerousCommandConfirm {
		requiresPrompt = true
		audit.Source = "dangerous_command"
	}
	if !requiresPrompt {
		audit.Decision = "allow"
		return &types.PermissionDecision{Behavior: types.PermissionBehaviorAllow}, nil
	}

	request := DesktopPermissionRequest{
		ID:          fmt.Sprintf("perm-%d", time.Now().UnixNano()),
		TurnID:      turnID,
		ToolUseID:   toolUseID,
		ToolName:    toolName,
		ToolInput:   string(input),
		RuleContent: ruleContent,
		Message:     permissionPromptMessage(toolName, riskLevel, riskReason),
		RiskLevel:   string(riskLevel),
		RiskReason:  riskReason,
		Dangerous:   riskLevel == types.RiskLevelHigh,
		Timestamp:   time.Now().UnixMilli(),
	}
	decision, err := a.requestPermission(ctx, request)
	if err != nil {
		audit.Decision = "deny"
		audit.Behavior = string(types.PermissionBehaviorDeny)
		audit.Source = "prompt"
		audit.Error = err.Error()
		return &types.PermissionDecision{
			Behavior: types.PermissionBehaviorDeny,
			Message:  err.Error(),
		}, nil
	}

	audit.Decision = decision.Decision
	audit.Source = "prompt"
	if decision.Decision == "deny" {
		message := fmt.Sprintf("Permission denied for %s", toolName)
		if decision.Feedback != "" {
			message = fmt.Sprintf("%s. User feedback: %s", message, decision.Feedback)
		}
		return &types.PermissionDecision{
			Behavior: types.PermissionBehaviorDeny,
			Message:  message,
		}, nil
	}

	if decision.Scope == "session" || decision.Scope == "project" {
		if err := a.rememberPermissionDecision(decision.Scope, types.PermissionBehaviorAllow, toolName, ruleContent); err != nil {
			audit.Error = err.Error()
		}
	}
	return &types.PermissionDecision{Behavior: types.PermissionBehaviorAllow}, nil
}

func (a *DesktopApp) requestPermission(ctx context.Context, request DesktopPermissionRequest) (DesktopPermissionDecision, error) {
	ch := make(chan DesktopPermissionDecision, 1)
	a.mu.Lock()
	if a.pendingPermissions == nil {
		a.pendingPermissions = make(map[string]chan DesktopPermissionDecision)
	}
	a.pendingPermissions[request.ID] = ch
	a.mu.Unlock()

	if a.ctx == nil {
		a.mu.Lock()
		delete(a.pendingPermissions, request.ID)
		a.mu.Unlock()
		return DesktopPermissionDecision{}, fmt.Errorf("permission request cannot be approved without desktop UI")
	}
	wailsruntime.EventsEmit(a.ctx, "permission:request", request)

	select {
	case decision := <-ch:
		a.mu.Lock()
		delete(a.pendingPermissions, request.ID)
		a.mu.Unlock()
		decision.Decision = strings.ToLower(strings.TrimSpace(decision.Decision))
		decision.Scope = strings.ToLower(strings.TrimSpace(decision.Scope))
		if decision.Scope == "" {
			decision.Scope = "once"
		}
		decision.Feedback = strings.TrimSpace(decision.Feedback)
		return decision, nil
	case <-ctx.Done():
		a.mu.Lock()
		delete(a.pendingPermissions, request.ID)
		a.mu.Unlock()
		return DesktopPermissionDecision{}, fmt.Errorf("permission request cancelled")
	case <-time.After(10 * time.Minute):
		a.mu.Lock()
		delete(a.pendingPermissions, request.ID)
		a.mu.Unlock()
		return DesktopPermissionDecision{}, fmt.Errorf("permission request timed out")
	}
}

func (a *DesktopApp) rememberPermissionDecision(scope string, behavior types.PermissionBehavior, toolName, ruleContent string) error {
	rule := DesktopPermissionRule{
		ID:          fmt.Sprintf("rule-%d", time.Now().UnixNano()),
		Source:      normalizedRuleSource(scope, "session"),
		Behavior:    string(behavior),
		ToolName:    toolName,
		RuleContent: ruleContent,
		CreatedAt:   time.Now().UnixMilli(),
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if scope == "project" {
		a.settings.PermissionRules = upsertPermissionRule(a.settings.PermissionRules, rule)
		a.settings.PermissionRules = normalizeDesktopPermissionRules(a.settings.PermissionRules, "project")
		a.configurePermissionManagerLocked()
		return a.saveSettings(a.settings)
	}
	a.sessionPermissionRules = upsertPermissionRule(a.sessionPermissionRules, rule)
	a.sessionPermissionRules = normalizeDesktopPermissionRules(a.sessionPermissionRules, "session")
	a.configurePermissionManagerLocked()
	return nil
}

func (a *DesktopApp) configurePermissionManagerLocked() {
	manager := utils.NewPermissionManager()
	settings := a.withResolvedDefaults(a.settings)
	manager.SetMode(toInternalPermissionMode(settings.PermissionMode))
	if settings.Cwd != "" {
		manager.AddWorkingDirectory(settings.Cwd, types.SourceProjectSettings)
	}

	for _, rule := range normalizeDesktopPermissionRules(settings.PermissionRules, "project") {
		addRuleToPermissionManager(manager, rule)
	}
	for _, rule := range normalizeDesktopPermissionRules(a.sessionPermissionRules, "session") {
		addRuleToPermissionManager(manager, rule)
	}
	a.permissionManager = manager
}

func addRuleToPermissionManager(manager *utils.PermissionManager, rule DesktopPermissionRule) {
	ruleText := formatDesktopPermissionRule(rule)
	source := toInternalRuleSource(rule.Source)
	switch strings.ToLower(rule.Behavior) {
	case "allow":
		manager.AddAllowRule(source, ruleText)
	case "deny":
		manager.AddDenyRule(source, ruleText)
	case "ask":
		manager.AddAskRule(source, ruleText)
	}
}

func (a *DesktopApp) validateToolScope(toolName string, input json.RawMessage) error {
	settings := a.GetSettings()
	if settings.PermissionMode == desktopPermissionModeFull || settings.SandboxMode == "off" {
		return nil
	}
	if toolName == "Bash" {
		var args struct {
			Command string `json:"command"`
		}
		if err := json.Unmarshal(input, &args); err == nil && args.Command != "" {
			security := utils.BashCommandIsSafe(args.Command)
			if security.Behavior == "deny" {
				return fmt.Errorf("command blocked by shell safety policy: %s", security.Message)
			}
			if settings.SandboxMode == "strict" && commandEscapesWorkspace(args.Command) {
				return fmt.Errorf("sandbox blocked command outside workspace scope")
			}
		}
	}
	for _, path := range extractToolPaths(input) {
		if err := pathWithinWorkspace(path, settings.Cwd); err != nil {
			return err
		}
	}
	return nil
}

func (a *DesktopApp) classifyToolRisk(toolName string, input json.RawMessage) (types.RiskLevel, string) {
	if toolName == "Bash" {
		var args struct {
			Command string `json:"command"`
		}
		if err := json.Unmarshal(input, &args); err == nil {
			manager := a.permissionManager
			if manager == nil {
				manager = utils.NewPermissionManager()
			}
			return manager.ClassifyBashCommand(args.Command)
		}
		return types.RiskLevelMedium, "Unable to parse command"
	}
	if toolName == "Write" || toolName == "Edit" || toolName == "MultiEdit" || toolName == "NotebookEdit" {
		return types.RiskLevelMedium, "Tool may modify local files"
	}
	if toolName == "WebFetch" || toolName == "WebSearch" {
		return types.RiskLevelLow, "Tool accesses network information"
	}
	return types.RiskLevelLow, "Standard tool invocation"
}

func (a *DesktopApp) appendAuditEvent(event desktopAuditEvent) {
	if event.Timestamp == 0 {
		event.Timestamp = time.Now().UnixMilli()
	}
	if event.SessionID == "" {
		a.mu.Lock()
		event.SessionID = a.currentID
		a.mu.Unlock()
	}
	data, err := json.Marshal(event)
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(a.auditPath), 0755); err != nil {
		return
	}
	f, err := os.OpenFile(a.auditPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(data, '\n'))
}

type toolRepositoryProgressFunc func(phase, message string)

func (a *DesktopApp) toolRepositoryProgressEmitter(id string) toolRepositoryProgressFunc {
	return func(phase, message string) {
		a.emitToolRepositoryProgress(id, phase, message, true, nil, nil)
	}
}

func (a *DesktopApp) emitToolRepositoryProgress(id, phase, message string, running bool, repo *ToolRepository, eventErr error) {
	if a.ctx == nil {
		return
	}
	event := ToolRepositoryProgressEvent{
		ID:        id,
		Phase:     phase,
		Message:   message,
		Running:   running,
		Timestamp: time.Now().UnixMilli(),
	}
	if repo != nil {
		copyRepo := *repo
		event.Repository = &copyRepo
	}
	if eventErr != nil {
		event.Error = eventErr.Error()
		if event.Message == "" {
			event.Message = event.Error
		}
	}
	wailsruntime.EventsEmit(a.ctx, "tool-repository:progress", event)
}

func emitToolRepositoryStep(progress toolRepositoryProgressFunc, phase, message string) {
	if progress != nil {
		progress(phase, message)
	}
}

func (a *DesktopApp) installOrUpdateToolRepository(repo *ToolRepository) error {
	return a.installOrUpdateToolRepositoryWithProgress(repo, nil)
}

func (a *DesktopApp) installOrUpdateToolRepositoryWithProgress(repo *ToolRepository, progress toolRepositoryProgressFunc) error {
	emitToolRepositoryStep(progress, "prepare", "正在检查工具仓库配置...")
	repo.Repository = strings.TrimSpace(repo.Repository)
	if repo.Repository == "" {
		return fmt.Errorf("repository URL is required")
	}
	if repo.LocalPath == "" {
		repo.LocalPath = filepath.Join(a.toolsDir, repo.ID)
	}
	if !isPathInsideDir(repo.LocalPath, a.toolsDir) {
		return fmt.Errorf("tool repository path must stay inside the managed tools directory")
	}
	emitToolRepositoryStep(progress, "directory", "正在准备工具目录...")
	if err := os.MkdirAll(a.toolsDir, 0755); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(repo.LocalPath, ".git")); err == nil {
		emitToolRepositoryStep(progress, "git-fetch", "发现已安装仓库，正在同步远端...")
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if err := updateManagedGitRepositoryWithProgress(ctx, repo, progress); err != nil {
			return err
		}
		emitToolRepositoryStep(progress, "icon", "正在刷新工具图标...")
		_ = a.ensureToolIcon(repo)
		return nil
	}
	if _, err := os.Stat(repo.LocalPath); err == nil {
		return fmt.Errorf("tool directory exists but is not a git repository")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	args := []string{"clone", "--depth", "1", "--single-branch"}
	emitToolRepositoryStep(progress, "git-remote", "正在解析远端默认分支...")
	if branch, err := remoteDefaultGitBranch(ctx, repo.Repository); err == nil && branch != "" {
		args = append(args, "--branch", branch)
	}
	args = append(args, repo.Repository, repo.LocalPath)
	emitToolRepositoryStep(progress, "git-clone", "正在执行 git clone...")
	if err := runGitCommand(ctx, args...); err != nil {
		return fmt.Errorf("git clone failed: %w", err)
	}
	emitToolRepositoryStep(progress, "icon", "正在获取工具图标...")
	_ = a.ensureToolIcon(repo)
	return nil
}

func updateManagedGitRepository(ctx context.Context, repo *ToolRepository) error {
	return updateManagedGitRepositoryWithProgress(ctx, repo, nil)
}

func updateManagedGitRepositoryWithProgress(ctx context.Context, repo *ToolRepository, progress toolRepositoryProgressFunc) error {
	emitToolRepositoryStep(progress, "git-remote", "正在更新 git remote...")
	if err := runGitCommand(ctx, "-C", repo.LocalPath, "remote", "set-url", "origin", repo.Repository); err != nil {
		if addErr := runGitCommand(ctx, "-C", repo.LocalPath, "remote", "add", "origin", repo.Repository); addErr != nil {
			return fmt.Errorf("git remote update failed: %w", err)
		}
	}

	emitToolRepositoryStep(progress, "git-branch", "正在确认默认分支...")
	branches := uniqueStrings(remoteDefaultGitBranchOrEmpty(ctx, repo.Repository), currentGitBranchOrEmpty(ctx, repo.LocalPath), "main", "master")
	var lastErr error
	for _, branch := range branches {
		if branch == "" {
			continue
		}
		emitToolRepositoryStep(progress, "git-fetch", fmt.Sprintf("正在执行 git fetch origin %s...", branch))
		if err := runGitCommand(ctx, "-C", repo.LocalPath, "fetch", "--depth", "1", "origin", branch); err != nil {
			lastErr = fmt.Errorf("git fetch failed: %w", err)
			continue
		}
		emitToolRepositoryStep(progress, "git-merge", "正在快进合并 FETCH_HEAD...")
		if err := runGitCommand(ctx, "-C", repo.LocalPath, "merge", "--ff-only", "FETCH_HEAD"); err != nil {
			lastErr = fmt.Errorf("git fast-forward failed: %w", err)
			continue
		}
		_ = runGitCommand(ctx, "-C", repo.LocalPath, "remote", "set-head", "origin", "-a")
		return nil
	}
	if lastErr != nil {
		return lastErr
	}
	return fmt.Errorf("git update failed: default branch could not be resolved")
}

func remoteDefaultGitBranchOrEmpty(ctx context.Context, repository string) string {
	branch, err := remoteDefaultGitBranch(ctx, repository)
	if err != nil {
		return ""
	}
	return branch
}

func remoteDefaultGitBranch(ctx context.Context, repository string) (string, error) {
	output, err := gitCommandOutput(ctx, "ls-remote", "--symref", repository, "HEAD")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[0] == "ref:" && fields[2] == "HEAD" {
			branch := strings.TrimPrefix(fields[1], "refs/heads/")
			if branch != "" && branch != fields[1] {
				return branch, nil
			}
		}
	}
	return "", fmt.Errorf("remote HEAD branch not found")
}

func currentGitBranchOrEmpty(ctx context.Context, repoPath string) string {
	output, err := gitCommandOutput(ctx, "-C", repoPath, "branch", "--show-current")
	if err == nil && strings.TrimSpace(output) != "" {
		return strings.TrimSpace(output)
	}
	output, err = gitCommandOutput(ctx, "-C", repoPath, "symbolic-ref", "--short", "HEAD")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(output)
}

func uniqueStrings(values ...string) []string {
	unique := make([]string, 0, len(values))
	seen := make(map[string]bool)
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		unique = append(unique, value)
	}
	return unique
}

func isPathInsideDir(path, dir string) bool {
	path = strings.TrimSpace(path)
	dir = strings.TrimSpace(dir)
	if path == "" || dir == "" {
		return false
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(absDir, absPath)
	if err != nil {
		return false
	}
	return rel != "." && rel != ".." && !filepath.IsAbs(rel) && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func runGitCommand(ctx context.Context, args ...string) error {
	_, err := gitCommandOutput(ctx, args...)
	return err
}

func gitCommandOutput(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	output, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(output))
	if err != nil {
		if text == "" {
			text = err.Error()
		}
		return text, fmt.Errorf("%s", text)
	}
	return text, nil
}

func (a *DesktopApp) ensureToolIcon(repo *ToolRepository) error {
	if repo.IconPath != "" {
		if _, err := os.Stat(repo.IconPath); err == nil {
			repo.IconData = localImageDataURL(repo.IconPath)
			return nil
		}
	}
	iconURLs, localIcon := firstReadmeImage(repo)
	if len(iconURLs) == 0 && localIcon == "" {
		return fmt.Errorf("README icon not found")
	}
	iconsDir := filepath.Join(a.toolsDir, "icons")
	if err := os.MkdirAll(iconsDir, 0755); err != nil {
		return err
	}
	if localIcon != "" {
		data, err := os.ReadFile(localIcon)
		if err != nil {
			return err
		}
		if len(data) > 2*1024*1024 {
			return fmt.Errorf("icon is too large")
		}
		ext := imageExtensionFromPath(localIcon, "")
		target := filepath.Join(iconsDir, repo.ID+ext)
		if err := os.WriteFile(target, data, 0600); err != nil {
			return err
		}
		repo.IconPath = target
		repo.IconData = imageDataURL(data, ext, "")
		return nil
	}

	var lastErr error
	for _, iconURL := range iconURLs {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, iconURL, nil)
		if err != nil {
			cancel()
			lastErr = err
			continue
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			cancel()
			lastErr = err
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024+1))
		_ = resp.Body.Close()
		cancel()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			lastErr = fmt.Errorf("icon request failed: %s", resp.Status)
			continue
		}
		if len(data) > 2*1024*1024 {
			lastErr = fmt.Errorf("icon is too large")
			continue
		}
		contentType := resp.Header.Get("Content-Type")
		ext := imageExtensionFromPath(iconURL, contentType)
		target := filepath.Join(iconsDir, repo.ID+ext)
		if err := os.WriteFile(target, data, 0600); err != nil {
			return err
		}
		repo.IconPath = target
		repo.IconData = imageDataURL(data, ext, contentType)
		return nil
	}
	if lastErr != nil {
		return lastErr
	}
	return fmt.Errorf("icon request failed")
}

func firstReadmeImage(repo *ToolRepository) (remoteURLs []string, localPath string) {
	readmePath := findReadmePath(repo.LocalPath)
	if readmePath == "" {
		return nil, ""
	}
	data, err := os.ReadFile(readmePath)
	if err != nil {
		return nil, ""
	}
	images := extractReadmeImages(string(data))
	for _, image := range images {
		if !looksLikeToolIcon(image) {
			continue
		}
		if isRemoteURL(image) {
			return []string{image}, ""
		}
		if local := resolveLocalReadmeImage(repo.LocalPath, readmePath, image); local != "" {
			return nil, local
		}
		if remotes := resolveGitHubReadmeImages(repo.Repository, image); len(remotes) > 0 {
			return remotes, ""
		}
	}
	return nil, ""
}

func findReadmePath(repoPath string) string {
	if repoPath == "" {
		return ""
	}
	names := []string{"README.md", "Readme.md", "readme.md", "README.MD"}
	for _, name := range names {
		path := filepath.Join(repoPath, name)
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}
	return ""
}

func extractReadmeImages(markdown string) []string {
	var images []string
	markdownImage := regexp.MustCompile(`!\[[^\]]*\]\(([^)\s]+)(?:\s+"[^"]*")?\)`)
	htmlImage := regexp.MustCompile(`(?i)<img\s+[^>]*src=["']([^"']+)["'][^>]*>`)
	for _, match := range markdownImage.FindAllStringSubmatch(markdown, -1) {
		if len(match) > 1 {
			images = append(images, strings.TrimSpace(match[1]))
		}
	}
	for _, match := range htmlImage.FindAllStringSubmatch(markdown, -1) {
		if len(match) > 1 {
			images = append(images, strings.TrimSpace(match[1]))
		}
	}
	return images
}

func looksLikeToolIcon(image string) bool {
	lower := strings.ToLower(image)
	if lower == "" || strings.HasPrefix(lower, "data:") {
		return false
	}
	blocked := []string{"shields.io", "badge", "goreportcard", "codecov", "codeclimate", "codefactor", "twitter", "discord", "buymeacoffee"}
	for _, token := range blocked {
		if strings.Contains(lower, token) {
			return false
		}
	}
	allowed := []string{".png", ".jpg", ".jpeg", ".webp", ".gif", ".svg"}
	for _, ext := range allowed {
		if strings.Contains(lower, ext) {
			return true
		}
	}
	return strings.Contains(lower, "logo") || strings.Contains(lower, "cover") || strings.Contains(lower, "gallery")
}

func resolveLocalReadmeImage(repoPath, readmePath, image string) string {
	if repoPath == "" || readmePath == "" || isRemoteURL(image) {
		return ""
	}
	clean := strings.TrimPrefix(image, "./")
	var candidate string
	if strings.HasPrefix(clean, "/") {
		candidate = filepath.Join(repoPath, strings.TrimPrefix(clean, "/"))
	} else {
		candidate = filepath.Join(filepath.Dir(readmePath), clean)
	}
	if _, err := os.Stat(candidate); err == nil {
		return candidate
	}
	return ""
}

func resolveGitHubReadmeImages(repository, image string) []string {
	owner, repo, ok := githubOwnerRepo(repository)
	if !ok {
		return nil
	}
	clean := strings.TrimPrefix(strings.TrimPrefix(image, "./"), "/")
	if clean == "" {
		return nil
	}
	return []string{
		fmt.Sprintf("https://raw.githubusercontent.com/%s/%s/master/%s", owner, repo, clean),
		fmt.Sprintf("https://raw.githubusercontent.com/%s/%s/main/%s", owner, repo, clean),
	}
}

func githubOwnerRepo(repository string) (owner, repo string, ok bool) {
	repository = strings.TrimSpace(repository)
	if strings.HasPrefix(repository, "git@github.com:") {
		repository = strings.TrimPrefix(repository, "git@github.com:")
		repository = strings.TrimSuffix(repository, ".git")
		parts := strings.Split(repository, "/")
		if len(parts) >= 2 {
			return parts[0], parts[1], true
		}
		return "", "", false
	}
	parsed, err := url.Parse(repository)
	if err != nil || !strings.Contains(parsed.Host, "github.com") {
		return "", "", false
	}
	parts := strings.Split(strings.Trim(parsed.Path, "/"), "/")
	if len(parts) < 2 {
		return "", "", false
	}
	return parts[0], strings.TrimSuffix(parts[1], ".git"), true
}

func isRemoteURL(value string) bool {
	lower := strings.ToLower(strings.TrimSpace(value))
	return strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "http://")
}

func localImageDataURL(path string) string {
	if path == "" {
		return ""
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 || len(data) > 2*1024*1024 {
		return ""
	}
	return imageDataURL(data, filepath.Ext(path), "")
}

func imageDataURL(data []byte, ext, contentType string) string {
	mimeType := imageMimeType(ext, contentType)
	return fmt.Sprintf("data:%s;base64,%s", mimeType, base64.StdEncoding.EncodeToString(data))
}

func imageExtensionFromPath(pathOrURL, contentType string) string {
	ext := strings.ToLower(urlpath.Ext(pathOrURL))
	if ext == "" {
		ext = strings.ToLower(filepath.Ext(pathOrURL))
	}
	switch ext {
	case ".png", ".jpg", ".jpeg", ".webp", ".gif", ".svg":
		return ext
	}
	if strings.Contains(contentType, "svg") {
		return ".svg"
	}
	if strings.Contains(contentType, "jpeg") || strings.Contains(contentType, "jpg") {
		return ".jpg"
	}
	if strings.Contains(contentType, "webp") {
		return ".webp"
	}
	if strings.Contains(contentType, "gif") {
		return ".gif"
	}
	return ".png"
}

func imageMimeType(ext, contentType string) string {
	contentType = strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
	if strings.HasPrefix(contentType, "image/") {
		return contentType
	}
	switch strings.ToLower(ext) {
	case ".svg":
		return "image/svg+xml"
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".webp":
		return "image/webp"
	case ".gif":
		return "image/gif"
	default:
		return "image/png"
	}
}

func normalizeStreamError(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return nil
	}
	if errors.Is(err, api.ErrStreamInterrupted) {
		if errors.Is(ctx.Err(), context.Canceled) {
			return nil
		}
		return fmt.Errorf("模型流式响应超时，请缩短问题、减少工具轮次或稍后重试")
	}
	return err
}

func (a *DesktopApp) emitChatEvent(message ChatMessage) {
	message.SessionID = a.persistChatMessage(message)
	if a.ctx == nil {
		return
	}
	wailsruntime.EventsEmit(a.ctx, "chat:event", message)
}

func (a *DesktopApp) persistChatMessage(message ChatMessage) string {
	a.mu.Lock()
	if a.currentID == "" {
		a.currentID = newSessionID()
	}
	message.SessionID = a.currentID
	a.chatMessages = appendOrMergeChatMessage(a.chatMessages, message)
	session := a.sessionSnapshotLocked()
	sessionID := a.currentID
	a.mu.Unlock()
	if message.Type != "delta" {
		_ = a.writeSession(session)
	}
	return sessionID
}

func appendOrMergeChatMessage(messages []ChatMessage, message ChatMessage) []ChatMessage {
	if message.Type == "delta" {
		id := message.ID
		if id == "" {
			id = message.TurnID + "-assistant"
		}
		for index := range messages {
			if messages[index].ID == id && messages[index].Type == "message" {
				messages[index].Content += message.Content
				messages[index].Timestamp = message.Timestamp
				return messages
			}
		}
		return append(messages, ChatMessage{
			Type:      "message",
			ID:        id,
			TurnID:    message.TurnID,
			Role:      "assistant",
			Content:   message.Content,
			Timestamp: message.Timestamp,
		})
	}
	if message.Type == "assistant_start" {
		return messages
	}
	if message.Type == "message" && message.ID != "" {
		for index := range messages {
			if messages[index].ID == message.ID && messages[index].Type == "message" {
				messages[index] = message
				return messages
			}
		}
	}
	return append(messages, message)
}

func (a *DesktopApp) sessionSnapshotLocked() ChatSession {
	now := time.Now().UnixMilli()
	createdAt := now
	if len(a.chatMessages) > 0 && a.chatMessages[0].Timestamp > 0 {
		createdAt = a.chatMessages[0].Timestamp
	}
	updatedAt := now
	if len(a.chatMessages) > 0 && a.chatMessages[len(a.chatMessages)-1].Timestamp > 0 {
		updatedAt = a.chatMessages[len(a.chatMessages)-1].Timestamp
	}
	return ChatSession{
		ID:          a.currentID,
		Title:       sessionTitle(a.chatMessages),
		CreatedAt:   createdAt,
		UpdatedAt:   updatedAt,
		Messages:    append([]ChatMessage(nil), a.chatMessages...),
		APIMessages: append([]api.Message(nil), a.messages...),
	}
}

func sessionTitle(messages []ChatMessage) string {
	for _, message := range messages {
		if message.Role == "user" && strings.TrimSpace(message.Content) != "" {
			text := strings.TrimSpace(message.Content)
			if len([]rune(text)) > 24 {
				return string([]rune(text)[:24]) + "..."
			}
			return text
		}
	}
	return "未命名安全会话"
}

func cleanPersistedChatMessages(messages []ChatMessage) []ChatMessage {
	cleaned := make([]ChatMessage, 0, len(messages))
	for _, message := range messages {
		if message.Type == "assistant_start" {
			continue
		}
		cleaned = append(cleaned, message)
	}
	return cleaned
}

func nonEmpty(value, fallback string) string {
	if strings.TrimSpace(value) != "" {
		return value
	}
	return fallback
}

func sdkMessageToChatMessages(msg query.SDKMessage) []ChatMessage {
	timestamp := msg.Timestamp
	if timestamp == 0 {
		timestamp = time.Now().UnixMilli()
	}

	switch msg.Type {
	case "user":
		return []ChatMessage{{
			Type:      "message",
			Role:      "user",
			Content:   userMessageText(msg.Message),
			Timestamp: timestamp,
		}}
	case "assistant":
		return []ChatMessage{{
			Type:      "message",
			Role:      "assistant",
			Content:   assistantMessageText(msg.Message),
			Timestamp: timestamp,
		}}
	case "tool_result":
		if m, ok := msg.Message.(map[string]interface{}); ok {
			toolName, _ := m["tool_name"].(string)
			content, _ := m["content"].(string)
			return []ChatMessage{{
				Type:      "tool",
				Role:      "tool",
				ToolName:  toolName,
				Content:   content,
				Timestamp: timestamp,
			}}
		}
	case "system":
		return []ChatMessage{{
			Type:      "system",
			Role:      "system",
			Content:   systemMessageText(msg.Message),
			Timestamp: timestamp,
		}}
	}
	return nil
}

func responseText(response *api.MessageResponse) string {
	var parts []string
	for _, block := range response.Content {
		switch block.Type {
		case "text":
			parts = append(parts, block.Text)
		case "tool_use":
			parts = append(parts, fmt.Sprintf("[Tool: %s]", block.Name))
		}
	}
	return strings.Join(parts, "\n")
}

func userMessageText(message interface{}) string {
	if msg, ok := message.(types.Message); ok {
		var blocks []api.ContentBlock
		if err := json.Unmarshal(msg.Content, &blocks); err == nil {
			return contentBlocksText(blocks)
		}
		return string(msg.Content)
	}
	return stringify(message)
}

func assistantMessageText(message interface{}) string {
	if response, ok := message.(*api.MessageResponse); ok {
		return responseText(response)
	}
	return stringify(message)
}

func systemMessageText(message interface{}) string {
	if m, ok := message.(map[string]string); ok {
		if errText := m["error"]; errText != "" {
			return errText
		}
		if subtype := m["subtype"]; subtype != "" {
			return subtype
		}
	}
	return stringify(message)
}

func contentBlocksText(blocks []api.ContentBlock) string {
	var parts []string
	for _, block := range blocks {
		if block.Type == "text" && block.Text != "" {
			parts = append(parts, block.Text)
		}
	}
	return strings.Join(parts, "\n")
}

func resultSummary(msg query.ResultMessage) string {
	if msg.IsError {
		if msg.Result != "" {
			return msg.Result
		}
		return "Request failed: " + msg.Subtype
	}
	return fmt.Sprintf("Completed in %d turns · %d input / %d output tokens", msg.NumTurns, msg.Usage.InputTokens, msg.Usage.OutputTokens)
}

func (a *DesktopApp) resolveStreamMaxTurns(ctx context.Context, client *api.Client, settings AppSettings, mode desktopPromptMode, prompt string) (int, string) {
	fallback := normalizeMaxToolTurns(settings.MaxTurns)
	if normalizeMaxTurnsMode(settings.MaxTurnsMode) != maxTurnsModeAuto {
		return fallback, ""
	}
	planned, err := a.planStreamMaxTurns(ctx, client, settings, mode, prompt, fallback)
	if err != nil || planned.MaxTurns <= 0 {
		return fallback, fmt.Sprintf("工具轮次：自动规划失败，使用默认上限 %d 轮。", fallback)
	}
	turns := normalizeMaxToolTurns(planned.MaxTurns)
	reason := strings.TrimSpace(planned.Reason)
	if reason == "" {
		reason = "任务复杂度自动评估完成"
	}
	return turns, fmt.Sprintf("工具轮次：自动规划为 %d 轮。%s", turns, reason)
}

func (a *DesktopApp) planStreamMaxTurns(ctx context.Context, client *api.Client, settings AppSettings, mode desktopPromptMode, prompt string, fallback int) (toolTurnPlan, error) {
	planCtx, cancel := context.WithTimeout(ctx, turnPlannerTimeout)
	defer cancel()
	response, err := client.CreateMessage(planCtx, api.MessageRequest{
		Model:     settings.Model,
		MaxTokens: 256,
		System:    fmt.Sprintf("You are a tool-budget planner for AutoPentest Go. Choose a safe max tool-turn budget from %d to %d. Respond only with JSON: {\"maxTurns\": number, \"reason\": \"short Chinese reason\"}.", minMaxToolTurnsPerMessage, maxMaxToolTurnsPerMessage),
		Messages: []api.Message{{
			Role: "user",
			Content: []api.ContentBlock{{
				Type: "text",
				Text: fmt.Sprintf("Workflow: %s\nDefault: %d\nRequest:\n%s", mode.DisplayName, fallback, prompt),
			}},
		}},
	})
	if err != nil {
		return toolTurnPlan{}, err
	}
	return parseToolTurnPlan(responseText(response))
}

func parseToolTurnPlan(text string) (toolTurnPlan, error) {
	cleaned := strings.TrimSpace(text)
	cleaned = strings.TrimPrefix(cleaned, "```json")
	cleaned = strings.TrimPrefix(cleaned, "```")
	cleaned = strings.TrimSuffix(cleaned, "```")
	cleaned = strings.TrimSpace(cleaned)
	var plan toolTurnPlan
	if err := json.Unmarshal([]byte(cleaned), &plan); err == nil {
		plan.MaxTurns = normalizeMaxToolTurns(plan.MaxTurns)
		return plan, nil
	}
	fields := regexp.MustCompile(`\d+`).FindString(cleaned)
	if fields == "" {
		return toolTurnPlan{}, fmt.Errorf("turn plan did not include a number")
	}
	turns, err := strconv.Atoi(fields)
	if err != nil {
		return toolTurnPlan{}, err
	}
	return toolTurnPlan{MaxTurns: normalizeMaxToolTurns(turns)}, nil
}

func streamResultSummary(turns int, stopReason string) string {
	if stopReason == "" {
		stopReason = "stop"
	}
	return fmt.Sprintf("验证完成：%d 轮 · %s", turns, stopReason)
}

func normalizeMaxToolTurns(turns int) int {
	if turns <= 0 {
		return defaultMaxToolTurnsPerMessage
	}
	if turns < minMaxToolTurnsPerMessage {
		return minMaxToolTurnsPerMessage
	}
	if turns > maxMaxToolTurnsPerMessage {
		return maxMaxToolTurnsPerMessage
	}
	return turns
}

func normalizeMaxTurnsMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case maxTurnsModeAuto:
		return maxTurnsModeAuto
	default:
		return maxTurnsModeFixed
	}
}

type desktopPromptMode struct {
	Name         string
	DisplayName  string
	Instructions string
}

func parseDesktopPromptMode(prompt string) (desktopPromptMode, string) {
	mode := desktopPromptModes()["analysis"]
	text := strings.TrimSpace(prompt)
	if text == "" || !strings.HasPrefix(text, "/") {
		return mode, text
	}

	command, rest, _ := strings.Cut(text, " ")
	name := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(command)), "/")
	if matched, ok := desktopPromptModes()[name]; ok {
		cleaned := strings.TrimSpace(rest)
		if cleaned == "" {
			cleaned = fmt.Sprintf("请按%s模式开始，先说明你需要我补充哪些目标、日志、代码路径或授权范围。", matched.DisplayName)
		}
		return matched, cleaned
	}
	return mode, text
}

func desktopPromptModes() map[string]desktopPromptMode {
	return map[string]desktopPromptMode{
		"analysis": {
			Name:         "analysis",
			DisplayName:  "态势分析",
			Instructions: "Operate as a cyber security analysis copilot. Correlate user-provided artifacts, repository context, logs, tool output, and observable behavior. Produce concise threat hypotheses, evidence gaps, validation steps, and defensive recommendations. Make uncertainty explicit.",
		},
		"attack": {
			Name:         "attack",
			DisplayName:  "攻击面验证",
			Instructions: "Operate as an authorized penetration-testing planner. Stay within explicit authorization and local project scope. Focus on attack surface mapping, exploitability reasoning, safe proof-of-concept validation, preconditions, impact, and containment-aware next steps. Do not provide guidance for unauthorized access, persistence, stealth, credential theft, or real-world harm.",
		},
		"audit": {
			Name:         "audit",
			DisplayName:  "代码审计",
			Instructions: "Operate as a secure code review assistant. Trace sources, sinks, trust boundaries, authentication and authorization checks, dangerous APIs, serialization, command execution, path handling, crypto use, and error handling. Anchor findings to files, functions, data flow, exploit conditions, and minimal fixes.",
		},
		"triage": {
			Name:         "triage",
			DisplayName:  "应急研判",
			Instructions: "Operate as an incident triage assistant. Prioritize containment, scope assessment, evidence preservation, timeline reconstruction, indicators, affected assets, and immediate decision points. Separate confirmed facts from hypotheses and list the next evidence to collect.",
		},
		"report": {
			Name:         "report",
			DisplayName:  "报告输出",
			Instructions: "Operate as a security report writer. Convert the conversation evidence into a clear assessment with executive summary, affected components, risk rating rationale, reproduction boundaries, evidence, remediation, verification steps, and residual risk.",
		},
	}
}

func desktopSystemPrompt(settings AppSettings, mode desktopPromptMode) string {
	if mode.Name == "" {
		mode = desktopPromptModes()["analysis"]
	}
	return fmt.Sprintf(`You are AutoPentest Go, a desktop cyber security assistant for authorized security assessment and defensive analysis.

Current working directory: %s
Active workflow: %s

Core operating rules:
- Work only within the user's authorized scope and local project context.
- Prefer evidence-driven analysis over generic advice.
- Use available tools to inspect files and local context when that materially improves the answer.
- When information is insufficient, state the boundary and ask for the smallest useful missing artifact.
- Present security conclusions with impact, likelihood, evidence, and next verification step.

Workflow instructions:
%s`, settings.Cwd, mode.DisplayName, mode.Instructions)
}

func desktopToolsForAPI(toolList []types.Tool) []api.ToolDefinition {
	definitions := make([]api.ToolDefinition, 0, len(toolList))
	for _, tool := range toolList {
		schema := tool.InputSchema()
		inputSchema := map[string]interface{}{
			"type": "object",
		}
		if schema.Type != "" {
			inputSchema["type"] = schema.Type
		}
		if schema.Properties != nil {
			inputSchema["properties"] = schema.Properties
		}
		if len(schema.Required) > 0 {
			inputSchema["required"] = schema.Required
		}
		description, err := tool.Description(context.Background(), nil, types.ToolOptions{})
		if err != nil {
			description = tool.Name()
		}
		definitions = append(definitions, api.ToolDefinition{
			Name:        tool.Name(),
			Description: description,
			InputSchema: inputSchema,
		})
	}
	return definitions
}

func stringify(value interface{}) string {
	data, err := json.Marshal(value)
	if err != nil {
		return fmt.Sprint(value)
	}
	return string(data)
}

func defaultDesktopPermissionRules() []DesktopPermissionRule {
	now := time.Now().UnixMilli()
	return []DesktopPermissionRule{
		{ID: "default-read", Source: "project", Behavior: "allow", ToolName: "Read", CreatedAt: now},
		{ID: "default-glob", Source: "project", Behavior: "allow", ToolName: "Glob", CreatedAt: now},
		{ID: "default-grep", Source: "project", Behavior: "allow", ToolName: "Grep", CreatedAt: now},
		{ID: "default-lsp", Source: "project", Behavior: "allow", ToolName: "LSP", CreatedAt: now},
		{ID: "default-write", Source: "project", Behavior: "ask", ToolName: "Write", CreatedAt: now},
		{ID: "default-edit", Source: "project", Behavior: "ask", ToolName: "Edit", CreatedAt: now},
		{ID: "default-multiedit", Source: "project", Behavior: "ask", ToolName: "MultiEdit", CreatedAt: now},
		{ID: "default-bash", Source: "project", Behavior: "ask", ToolName: "Bash", CreatedAt: now},
		{ID: "default-webfetch", Source: "project", Behavior: "ask", ToolName: "WebFetch", CreatedAt: now},
		{ID: "default-websearch", Source: "project", Behavior: "ask", ToolName: "WebSearch", CreatedAt: now},
	}
}

func normalizeDesktopPermissionRules(rules []DesktopPermissionRule, defaultSource string) []DesktopPermissionRule {
	normalized := make([]DesktopPermissionRule, 0, len(rules))
	seen := make(map[string]bool)
	for _, rule := range rules {
		rule.ToolName = strings.TrimSpace(rule.ToolName)
		if rule.ToolName == "" {
			continue
		}
		rule.RuleContent = strings.TrimSpace(rule.RuleContent)
		rule.Behavior = normalizedRuleBehavior(rule.Behavior)
		rule.Source = normalizedRuleSource(rule.Source, defaultSource)
		if rule.CreatedAt == 0 {
			rule.CreatedAt = time.Now().UnixMilli()
		}
		if rule.ID == "" {
			rule.ID = stableRuleID(rule)
		}
		key := strings.Join([]string{rule.Source, rule.Behavior, rule.ToolName, rule.RuleContent}, "\x00")
		if seen[key] {
			continue
		}
		seen[key] = true
		normalized = append(normalized, rule)
	}
	sort.SliceStable(normalized, func(i, j int) bool {
		if normalized[i].Source != normalized[j].Source {
			return normalized[i].Source < normalized[j].Source
		}
		if normalized[i].ToolName != normalized[j].ToolName {
			return normalized[i].ToolName < normalized[j].ToolName
		}
		return normalized[i].Behavior < normalized[j].Behavior
	})
	return normalized
}

func splitPermissionRulesByScope(rules []DesktopPermissionRule) ([]DesktopPermissionRule, []DesktopPermissionRule) {
	projectRules := make([]DesktopPermissionRule, 0, len(rules))
	sessionRules := make([]DesktopPermissionRule, 0)
	for _, rule := range rules {
		if normalizedRuleSource(rule.Source, "project") == "session" {
			rule.Source = "session"
			sessionRules = append(sessionRules, rule)
			continue
		}
		rule.Source = normalizedRuleSource(rule.Source, "project")
		projectRules = append(projectRules, rule)
	}
	return projectRules, sessionRules
}

func normalizedRuleBehavior(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "allow", "deny", "ask":
		return strings.ToLower(strings.TrimSpace(value))
	default:
		return "ask"
	}
}

func normalizedRuleSource(value, fallback string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "user", "usersettings":
		return "user"
	case "project", "projectsettings":
		return "project"
	case "local", "localsettings":
		return "local"
	case "session":
		return "session"
	default:
		if fallback == "" {
			return "project"
		}
		return normalizedRuleSource(fallback, "project")
	}
}

func stableRuleID(rule DesktopPermissionRule) string {
	sum := sha1.Sum([]byte(strings.Join([]string{rule.Source, rule.Behavior, rule.ToolName, rule.RuleContent}, "\x00")))
	return fmt.Sprintf("rule-%x", sum[:8])
}

func toInternalPermissionMode(mode string) types.PermissionMode {
	switch normalizeDesktopPermissionMode(mode) {
	case desktopPermissionModeFull:
		return types.PermissionModeBypassPermissions
	case desktopPermissionModeApprove:
		return types.PermissionModeAcceptEdits
	case desktopPermissionModeAsk:
		return types.PermissionModeDefault
	}
	switch strings.TrimSpace(mode) {
	case string(types.PermissionModeAcceptEdits):
		return types.PermissionModeAcceptEdits
	case string(types.PermissionModeBypassPermissions):
		return types.PermissionModeBypassPermissions
	case string(types.PermissionModeDontAsk):
		return types.PermissionModeDontAsk
	case string(types.PermissionModePlan):
		return types.PermissionModePlan
	default:
		return types.PermissionModeDefault
	}
}

func normalizeDesktopPermissionMode(mode string) string {
	switch strings.TrimSpace(mode) {
	case desktopPermissionModeAsk:
		return desktopPermissionModeAsk
	case desktopPermissionModeApprove:
		return desktopPermissionModeApprove
	case desktopPermissionModeFull:
		return desktopPermissionModeFull
	case string(types.PermissionModeAcceptEdits), string(types.PermissionModeDefault), string(types.PermissionModePlan):
		return desktopPermissionModeAsk
	case string(types.PermissionModeDontAsk):
		return desktopPermissionModeAsk
	case string(types.PermissionModeBypassPermissions):
		return desktopPermissionModeFull
	default:
		return desktopPermissionModeAsk
	}
}

func toInternalRuleSource(source string) types.PermissionRuleSource {
	switch normalizedRuleSource(source, "project") {
	case "user":
		return types.SourceUserSettings
	case "local":
		return types.SourceLocalSettings
	case "session":
		return types.SourceSession
	default:
		return types.SourceProjectSettings
	}
}

func formatDesktopPermissionRule(rule DesktopPermissionRule) string {
	if strings.TrimSpace(rule.RuleContent) == "" {
		return strings.TrimSpace(rule.ToolName)
	}
	return fmt.Sprintf("%s(%s)", strings.TrimSpace(rule.ToolName), strings.TrimSpace(rule.RuleContent))
}

func upsertPermissionRule(rules []DesktopPermissionRule, rule DesktopPermissionRule) []DesktopPermissionRule {
	rule = normalizeDesktopPermissionRules([]DesktopPermissionRule{rule}, rule.Source)[0]
	key := strings.Join([]string{rule.Source, rule.Behavior, rule.ToolName, rule.RuleContent}, "\x00")
	for _, existing := range rules {
		existingKey := strings.Join([]string{
			normalizedRuleSource(existing.Source, "project"),
			normalizedRuleBehavior(existing.Behavior),
			strings.TrimSpace(existing.ToolName),
			strings.TrimSpace(existing.RuleContent),
		}, "\x00")
		if existingKey == key {
			return rules
		}
	}
	return append(rules, rule)
}

func permissionRuleContent(toolName string, input json.RawMessage) string {
	var inputMap map[string]interface{}
	if err := json.Unmarshal(input, &inputMap); err != nil {
		return "*"
	}
	switch toolName {
	case "Bash":
		if command, ok := inputMap["command"].(string); ok && strings.TrimSpace(command) != "" {
			return "command:" + commandPrefixForRule(command)
		}
	case "Read":
		if path, ok := inputMap["target_file"].(string); ok {
			return "file:" + filepath.Clean(path)
		}
	case "Write", "Edit", "MultiEdit", "NotebookEdit":
		if path, ok := inputMap["file_path"].(string); ok {
			return "file:" + filepath.Clean(path)
		}
	case "WebFetch":
		if url, ok := inputMap["url"].(string); ok {
			return url
		}
	case "WebSearch":
		if query, ok := inputMap["query"].(string); ok {
			return query
		}
	}
	for _, value := range inputMap {
		if text, ok := value.(string); ok && strings.TrimSpace(text) != "" {
			return text
		}
	}
	return "*"
}

func commandPrefixForRule(command string) string {
	command = strings.TrimSpace(command)
	if command == "" {
		return "*"
	}
	for _, sep := range []string{"&&", "||", ";", "|"} {
		if idx := strings.Index(command, sep); idx > 0 {
			command = command[:idx]
		}
	}
	parts := strings.Fields(command)
	if len(parts) == 0 {
		return "*"
	}
	return parts[0]
}

func permissionPromptMessage(toolName string, riskLevel types.RiskLevel, reason string) string {
	if riskLevel == types.RiskLevelHigh {
		return fmt.Sprintf("%s is classified as high risk: %s", toolName, reason)
	}
	if reason != "" {
		return fmt.Sprintf("%s requires approval: %s", toolName, reason)
	}
	return fmt.Sprintf("%s requires approval", toolName)
}

func extractToolPaths(input json.RawMessage) []string {
	var inputMap map[string]interface{}
	if err := json.Unmarshal(input, &inputMap); err != nil {
		return nil
	}
	keys := []string{"path", "file_path", "target_file", "notebook_path"}
	var paths []string
	for _, key := range keys {
		if value, ok := inputMap[key].(string); ok && strings.TrimSpace(value) != "" {
			paths = append(paths, value)
		}
	}
	return paths
}

func pathWithinWorkspace(path, cwd string) error {
	if strings.TrimSpace(path) == "" || strings.TrimSpace(cwd) == "" {
		return nil
	}
	if strings.Contains(path, "\x00") {
		return fmt.Errorf("path contains invalid null byte")
	}
	absCwd, err := filepath.Abs(cwd)
	if err != nil {
		return fmt.Errorf("failed to resolve workspace: %w", err)
	}
	cleanPath := path
	if !filepath.IsAbs(cleanPath) {
		cleanPath = filepath.Join(absCwd, cleanPath)
	}
	absPath, err := filepath.Abs(cleanPath)
	if err != nil {
		return fmt.Errorf("failed to resolve path: %w", err)
	}
	rel, err := filepath.Rel(absCwd, absPath)
	if err != nil {
		return fmt.Errorf("failed to compare path with workspace: %w", err)
	}
	if rel == "." || (!strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != "..") {
		return nil
	}
	return fmt.Errorf("sandbox blocked path outside workspace: %s", path)
}

func commandEscapesWorkspace(command string) bool {
	lower := strings.ToLower(command)
	blocked := []string{
		" cd /",
		"cd /",
		"../..",
		" /etc/",
		" /var/",
		" /usr/",
		" /bin/",
		" /sbin/",
		" /private/",
		" /system/",
	}
	for _, pattern := range blocked {
		if strings.Contains(lower, pattern) {
			return true
		}
	}
	return false
}

func normalizeToolRepositories(repositories []ToolRepository, toolsDir string) []ToolRepository {
	withDefaults := defaultToolRepositories(toolsDir)
	withDefaults = mergeToolRepositories(withDefaults, repositories)
	normalized := make([]ToolRepository, 0, len(withDefaults))
	seen := make(map[string]bool)
	for _, repo := range withDefaults {
		repo.Repository = strings.TrimSpace(repo.Repository)
		if repo.Repository == "" {
			continue
		}
		repo.Name = strings.TrimSpace(repo.Name)
		if repo.Name == "" {
			repo.Name = repoNameFromURL(repo.Repository)
		}
		if repo.ID == "" {
			repo.ID = stableRepoID(repo.Name, repo.Repository)
		}
		if repo.LocalPath == "" && toolsDir != "" {
			repo.LocalPath = filepath.Join(toolsDir, repo.ID)
		}
		if repo.IconPath != "" {
			repo.IconData = localImageDataURL(repo.IconPath)
		}
		if seen[repo.ID] {
			continue
		}
		seen[repo.ID] = true
		normalized = append(normalized, repo)
	}
	sort.SliceStable(normalized, func(i, j int) bool {
		return strings.ToLower(normalized[i].Name) < strings.ToLower(normalized[j].Name)
	})
	return normalized
}

func defaultToolRepositories(toolsDir string) []ToolRepository {
	tools := []ToolRepository{
		{
			ID:          "builtin-nuclei",
			Name:        "Nuclei",
			Repository:  "https://github.com/projectdiscovery/nuclei.git",
			Category:    "Vulnerability scanning",
			Description: "Template-based vulnerability scanner for modern attack surface validation.",
			BuiltIn:     true,
		},
		{
			ID:          "builtin-httpx",
			Name:        "HTTPX",
			Repository:  "https://github.com/projectdiscovery/httpx.git",
			Category:    "HTTP probing",
			Description: "Fast HTTP toolkit for probing live hosts and collecting web metadata.",
			BuiltIn:     true,
		},
		{
			ID:          "builtin-subfinder",
			Name:        "Subfinder",
			Repository:  "https://github.com/projectdiscovery/subfinder.git",
			Category:    "Reconnaissance",
			Description: "Passive subdomain discovery tool for authorized reconnaissance.",
			BuiltIn:     true,
		},
		{
			ID:          "builtin-naabu",
			Name:        "Naabu",
			Repository:  "https://github.com/projectdiscovery/naabu.git",
			Category:    "Port scanning",
			Description: "Fast port scanner focused on reliable host and service discovery.",
			BuiltIn:     true,
		},
		{
			ID:          "builtin-katana",
			Name:        "Katana",
			Repository:  "https://github.com/projectdiscovery/katana.git",
			Category:    "Crawling",
			Description: "Next-generation crawling and spidering framework for web attack surface mapping.",
			BuiltIn:     true,
		},
		{
			ID:          "builtin-amass",
			Name:        "OWASP Amass",
			Repository:  "https://github.com/owasp-amass/amass.git",
			Category:    "Attack surface",
			Description: "In-depth DNS enumeration and external attack surface mapping.",
			BuiltIn:     true,
		},
		{
			ID:          "builtin-ffuf",
			Name:        "ffuf",
			Repository:  "https://github.com/ffuf/ffuf.git",
			Category:    "Fuzzing",
			Description: "Fast web fuzzer for content discovery and parameter testing.",
			BuiltIn:     true,
		},
		{
			ID:          "builtin-gowitness",
			Name:        "gowitness",
			Repository:  "https://github.com/sensepost/gowitness.git",
			Category:    "Screenshots",
			Description: "Website screenshot and reporting utility for web reconnaissance.",
			BuiltIn:     true,
		},
	}
	for i := range tools {
		if toolsDir != "" {
			tools[i].LocalPath = filepath.Join(toolsDir, tools[i].ID)
		}
	}
	return tools
}

func mergeToolRepositories(base, overrides []ToolRepository) []ToolRepository {
	merged := append([]ToolRepository(nil), base...)
	indexByKey := make(map[string]int)
	for i, repo := range merged {
		indexByKey[repo.ID] = i
		indexByKey[repo.Repository] = i
	}
	for _, repo := range overrides {
		key := repo.ID
		if key == "" {
			key = repo.Repository
		}
		if i, ok := indexByKey[key]; ok {
			if merged[i].Name == "" {
				merged[i].Name = repo.Name
			}
			if repo.Name != "" {
				merged[i].Name = repo.Name
			}
			if repo.LocalPath != "" {
				merged[i].LocalPath = repo.LocalPath
			}
			if repo.IconPath != "" {
				merged[i].IconPath = repo.IconPath
			}
			if repo.IconData != "" {
				merged[i].IconData = repo.IconData
			}
			if repo.Category != "" {
				merged[i].Category = repo.Category
			}
			if repo.Description != "" {
				merged[i].Description = repo.Description
			}
			merged[i].Enabled = repo.Enabled
			merged[i].Installed = repo.Installed
			merged[i].LastUpdated = repo.LastUpdated
			merged[i].Error = repo.Error
			continue
		}
		merged = append(merged, repo)
		indexByKey[repo.ID] = len(merged) - 1
		indexByKey[repo.Repository] = len(merged) - 1
	}
	return merged
}

func upsertToolRepository(repositories []ToolRepository, repo ToolRepository) []ToolRepository {
	for i := range repositories {
		if repositories[i].ID == repo.ID || repositories[i].Repository == repo.Repository {
			repositories[i] = repo
			return repositories
		}
	}
	return append(repositories, repo)
}

func isAllowedToolRepository(repository string) bool {
	repository = strings.TrimSpace(repository)
	if repository == "" || strings.Contains(repository, "\x00") {
		return false
	}
	lower := strings.ToLower(repository)
	if strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "http://") ||
		strings.HasPrefix(lower, "ssh://") ||
		strings.HasPrefix(lower, "git://") ||
		strings.HasPrefix(lower, "git@") {
		return true
	}
	if strings.HasPrefix(repository, "/") || strings.HasPrefix(repository, "./") || strings.HasPrefix(repository, "../") {
		return true
	}
	return false
}

func repoNameFromURL(repository string) string {
	repository = strings.TrimSuffix(strings.TrimSpace(repository), "/")
	if repository == "" {
		return "security-tool"
	}
	base := filepath.Base(repository)
	base = strings.TrimSuffix(base, ".git")
	base = strings.TrimSpace(base)
	if base == "." || base == "/" || base == "" {
		return "security-tool"
	}
	return base
}

func stableRepoID(name, repository string) string {
	raw := strings.ToLower(strings.TrimSpace(name)) + "\x00" + strings.TrimSpace(repository)
	sum := sha1.Sum([]byte(raw))
	slug := strings.ToLower(repoNameFromURL(name))
	slug = strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '-'
	}, slug)
	slug = strings.Trim(slug, "-")
	if slug == "" {
		slug = "tool"
	}
	return fmt.Sprintf("%s-%x", slug, sum[:4])
}

func (a *DesktopApp) withResolvedDefaults(settings AppSettings) AppSettings {
	defaults := defaultSettings()
	legacyPermissions := settings.Language == "" && settings.PermissionMode == "" && settings.SandboxMode == "" && len(settings.PermissionRules) == 0
	settings.Provider = strings.TrimSpace(settings.Provider)
	settings.BaseURL = strings.TrimSpace(settings.BaseURL)
	settings.APIKey = strings.TrimSpace(settings.APIKey)
	settings.Model = strings.TrimSpace(settings.Model)
	settings.Cwd = strings.TrimSpace(settings.Cwd)
	settings.Language = strings.TrimSpace(settings.Language)
	settings.PermissionMode = strings.TrimSpace(settings.PermissionMode)
	settings.SandboxMode = strings.TrimSpace(settings.SandboxMode)
	if settings.Provider == "" {
		settings.Provider = api.ResolveProvider("")
	}
	if settings.Provider == api.ProviderOpenAI {
		if settings.BaseURL == "" {
			settings.BaseURL = api.DefaultOpenAIBaseURL
		}
	} else if settings.BaseURL == "" {
		settings.BaseURL = api.DefaultAnthropicBaseURL
	}
	if settings.APIKey == "" {
		if settings.Provider == api.ProviderOpenAI {
			settings.APIKey = os.Getenv("OPENAI_API_KEY")
		} else {
			settings.APIKey = os.Getenv("ANTHROPIC_API_KEY")
		}
	}
	if settings.Model == "" {
		settings.Model = api.DefaultModelForProvider(settings.Provider)
	}
	if settings.MaxTurns <= 0 {
		settings.MaxTurns = defaultMaxToolTurnsPerMessage
	}
	settings.MaxTurns = normalizeMaxToolTurns(settings.MaxTurns)
	if settings.MaxTurnsMode == "" {
		settings.MaxTurnsMode = defaults.MaxTurnsMode
	}
	settings.MaxTurnsMode = normalizeMaxTurnsMode(settings.MaxTurnsMode)
	if settings.Cwd == "" {
		cwd, _ := os.Getwd()
		settings.Cwd = cwd
	}
	if settings.Language == "" {
		settings.Language = defaults.Language
	}
	if settings.PermissionMode == "" {
		settings.PermissionMode = defaults.PermissionMode
	}
	settings.PermissionMode = normalizeDesktopPermissionMode(settings.PermissionMode)
	if settings.SandboxMode == "" {
		settings.SandboxMode = defaults.SandboxMode
	}
	if legacyPermissions {
		settings.DangerousCommandConfirm = defaults.DangerousCommandConfirm
	}
	if len(settings.PermissionRules) == 0 && legacyPermissions {
		settings.PermissionRules = defaultDesktopPermissionRules()
	} else {
		settings.PermissionRules = normalizeDesktopPermissionRules(settings.PermissionRules, "project")
	}
	settings.ToolRepositories = normalizeToolRepositories(settings.ToolRepositories, a.toolsDir)
	return settings
}

func (a *DesktopApp) loadSettings() (AppSettings, error) {
	data, err := os.ReadFile(a.settingsPath)
	if err != nil {
		return AppSettings{}, err
	}
	var settings AppSettings
	if err := json.Unmarshal(data, &settings); err != nil {
		return AppSettings{}, err
	}
	if settings.MaxTurnsMode == "" && settings.MaxTurns > 0 && settings.MaxTurns <= 20 {
		settings.MaxTurns = defaultMaxToolTurnsPerMessage
		settings.MaxTurnsMode = maxTurnsModeAuto
	}
	return a.withResolvedDefaults(settings), nil
}

func (a *DesktopApp) saveSettings(settings AppSettings) error {
	if err := os.MkdirAll(filepath.Dir(a.settingsPath), 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(a.settingsPath, data, 0600)
}

func (a *DesktopApp) listSessions() ([]ChatSessionSummary, error) {
	entries, err := os.ReadDir(a.historyDir)
	if err != nil {
		if os.IsNotExist(err) {
			return []ChatSessionSummary{}, nil
		}
		return nil, err
	}
	summaries := make([]ChatSessionSummary, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		session, err := a.readSession(id)
		if err != nil {
			continue
		}
		summaries = append(summaries, ChatSessionSummary{
			ID:        session.ID,
			Title:     nonEmpty(session.Title, sessionTitle(session.Messages)),
			UpdatedAt: session.UpdatedAt,
			Count:     len(session.Messages),
		})
	}
	sort.Slice(summaries, func(i, j int) bool {
		return summaries[i].UpdatedAt > summaries[j].UpdatedAt
	})
	return summaries, nil
}

func (a *DesktopApp) readSession(id string) (ChatSession, error) {
	if !validSessionID(id) {
		return ChatSession{}, fmt.Errorf("invalid session id")
	}
	data, err := os.ReadFile(a.sessionPath(id))
	if err != nil {
		return ChatSession{}, err
	}
	var session ChatSession
	if err := json.Unmarshal(data, &session); err != nil {
		return ChatSession{}, err
	}
	if session.ID == "" {
		session.ID = id
	}
	if session.Title == "" {
		session.Title = sessionTitle(session.Messages)
	}
	session.Messages = cleanPersistedChatMessages(session.Messages)
	return session, nil
}

func (a *DesktopApp) writeSession(session ChatSession) error {
	if session.ID == "" {
		return nil
	}
	if err := os.MkdirAll(a.historyDir, 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(session, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(a.sessionPath(session.ID), data, 0600)
}

func (a *DesktopApp) sessionPath(id string) string {
	return filepath.Join(a.historyDir, id+".json")
}

func newSessionID() string {
	return fmt.Sprintf("session-%d", time.Now().UnixNano())
}

func validSessionID(id string) bool {
	if id == "" {
		return false
	}
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			continue
		}
		return false
	}
	return true
}

func defaultSettings() AppSettings {
	cwd, _ := os.Getwd()
	provider := api.ResolveProvider("")
	return AppSettings{
		Provider:                provider,
		BaseURL:                 defaultBaseURL(provider),
		APIKey:                  defaultAPIKey(provider),
		Model:                   api.DefaultModelForProvider(provider),
		MaxTurns:                defaultMaxToolTurnsPerMessage,
		MaxTurnsMode:            maxTurnsModeAuto,
		Cwd:                     cwd,
		Language:                "zh-CN",
		PermissionMode:          desktopPermissionModeAsk,
		SandboxMode:             "workspace",
		DangerousCommandConfirm: true,
		PermissionRules:         defaultDesktopPermissionRules(),
		ToolRepositories:        defaultToolRepositories(""),
	}
}

func defaultBaseURL(provider string) string {
	if provider == api.ProviderOpenAI {
		if baseURL := os.Getenv("OPENAI_BASE_URL"); baseURL != "" {
			return baseURL
		}
		return api.DefaultOpenAIBaseURL
	}
	if baseURL := os.Getenv("ANTHROPIC_BASE_URL"); baseURL != "" {
		return baseURL
	}
	return api.DefaultAnthropicBaseURL
}

func defaultAPIKey(provider string) string {
	if provider == api.ProviderOpenAI {
		return os.Getenv("OPENAI_API_KEY")
	}
	return os.Getenv("ANTHROPIC_API_KEY")
}

func desktopSettingsPath() (string, error) {
	cwd, err := os.Getwd()
	if err == nil && cwd != "" {
		return filepath.Join(cwd, ".autopentest-go", "config.json"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".autopentest-go", "config.json"), nil
}
