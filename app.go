package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"mime"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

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
	maxAttachmentBytes            = 20 * 1024 * 1024
	maxTextAttachmentBytes        = 1 * 1024 * 1024
	maxExtractedAttachmentChars   = 120000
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

// ToolRepositoryProgressEvent is emitted while a repository-backed skill is
// created, refreshed, or persisted so the settings UI can show live progress.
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

// ChatAttachment is a frontend-provided file attachment for a user turn.
type ChatAttachment struct {
	ID       string `json:"id,omitempty"`
	Path     string `json:"path"`
	Name     string `json:"name,omitempty"`
	MimeType string `json:"mimeType,omitempty"`
	Size     int64  `json:"size,omitempty"`
	Mode     string `json:"mode,omitempty"`
	Error    string `json:"error,omitempty"`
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

type preparedAttachment struct {
	Input     ChatAttachment
	Path      string
	Name      string
	MimeType  string
	Size      int64
	Text      string
	Blocks    []api.ContentBlock
	Mode      string
	Supported bool
	Notice    string
}

type streamTurnBudget struct {
	mode     string
	maxTurns int
}

// NewDesktopApp creates the Wails backend.
func NewDesktopApp() *DesktopApp {
	path, err := desktopSettingsPath()
	if err != nil {
		path = "autopentest-go-settings.json"
	}
	historyDir := filepath.Join(filepath.Dir(path), "history")
	return &DesktopApp{
		settings:           defaultSettings(),
		settingsPath:       path,
		historyDir:         historyDir,
		auditPath:          filepath.Join(filepath.Dir(path), "audit.log"),
		permissionManager:  utils.NewPermissionManager(),
		pendingPermissions: make(map[string]chan DesktopPermissionDecision),
	}
}

// Startup stores the Wails runtime context and loads settings.
func (a *DesktopApp) Startup(ctx context.Context) {
	a.ctx = ctx
	if settings, err := a.loadSettings(); err == nil {
		settings.ToolRepositories = a.syncToolRepositorySkills(settings.Cwd, settings.ToolRepositories)
		a.settings = settings
		_ = a.saveSettings(settings)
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
	normalized.ToolRepositories = normalizeToolRepositories(normalized.ToolRepositories, normalized.Cwd)
	normalized.ToolRepositories = a.syncToolRepositorySkills(normalized.Cwd, normalized.ToolRepositories)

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

// PickAttachmentFiles opens the native file picker and returns selected paths.
func (a *DesktopApp) PickAttachmentFiles() ([]ChatAttachment, error) {
	ctx := a.ctx
	if ctx == nil {
		return nil, fmt.Errorf("desktop runtime is not ready")
	}
	paths, err := wailsruntime.OpenMultipleFilesDialog(ctx, wailsruntime.OpenDialogOptions{
		Title: "选择要上传的文件",
	})
	if err != nil {
		return nil, err
	}
	return a.DescribeAttachmentPaths(paths)
}

// DescribeAttachmentPaths returns display metadata for dropped or selected files.
func (a *DesktopApp) DescribeAttachmentPaths(paths []string) ([]ChatAttachment, error) {
	attachments := make([]ChatAttachment, 0, len(paths))
	for _, rawPath := range paths {
		path := strings.TrimSpace(rawPath)
		if path == "" {
			continue
		}
		attachment, err := describeAttachmentPath(path)
		if err != nil {
			attachments = append(attachments, ChatAttachment{
				ID:    stableAttachmentID(path),
				Path:  path,
				Name:  filepath.Base(path),
				Error: err.Error(),
			})
			continue
		}
		attachments = append(attachments, attachment)
	}
	return attachments, nil
}

// SendMessageStream starts one chat turn and streams events to the frontend.
func (a *DesktopApp) SendMessageStream(prompt string) (string, error) {
	return a.SendMessageStreamWithAttachments(prompt, nil)
}

// SendMessageStreamWithAttachments starts one chat turn with user-provided files.
func (a *DesktopApp) SendMessageStreamWithAttachments(prompt string, attachments []ChatAttachment) (string, error) {
	if strings.TrimSpace(prompt) == "" {
		if len(attachments) == 0 {
			return "", fmt.Errorf("message is required")
		}
		prompt = "请分析我上传的文件。"
	}
	if strings.TrimSpace(prompt) == "" && len(attachments) == 0 {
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
		terminalMessage, err := a.runStreamTurn(streamCtx, turnID, prompt, attachments)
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

// AddToolRepository registers a user-provided Go/security tool repository as a project skill.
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
	cwd := a.GetSettings().Cwd
	repo := ToolRepository{
		ID:         id,
		Name:       name,
		Repository: repoURL,
		LocalPath:  toolRepositorySkillDir(cwd, ToolRepository{ID: id, Name: name, Repository: repoURL}),
		Category:   "Custom",
		Enabled:    true,
	}

	a.emitToolRepositoryProgress(repo.ID, "prepare", "准备创建工具 Skill...", true, nil, nil)
	if err := a.writeToolRepositorySkill(cwd, &repo, a.toolRepositoryProgressEmitter(repo.ID)); err != nil {
		repo.Error = err.Error()
	} else {
		repo.Installed = true
		repo.LastUpdated = time.Now().UnixMilli()
	}

	a.mu.Lock()
	repositories := upsertToolRepository(a.settings.ToolRepositories, repo)
	a.settings.ToolRepositories = normalizeToolRepositories(repositories, a.settings.Cwd)
	if err := a.saveSettings(a.settings); err != nil {
		a.mu.Unlock()
		return ToolRepository{}, err
	}
	a.mu.Unlock()
	if repo.Error != "" {
		a.emitToolRepositoryProgress(repo.ID, "error", "工具 Skill 创建失败", false, &repo, errors.New(repo.Error))
	} else {
		a.emitToolRepositoryProgress(repo.ID, "complete", "工具 Skill 已添加", false, &repo, nil)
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
	cwd := a.settings.Cwd
	a.settings.ToolRepositories[index] = repo
	if !enabled {
		_ = a.removeToolRepositorySkill(cwd, repo)
		repo.Installed = false
		repo.Error = ""
		a.settings.ToolRepositories[index] = repo
		err := a.saveSettings(a.settings)
		a.mu.Unlock()
		if err == nil {
			a.emitToolRepositoryProgress(repo.ID, "complete", "工具 Skill 已关闭", false, &repo, nil)
		}
		return repo, err
	}
	a.mu.Unlock()

	a.emitToolRepositoryProgress(repo.ID, "prepare", "准备启用工具 Skill...", true, nil, nil)
	if !repo.Installed {
		if err := a.writeToolRepositorySkill(cwd, &repo, a.toolRepositoryProgressEmitter(repo.ID)); err != nil {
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
		a.emitToolRepositoryProgress(repo.ID, "error", "工具 Skill 创建失败", false, &repo, errors.New(repo.Error))
	} else {
		a.emitToolRepositoryProgress(repo.ID, "complete", "工具 Skill 已启用", false, &repo, nil)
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
	cwd := a.settings.Cwd
	err := a.saveSettings(a.settings)
	a.mu.Unlock()
	if err != nil {
		return err
	}
	_ = a.removeToolRepositorySkill(cwd, *removed)
	if removed.BuiltIn {
		return nil
	}
	return nil
}

// RefreshToolRepository refreshes the generated project skill for a registered repository.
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
	cwd := a.settings.Cwd
	a.mu.Unlock()

	a.emitToolRepositoryProgress(repo.ID, "prepare", "准备刷新工具 Skill...", true, nil, nil)
	if err := a.writeToolRepositorySkill(cwd, &repo, a.toolRepositoryProgressEmitter(repo.ID)); err != nil {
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
			a.emitToolRepositoryProgress(repo.ID, "error", "工具 Skill 刷新失败", false, &repo, errors.New(repo.Error))
		} else {
			a.emitToolRepositoryProgress(repo.ID, "complete", "工具 Skill 已刷新", false, &repo, nil)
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

func (a *DesktopApp) runStreamTurn(ctx context.Context, turnID, prompt string, attachments []ChatAttachment) (*ChatMessage, error) {
	start := time.Now()
	settings := a.GetSettings()
	mode, modelPrompt := parseDesktopPromptMode(prompt)
	registry := tools.NewToolRegistry()
	client := api.NewClient(api.Config{
		Provider: settings.Provider,
		APIKey:   settings.APIKey,
		BaseURL:  settings.BaseURL,
	})

	preparedAttachments, attachmentBlocks, attachmentText, err := prepareChatAttachments(settings, attachments)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(modelPrompt) == "" && len(preparedAttachments) > 0 {
		modelPrompt = "请分析我上传的文件。"
	}
	displayPrompt := prompt
	if strings.TrimSpace(displayPrompt) == "" {
		displayPrompt = modelPrompt
	}
	displayPrompt = appendAttachmentDisplaySummary(displayPrompt, preparedAttachments)
	modelText := modelPrompt
	if attachmentSummary := attachmentModelSummary(preparedAttachments); attachmentSummary != "" {
		modelText = strings.TrimSpace(modelText + "\n\n" + attachmentSummary)
	}
	if attachmentText != "" {
		modelText = strings.TrimSpace(modelText + "\n\n" + attachmentText)
	}
	historyText := modelText
	if strings.TrimSpace(historyText) == "" {
		historyText = displayPrompt
	}

	userMessage := api.Message{
		Role: "user",
		Content: []api.ContentBlock{
			{Type: "text", Text: modelText},
		},
	}
	userMessage.Content = append(userMessage.Content, attachmentBlocks...)
	historyMessage := api.Message{
		Role: "user",
		Content: []api.ContentBlock{
			{Type: "text", Text: historyText},
		},
	}

	a.mu.Lock()
	priorMessages := append([]api.Message(nil), a.messages...)
	a.messages = append(a.messages, historyMessage)
	a.mu.Unlock()
	messages := append(priorMessages, userMessage)

	a.emitChatEvent(ChatMessage{
		Type:      "message",
		ID:        turnID + "-user",
		TurnID:    turnID,
		Role:      "user",
		Content:   displayPrompt,
		Timestamp: time.Now().UnixMilli(),
	})

	budget := newStreamTurnBudget(settings)
	if budget.Mode() == maxTurnsModeAuto {
		a.emitChatEvent(ChatMessage{
			Type:      "system",
			ID:        turnID + "-turn-budget",
			TurnID:    turnID,
			Role:      "system",
			Content:   "工具轮次：实时自适应判断，按任务进展决定是否继续调用工具。",
			Phase:     "planning",
			Timestamp: time.Now().UnixMilli(),
		})
	}

	for turn := 0; budget.CanContinue(turn); turn++ {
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
			Tools:     desktopToolsForAPI(registry.List(), settings.Cwd),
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

	limitText := budget.FinalInstruction()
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
	err = client.StreamChunks(ctx, req, func(chunk api.StreamChunk) error {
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

	summary := fmt.Sprintf("验证完成：%d 轮 · %s", budget.MaxTurns(), budget.LimitSummary())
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

func (a *DesktopApp) syncToolRepositorySkills(cwd string, repositories []ToolRepository) []ToolRepository {
	updated := make([]ToolRepository, 0, len(repositories))
	for _, repo := range repositories {
		repo.LocalPath = toolRepositorySkillDir(cwd, repo)
		if repo.Enabled {
			if err := a.writeToolRepositorySkill(cwd, &repo, nil); err != nil {
				repo.Error = err.Error()
				repo.Installed = false
			} else {
				repo.Error = ""
				repo.Installed = true
				if repo.LastUpdated == 0 {
					repo.LastUpdated = time.Now().UnixMilli()
				}
			}
		} else {
			_ = a.removeToolRepositorySkill(cwd, repo)
			repo.Installed = false
			repo.Error = ""
		}
		updated = append(updated, repo)
	}
	return updated
}

func (a *DesktopApp) writeToolRepositorySkill(cwd string, repo *ToolRepository, progress toolRepositoryProgressFunc) error {
	emitToolRepositoryStep(progress, "prepare", "正在检查工具 Skill 配置...")
	repo.Repository = strings.TrimSpace(repo.Repository)
	if repo.Repository == "" {
		return fmt.Errorf("repository URL is required")
	}
	if strings.TrimSpace(repo.Name) == "" {
		repo.Name = repoNameFromURL(repo.Repository)
	}
	if strings.TrimSpace(repo.ID) == "" {
		repo.ID = stableRepoID(repo.Name, repo.Repository)
	}
	repo.LocalPath = toolRepositorySkillDir(cwd, *repo)

	skillRoot := toolRepositorySkillRoot(cwd)
	if !pathInsideDir(repo.LocalPath, skillRoot) {
		return fmt.Errorf("tool skill path must stay inside .agents/skills")
	}
	emitToolRepositoryStep(progress, "directory", "正在准备 Skill 目录...")
	if err := os.MkdirAll(repo.LocalPath, 0755); err != nil {
		return err
	}
	emitToolRepositoryStep(progress, "skill-write", "正在写入 SKILL.md...")
	if err := os.WriteFile(filepath.Join(repo.LocalPath, "SKILL.md"), []byte(toolRepositorySkillMarkdown(*repo)), 0644); err != nil {
		return err
	}
	repo.Error = ""
	repo.Installed = true
	repo.LastUpdated = time.Now().UnixMilli()
	return nil
}

func (a *DesktopApp) removeToolRepositorySkill(cwd string, repo ToolRepository) error {
	skillDir := toolRepositorySkillDir(cwd, repo)
	if !pathInsideDir(skillDir, toolRepositorySkillRoot(cwd)) {
		return fmt.Errorf("tool skill path must stay inside .agents/skills")
	}
	return os.RemoveAll(skillDir)
}

func toolRepositorySkillRoot(cwd string) string {
	cwd = strings.TrimSpace(cwd)
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	return filepath.Join(cwd, ".agents", "skills")
}

func toolRepositorySkillDir(cwd string, repo ToolRepository) string {
	return filepath.Join(toolRepositorySkillRoot(cwd), toolRepositorySkillName(repo))
}

func toolRepositorySkillName(repo ToolRepository) string {
	source := strings.TrimSpace(repo.ID)
	if source == "" {
		source = stableRepoID(repo.Name, repo.Repository)
	}
	slug := strings.ToLower(source)
	slug = strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			return r
		}
		return '-'
	}, slug)
	slug = strings.Join(strings.FieldsFunc(slug, func(r rune) bool { return r == '-' }), "-")
	if slug == "" {
		slug = "tool"
	}
	if !strings.HasPrefix(slug, "autopentest-") {
		slug = "autopentest-" + slug
	}
	if len(slug) > 64 {
		sum := sha1.Sum([]byte(source))
		suffix := fmt.Sprintf("-%x", sum[:4])
		prefixLen := 64 - len(suffix)
		slug = strings.TrimRight(slug[:prefixLen], "-") + suffix
	}
	return slug
}

func toolRepositorySkillMarkdown(repo ToolRepository) string {
	skillName := toolRepositorySkillName(repo)
	displayName := strings.TrimSpace(repo.Name)
	if displayName == "" {
		displayName = repoNameFromURL(repo.Repository)
	}
	displayName = oneLine(displayName)
	commandName := toolRepositoryCommandName(repo)
	description := strings.TrimSpace(repo.Description)
	if description == "" {
		description = fmt.Sprintf("Security tool repository for %s.", displayName)
	}
	repository := oneLine(repo.Repository)
	frontmatterDescription := oneLine(fmt.Sprintf("Use inside AutoPentest Go when the user asks to work with the authorized %s security tool or its repository guidance. Prefer PATH-installed commands and do not build or install the repository unless explicitly requested.", displayName))

	return fmt.Sprintf(`---
name: %s
description: %s
---

# %s

Use this skill for authorized security assessment, defensive validation, or local project maintenance involving %s.

## Tool Metadata

- Display name: %s
- Suggested command: %s
- Repository: %s
- Category: %s
- Description: %s

## Workflow

1. Confirm the user has provided an authorized scope, local artifact, or explicit defensive objective.
2. Prefer the PATH-installed command. Check it with `+"`command -v %s`"+` before planning execution.
3. Treat the repository as documentation and capability context. Do not clone, build, install, or update it unless the user explicitly asks.
4. If the repository provides `+"`autopentest-tool.json`"+` or `+"`.autopentest/tool.json`"+`, read it as guidance for arguments, inputs, read-only behavior, and timeouts.
5. Run the command through ordinary Bash tooling with carefully quoted user values. Keep target values as arguments, not shell syntax.
6. Keep output bounded. Store large raw outputs in project files and summarize the findings.
7. For intrusive, destructive, high-volume, or credential-affecting actions, ask for explicit confirmation and use the narrowest viable target set.
`, skillName, frontmatterDescription, displayName, displayName, displayName, commandName, repository, emptyAs(repo.Category, "Security tool"), oneLine(description), commandName)
}

func toolRepositoryCommandName(repo ToolRepository) string {
	switch strings.TrimSpace(repo.ID) {
	case "builtin-nuclei":
		return "nuclei"
	case "builtin-httpx":
		return "httpx"
	case "builtin-subfinder":
		return "subfinder"
	case "builtin-naabu":
		return "naabu"
	case "builtin-katana":
		return "katana"
	case "builtin-amass":
		return "amass"
	case "builtin-ffuf":
		return "ffuf"
	case "builtin-gowitness":
		return "gowitness"
	}
	name := strings.ToLower(strings.TrimSpace(repo.Name))
	name = strings.TrimPrefix(name, "owasp ")
	name = strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '-'
	}, name)
	name = strings.Trim(name, "-_")
	if name == "" {
		name = strings.ToLower(repoNameFromURL(repo.Repository))
		name = strings.Map(func(r rune) rune {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
				return r
			}
			return '-'
		}, name)
		name = strings.Trim(name, "-_")
	}
	return name
}

func pathInsideDir(path, dir string) bool {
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

func oneLine(value string) string {
	return strings.Join(strings.Fields(value), " ")
}

func emptyAs(value, fallback string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return fallback
	}
	return value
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

func streamResultSummary(turns int, stopReason string) string {
	if stopReason == "" {
		stopReason = "stop"
	}
	return fmt.Sprintf("验证完成：%d 轮 · %s", turns, stopReason)
}

func newStreamTurnBudget(settings AppSettings) streamTurnBudget {
	mode := normalizeMaxTurnsMode(settings.MaxTurnsMode)
	return streamTurnBudget{
		mode:     mode,
		maxTurns: normalizeMaxToolTurns(settings.MaxTurns),
	}
}

func (b streamTurnBudget) Mode() string {
	return b.mode
}

func (b streamTurnBudget) MaxTurns() int {
	return b.maxTurns
}

func (b streamTurnBudget) CanContinue(turn int) bool {
	return turn < b.maxTurns
}

func (b streamTurnBudget) FinalInstruction() string {
	if b.mode == maxTurnsModeAuto {
		return fmt.Sprintf("本次消息已达到实时自适应工具调用的安全保护上限（%d 轮）。请不要再调用工具，基于已经得到的工具结果和已知上下文给出最终答复；如果信息不足，请说明结论边界和建议的下一步。", b.maxTurns)
	}
	return fmt.Sprintf("本次消息的工具调用轮次上限（%d 轮）已用完。请不要再调用工具，基于已经得到的工具结果和已知上下文给出最终答复；如果信息不足，请说明结论边界和建议的下一步。", b.maxTurns)
}

func (b streamTurnBudget) LimitSummary() string {
	if b.mode == maxTurnsModeAuto {
		return "实时自适应安全保护已触发"
	}
	return "工具轮次已达上限"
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

func prepareChatAttachments(settings AppSettings, attachments []ChatAttachment) ([]preparedAttachment, []api.ContentBlock, string, error) {
	if len(attachments) == 0 {
		return nil, nil, "", nil
	}
	multimodal := modelSupportsAttachments(settings)
	prepared := make([]preparedAttachment, 0, len(attachments))
	blocks := make([]api.ContentBlock, 0, len(attachments))
	var text strings.Builder

	for _, attachment := range attachments {
		item, err := prepareChatAttachment(settings, attachment, multimodal)
		if err != nil {
			return nil, nil, "", err
		}
		prepared = append(prepared, item)
		blocks = append(blocks, item.Blocks...)
		if item.Text != "" {
			if text.Len() == 0 {
				text.WriteString("<uploaded_files>\n")
			}
			text.WriteString(item.Text)
			if !strings.HasSuffix(item.Text, "\n") {
				text.WriteString("\n")
			}
		}
	}
	if text.Len() > 0 {
		text.WriteString("</uploaded_files>")
	}
	return prepared, blocks, text.String(), nil
}

func prepareChatAttachment(settings AppSettings, attachment ChatAttachment, multimodal bool) (preparedAttachment, error) {
	item, err := attachmentWithFileInfo(attachment)
	if err != nil {
		return item, err
	}
	if item.Size > maxAttachmentBytes {
		item.Notice = fmt.Sprintf("文件超过 %s，未上传。", formatBytes(item.Size))
		item.Mode = "skipped"
		item.Supported = false
		return item, nil
	}

	data, err := os.ReadFile(item.Path)
	if err != nil {
		return item, fmt.Errorf("failed to read attachment %s: %w", item.Name, err)
	}
	item.MimeType = detectAttachmentMime(item.Path, item.MimeType, data)

	switch {
	case isImageMime(item.MimeType):
		if multimodal {
			encoded := base64.StdEncoding.EncodeToString(data)
			item.Blocks = append(item.Blocks, providerImageBlock(settings.Provider, item.MimeType, encoded))
			item.Mode = "multimodal"
			item.Supported = true
		} else {
			extracted, extractErr := extractImageText(item.Path)
			if extractErr != nil || strings.TrimSpace(extracted) == "" {
				if extractErr != nil {
					item.Notice = fmt.Sprintf("图片 OCR 解析失败：%s", extractErr.Error())
				} else {
					item.Notice = "图片 OCR 未解析出文本。"
				}
				item.Mode = "unsupported"
				break
			}
			item.Text = formatAttachmentText(item, truncateRunes(extracted, maxExtractedAttachmentChars))
			item.Mode = "text"
			item.Supported = true
		}
	case isPDFMime(item.MimeType, item.Path):
		if multimodal {
			encoded := base64.StdEncoding.EncodeToString(data)
			item.Blocks = append(item.Blocks, providerPDFBlock(settings.Provider, item.Name, item.MimeType, encoded))
			item.Mode = "multimodal"
			item.Supported = true
		} else {
			extracted, extractErr := extractPDFText(item.Path)
			if extractErr != nil || strings.TrimSpace(extracted) == "" {
				if extractErr != nil {
					item.Notice = fmt.Sprintf("PDF 文本解析失败：%s", extractErr.Error())
				} else {
					item.Notice = "PDF 未解析出文本。"
				}
				item.Mode = "unsupported"
				break
			}
			item.Text = formatAttachmentText(item, truncateRunes(extracted, maxExtractedAttachmentChars))
			item.Mode = "text"
			item.Supported = true
		}
	case isOfficeOpenXMLAttachment(item.Path):
		extracted, extractErr := extractOfficeOpenXMLText(item.Path)
		if extractErr != nil || strings.TrimSpace(extracted) == "" {
			if extractErr != nil {
				item.Notice = fmt.Sprintf("Office 文档解析失败：%s", extractErr.Error())
			} else {
				item.Notice = "Office 文档未解析出文本。"
			}
			item.Mode = "unsupported"
			break
		}
		item.Text = formatAttachmentText(item, truncateRunes(extracted, maxExtractedAttachmentChars))
		item.Mode = "text"
		item.Supported = true
	case isTextAttachment(item.MimeType, item.Path, data):
		if len(data) > maxTextAttachmentBytes {
			data = data[:maxTextAttachmentBytes]
			item.Notice = fmt.Sprintf("文本文件超过 %s，已截取前 %s。", formatBytes(item.Size), formatBytes(maxTextAttachmentBytes))
		}
		content := sanitizeAttachmentText(data)
		if strings.TrimSpace(content) == "" {
			item.Notice = "文本文件为空或无法解码。"
			item.Mode = "unsupported"
			break
		}
		item.Text = formatAttachmentText(item, truncateRunes(content, maxExtractedAttachmentChars))
		item.Mode = "text"
		item.Supported = true
	default:
		item.Notice = "当前文件类型无法直接解析；请使用支持该格式的多模态模型，或转换为文本后上传。"
		item.Mode = "unsupported"
	}
	return item, nil
}

func attachmentWithFileInfo(attachment ChatAttachment) (preparedAttachment, error) {
	path := strings.TrimSpace(attachment.Path)
	if path == "" {
		return preparedAttachment{}, fmt.Errorf("attachment path is required")
	}
	info, err := os.Stat(path)
	if err != nil {
		return preparedAttachment{}, fmt.Errorf("failed to stat attachment %s: %w", path, err)
	}
	if info.IsDir() {
		return preparedAttachment{}, fmt.Errorf("attachment is a directory: %s", path)
	}
	name := strings.TrimSpace(attachment.Name)
	if name == "" {
		name = filepath.Base(path)
	}
	size := attachment.Size
	if size <= 0 {
		size = info.Size()
	}
	return preparedAttachment{
		Input:    attachment,
		Path:     path,
		Name:     name,
		MimeType: strings.TrimSpace(attachment.MimeType),
		Size:     size,
	}, nil
}

func describeAttachmentPath(path string) (ChatAttachment, error) {
	info, err := os.Stat(path)
	if err != nil {
		return ChatAttachment{}, err
	}
	if info.IsDir() {
		return ChatAttachment{}, fmt.Errorf("directories are not supported")
	}
	return ChatAttachment{
		ID:       stableAttachmentID(path),
		Path:     path,
		Name:     filepath.Base(path),
		MimeType: detectAttachmentMime(path, "", nil),
		Size:     info.Size(),
	}, nil
}

func providerImageBlock(provider, mediaType, encoded string) api.ContentBlock {
	if strings.EqualFold(provider, api.ProviderAnthropic) {
		return api.ContentBlock{
			Type: "image",
			Source: &api.ContentBlockSource{
				Type:      "base64",
				MediaType: mediaType,
				Data:      encoded,
			},
		}
	}
	return api.ContentBlock{
		Type:     "image",
		ImageURL: &api.ContentBlockURL{URL: "data:" + mediaType + ";base64," + encoded},
	}
}

func providerPDFBlock(provider, name, mediaType, encoded string) api.ContentBlock {
	if strings.EqualFold(provider, api.ProviderAnthropic) {
		return api.ContentBlock{
			Type: "document",
			Source: &api.ContentBlockSource{
				Type:      "base64",
				MediaType: mediaType,
				Data:      encoded,
			},
		}
	}
	return api.ContentBlock{
		Type: "file",
		File: &api.ContentBlockFile{
			Filename: name,
			FileData: "data:" + mediaType + ";base64," + encoded,
		},
	}
}

func extractPDFText(path string) (string, error) {
	if _, err := exec.LookPath("pdftotext"); err != nil {
		return "", fmt.Errorf("pdftotext not found")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "pdftotext", "-layout", "-enc", "UTF-8", path, "-")
	output, err := cmd.Output()
	if ctx.Err() != nil {
		return "", fmt.Errorf("pdftotext timed out")
	}
	if err != nil {
		return "", err
	}
	return sanitizeAttachmentText(output), nil
}

func extractImageText(path string) (string, error) {
	if _, err := exec.LookPath("tesseract"); err != nil {
		return "", fmt.Errorf("tesseract not found")
	}
	output, err := runTesseract(path, "eng+chi_sim")
	if err != nil || strings.TrimSpace(output) == "" {
		fallbackOutput, fallbackErr := runTesseract(path, "")
		if fallbackErr == nil && strings.TrimSpace(fallbackOutput) != "" {
			return fallbackOutput, nil
		}
		if err != nil {
			return "", err
		}
		if fallbackErr != nil {
			return "", fallbackErr
		}
	}
	return output, nil
}

func runTesseract(path, language string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	args := []string{path, "stdout"}
	if language != "" {
		args = append(args, "-l", language)
	}
	cmd := exec.CommandContext(ctx, "tesseract", args...)
	output, err := cmd.Output()
	if ctx.Err() != nil {
		return "", fmt.Errorf("tesseract timed out")
	}
	if err != nil {
		return "", err
	}
	return sanitizeAttachmentText(output), nil
}

func extractOfficeOpenXMLText(path string) (string, error) {
	reader, err := zip.OpenReader(path)
	if err != nil {
		return "", err
	}
	defer reader.Close()

	switch strings.ToLower(filepath.Ext(path)) {
	case ".docx":
		return extractDocxText(reader.File)
	case ".xlsx":
		return extractXlsxText(reader.File)
	case ".pptx":
		return extractPptxText(reader.File)
	default:
		return "", fmt.Errorf("unsupported Office document")
	}
}

func extractDocxText(files []*zip.File) (string, error) {
	var parts []string
	for _, file := range files {
		name := strings.ToLower(file.Name)
		if name != "word/document.xml" && !strings.HasPrefix(name, "word/header") && !strings.HasPrefix(name, "word/footer") {
			continue
		}
		text, err := extractXMLText(file, map[string]bool{"t": true})
		if err != nil {
			return "", err
		}
		if strings.TrimSpace(text) != "" {
			parts = append(parts, text)
		}
	}
	return strings.Join(parts, "\n\n"), nil
}

func extractPptxText(files []*zip.File) (string, error) {
	var parts []string
	for _, file := range files {
		name := strings.ToLower(file.Name)
		if !strings.HasPrefix(name, "ppt/slides/slide") || !strings.HasSuffix(name, ".xml") {
			continue
		}
		text, err := extractXMLText(file, map[string]bool{"t": true})
		if err != nil {
			return "", err
		}
		if strings.TrimSpace(text) != "" {
			parts = append(parts, text)
		}
	}
	return strings.Join(parts, "\n\n"), nil
}

func extractXlsxText(files []*zip.File) (string, error) {
	sharedStrings, err := readXlsxSharedStrings(files)
	if err != nil {
		return "", err
	}
	var sheets []string
	for _, file := range files {
		name := strings.ToLower(file.Name)
		if !strings.HasPrefix(name, "xl/worksheets/sheet") || !strings.HasSuffix(name, ".xml") {
			continue
		}
		text, err := extractXlsxSheetText(file, sharedStrings)
		if err != nil {
			return "", err
		}
		if strings.TrimSpace(text) != "" {
			sheets = append(sheets, text)
		}
	}
	return strings.Join(sheets, "\n\n"), nil
}

func readXlsxSharedStrings(files []*zip.File) ([]string, error) {
	for _, file := range files {
		if strings.ToLower(file.Name) != "xl/sharedstrings.xml" {
			continue
		}
		var stringsOut []string
		text, err := extractXMLText(file, map[string]bool{"t": true})
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(text, "\n") {
			if trimmed := strings.TrimSpace(line); trimmed != "" {
				stringsOut = append(stringsOut, trimmed)
			}
		}
		return stringsOut, nil
	}
	return nil, nil
}

func extractXlsxSheetText(file *zip.File, sharedStrings []string) (string, error) {
	reader, err := file.Open()
	if err != nil {
		return "", err
	}
	defer reader.Close()

	decoder := xml.NewDecoder(reader)
	var cells []string
	cellType := ""
	inValue := false
	var value strings.Builder
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", err
		}
		switch t := token.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "c":
				cellType = ""
				for _, attr := range t.Attr {
					if attr.Name.Local == "t" {
						cellType = attr.Value
						break
					}
				}
			case "v", "t":
				inValue = true
				value.Reset()
			}
		case xml.CharData:
			if inValue {
				value.Write([]byte(t))
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "v", "t":
				inValue = false
				cell := strings.TrimSpace(value.String())
				if cellType == "s" {
					if index, ok := parseInt(cell); ok && index >= 0 && index < len(sharedStrings) {
						cell = sharedStrings[index]
					}
				}
				if cell != "" {
					cells = append(cells, cell)
				}
			case "row":
				if len(cells) > 0 {
					cells = append(cells, "\n")
				}
			}
		}
	}
	return strings.TrimSpace(strings.Join(cells, "\t")), nil
}

func extractXMLText(file *zip.File, textElements map[string]bool) (string, error) {
	reader, err := file.Open()
	if err != nil {
		return "", err
	}
	defer reader.Close()

	decoder := xml.NewDecoder(reader)
	var parts []string
	capturing := false
	var current strings.Builder
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", err
		}
		switch t := token.(type) {
		case xml.StartElement:
			if textElements[t.Name.Local] {
				capturing = true
				current.Reset()
			}
		case xml.CharData:
			if capturing {
				current.Write([]byte(t))
			}
		case xml.EndElement:
			if capturing && textElements[t.Name.Local] {
				capturing = false
				if text := strings.TrimSpace(current.String()); text != "" {
					parts = append(parts, text)
				}
			}
		}
	}
	return strings.Join(parts, "\n"), nil
}

func formatAttachmentText(item preparedAttachment, content string) string {
	var b strings.Builder
	b.WriteString("<file name=\"")
	b.WriteString(escapeAttachmentAttribute(item.Name))
	b.WriteString("\"")
	if item.MimeType != "" {
		b.WriteString(" mime=\"")
		b.WriteString(escapeAttachmentAttribute(item.MimeType))
		b.WriteString("\"")
	}
	if item.Size > 0 {
		b.WriteString(" size=\"")
		b.WriteString(formatBytes(item.Size))
		b.WriteString("\"")
	}
	b.WriteString(">\n")
	b.WriteString(content)
	if !strings.HasSuffix(content, "\n") {
		b.WriteString("\n")
	}
	b.WriteString("</file>\n")
	return b.String()
}

func appendAttachmentDisplaySummary(prompt string, attachments []preparedAttachment) string {
	if len(attachments) == 0 {
		return prompt
	}
	var b strings.Builder
	if strings.TrimSpace(prompt) != "" {
		b.WriteString(prompt)
		b.WriteString("\n\n")
	}
	b.WriteString("上传文件：")
	for i, item := range attachments {
		if i > 0 {
			b.WriteString("；")
		}
		b.WriteString(item.Name)
		if item.Size > 0 {
			b.WriteString(" (")
			b.WriteString(formatBytes(item.Size))
			b.WriteString(")")
		}
		switch item.Mode {
		case "multimodal":
			b.WriteString(" [多模态直传]")
		case "text":
			b.WriteString(" [已解析为文本]")
		case "skipped":
			b.WriteString(" [已跳过]")
		case "unsupported":
			b.WriteString(" [未解析]")
		}
		if item.Notice != "" {
			b.WriteString("：")
			b.WriteString(item.Notice)
		}
	}
	return b.String()
}

func attachmentModelSummary(attachments []preparedAttachment) string {
	if len(attachments) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("<uploaded_file_status>\n")
	for _, item := range attachments {
		b.WriteString("- ")
		b.WriteString(item.Name)
		if item.Size > 0 {
			b.WriteString(" (")
			b.WriteString(formatBytes(item.Size))
			b.WriteString(")")
		}
		switch item.Mode {
		case "multimodal":
			b.WriteString(": attached as multimodal content")
		case "text":
			b.WriteString(": extracted as text below")
		case "skipped":
			b.WriteString(": skipped")
		case "unsupported":
			b.WriteString(": not parsed")
		default:
			b.WriteString(": attached")
		}
		if item.Notice != "" {
			b.WriteString(" - ")
			b.WriteString(item.Notice)
		}
		b.WriteString("\n")
	}
	b.WriteString("</uploaded_file_status>")
	return b.String()
}

func modelSupportsAttachments(settings AppSettings) bool {
	model := strings.ToLower(strings.TrimSpace(settings.Model))
	provider := strings.ToLower(strings.TrimSpace(settings.Provider))
	if provider == api.ProviderAnthropic {
		return strings.Contains(model, "claude-3") || strings.Contains(model, "claude-4")
	}
	for _, marker := range []string{
		"gpt-4o",
		"gpt-4.1",
		"gpt-5",
		"o3",
		"o4",
		"vision",
		"vl",
		"gemini",
		"qwen-vl",
		"llava",
	} {
		if strings.Contains(model, marker) {
			return true
		}
	}
	return false
}

func detectAttachmentMime(path, provided string, data []byte) string {
	if provided = strings.TrimSpace(provided); provided != "" {
		return provided
	}
	if ext := strings.ToLower(filepath.Ext(path)); ext != "" {
		if value := mime.TypeByExtension(ext); value != "" {
			return strings.Split(value, ";")[0]
		}
		switch ext {
		case ".md", ".markdown":
			return "text/markdown"
		case ".log", ".env", ".gitignore", ".dockerignore", ".yml", ".yaml", ".toml":
			return "text/plain"
		case ".pdf":
			return "application/pdf"
		}
	}
	if len(data) > 0 {
		if bytes.HasPrefix(data, []byte("%PDF-")) {
			return "application/pdf"
		}
		if bytes.HasPrefix(data, []byte{0xff, 0xd8, 0xff}) {
			return "image/jpeg"
		}
		if bytes.HasPrefix(data, []byte{0x89, 0x50, 0x4e, 0x47}) {
			return "image/png"
		}
		if bytes.HasPrefix(data, []byte("GIF87a")) || bytes.HasPrefix(data, []byte("GIF89a")) {
			return "image/gif"
		}
		if bytes.HasPrefix(data, []byte("RIFF")) && len(data) > 12 && string(data[8:12]) == "WEBP" {
			return "image/webp"
		}
	}
	return ""
}

func isImageMime(mimeType string) bool {
	mimeType = strings.ToLower(strings.TrimSpace(mimeType))
	return strings.HasPrefix(mimeType, "image/")
}

func isPDFMime(mimeType, path string) bool {
	return strings.EqualFold(mimeType, "application/pdf") || strings.EqualFold(filepath.Ext(path), ".pdf")
}

func isOfficeOpenXMLAttachment(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".docx", ".xlsx", ".pptx":
		return true
	default:
		return false
	}
}

func isTextAttachment(mimeType, path string, data []byte) bool {
	mimeType = strings.ToLower(strings.TrimSpace(mimeType))
	if strings.HasPrefix(mimeType, "text/") {
		return true
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".txt", ".md", ".markdown", ".json", ".jsonl", ".yaml", ".yml", ".toml", ".xml", ".html", ".htm", ".csv", ".tsv", ".log", ".env", ".ini", ".conf", ".cfg",
		".go", ".js", ".jsx", ".ts", ".tsx", ".py", ".java", ".c", ".cc", ".cpp", ".h", ".hpp", ".rs", ".rb", ".php", ".sh", ".zsh", ".bash", ".ps1", ".sql", ".css", ".scss", ".less":
		return true
	}
	if len(data) == 0 {
		return false
	}
	if bytes.IndexByte(data[:min(len(data), 4096)], 0) >= 0 {
		return false
	}
	return utf8.Valid(data)
}

func parseInt(value string) (int, bool) {
	var result int
	if value == "" {
		return 0, false
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return 0, false
		}
		result = result*10 + int(r-'0')
	}
	return result, true
}

func sanitizeAttachmentText(data []byte) string {
	text := string(bytes.ReplaceAll(data, []byte{0}, []byte{}))
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	return text
}

func truncateRunes(value string, limit int) string {
	if limit <= 0 {
		return ""
	}
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	return string(runes[:limit]) + "\n\n[...内容已截断...]"
}

func escapeAttachmentAttribute(value string) string {
	return strings.NewReplacer("&", "&amp;", "\"", "&quot;", "<", "&lt;", ">", "&gt;").Replace(value)
}

func stableAttachmentID(path string) string {
	sum := sha1.Sum([]byte(path))
	return fmt.Sprintf("attachment-%x", sum[:8])
}

func formatBytes(size int64) string {
	const unit = 1024
	if size < unit {
		return fmt.Sprintf("%d B", size)
	}
	div, exp := int64(unit), 0
	for n := size / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(size)/float64(div), "KMGTPE"[exp])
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
- User-uploaded files may arrive as multimodal content blocks or as extracted text under <uploaded_files>; use the available form and call tools for deeper inspection only when needed.
- When information is insufficient, state the boundary and ask for the smallest useful missing artifact.
- Present security conclusions with impact, likelihood, evidence, and next verification step.

Workflow instructions:
%s`, settings.Cwd, mode.DisplayName, mode.Instructions)
}

func desktopToolsForAPI(toolList []types.Tool, cwd string) []api.ToolDefinition {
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
		description, err := tool.Description(context.Background(), nil, types.ToolOptions{Cwd: cwd})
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

func normalizeToolRepositories(repositories []ToolRepository, cwd string) []ToolRepository {
	withDefaults := defaultToolRepositories(cwd)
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
		repo.LocalPath = toolRepositorySkillDir(cwd, repo)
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

func defaultToolRepositories(cwd string) []ToolRepository {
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
		tools[i].LocalPath = toolRepositorySkillDir(cwd, tools[i])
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
	settings.ToolRepositories = normalizeToolRepositories(settings.ToolRepositories, settings.Cwd)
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
		ToolRepositories:        defaultToolRepositories(cwd),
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
