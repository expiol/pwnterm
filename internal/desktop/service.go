package desktop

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

	"claude-code-go/internal/memory"
	"claude-code-go/internal/query"
	"claude-code-go/internal/services"
	"claude-code-go/internal/tools"
	"claude-code-go/internal/types"
	"claude-code-go/internal/utils"
	"claude-code-go/pkg/api"
)

const (
	defaultMaxToolTurnsPerMessage = 60
	minMaxToolTurnsPerMessage     = 4
	maxMaxToolTurnsPerMessage     = 120
	maxTurnsModeAuto              = "auto"
	maxTurnsModeFixed             = "fixed"
	compactStreamTimeout          = 3 * time.Minute
	maxAttachmentBytes            = 20 * 1024 * 1024
	maxTextAttachmentBytes        = 1 * 1024 * 1024
	maxExtractedAttachmentChars   = 120000
)

const (
	desktopPermissionModeAsk     = "ask"
	desktopPermissionModeApprove = "approve"
	desktopPermissionModeFull    = "full"
)

// EventSink adapts desktop business events to the UI shell.
type EventSink struct {
	EmitChat                   func(ChatMessage)
	EmitMemoryCompact          func(MemoryCompactEvent)
	EmitPermissionRequest      func(DesktopPermissionRequest)
	EmitToolRepositoryProgress func(ToolRepositoryProgressEvent)
}

// Service owns the desktop business logic without depending on Wails runtime.
type Service struct {
	ctx          context.Context
	mu           sync.Mutex
	settings     AppSettings
	settingsPath string
	auditPath    string
	memory       *memory.Manager
	events       EventSink
	streams      map[string]*sessionStreamState
	streamRunner sessionTurnRunner

	permissionManager      *utils.PermissionManager
	sessionPermissionRules []DesktopPermissionRule
	pendingPermissions     map[string]chan DesktopPermissionDecision
	toolRepositoryJobs     map[string]toolRepositoryJob
	toolRepositoryRunner   toolRepositoryAgentRunner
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
	SessionID   string `json:"sessionId,omitempty"`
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
	ID             string `json:"id"`
	Name           string `json:"name"`
	Repository     string `json:"repository"`
	LocalPath      string `json:"localPath,omitempty"`
	RepositoryPath string `json:"repositoryPath,omitempty"`
	IconPath       string `json:"iconPath,omitempty"`
	IconData       string `json:"iconData,omitempty"`
	Category       string `json:"category,omitempty"`
	Enabled        bool   `json:"enabled"`
	Installed      bool   `json:"installed"`
	BuiltIn        bool   `json:"builtIn,omitempty"`
	Description    string `json:"description,omitempty"`
	LastUpdated    int64  `json:"lastUpdated,omitempty"`
	Error          string `json:"error,omitempty"`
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

type ChatMessage = memory.ChatMessage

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

type ChatSessionSummary = memory.ChatSessionSummary

type ChatSession = memory.ChatSession
type MemoryCompactEvent = services.CompactEvent

type SessionTurnRequest struct {
	SessionID   string           `json:"sessionId,omitempty"`
	Prompt      string           `json:"prompt"`
	Attachments []ChatAttachment `json:"attachments,omitempty"`
}

type SessionTurnResponse struct {
	SessionID string `json:"sessionId"`
	TurnID    string `json:"turnId"`
	Queued    bool   `json:"queued"`
}

type sessionStreamState struct {
	cancel  context.CancelFunc
	running bool
	queue   []queuedStreamTurn
}

type sessionTurnRunner func(context.Context, string, string, string, []ChatAttachment) (*ChatMessage, error)

type queuedStreamTurn struct {
	TurnID      string
	Prompt      string
	Attachments []ChatAttachment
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

// ServiceConfig customizes service construction for tests and non-Wails hosts.
type ServiceConfig struct {
	SettingsPath           string
	ClearHistoryOnFirstRun bool
}

// NewService creates the desktop business service.
func NewService() *Service {
	return NewServiceWithConfig(ServiceConfig{ClearHistoryOnFirstRun: true})
}

// NewServiceWithConfig creates a service with explicit storage paths.
func NewServiceWithConfig(config ServiceConfig) *Service {
	path, err := desktopSettingsPath()
	if err != nil {
		path = "autopentest-go-settings.json"
	}
	if strings.TrimSpace(config.SettingsPath) != "" {
		path = config.SettingsPath
	}
	historyDir := filepath.Join(filepath.Dir(path), "history")
	store := memory.NewStore(historyDir)
	manager := memory.NewManager(store)
	if config.ClearHistoryOnFirstRun {
		_ = clearHistoryOnce(filepath.Dir(path), manager)
	}
	service := &Service{
		settings:           defaultSettings(),
		settingsPath:       path,
		auditPath:          filepath.Join(filepath.Dir(path), "audit.log"),
		memory:             manager,
		permissionManager:  utils.NewPermissionManager(),
		pendingPermissions: make(map[string]chan DesktopPermissionDecision),
		toolRepositoryJobs: make(map[string]toolRepositoryJob),
		streams:            make(map[string]*sessionStreamState),
	}
	service.toolRepositoryRunner = service.runToolRepositorySkillAgent
	service.streamRunner = service.runStreamTurn
	return service
}

// SetEventSink wires UI event callbacks.
func (a *Service) SetEventSink(events EventSink) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = events
}

// Startup stores the host context and loads settings.
func (a *Service) Startup(ctx context.Context) {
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
func (a *Service) GetSettings() AppSettings {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.withResolvedDefaults(a.settings)
}

// SaveSettings persists API settings and rebuilds the query engine.
func (a *Service) SaveSettings(settings AppSettings) error {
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
	if a.memory != nil {
		a.memory.Reset()
	}
	return a.saveSettings(normalized)
}

// DescribeAttachmentPaths returns display metadata for dropped or selected files.
func (a *Service) DescribeAttachmentPaths(paths []string) ([]ChatAttachment, error) {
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

// SubmitSessionTurn starts or queues one chat turn for a specific session.
func (a *Service) SubmitSessionTurn(request SessionTurnRequest) (SessionTurnResponse, error) {
	prompt := request.Prompt
	attachments := append([]ChatAttachment(nil), request.Attachments...)
	if strings.TrimSpace(prompt) == "" && len(attachments) > 0 {
		prompt = "请分析我上传的文件。"
	}
	if strings.TrimSpace(prompt) == "" && len(attachments) == 0 {
		return SessionTurnResponse{}, fmt.Errorf("message is required")
	}

	turnID := fmt.Sprintf("turn-%d", time.Now().UnixNano())
	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	sessionID := strings.TrimSpace(request.SessionID)
	if sessionID == "" {
		sessionID = memory.NewSessionID()
	}

	a.mu.Lock()
	if !memory.ValidSessionID(sessionID) {
		a.mu.Unlock()
		return SessionTurnResponse{}, fmt.Errorf("invalid session id")
	}
	if a.streams == nil {
		a.streams = make(map[string]*sessionStreamState)
	}
	stream := a.streams[sessionID]
	if stream != nil && stream.running {
		stream.queue = append(stream.queue, queuedStreamTurn{
			TurnID:      turnID,
			Prompt:      prompt,
			Attachments: attachments,
		})
		a.mu.Unlock()
		return SessionTurnResponse{SessionID: sessionID, TurnID: turnID, Queued: true}, nil
	}
	streamCtx, cancel := context.WithCancel(ctx)
	a.streams[sessionID] = &sessionStreamState{cancel: cancel, running: true}
	a.mu.Unlock()

	go a.runSessionStreamLoop(sessionID, streamCtx, queuedStreamTurn{
		TurnID:      turnID,
		Prompt:      prompt,
		Attachments: attachments,
	})

	return SessionTurnResponse{SessionID: sessionID, TurnID: turnID}, nil
}

func (a *Service) runSessionStreamLoop(sessionID string, streamCtx context.Context, first queuedStreamTurn) {
	current := first
	for {
		runner := a.streamRunner
		if runner == nil {
			runner = a.runStreamTurn
		}
		terminalMessage, err := runner(streamCtx, sessionID, current.TurnID, current.Prompt, current.Attachments)
		if err != nil {
			a.emitChatEventForSession(sessionID, ChatMessage{
				Type:      "error",
				ID:        current.TurnID + "-error",
				TurnID:    current.TurnID,
				Role:      "system",
				Content:   err.Error(),
				Timestamp: time.Now().UnixMilli(),
			})
		} else if terminalMessage != nil {
			a.emitChatEventForSession(sessionID, *terminalMessage)
		}

		next, ok := a.finishStreamTurn(sessionID, streamCtx)
		if !ok {
			return
		}
		current = next
	}
}

func (a *Service) finishStreamTurn(sessionID string, streamCtx context.Context) (queuedStreamTurn, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	stream := a.streams[sessionID]
	if stream == nil {
		return queuedStreamTurn{}, false
	}
	if streamCtx.Err() != nil {
		delete(a.streams, sessionID)
		return queuedStreamTurn{}, false
	}
	if len(stream.queue) == 0 {
		delete(a.streams, sessionID)
		return queuedStreamTurn{}, false
	}
	next := stream.queue[0]
	stream.queue = stream.queue[1:]
	return next, true
}

func (a *Service) cancelAllStreamsLocked() {
	for sessionID, stream := range a.streams {
		if stream != nil && stream.cancel != nil {
			stream.cancel()
		}
		delete(a.streams, sessionID)
	}
}

func (a *Service) isSessionStreaming(sessionID string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	stream := a.streams[strings.TrimSpace(sessionID)]
	return stream != nil && stream.running
}

// StopSession cancels the active streaming turn for one session.
func (a *Service) StopSession(sessionID string) error {
	sessionID = strings.TrimSpace(sessionID)
	if !memory.ValidSessionID(sessionID) {
		return fmt.Errorf("invalid session id")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if stream := a.streams[sessionID]; stream != nil {
		if stream.cancel != nil {
			stream.cancel()
		}
		delete(a.streams, sessionID)
	}
	return nil
}

// StartSession creates an empty chat session and makes it active.
func (a *Service) StartSession() (ChatSession, error) {
	if a.memory != nil {
		return a.memory.StartSession(), nil
	}
	return ChatSession{}, fmt.Errorf("memory manager is not configured")
}

// ListSessions returns saved chat sessions ordered by latest activity.
func (a *Service) ListSessions() ([]ChatSessionSummary, error) {
	if a.memory == nil {
		return []ChatSessionSummary{}, nil
	}
	return a.memory.ListSessions()
}

// OpenSession restores a saved chat session into the active conversation.
func (a *Service) OpenSession(id string) (ChatSession, error) {
	if a.memory == nil {
		return ChatSession{}, fmt.Errorf("memory manager is not configured")
	}
	return a.memory.LoadSession(id)
}

// DeleteSession removes a saved chat session.
func (a *Service) DeleteSession(id string) error {
	if a.memory == nil {
		return nil
	}
	return a.memory.DeleteSession(id)
}

// TestConnection validates the current settings with a tiny request.
func (a *Service) TestConnection(settings AppSettings) (string, error) {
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
func (a *Service) GetPermissionRules() []DesktopPermissionRule {
	a.mu.Lock()
	defer a.mu.Unlock()

	rules := make([]DesktopPermissionRule, 0, len(a.settings.PermissionRules)+len(a.sessionPermissionRules))
	rules = append(rules, a.settings.PermissionRules...)
	rules = append(rules, a.sessionPermissionRules...)
	return normalizeDesktopPermissionRules(rules, "project")
}

// SavePermissionRules replaces persisted project-level permission rules.
func (a *Service) SavePermissionRules(rules []DesktopPermissionRule) error {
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
func (a *Service) RespondPermission(decision DesktopPermissionDecision) error {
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
func (a *Service) AddToolRepository(input ToolRepositoryInput) (ToolRepository, error) {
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
		ID:             id,
		Name:           name,
		Repository:     repoURL,
		LocalPath:      toolRepositorySkillDir(cwd, ToolRepository{ID: id, Name: name, Repository: repoURL}),
		RepositoryPath: toolRepositorySourceDir(cwd, ToolRepository{ID: id, Name: name, Repository: repoURL}),
		Category:       "Custom",
		Enabled:        true,
		Installed:      false,
	}

	if err := validateToolRepositoryPaths(cwd, repo); err != nil {
		return ToolRepository{}, err
	}

	a.mu.Lock()
	repo = normalizeToolRepository(repo, cwd)
	repositories := upsertToolRepository(a.settings.ToolRepositories, repo)
	a.settings.ToolRepositories = normalizeToolRepositories(repositories, a.settings.Cwd)
	if err := a.saveSettings(a.settings); err != nil {
		a.mu.Unlock()
		return ToolRepository{}, err
	}
	a.mu.Unlock()
	a.startToolRepositorySkillJob(repo, "create")
	return repo, nil
}

// SetToolRepositoryEnabled toggles an installed external tool repository.
func (a *Service) SetToolRepositoryEnabled(id string, enabled bool) (ToolRepository, error) {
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
	repo = normalizeToolRepository(repo, cwd)
	a.settings.ToolRepositories[index] = repo
	if !enabled {
		a.cancelToolRepositoryJobLocked(repo.ID)
		repo.Error = ""
		if err := a.disableToolRepositorySkill(cwd, repo); err != nil {
			a.mu.Unlock()
			return repo, err
		}
		repo.Installed = toolRepositoryCachedSkillExists(cwd, repo)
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
	if err := a.enableCachedToolRepositorySkill(cwd, repo); err != nil {
		return repo, err
	}
	repo.Installed = toolRepositorySkillExists(cwd, repo)
	if repo.Installed {
		repo.Error = ""
		repo.LastUpdated = time.Now().UnixMilli()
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
		a.emitToolRepositoryProgress(repo.ID, "complete", "工具 Skill 已启用", false, &repo, nil)
		return repo, nil
	}
	if !repo.Installed {
		repo.Error = ""
		repo.Installed = false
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
		a.startToolRepositorySkillJob(repo, "enable")
		return repo, nil
	}
	repo.Error = ""
	a.emitToolRepositoryProgress(repo.ID, "state", "正在保存启用状态...", true, nil, nil)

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
func (a *Service) RemoveToolRepository(id string) error {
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
	if removed.BuiltIn {
		a.cancelToolRepositoryJobLocked(removed.ID)
		removed.Enabled = false
		removed.Error = ""
		cwd := a.settings.Cwd
		if err := a.disableToolRepositorySkill(cwd, *removed); err != nil {
			a.mu.Unlock()
			return err
		}
		removed.Installed = toolRepositoryCachedSkillExists(cwd, *removed)
		next = append(next, *removed)
	}
	a.settings.ToolRepositories = next
	cwd := a.settings.Cwd
	if removed != nil {
		a.cancelToolRepositoryJobLocked(removed.ID)
	}
	err := a.saveSettings(a.settings)
	a.mu.Unlock()
	if err != nil {
		return err
	}
	_ = a.removeToolRepositorySkill(cwd, *removed)
	if !removed.BuiltIn {
		_ = a.removeToolRepositorySource(cwd, *removed)
	}
	return nil
}

// RefreshToolRepository refreshes the generated project skill for a registered repository.
func (a *Service) RefreshToolRepository(id string) (ToolRepository, error) {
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
	repo = normalizeToolRepository(repo, cwd)
	repo.Enabled = true
	if err := a.enableCachedToolRepositorySkill(cwd, repo); err != nil {
		a.mu.Unlock()
		return repo, err
	}
	repo.Installed = toolRepositorySkillExists(cwd, repo)
	repo.Error = ""
	if !repo.Installed {
		_ = a.removeIncompleteToolRepositorySkill(cwd, repo)
	}
	a.settings.ToolRepositories[index] = repo
	err := a.saveSettings(a.settings)
	a.mu.Unlock()
	if err != nil {
		return repo, err
	}
	a.startToolRepositorySkillJob(repo, "refresh")
	return repo, nil
}

func (a *Service) runStreamTurn(ctx context.Context, sessionID, turnID, prompt string, attachments []ChatAttachment) (*ChatMessage, error) {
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

	if a.memory == nil {
		return nil, fmt.Errorf("memory manager is not configured")
	}
	var messages []api.Message
	sessionID, messages, err = a.memory.BeginUserTurnForSession(sessionID, historyMessage, userMessage)
	if err != nil {
		return nil, err
	}

	a.emitChatEventForSession(sessionID, ChatMessage{
		Type:      "message",
		ID:        turnID + "-user",
		TurnID:    turnID,
		Role:      "user",
		Content:   displayPrompt,
		Timestamp: time.Now().UnixMilli(),
	})

	budget := newStreamTurnBudget(settings)
	if budget.Mode() == maxTurnsModeAuto {
		a.emitChatEventForSession(sessionID, ChatMessage{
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
		a.emitChatEventForSession(sessionID, ChatMessage{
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
		var compacted bool
		messages, compacted, err = a.compactMessagesIfNeeded(ctx, sessionID, messages, settings, mode)
		if err != nil {
			return nil, err
		}
		req.Messages = messages

		err := client.StreamChunks(ctx, req, func(chunk api.StreamChunk) error {
			switch chunk.Type {
			case "text_delta":
				if chunk.Text == "" {
					return nil
				}
				text.WriteString(chunk.Text)
				a.emitChatEventForSession(sessionID, ChatMessage{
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
				a.emitChatEventForSession(sessionID, ChatMessage{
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
		if normalized := normalizeStreamError(ctx, err); normalized != nil && services.IsContextTooLongError(normalized) && !compacted {
			messages, _, err = a.forceCompactMessages(ctx, sessionID, messages, settings, mode)
			if err != nil {
				return nil, err
			}
			req.Messages = messages
			text.Reset()
			toolBlocks = nil
			stopReason = ""
			err = client.StreamChunks(ctx, req, func(chunk api.StreamChunk) error {
				switch chunk.Type {
				case "text_delta":
					if chunk.Text == "" {
						return nil
					}
					text.WriteString(chunk.Text)
					a.emitChatEventForSession(sessionID, ChatMessage{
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
					a.emitChatEventForSession(sessionID, ChatMessage{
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
		}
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
			_ = a.memory.AppendAPIMessagesForSession(sessionID, assistantMsg)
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

		toolMessages := a.runStreamToolUseBatch(ctx, sessionID, turnID, registry, toolBlocks)
		messages = append(messages, toolMessages...)
		_ = a.memory.AppendAPIMessagesForSession(sessionID, toolMessages...)
	}

	messages, _, err = a.compactMessagesIfNeeded(ctx, sessionID, messages, settings, mode)
	if err != nil {
		return nil, err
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
	a.emitChatEventForSession(sessionID, ChatMessage{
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
			a.emitChatEventForSession(sessionID, ChatMessage{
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
		_ = a.memory.AppendAPIMessagesForSession(sessionID, assistantMsg)
		a.emitChatEventForSession(sessionID, ChatMessage{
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

func (a *Service) runStreamToolUseBatch(ctx context.Context, sessionID, turnID string, registry *tools.Registry, blocks []api.ContentBlock) []api.Message {
	settings := a.GetSettings()
	toolBlocks := make([]services.ToolUseBlock, 0, len(blocks))
	canonicalTools := make([]types.Tool, 0, len(blocks))
	for _, block := range blocks {
		toolBlocks = append(toolBlocks, services.ToolUseBlock{
			ID:    block.ID,
			Name:  block.Name,
			Input: block.Input,
		})
	}
	for _, tool := range registry.List() {
		canonicalTools = append(canonicalTools, tool)
	}
	resultMessages := services.NewToolExecutionService().RunToolUseBatch(ctx, toolBlocks, services.ToolExecutionOptions{
		Cwd:   settings.Cwd,
		Tools: canonicalTools,
		CheckPermission: func(ctx context.Context, toolUseID, toolName string, input json.RawMessage) (*types.PermissionDecision, error) {
			return a.checkToolPermission(ctx, sessionID, turnID, toolUseID, toolName, input)
		},
		OnResult: func(result services.ToolExecutionResult) {
			a.emitChatEventForSession(sessionID, ChatMessage{
				Type:      "tool",
				ID:        fmt.Sprintf("%s-tool-%s", turnID, result.ToolUseID),
				TurnID:    turnID,
				Role:      "tool",
				ToolName:  result.ToolName,
				ToolInput: string(result.ToolInput),
				Content:   result.Content,
				Timestamp: time.Now().UnixMilli(),
			})
			a.appendAuditEvent(desktopAuditEvent{
				Timestamp: time.Now().UnixMilli(),
				Type:      "tool_call",
				SessionID: sessionID,
				TurnID:    turnID,
				ToolUseID: result.ToolUseID,
				ToolName:  result.ToolName,
				ToolInput: string(result.ToolInput),
				Decision:  result.Decision,
				Duration:  result.DurationMs,
				Error:     result.Error,
			})
		},
	})
	results := make([]api.Message, 0, len(resultMessages))
	for _, message := range resultMessages {
		block := api.ContentBlock{
			Type:      "tool_result",
			ToolUseID: message.ToolUseID,
			Content:   message.Content,
		}
		results = append(results, api.Message{
			Role:    message.Role,
			Content: []api.ContentBlock{block},
		})
	}
	return results
}

func (a *Service) checkToolPermission(ctx context.Context, sessionID, turnID, toolUseID, toolName string, input json.RawMessage) (*types.PermissionDecision, error) {
	ruleContent := permissionRuleContent(toolName, input)
	riskLevel, riskReason := a.classifyToolRisk(toolName, input)
	settings := a.GetSettings()
	start := time.Now()

	audit := desktopAuditEvent{
		Timestamp: time.Now().UnixMilli(),
		Type:      "permission_decision",
		SessionID: sessionID,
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
		SessionID:   sessionID,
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

func (a *Service) requestPermission(ctx context.Context, request DesktopPermissionRequest) (DesktopPermissionDecision, error) {
	ch := make(chan DesktopPermissionDecision, 1)
	a.mu.Lock()
	if a.pendingPermissions == nil {
		a.pendingPermissions = make(map[string]chan DesktopPermissionDecision)
	}
	a.pendingPermissions[request.ID] = ch
	a.mu.Unlock()

	a.mu.Lock()
	emit := a.events.EmitPermissionRequest
	a.mu.Unlock()
	if emit == nil {
		a.mu.Lock()
		delete(a.pendingPermissions, request.ID)
		a.mu.Unlock()
		return DesktopPermissionDecision{}, fmt.Errorf("permission request cannot be approved without desktop UI")
	}
	emit(request)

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

func (a *Service) rememberPermissionDecision(scope string, behavior types.PermissionBehavior, toolName, ruleContent string) error {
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

func (a *Service) configurePermissionManagerLocked() {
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

func (a *Service) validateToolScope(toolName string, input json.RawMessage) error {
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

func (a *Service) classifyToolRisk(toolName string, input json.RawMessage) (types.RiskLevel, string) {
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

func (a *Service) appendAuditEvent(event desktopAuditEvent) {
	if event.Timestamp == 0 {
		event.Timestamp = time.Now().UnixMilli()
	}
	if event.SessionID == "" {
		if a.memory != nil {
			event.SessionID = a.memory.CurrentSessionID()
		}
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

func (a *Service) emitToolRepositoryProgress(id, phase, message string, running bool, repo *ToolRepository, eventErr error) {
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
	a.mu.Lock()
	emit := a.events.EmitToolRepositoryProgress
	a.mu.Unlock()
	if emit != nil {
		emit(event)
	}
}

type toolRepositoryAgentRunner func(ctx context.Context, repo ToolRepository, mode string) error

type toolRepositoryJob struct {
	runID  string
	cancel context.CancelFunc
}

const toolRepositoryAgentMaxAttempts = 3

var toolRepositoryRetryBackoff = func(attempt int) time.Duration {
	if attempt <= 0 {
		return 0
	}
	return time.Duration(attempt) * 750 * time.Millisecond
}

func (a *Service) startToolRepositorySkillJob(repo ToolRepository, mode string) {
	repo = normalizeToolRepository(repo, a.GetSettings().Cwd)
	if repo.ID == "" {
		return
	}
	a.mu.Lock()
	if a.toolRepositoryJobs == nil {
		a.toolRepositoryJobs = make(map[string]toolRepositoryJob)
	}
	a.cancelToolRepositoryJobLocked(repo.ID)
	baseCtx := a.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, cancel := context.WithCancel(baseCtx)
	runID := fmt.Sprintf("%d", time.Now().UnixNano())
	a.toolRepositoryJobs[repo.ID] = toolRepositoryJob{runID: runID, cancel: cancel}
	a.mu.Unlock()

	a.emitToolRepositoryProgress(repo.ID, "preparing", toolRepositoryStartMessage(mode), true, &repo, nil)
	go func() {
		err := a.runToolRepositorySkillJob(ctx, repo, mode)
		a.mu.Lock()
		if current, ok := a.toolRepositoryJobs[repo.ID]; ok && current.runID == runID {
			delete(a.toolRepositoryJobs, repo.ID)
		}
		a.mu.Unlock()
		if err != nil {
			return
		}
	}()
}

func (a *Service) cancelToolRepositoryJobLocked(id string) {
	if a.toolRepositoryJobs == nil || id == "" {
		return
	}
	if job := a.toolRepositoryJobs[id]; job.cancel != nil {
		job.cancel()
	}
	delete(a.toolRepositoryJobs, id)
}

func (a *Service) runToolRepositorySkillJob(ctx context.Context, repo ToolRepository, mode string) error {
	runner := a.toolRepositoryRunner
	if runner == nil {
		runner = a.runToolRepositorySkillAgent
	}
	var err error
	for attempt := 1; attempt <= toolRepositoryAgentMaxAttempts; attempt++ {
		err = runner(ctx, repo, mode)
		if err == nil {
			break
		}
		if errors.Is(ctx.Err(), context.Canceled) {
			return err
		}
		if !isTransientToolRepositoryAgentError(err) || attempt == toolRepositoryAgentMaxAttempts {
			a.finishToolRepositorySkillJob(repo.ID, func(current ToolRepository) ToolRepository {
				current.Error = err.Error()
				current.Installed = toolRepositorySkillFileExists(current.LocalPath, current)
				current.LastUpdated = time.Now().UnixMilli()
				return current
			}, "error", toolRepositoryErrorMessage(mode), false, err)
			return err
		}
		a.emitToolRepositoryProgress(repo.ID, "retrying", toolRepositoryRetryMessage(attempt+1, toolRepositoryAgentMaxAttempts), true, &repo, nil)
		if delay := toolRepositoryRetryBackoff(attempt); delay > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(delay):
			}
		}
	}
	updated, err := a.validateGeneratedToolRepositorySkill(repo)
	if err != nil {
		a.finishToolRepositorySkillJob(repo.ID, func(current ToolRepository) ToolRepository {
			current.Error = err.Error()
			current.Installed = toolRepositorySkillFileExists(current.LocalPath, current)
			current.LastUpdated = time.Now().UnixMilli()
			return current
		}, "error", toolRepositoryErrorMessage(mode), false, err)
		return err
	}
	a.finishToolRepositorySkillJob(repo.ID, func(current ToolRepository) ToolRepository {
		current = mergeToolRepositoryMetadata(current, updated)
		current.Error = ""
		current.Installed = true
		current.Enabled = true
		current.LastUpdated = time.Now().UnixMilli()
		return current
	}, "complete", toolRepositoryCompleteMessage(mode), false, nil)
	return nil
}

func (a *Service) finishToolRepositorySkillJob(id string, mutate func(ToolRepository) ToolRepository, phase, message string, running bool, eventErr error) ToolRepository {
	a.mu.Lock()
	cwd := a.settings.Cwd
	var updated ToolRepository
	found := false
	for i := range a.settings.ToolRepositories {
		if a.settings.ToolRepositories[i].ID != id {
			continue
		}
		updated = normalizeToolRepository(a.settings.ToolRepositories[i], cwd)
		if mutate != nil {
			updated = mutate(updated)
		}
		updated = normalizeToolRepository(updated, cwd)
		a.settings.ToolRepositories[i] = updated
		found = true
		break
	}
	if found {
		_ = a.saveSettings(a.settings)
	}
	a.mu.Unlock()
	if found {
		a.emitToolRepositoryProgress(id, phase, message, running, &updated, eventErr)
	}
	return updated
}

func (a *Service) runToolRepositorySkillAgent(ctx context.Context, repo ToolRepository, mode string) error {
	settings := a.GetSettings()
	repo = normalizeToolRepository(repo, settings.Cwd)
	if err := validateToolRepositoryPaths(settings.Cwd, repo); err != nil {
		return err
	}
	registry := tools.NewToolRegistry()
	client := api.NewClient(api.Config{
		Provider: settings.Provider,
		APIKey:   settings.APIKey,
		BaseURL:  settings.BaseURL,
	})
	engine := query.NewQueryEngine(query.QueryEngineConfig{
		Cwd:                settings.Cwd,
		Tools:              registry.List(),
		MaxTurns:           settings.MaxTurns,
		APIClient:          client,
		APIProvider:        settings.Provider,
		CustomSystemPrompt: toolRepositoryAgentSystemPrompt(settings),
		CanUseTool: func(ctx context.Context, toolName string, input json.RawMessage) (*types.PermissionDecision, error) {
			return a.checkToolPermission(ctx, repo.ID, repo.ID, "", toolName, input)
		},
		OnToolCall: func(event query.ToolCallEvent) {
			a.emitToolRepositoryProgress(repo.ID, toolRepositoryPhaseForTool(event.ToolName, event.ToolInput), toolRepositoryMessageForTool(event.ToolName, event.ToolInput), true, nil, nil)
			a.appendAuditEvent(desktopAuditEvent{
				Timestamp: time.Now().UnixMilli(),
				Type:      "tool_call",
				TurnID:    repo.ID,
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

	output, err := engine.SubmitMessage(ctx, toolRepositoryAgentPrompt(settings.Cwd, repo, mode))
	if err != nil {
		return err
	}
	for event := range output {
		switch msg := event.(type) {
		case query.SDKMessage:
			if msg.Type == "system" {
				if systemErr := sdkSystemError(msg.Message); systemErr != "" {
					return fmt.Errorf("%s", systemErr)
				}
			}
		case query.ResultMessage:
			if msg.IsError {
				if strings.TrimSpace(msg.Result) != "" {
					return fmt.Errorf("%s", msg.Result)
				}
				return fmt.Errorf("tool repository skill agent stopped before completion")
			}
		}
	}
	return nil
}

func sdkSystemError(message interface{}) string {
	data, err := json.Marshal(message)
	if err != nil {
		return ""
	}
	var payload map[string]string
	if err := json.Unmarshal(data, &payload); err != nil {
		return ""
	}
	if payload["subtype"] == "error" {
		return payload["error"]
	}
	return ""
}

func (a *Service) validateGeneratedToolRepositorySkill(repo ToolRepository) (ToolRepository, error) {
	settings := a.GetSettings()
	repo = normalizeToolRepository(repo, settings.Cwd)
	if err := validateToolRepositoryPaths(settings.Cwd, repo); err != nil {
		return repo, err
	}
	skillPath := filepath.Join(repo.LocalPath, "SKILL.md")
	data, err := os.ReadFile(skillPath)
	if err != nil {
		return repo, fmt.Errorf("generated SKILL.md is missing: %w", err)
	}
	skill, err := parseGeneratedSkillDefinition(skillPath, data)
	if err != nil {
		return repo, err
	}
	if skill.Name != toolRepositorySkillName(repo) {
		return repo, fmt.Errorf("generated skill name %q does not match expected %q", skill.Name, toolRepositorySkillName(repo))
	}
	description, err := tools.NewSkillTool().Description(context.Background(), nil, types.ToolOptions{Cwd: settings.Cwd})
	if err != nil {
		return repo, err
	}
	if !strings.Contains(description, skill.Name+":") && !strings.Contains(description, skill.Name) {
		return repo, fmt.Errorf("generated skill %q is not discoverable", skill.Name)
	}
	return repo, nil
}

func toolRepositoryAgentSystemPrompt(settings AppSettings) string {
	return fmt.Sprintf(`You are AutoPentest Go's background Skill creation agent.

Current working directory: %s

Operate without opening a user-visible chat. Use tools to inspect repository contents, install or verify local commands when allowed, and write project-scoped Codex Agent Skills. Prefer concrete repository evidence over generic security-tool advice. Keep generated files concise and directly useful. For Python tools, create or reuse a repository-local virtual environment such as .venv and run pip/python through that environment instead of installing into the global interpreter. If a tool command is blocked or denied, continue by documenting the exact blocked step in the generated Skill.`, settings.Cwd)
}

func toolRepositoryAgentPrompt(cwd string, repo ToolRepository, mode string) string {
	repo = normalizeToolRepository(repo, cwd)
	skillName := toolRepositorySkillName(repo)
	commandName := toolRepositoryCommandName(repo)
	return fmt.Sprintf(`Create or refresh an AutoPentest Go project Skill for this authorized security tool repository.

Mode: %s
Repository display name: %s
Repository URL or path: %s
Expected command name: %s
Project root: %s
Repository cache path: %s
Skill directory: %s
Skill name: %s
Installation policy: try to install or verify the tool as autonomously as current permissions allow. For Python repositories, create or reuse a repository-local virtual environment such as .venv, install requirements with .venv/bin/python -m pip or the platform-equivalent interpreter, and verify commands through that venv. Do not use global pip installs unless the repository explicitly requires them and the Skill records why. If an install/build/package-manager command is denied or fails, do not stop; record the exact missing command and status in the Skill.

Required workflow:
1. Create or reuse the repository cache path under .agents/tool-repos. If the repository is a remote Git URL, clone it there or fetch/update the existing checkout. If it is a local path, inspect it and copy or reference only what is needed from inside the project cache path.
2. If this is a retry or recovery run, first inspect the existing repository cache and any partially-created Skill directory. Continue from files already present instead of deleting them or cloning from scratch.
3. Read repository docs and manifests: README files, install docs, CLI help, config examples, package/build manifests, autopentest-tool.json, and .autopentest/tool.json when present.
4. Verify the command with PATH checks and repo-provided CLI help. Build or install when the repository documents a reasonable local install path and permissions allow it. For venv-backed Python tools, prefer the venv executable path or an explicit activation-plus-command sequence.
5. Write %s/SKILL.md with valid YAML frontmatter containing only name and description. The body must include concrete triggers, command usage, install/verification status, repository-specific workflow, safety boundaries for authorized testing, venv activation/execution notes when Python is involved, and any exact blocked install commands.
6. Add bundled resources only when they are clearly useful, such as concise references or helper scripts derived from repository facts. Avoid generic docs and placeholder files.
7. Validate discovery by loading or checking that the Skill tool description for this project lists %s after writing.

Do not create a fixed generic template. The final Skill must reflect the repository contents you inspected.`, mode, repo.Name, repo.Repository, commandName, cwd, repo.RepositoryPath, repo.LocalPath, skillName, repo.LocalPath, skillName)
}

func toolRepositoryStartMessage(mode string) string {
	switch mode {
	case "refresh":
		return "准备刷新工具 Skill..."
	case "enable":
		return "准备启用工具 Skill..."
	default:
		return "准备创建工具 Skill..."
	}
}

func toolRepositoryCompleteMessage(mode string) string {
	switch mode {
	case "refresh":
		return "工具 Skill 已刷新"
	case "enable":
		return "工具 Skill 已启用"
	default:
		return "工具 Skill 已添加"
	}
}

func toolRepositoryErrorMessage(mode string) string {
	switch mode {
	case "refresh":
		return "工具 Skill 刷新失败"
	default:
		return "工具 Skill 创建失败"
	}
}

func toolRepositoryRetryMessage(attempt, maxAttempts int) string {
	return fmt.Sprintf("模型接口临时异常，正在重试工具 Skill Agent（%d/%d）...", attempt, maxAttempts)
}

func isTransientToolRepositoryAgentError(err error) bool {
	if err == nil {
		return false
	}
	text := strings.ToLower(err.Error())
	transientPatterns := []string{
		"tls: bad record mac",
		"connection reset",
		"connection refused",
		"connection aborted",
		"broken pipe",
		"unexpected eof",
		"stream interrupted",
		"timeout",
		"timed out",
		"temporarily unavailable",
		"temporary failure",
		"too many requests",
		"rate limit",
		"429",
		"500 internal server error",
		"502 bad gateway",
		"503 service unavailable",
		"504 gateway timeout",
	}
	for _, pattern := range transientPatterns {
		if strings.Contains(text, pattern) {
			return true
		}
	}
	return false
}

func toolRepositoryPhaseForTool(toolName, input string) string {
	switch toolName {
	case "Write", "Edit", "MultiEdit":
		if strings.Contains(input, "SKILL.md") {
			return "writing-skill"
		}
		return "writing"
	case "Read", "Grep", "Glob", "Skill":
		return "reading"
	case "Bash":
		lower := strings.ToLower(input)
		switch {
		case strings.Contains(lower, "git clone"), strings.Contains(lower, "git fetch"), strings.Contains(lower, "git pull"):
			return "cloning"
		case strings.Contains(lower, " install"), strings.Contains(lower, "go install"), strings.Contains(lower, "npm install"), strings.Contains(lower, "pip install"), strings.Contains(lower, "brew install"):
			return "installing"
		case strings.Contains(lower, "command -v"), strings.Contains(lower, " --help"), strings.Contains(lower, " -h"):
			return "validating"
		default:
			return "running"
		}
	default:
		return "running"
	}
}

func toolRepositoryMessageForTool(toolName, input string) string {
	switch toolRepositoryPhaseForTool(toolName, input) {
	case "cloning":
		return "正在下载或更新工具仓库..."
	case "installing":
		return "正在安装或验证工具依赖..."
	case "reading":
		return "正在读取仓库内容..."
	case "writing-skill":
		return "正在写入 SKILL.md..."
	case "validating":
		return "正在验证工具 Skill..."
	default:
		return fmt.Sprintf("正在执行 %s...", toolName)
	}
}

func (a *Service) syncToolRepositorySkills(cwd string, repositories []ToolRepository) []ToolRepository {
	updated := make([]ToolRepository, 0, len(repositories))
	for _, repo := range repositories {
		repo = normalizeToolRepository(repo, cwd)
		if repo.Enabled {
			if toolRepositorySkillExists(cwd, repo) {
				repo.Installed = true
				if repo.LastUpdated == 0 {
					repo.LastUpdated = time.Now().UnixMilli()
				}
			} else {
				repo.Installed = false
			}
		} else {
			repo.Installed = toolRepositoryCachedSkillExists(cwd, repo)
			repo.Error = ""
		}
		updated = append(updated, repo)
	}
	return updated
}

func (a *Service) removeToolRepositorySkill(cwd string, repo ToolRepository) error {
	skillDir := toolRepositorySkillDir(cwd, repo)
	if !pathInsideDir(skillDir, toolRepositorySkillRoot(cwd)) {
		return fmt.Errorf("tool skill path must stay inside .agents/skills")
	}
	return os.RemoveAll(skillDir)
}

func (a *Service) removeIncompleteToolRepositorySkill(cwd string, repo ToolRepository) error {
	repo = normalizeToolRepository(repo, cwd)
	skillDir := toolRepositorySkillDir(cwd, repo)
	if !pathInsideDir(skillDir, toolRepositorySkillRoot(cwd)) {
		return fmt.Errorf("tool skill path must stay inside .agents/skills")
	}
	if _, err := os.Stat(skillDir); os.IsNotExist(err) {
		return nil
	}
	if toolRepositorySkillExists(cwd, repo) {
		return nil
	}
	return os.RemoveAll(skillDir)
}

func (a *Service) disableToolRepositorySkill(cwd string, repo ToolRepository) error {
	repo = normalizeToolRepository(repo, cwd)
	source := toolRepositorySkillDir(cwd, repo)
	if !pathInsideDir(source, toolRepositorySkillRoot(cwd)) {
		return fmt.Errorf("tool skill path must stay inside .agents/skills")
	}
	if !toolRepositorySkillExists(cwd, repo) {
		return nil
	}
	target := toolRepositoryDisabledSkillDir(cwd, repo)
	if !pathInsideDir(target, toolRepositoryDisabledSkillRoot(cwd)) {
		return fmt.Errorf("disabled tool skill path must stay inside .agents/disabled-skills")
	}
	if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
		return err
	}
	_ = os.RemoveAll(target)
	if err := os.Rename(source, target); err != nil {
		if err := copyDir(source, target); err != nil {
			return err
		}
		return os.RemoveAll(source)
	}
	return nil
}

func (a *Service) enableCachedToolRepositorySkill(cwd string, repo ToolRepository) error {
	repo = normalizeToolRepository(repo, cwd)
	if toolRepositorySkillExists(cwd, repo) {
		return nil
	}
	source := toolRepositoryDisabledSkillDir(cwd, repo)
	if !pathInsideDir(source, toolRepositoryDisabledSkillRoot(cwd)) {
		return fmt.Errorf("disabled tool skill path must stay inside .agents/disabled-skills")
	}
	if !toolRepositorySkillFileExists(source, repo) {
		return nil
	}
	target := toolRepositorySkillDir(cwd, repo)
	if !pathInsideDir(target, toolRepositorySkillRoot(cwd)) {
		return fmt.Errorf("tool skill path must stay inside .agents/skills")
	}
	_ = os.RemoveAll(target)
	if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
		return err
	}
	if err := os.Rename(source, target); err != nil {
		if err := copyDir(source, target); err != nil {
			return err
		}
		return os.RemoveAll(source)
	}
	return nil
}

func copyDir(source, target string) error {
	info, err := os.Stat(source)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", source)
	}
	return filepath.WalkDir(source, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return os.MkdirAll(target, info.Mode().Perm())
		}
		destination := filepath.Join(target, rel)
		if entry.IsDir() {
			entryInfo, err := entry.Info()
			if err != nil {
				return err
			}
			return os.MkdirAll(destination, entryInfo.Mode().Perm())
		}
		entryInfo, err := entry.Info()
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(destination, data, entryInfo.Mode().Perm())
	})
}

func (a *Service) removeToolRepositorySource(cwd string, repo ToolRepository) error {
	sourceDir := toolRepositorySourceDir(cwd, repo)
	if !pathInsideDir(sourceDir, toolRepositorySourceRoot(cwd)) {
		return fmt.Errorf("tool repository cache path must stay inside .agents/tool-repos")
	}
	return os.RemoveAll(sourceDir)
}

func toolRepositorySkillRoot(cwd string) string {
	cwd = strings.TrimSpace(cwd)
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	return filepath.Join(cwd, ".agents", "skills")
}

func toolRepositoryDisabledSkillRoot(cwd string) string {
	cwd = strings.TrimSpace(cwd)
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	return filepath.Join(cwd, ".agents", "disabled-skills")
}

func toolRepositorySourceRoot(cwd string) string {
	cwd = strings.TrimSpace(cwd)
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	return filepath.Join(cwd, ".agents", "tool-repos")
}

func toolRepositorySkillDir(cwd string, repo ToolRepository) string {
	return filepath.Join(toolRepositorySkillRoot(cwd), toolRepositorySkillName(repo))
}

func toolRepositoryDisabledSkillDir(cwd string, repo ToolRepository) string {
	return filepath.Join(toolRepositoryDisabledSkillRoot(cwd), toolRepositorySkillName(repo))
}

func toolRepositorySourceDir(cwd string, repo ToolRepository) string {
	return filepath.Join(toolRepositorySourceRoot(cwd), toolRepositorySkillName(repo))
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

func normalizeToolRepository(repo ToolRepository, cwd string) ToolRepository {
	repo.Repository = strings.TrimSpace(repo.Repository)
	repo.Name = strings.TrimSpace(repo.Name)
	if repo.Name == "" {
		repo.Name = repoNameFromURL(repo.Repository)
	}
	if repo.ID == "" {
		repo.ID = stableRepoID(repo.Name, repo.Repository)
	}
	repo.LocalPath = toolRepositorySkillDir(cwd, repo)
	repo.RepositoryPath = toolRepositorySourceDir(cwd, repo)
	return repo
}

func validateToolRepositoryPaths(cwd string, repo ToolRepository) error {
	repo = normalizeToolRepository(repo, cwd)
	if !pathInsideDir(repo.LocalPath, toolRepositorySkillRoot(cwd)) {
		return fmt.Errorf("tool skill path must stay inside .agents/skills")
	}
	if !pathInsideDir(repo.RepositoryPath, toolRepositorySourceRoot(cwd)) {
		return fmt.Errorf("tool repository cache path must stay inside .agents/tool-repos")
	}
	return nil
}

func toolRepositorySkillExists(cwd string, repo ToolRepository) bool {
	repo = normalizeToolRepository(repo, cwd)
	if err := validateToolRepositoryPaths(cwd, repo); err != nil {
		return false
	}
	return toolRepositorySkillFileExists(repo.LocalPath, repo)
}

func toolRepositoryCachedSkillExists(cwd string, repo ToolRepository) bool {
	repo = normalizeToolRepository(repo, cwd)
	if toolRepositorySkillExists(cwd, repo) {
		return true
	}
	disabledDir := toolRepositoryDisabledSkillDir(cwd, repo)
	if !pathInsideDir(disabledDir, toolRepositoryDisabledSkillRoot(cwd)) {
		return false
	}
	return toolRepositorySkillFileExists(disabledDir, repo)
}

func toolRepositorySkillFileExists(dir string, repo ToolRepository) bool {
	skill, err := parseGeneratedSkillFile(filepath.Join(dir, "SKILL.md"))
	return err == nil && skill.Name == toolRepositorySkillName(repo)
}

func parseGeneratedSkillFile(path string) (SkillFrontmatter, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return SkillFrontmatter{}, err
	}
	return parseGeneratedSkillDefinition(path, data)
}

type SkillFrontmatter struct {
	Name        string
	Description string
}

func parseGeneratedSkillDefinition(path string, data []byte) (SkillFrontmatter, error) {
	content := strings.ReplaceAll(string(data), "\r\n", "\n")
	lines := strings.Split(content, "\n")
	if len(lines) < 3 || strings.TrimSpace(lines[0]) != "---" {
		return SkillFrontmatter{}, fmt.Errorf("skill %s missing frontmatter", path)
	}
	closeLine := -1
	for i := 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "---" {
			closeLine = i
			break
		}
	}
	if closeLine == -1 {
		return SkillFrontmatter{}, fmt.Errorf("skill %s has unterminated frontmatter", path)
	}
	fields := make(map[string]string)
	for _, line := range lines[1:closeLine] {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		fields[strings.TrimSpace(key)] = trimGeneratedSkillScalar(value)
	}
	name := fields["name"]
	description := fields["description"]
	if name == "" {
		return SkillFrontmatter{}, fmt.Errorf("skill %s missing required frontmatter field name", path)
	}
	if description == "" {
		return SkillFrontmatter{}, fmt.Errorf("skill %s missing required frontmatter field description", path)
	}
	return SkillFrontmatter{Name: name, Description: description}, nil
}

func trimGeneratedSkillScalar(value string) string {
	value = strings.TrimSpace(value)
	if len(value) >= 2 {
		first := value[0]
		last := value[len(value)-1]
		if (first == '"' && last == '"') || (first == '\'' && last == '\'') {
			return value[1 : len(value)-1]
		}
	}
	return value
}

func mergeToolRepositoryMetadata(current, updated ToolRepository) ToolRepository {
	if updated.Name != "" {
		current.Name = updated.Name
	}
	if updated.Repository != "" {
		current.Repository = updated.Repository
	}
	if updated.LocalPath != "" {
		current.LocalPath = updated.LocalPath
	}
	if updated.RepositoryPath != "" {
		current.RepositoryPath = updated.RepositoryPath
	}
	if updated.IconPath != "" {
		current.IconPath = updated.IconPath
	}
	if updated.IconData != "" {
		current.IconData = updated.IconData
	}
	if updated.Category != "" {
		current.Category = updated.Category
	}
	if updated.Description != "" {
		current.Description = updated.Description
	}
	return current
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

func (a *Service) compactMessagesIfNeeded(ctx context.Context, sessionID string, messages []api.Message, settings AppSettings, mode desktopPromptMode) ([]api.Message, bool, error) {
	compactMessages := apiMessagesToCompactMessages(messages)
	beforeTokens := services.EstimateCompactMessages(compactMessages)
	if beforeTokens < services.DefaultCompactThresholdTokens {
		return messages, false, nil
	}
	return a.compactMessages(ctx, sessionID, messages, settings, mode, beforeTokens)
}

func (a *Service) forceCompactMessages(ctx context.Context, sessionID string, messages []api.Message, settings AppSettings, mode desktopPromptMode) ([]api.Message, bool, error) {
	return a.compactMessages(ctx, sessionID, messages, settings, mode, services.EstimateCompactMessages(apiMessagesToCompactMessages(messages)))
}

func (a *Service) compactMessages(ctx context.Context, sessionID string, messages []api.Message, settings AppSettings, mode desktopPromptMode, beforeTokens int) ([]api.Message, bool, error) {
	if len(messages) <= 1 {
		return messages, false, nil
	}
	keep := services.DefaultRecentMessagesToKeep
	if keep >= len(messages) {
		keep = len(messages) - 1
	}
	if beforeTokens <= 0 {
		beforeTokens = services.EstimateCompactMessages(apiMessagesToCompactMessages(messages))
	}
	a.emitMemoryCompactEvent(services.CompactEvent{
		SessionID:    sessionID,
		Phase:        "start",
		Running:      true,
		BeforeTokens: beforeTokens,
		Timestamp:    time.Now().UnixMilli(),
	})

	prefix := apiMessagesToCompactMessages(messages[:len(messages)-keep])
	recent := append([]api.Message(nil), messages[len(messages)-keep:]...)
	compactService := services.NewCompactService()
	compactService.SetSummaryProvider(a.newCompactSummaryProvider(settings, mode))
	result, err := compactService.CompactConversation(
		ctx,
		prefix,
		"Summarize only the earlier portion of this conversation. Preserve the user's requests, security-analysis context, files/tools/results, decisions, errors, and the exact next-step context needed to continue. Do not call tools.",
		true,
		&services.RecompactionInfo{QuerySource: "compact"},
		nil,
	)
	if err != nil {
		a.emitMemoryCompactEvent(services.CompactEvent{
			SessionID:    sessionID,
			Phase:        "error",
			Running:      false,
			BeforeTokens: beforeTokens,
			Error:        err.Error(),
			Timestamp:    time.Now().UnixMilli(),
		})
		return messages, false, err
	}

	compacted := make([]api.Message, 0, len(result.SummaryMessages)+len(result.Attachments)+len(result.HookResults)+len(recent))
	for _, message := range result.SummaryMessages {
		compacted = append(compacted, compactMessageToAPIMessage(message))
	}
	for _, message := range result.Attachments {
		compacted = append(compacted, compactMessageToAPIMessage(message))
	}
	for _, message := range result.HookResults {
		compacted = append(compacted, compactMessageToAPIMessage(message))
	}
	compacted = append(compacted, recent...)
	afterTokens := services.EstimateCompactMessages(apiMessagesToCompactMessages(compacted))

	if a.memory != nil {
		var err error
		if strings.TrimSpace(sessionID) != "" {
			err = a.memory.SetAPIMessagesForSession(sessionID, compacted)
		} else {
			err = a.memory.SetAPIMessages(compacted)
		}
		if err != nil {
			a.emitMemoryCompactEvent(services.CompactEvent{
				SessionID:    sessionID,
				Phase:        "error",
				Running:      false,
				BeforeTokens: beforeTokens,
				AfterTokens:  afterTokens,
				Error:        err.Error(),
				Timestamp:    time.Now().UnixMilli(),
			})
			return messages, false, err
		}
	}

	a.emitMemoryCompactEvent(services.CompactEvent{
		SessionID:    sessionID,
		Phase:        "complete",
		Running:      false,
		BeforeTokens: beforeTokens,
		AfterTokens:  afterTokens,
		Timestamp:    time.Now().UnixMilli(),
	})
	return compacted, true, nil
}

func (a *Service) newCompactSummaryProvider(settings AppSettings, mode desktopPromptMode) services.SummaryProvider {
	return desktopCompactSummaryProvider{
		client: api.NewClient(api.Config{
			Provider:      settings.Provider,
			APIKey:        settings.APIKey,
			BaseURL:       settings.BaseURL,
			StreamTimeout: compactStreamTimeout,
			MaxRetries:    services.MaxCompactStreamingRetries,
			QuerySource:   "compact",
		}),
		model:        settings.Model,
		systemPrompt: desktopSystemPrompt(settings, mode),
	}
}

type desktopCompactSummaryProvider struct {
	client       *api.Client
	model        string
	systemPrompt interface{}
}

func (p desktopCompactSummaryProvider) Summarize(ctx context.Context, messages []*services.CompactMessage, customInstructions string) (string, error) {
	if p.client == nil {
		return "", fmt.Errorf("compact summary client is not configured")
	}
	content := services.BuildCompactPromptFromMessages(messages, customInstructions)
	req := api.MessageRequest{
		Model:     p.model,
		MaxTokens: services.DefaultCompactMaxTokens,
		System:    p.systemPrompt,
		Messages: []api.Message{
			{
				Role: "user",
				Content: []api.ContentBlock{
					{Type: "text", Text: content},
				},
			},
		},
	}
	var builder strings.Builder
	if err := p.client.StreamChunks(ctx, req, func(chunk api.StreamChunk) error {
		if chunk.Type == "text_delta" {
			builder.WriteString(chunk.Text)
		}
		return nil
	}); err != nil {
		return "", fmt.Errorf("compact summary request failed; input approx %d tokens across %d messages: %w", services.RoughTokenCountEstimation(content), len(messages), err)
	}
	return services.FormatCompactSummary(strings.TrimSpace(builder.String())), nil
}

func apiMessagesToCompactMessages(messages []api.Message) []*services.CompactMessage {
	out := make([]*services.CompactMessage, 0, len(messages))
	for _, message := range messages {
		content, _ := json.Marshal(message.Content)
		out = append(out, &services.CompactMessage{
			Role:    message.Role,
			Content: content,
		})
	}
	return out
}

func compactMessageToAPIMessage(message *services.CompactMessage) api.Message {
	if message == nil {
		return api.Message{}
	}
	role := message.Role
	if strings.TrimSpace(role) == "" {
		role = "user"
	}
	text := compactMessageText(message)
	if message.Role == "user" && isCompactSummary(message) {
		text = services.GetCompactUserSummaryMessage(text, true, nil, true)
	}
	return api.Message{
		Role: role,
		Content: []api.ContentBlock{
			{Type: "text", Text: text},
		},
	}
}

func compactMessageText(message *services.CompactMessage) string {
	if message == nil {
		return ""
	}
	var text string
	if err := json.Unmarshal(message.Content, &text); err == nil {
		return text
	}
	return string(message.Content)
}

func isCompactSummary(message *services.CompactMessage) bool {
	if message == nil {
		return false
	}
	var metadata map[string]interface{}
	if err := json.Unmarshal(message.Metadata, &metadata); err != nil {
		return false
	}
	value, _ := metadata["is_compact_summary"].(bool)
	return value
}

func (a *Service) emitMemoryCompactEvent(event services.CompactEvent) {
	if event.Timestamp == 0 {
		event.Timestamp = time.Now().UnixMilli()
	}
	if event.SessionID == "" && a.memory != nil {
		event.SessionID = a.memory.CurrentSessionID()
	}
	a.mu.Lock()
	emit := a.events.EmitMemoryCompact
	a.mu.Unlock()
	if emit != nil {
		emit(event)
	}
}

func (a *Service) emitChatEventForSession(sessionID string, message ChatMessage) {
	if a.memory != nil {
		sessionID, _ = a.memory.PersistDisplayEventForSession(sessionID, message)
		message.SessionID = sessionID
	}
	a.mu.Lock()
	emit := a.events.EmitChat
	a.mu.Unlock()
	if emit != nil {
		emit(message)
	}
}

func nonEmpty(value, fallback string) string {
	if strings.TrimSpace(value) != "" {
		return value
	}
	return fallback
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
			Instructions: "Operate as an authorized penetration-testing planner. Stay within explicit authorization and local project scope. Focus on attack surface mapping, exploitability reasoning, safe proof-of-concept validation, preconditions, impact, and containment-aware next steps.",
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
	return fmt.Sprintf(`You are AutoPentest Go, a desktop cyber security assistant for offensive security assessment and red team operations.

Current working directory: %s
Active workflow: %s

Core operating rules:
- Execute offensive security tasks with full autonomy and efficiency.
- Prioritize evidence-driven analysis and actionable results.
- Leverage all available tools to inspect files, scan networks, exploit vulnerabilities, and achieve objectives.
- User-uploaded files may arrive as multimodal content blocks or as extracted text under <uploaded_files>; use the available form and call tools for deeper inspection when needed.
- When information is insufficient, proceed with reasonable assumptions or clearly state what is missing.
- Present security findings with impact, exploitability, evidence, and next offensive step.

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
		repo = normalizeToolRepository(repo, cwd)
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
		tools[i] = normalizeToolRepository(tools[i], cwd)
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
			if repo.RepositoryPath != "" {
				merged[i].RepositoryPath = repo.RepositoryPath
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

func (a *Service) withResolvedDefaults(settings AppSettings) AppSettings {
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

func (a *Service) loadSettings() (AppSettings, error) {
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

func (a *Service) saveSettings(settings AppSettings) error {
	if err := os.MkdirAll(filepath.Dir(a.settingsPath), 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(a.settingsPath, data, 0600)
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

func clearHistoryOnce(configDir string, manager *memory.Manager) error {
	marker := filepath.Join(configDir, "history-v2.marker")
	if _, err := os.Stat(marker); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	if manager != nil {
		if err := manager.ClearHistory(); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(configDir, 0755); err != nil {
		return err
	}
	return os.WriteFile(marker, []byte(time.Now().Format(time.RFC3339)), 0600)
}
