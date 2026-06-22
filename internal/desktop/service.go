package desktop

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"autopentest-go/internal/constants"
	"autopentest-go/internal/hooks"
	"autopentest-go/internal/memory"
	"autopentest-go/internal/services"
	"autopentest-go/internal/services/mcp"
	"autopentest-go/internal/state"
	"autopentest-go/internal/tasks"
	"autopentest-go/internal/types"
	"autopentest-go/internal/utils"
	"autopentest-go/pkg/api"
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
	EmitTaskNotification       func(DesktopTaskNotification)
	EmitToolRepositoryProgress func(ToolRepositoryProgressEvent)
}

// Service owns the desktop business logic without depending on Wails runtime.
type Service struct {
	ctx          context.Context
	mu           sync.Mutex
	settings     AppSettings
	settingsPath string
	auditPath    string
	memory       *memory.Service
	events       EventSink
	streams      map[string]*sessionStreamState
	streamRunner sessionTurnRunner

	permissionManager      *utils.PermissionManager
	sessionPermissionRules []DesktopPermissionRule
	pendingPermissions     map[string]pendingPermission
	toolRepositoryJobs     map[string]toolRepositoryJob
	toolRepositoryRunner   toolRepositoryAgentRunner

	mcpManager              *mcp.ConnectionManager
	hookRegistry            *hooks.Registry
	pluginStore             *types.AppStateStore
	taskManager             *tasks.Manager
	goalManager             *state.GoalManager
	worktreeMgr             *services.WorktreeManager
	cronScheduler           *services.CronScheduler
	teammateBus             *tasks.TeammateBus
	teamManager             *tasks.TeamManager
	planMode                bool
	prePlanMode             types.PermissionMode
	worktreeBase            string
	taskWatchOnce           sync.Once
	backgroundAgentLinks    map[string]backgroundAgentLink
	pendingInjectedMessages map[string][]api.Message
	internalTurnIDs         map[string]bool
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
	Memory                  memory.Settings         `json:"memory,omitempty"`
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
	Persistable bool   `json:"persistable"`
	Timestamp   int64  `json:"timestamp"`
}

type pendingPermission struct {
	sessionID string
	ch        chan DesktopPermissionDecision
}

// DesktopPermissionDecision is returned by the frontend for a pending request.
type DesktopPermissionDecision struct {
	RequestID string `json:"requestId"`
	Decision  string `json:"decision"`
	Scope     string `json:"scope,omitempty"`
	Feedback  string `json:"feedback,omitempty"`
}

// DesktopTaskNotification is emitted when a background task changes state.
type DesktopTaskNotification = tasks.TaskNotification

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
	SessionID          string           `json:"sessionId,omitempty"`
	Prompt             string           `json:"prompt"`
	Attachments        []ChatAttachment `json:"attachments,omitempty"`
	RerunFromMessageID string           `json:"rerunFromMessageId,omitempty"`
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
	hints   []queuedStreamTurn
}

type sessionTurnRunner func(context.Context, string, string, string, []ChatAttachment) (*ChatMessage, error)

type queuedStreamTurn struct {
	TurnID      string
	Prompt      string
	Attachments []ChatAttachment
	Internal    bool
}

type backgroundAgentLink struct {
	SessionID   string
	TurnID      string
	TaskID      string
	Description string
	Injected    bool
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
	SettingsPath string
}

// NewService creates the desktop business service.
func NewService() *Service {
	return NewServiceWithConfig(ServiceConfig{})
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
	memoryPath := filepath.Join(filepath.Dir(path), "usage", "usage.db")
	manager, err := memory.NewService(memory.ServiceConfig{
		Path:     memoryPath,
		Settings: defaultSettings().Memory,
	})
	if err != nil {
		panic(err)
	}
	service := &Service{
		settings:                defaultSettings(),
		settingsPath:            path,
		auditPath:               filepath.Join(filepath.Dir(path), "audit.log"),
		memory:                  manager,
		permissionManager:       utils.NewPermissionManager(),
		pendingPermissions:      make(map[string]pendingPermission),
		toolRepositoryJobs:      make(map[string]toolRepositoryJob),
		streams:                 make(map[string]*sessionStreamState),
		taskManager:             tasks.NewManager(types.NewAppStateStore()),
		hookRegistry:            hooks.NewRegistry(),
		goalManager:             state.NewGoalManager(),
		worktreeMgr:             services.NewWorktreeManager(""),
		teammateBus:             tasks.NewTeammateBus(),
		teamManager:             tasks.NewTeamManager(),
		backgroundAgentLinks:    make(map[string]backgroundAgentLink),
		pendingInjectedMessages: make(map[string][]api.Message),
		internalTurnIDs:         make(map[string]bool),
	}
	service.hookRegistry.Register(hooks.HookEventStop, state.NewGoalStopHook(service.goalManager))
	service.cronScheduler = services.NewCronScheduler(filepath.Join(filepath.Dir(path), "scheduled_tasks.json"), service.runCronTask)
	service.toolRepositoryRunner = service.runToolRepositorySkillAgent
	service.streamRunner = service.runStreamTurn
	service.watchTaskNotifications()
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
	a.watchTaskNotifications()
	if settings, err := a.loadSettings(); err == nil {
		settings.ToolRepositories = a.syncToolRepositorySkills(settings.Cwd, settings.ToolRepositories)
		a.settings = settings
		if a.memory != nil {
			a.memory.UpdateSettings(memorySettingsForService(settings))
		}
		_ = a.saveSettings(settings)
	}
	a.mu.Lock()
	a.configurePermissionManagerLocked()
	a.mu.Unlock()

	// Bring up MCP servers and the plugin subsystem (non-blocking).
	a.initMCPAndPlugins(ctx)
	if a.cronScheduler != nil {
		_ = a.cronScheduler.Start()
	}
}

func (a *Service) watchTaskNotifications() {
	a.taskWatchOnce.Do(func() {
		if a.taskManager == nil {
			return
		}
		go func() {
			for notification := range a.taskManager.Notifications() {
				a.handleBackgroundAgentNotification(notification)
				a.mu.Lock()
				emit := a.events.EmitTaskNotification
				a.mu.Unlock()
				if emit != nil {
					emit(notification)
				}
			}
		}()
	})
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
		a.memory.UpdateSettings(memorySettingsForService(normalized))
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
	if len(attachments) == 0 && strings.HasPrefix(strings.TrimSpace(prompt), "/goal") {
		return a.handleGoalCommandTurn(request.SessionID, prompt)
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
	rerunFromMessageID := strings.TrimSpace(request.RerunFromMessageID)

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
		if rerunFromMessageID != "" {
			a.mu.Unlock()
			return SessionTurnResponse{}, fmt.Errorf("cannot edit and rerun while the session is running")
		}
		stream.hints = append(stream.hints, queuedStreamTurn{
			TurnID:      turnID,
			Prompt:      prompt,
			Attachments: attachments,
			Internal:    false,
		})
		a.mu.Unlock()
		return SessionTurnResponse{SessionID: sessionID, TurnID: turnID, Queued: true}, nil
	}
	streamCtx, cancel := context.WithCancel(ctx)
	streamState := &sessionStreamState{cancel: cancel, running: true}
	a.streams[sessionID] = streamState
	a.mu.Unlock()

	if rerunFromMessageID != "" {
		if a.memory == nil {
			cancel()
			a.mu.Lock()
			if current := a.streams[sessionID]; current == streamState {
				delete(a.streams, sessionID)
			}
			a.mu.Unlock()
			return SessionTurnResponse{}, fmt.Errorf("memory manager is not configured")
		}
		if err := a.memory.TruncateSessionFromMessage(sessionID, rerunFromMessageID); err != nil {
			cancel()
			a.mu.Lock()
			if current := a.streams[sessionID]; current == streamState {
				delete(a.streams, sessionID)
			}
			a.mu.Unlock()
			return SessionTurnResponse{}, err
		}
	}

	go a.runSessionStreamLoop(sessionID, streamCtx, queuedStreamTurn{
		TurnID:      turnID,
		Prompt:      prompt,
		Attachments: attachments,
		Internal:    false,
	})

	return SessionTurnResponse{SessionID: sessionID, TurnID: turnID}, nil
}

func (a *Service) handleGoalCommandTurn(sessionID, prompt string) (SessionTurnResponse, error) {
	turnID := fmt.Sprintf("turn-%d", time.Now().UnixNano())
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		sessionID = memory.NewSessionID()
	}
	if !memory.ValidSessionID(sessionID) {
		return SessionTurnResponse{}, fmt.Errorf("invalid session id")
	}
	_, args, _ := strings.Cut(strings.TrimSpace(prompt), " ")
	message := a.applyGoalCommand(args)
	a.emitChatEventForSession(sessionID, ChatMessage{
		Type:      "system",
		ID:        turnID + "-goal",
		TurnID:    turnID,
		Role:      "system",
		Content:   message,
		Phase:     "goal",
		Timestamp: time.Now().UnixMilli(),
	})
	return SessionTurnResponse{SessionID: sessionID, TurnID: turnID}, nil
}

func (a *Service) applyGoalCommand(args string) string {
	goal, shouldSet, action := state.ParseGoalCommand(args)
	switch action {
	case "clear":
		a.goalManager.Clear()
		return "Goal cleared."
	case "status":
		if current, ok := a.goalManager.Current(); ok {
			return fmt.Sprintf("Active goal: %s (%s)", current.Text, current.Mode)
		}
		return "No active goal."
	default:
		if shouldSet {
			a.goalManager.Set(goal)
			return fmt.Sprintf("Goal set: %s", goal.Text)
		}
		return "Usage: /goal <keyword>, /goal regex:<pattern>, /goal cmd:<command>, /goal status, /goal clear"
	}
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
		if len(stream.hints) > 0 {
			next := stream.hints[0]
			stream.hints = stream.hints[1:]
			return next, true
		}
		if next, ok := a.dequeueInternalResumeTurnLocked(sessionID); ok {
			return next, true
		}
		delete(a.streams, sessionID)
		return queuedStreamTurn{}, false
	}
	next := stream.queue[0]
	stream.queue = stream.queue[1:]
	return next, true
}

func (a *Service) drainStreamHints(sessionID string) []queuedStreamTurn {
	a.mu.Lock()
	defer a.mu.Unlock()
	stream := a.streams[sessionID]
	if stream == nil || len(stream.hints) == 0 {
		return nil
	}
	hints := append([]queuedStreamTurn(nil), stream.hints...)
	stream.hints = nil
	return hints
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
	a.cancelPendingPermissionsForSessionLocked(sessionID)
	return nil
}

func (a *Service) cancelPendingPermissionsForSessionLocked(sessionID string) {
	if a.pendingPermissions == nil {
		return
	}
	for id, pending := range a.pendingPermissions {
		if pending.sessionID != "" && pending.sessionID != sessionID {
			continue
		}
		select {
		case pending.ch <- DesktopPermissionDecision{
			RequestID: id,
			Decision:  "deny",
			Scope:     "once",
			Feedback:  "session stopped",
		}:
		default:
		}
		delete(a.pendingPermissions, id)
	}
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

// OpenMessageArtifact returns the complete payload behind a truncated message.
func (a *Service) OpenMessageArtifact(sessionID, artifactID string) (memory.MessageArtifact, error) {
	if a.memory == nil {
		return memory.MessageArtifact{}, fmt.Errorf("memory manager is not configured")
	}
	return a.memory.LoadMessageArtifact(sessionID, artifactID)
}

// DeleteSession removes a saved chat session.
func (a *Service) DeleteSession(id string) error {
	if a.memory == nil {
		return nil
	}
	a.mu.Lock()
	a.clearBackgroundLinksForSessionLocked(id)
	a.mu.Unlock()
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
	pending, ok := a.pendingPermissions[decision.RequestID]
	a.mu.Unlock()
	if !ok {
		return fmt.Errorf("permission request is no longer pending")
	}

	select {
	case pending.ch <- decision:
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
	// Cancel any in-flight skill job for this repository (once, for any kind).
	a.cancelToolRepositoryJobLocked(removed.ID)
	if removed.BuiltIn {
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

func (a *Service) registerBackgroundAgentToolUse(sessionID, turnID, toolUseID, taskID, description string) {
	toolUseID = strings.TrimSpace(toolUseID)
	taskID = strings.TrimSpace(taskID)
	if toolUseID == "" || taskID == "" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.backgroundAgentLinks == nil {
		a.backgroundAgentLinks = make(map[string]backgroundAgentLink)
	}
	a.backgroundAgentLinks[taskID] = backgroundAgentLink{
		SessionID:   sessionID,
		TurnID:      turnID,
		TaskID:      taskID,
		Description: strings.TrimSpace(description),
	}
}

func (a *Service) handleBackgroundAgentNotification(notification tasks.TaskNotification) {
	if notification.TaskID == "" || notification.ToolUseID == "" {
		return
	}
	if notification.Status != string(types.TaskStatusCompleted) &&
		notification.Status != string(types.TaskStatusFailed) &&
		notification.Status != string(types.TaskStatusKilled) {
		return
	}

	a.mu.Lock()
	link, ok := a.backgroundAgentLinks[notification.TaskID]
	if !ok || link.Injected {
		a.mu.Unlock()
		return
	}
	link.Injected = true
	a.backgroundAgentLinks[notification.TaskID] = link
	a.mu.Unlock()

	a.injectBackgroundAgentResult(link, notification)
	a.queueBackgroundAgentResumeIfIdle(link.SessionID)
}

func (a *Service) injectBackgroundAgentResult(link backgroundAgentLink, notification tasks.TaskNotification) {
	content := formatBackgroundAgentResultMessage(notification)
	messageID := fmt.Sprintf("%s-bg-result-%s", link.TurnID, notification.TaskID)
	a.emitChatEventForSession(link.SessionID, ChatMessage{
		Type:      "tool",
		ID:        messageID,
		TurnID:    link.TurnID,
		Role:      "tool",
		ToolName:  constants.ToolAgent,
		ToolUseID: notification.ToolUseID,
		ToolInput: notification.TaskID,
		Content:   content,
		IsError:   notification.Status != string(types.TaskStatusCompleted),
		Timestamp: time.Now().UnixMilli(),
	})
	userMessage := api.Message{
		Role: "user",
		Content: []api.ContentBlock{
			{
				Type: "text",
				Text: content,
			},
		},
	}
	if a.memory != nil {
		_ = a.memory.AppendAPIMessagesForSession(link.SessionID, userMessage)
	}
	a.mu.Lock()
	if a.pendingInjectedMessages == nil {
		a.pendingInjectedMessages = make(map[string][]api.Message)
	}
	a.pendingInjectedMessages[link.SessionID] = append(a.pendingInjectedMessages[link.SessionID], userMessage)
	a.mu.Unlock()
}

func (a *Service) queueBackgroundAgentResumeIfIdle(sessionID string) {
	const resumePrompt = "请基于刚完成的后台任务结果继续当前工作，不要重复启动同一任务。"

	a.mu.Lock()
	defer a.mu.Unlock()

	stream := a.streams[sessionID]
	if stream != nil && stream.running {
		return
	}
	if len(a.pendingInjectedMessages[sessionID]) == 0 {
		return
	}

	turnID := fmt.Sprintf("turn-%d", time.Now().UnixNano())
	if a.internalTurnIDs == nil {
		a.internalTurnIDs = make(map[string]bool)
	}
	a.internalTurnIDs[turnID] = true

	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	streamCtx, cancel := context.WithCancel(ctx)
	a.streams[sessionID] = &sessionStreamState{cancel: cancel, running: true}
	go a.runSessionStreamLoop(sessionID, streamCtx, queuedStreamTurn{
		TurnID:   turnID,
		Prompt:   resumePrompt,
		Internal: true,
	})
}

func (a *Service) clearBackgroundLinksForSessionLocked(sessionID string) {
	if sessionID == "" {
		return
	}
	delete(a.pendingInjectedMessages, sessionID)
	for taskID, link := range a.backgroundAgentLinks {
		if link.SessionID == sessionID {
			delete(a.backgroundAgentLinks, taskID)
		}
	}
}

func (a *Service) dequeueInternalResumeTurnLocked(sessionID string) (queuedStreamTurn, bool) {
	if len(a.pendingInjectedMessages[sessionID]) == 0 {
		return queuedStreamTurn{}, false
	}
	turnID := fmt.Sprintf("turn-%d", time.Now().UnixNano())
	if a.internalTurnIDs == nil {
		a.internalTurnIDs = make(map[string]bool)
	}
	a.internalTurnIDs[turnID] = true
	return queuedStreamTurn{
		TurnID:   turnID,
		Prompt:   "请基于刚完成的后台任务结果继续当前工作，不要重复启动同一任务。",
		Internal: true,
	}, true
}

func (a *Service) consumeInternalTurn(turnID string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.internalTurnIDs[turnID] {
		return false
	}
	delete(a.internalTurnIDs, turnID)
	return true
}

func (a *Service) drainPendingInjectedMessages(sessionID string) []api.Message {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.pendingInjectedMessages[sessionID]) == 0 {
		return nil
	}
	messages := append([]api.Message(nil), a.pendingInjectedMessages[sessionID]...)
	delete(a.pendingInjectedMessages, sessionID)
	return messages
}

func formatBackgroundAgentResultMessage(notification tasks.TaskNotification) string {
	status := strings.TrimSpace(notification.Status)
	description := strings.TrimSpace(notification.Description)
	if description == "" {
		description = notification.TaskID
	}
	if status == string(types.TaskStatusCompleted) {
		if strings.TrimSpace(notification.Result) == "" {
			return fmt.Sprintf("后台 Agent %s 已完成。", notification.ToolUseID)
		}
		return fmt.Sprintf("后台 Agent %s 已完成。\n任务: %s\n结果如下：\n%s", notification.ToolUseID, description, strings.TrimSpace(notification.Result))
	}
	detail := strings.TrimSpace(notification.Error)
	if detail == "" {
		detail = "Task did not complete successfully."
	}
	return fmt.Sprintf("后台 Agent %s 已结束，状态为 %s。\n任务: %s\n详情：%s", notification.ToolUseID, status, description, detail)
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
