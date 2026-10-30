package desktop

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"autopentest-go/internal/api"
	"autopentest-go/internal/capture"
	"autopentest-go/internal/hooks"
	"autopentest-go/internal/memory"
	"autopentest-go/internal/platform"
	"autopentest-go/internal/services"
	"autopentest-go/internal/services/mcp"
	"autopentest-go/internal/state"
	"autopentest-go/internal/storage"
	"autopentest-go/internal/tasks"
	"autopentest-go/internal/types"
	"autopentest-go/internal/utils"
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
	EmitEvidence               func(EvidenceEntry)
	EmitPlatformActivity       func(platform.Activity)
	EmitCaptureTraffic         func(Traffic)
}

// Service owns the desktop business logic without depending on Wails runtime.
type Service struct {
	ctx          context.Context
	mu           sync.Mutex
	settings     AppSettings
	settingsPath string
	auditPath    string
	layout       storage.Layout
	memory       *memory.Service
	platform     *platform.Service
	capture      *capture.Service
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
	turnBudgetNotified      map[string]bool
	autoContinueSessions    map[string]bool

	// bgCtx is the app-lifetime context for detached background work (background
	// sub-agents). Shutdown cancels it so such work does not outlive the app.
	bgCtx    context.Context
	bgCancel context.CancelFunc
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
	Content   string `json:"content,omitempty"`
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

// openDesktopMemory opens the persistent memory database, degrading gracefully
// instead of crashing the whole desktop app when the preferred location cannot
// be used (locked by another instance, read-only volume, etc.). It falls back
// to a per-process temporary database and finally to an in-memory one, so the
// app always launches; only a total inability to open any database is fatal.
func openDesktopMemory(primaryPath string, settings memory.Settings) *memory.Service {
	candidates := []struct {
		path string
		note string
	}{
		{primaryPath, ""},
		{filepath.Join(os.TempDir(), fmt.Sprintf("autopentest-go-%d", os.Getpid()), "usage.db"), "primary memory database unavailable"},
		{":memory:", "temporary memory database unavailable; using an in-memory store (this session will not persist)"},
	}
	var lastErr error
	for _, candidate := range candidates {
		manager, err := memory.NewService(memory.ServiceConfig{Path: candidate.path, Settings: settings})
		if err == nil {
			if candidate.note != "" {
				fmt.Fprintf(os.Stderr, "desktop: %s (%v); falling back to %s\n", candidate.note, lastErr, candidate.path)
			}
			return manager
		}
		lastErr = err
	}
	panic(fmt.Errorf("failed to open any memory database (last error: %w)", lastErr))
}

// NewServiceWithConfig creates a service with explicit storage paths.
func NewServiceWithConfig(config ServiceConfig) *Service {
	layout := storage.Current()
	path := layout.SettingsFile
	if strings.TrimSpace(config.SettingsPath) != "" {
		path = config.SettingsPath
		layout = storage.New(filepath.Dir(path))
	} else {
		if err := storage.MigrateLegacyGlobal(layout); err != nil {
			fmt.Fprintf(os.Stderr, "desktop: migrate legacy global storage: %v\n", err)
		}
		processCwd, _ := os.Getwd()
		if err := storage.MigrateLegacyProject(layout, processCwd); err != nil {
			fmt.Fprintf(os.Stderr, "desktop: migrate legacy project storage for %s: %v\n", processCwd, err)
		}
		if data, err := os.ReadFile(path); err == nil {
			var persisted struct {
				Cwd string `json:"cwd"`
			}
			if json.Unmarshal(data, &persisted) == nil &&
				strings.TrimSpace(persisted.Cwd) != "" &&
				filepath.Clean(persisted.Cwd) != filepath.Clean(processCwd) {
				if err := storage.MigrateLegacyProject(layout, persisted.Cwd); err != nil {
					fmt.Fprintf(os.Stderr, "desktop: migrate legacy project storage for %s: %v\n", persisted.Cwd, err)
				}
			}
		}
	}
	if err := layout.Ensure(); err != nil {
		fmt.Fprintf(os.Stderr, "desktop: initialize application storage: %v\n", err)
	}
	manager := openDesktopMemory(layout.DatabaseFile, defaultSettings(layout).Memory)
	workspace := openDesktopPlatform(layout.PlatformFile)
	var recorder *capture.Service
	if workspace != nil {
		recorder = capture.New(workspace.Store(), filepath.Join(layout.Home, "capture"))
	}
	bgCtx, bgCancel := context.WithCancel(context.Background())
	service := &Service{
		bgCtx:                   bgCtx,
		bgCancel:                bgCancel,
		settings:                defaultSettings(layout),
		settingsPath:            path,
		auditPath:               layout.AuditLogFile,
		layout:                  layout,
		memory:                  manager,
		platform:                workspace,
		capture:                 recorder,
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
		turnBudgetNotified:      make(map[string]bool),
		pendingInjectedMessages: make(map[string][]api.Message),
		internalTurnIDs:         make(map[string]bool),
		autoContinueSessions:    make(map[string]bool),
	}
	service.goalManager.SetEvaluator(service.evaluateGoalCompletion)
	service.hookRegistry.Register(hooks.HookEventStop, state.NewGoalStopHook(service.goalManager))
	// Surface evidence to the UI the instant it is atomically saved during a run.
	service.memory.SetEvidenceObserver(service.emitEvidenceRecorded)
	service.cronScheduler = services.NewCronScheduler(layout.ScheduledTasksFile, service.runCronTask)
	service.toolRepositoryRunner = service.runToolRepositorySkillAgent
	service.streamRunner = service.runStreamTurn
	service.ensurePlatformSink()
	service.ensureCaptureSink()
	service.ensureNotifyHook()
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
	a.watchTaskNotifications()
	loaded, loadErr := a.loadSettings()

	// Mutate shared state under the lock: streaming/cron/notification goroutines
	// read a.ctx and a.settings under a.mu, so writing them lock-free here is a
	// data race.
	a.mu.Lock()
	a.ctx = ctx
	var toPersist AppSettings
	persist := false
	if loadErr == nil {
		loaded.ToolRepositories = a.syncToolRepositorySkills(a.layout.Home, loaded.ToolRepositories)
		a.settings = loaded
		toPersist = loaded
		persist = true
	}
	a.configurePermissionManagerLocked()
	mem := a.memory
	a.mu.Unlock()

	// Cross-service calls and file I/O run outside the lock.
	if persist {
		if mem != nil {
			mem.UpdateSettings(memorySettingsForService(toPersist))
		}
		_ = a.saveSettings(toPersist)
	}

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
	normalized.ToolRepositories = normalizeToolRepositories(normalized.ToolRepositories, a.layout.Home)
	normalized.ToolRepositories = a.syncToolRepositorySkills(a.layout.Home, normalized.ToolRepositories)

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
	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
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
	a.mu.Lock()
	manager := a.goalManager
	a.mu.Unlock()
	if manager == nil {
		return "Goal manager is not available."
	}
	switch action {
	case "clear":
		manager.Clear()
		return "Goal cleared."
	case "status":
		if current, ok := manager.Current(); ok {
			return fmt.Sprintf("Active goal: %s (%s)", current.Text, current.Mode)
		}
		return "No active goal."
	default:
		if shouldSet {
			manager.Set(goal)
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
			if err != nil {
				// A failed turn should not be retried unattended; leave the
				// task running so the operator can resume deliberately.
				a.setAutoContinue(sessionID, false)
			}
			a.onSessionTurnFinished(sessionID)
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
	if stream := a.streams[sessionID]; stream != nil {
		if stream.cancel != nil {
			stream.cancel()
		}
		delete(a.streams, sessionID)
	}
	a.cancelPendingPermissionsForSessionLocked(sessionID)
	a.mu.Unlock()
	a.setAutoContinue(sessionID, false)
	// Stopping a task session also pauses the engagement, otherwise the
	// unattended loop would immediately relaunch the turn the operator stopped.
	if a.platform != nil {
		ctx := a.platformCtx()
		if task, err := a.platform.Store().TaskForSession(ctx, sessionID); err == nil && task.Status == platform.TaskRunning {
			_ = a.platform.Store().SetTaskAutoRun(ctx, task.ID, false)
			_, _ = a.platform.Store().SetTaskStatus(ctx, task.ID, platform.TaskPaused)
			_, _ = a.platform.RecordActivity(ctx, platform.Activity{
				TaskID: task.ID, SessionID: sessionID, Kind: platform.ActivityTask,
				Title: "任务已暂停（用户停止当前回合）",
			})
		}
	}
	return nil
}

// Shutdown stops background subsystems and cancels in-flight work. It is wired
// to the Wails OnShutdown hook so closing the window does not leave orphaned
// cron runs, MCP subprocesses/reader goroutines, or streaming turns running
// until the OS finally reaps the process.
func (a *Service) Shutdown(ctx context.Context) {
	a.mu.Lock()
	streams := a.streams
	a.streams = make(map[string]*sessionStreamState)
	cron := a.cronScheduler
	mcpManager := a.mcpManager
	bgCancel := a.bgCancel
	a.cancelAllPendingPermissionsLocked()
	a.mu.Unlock()

	// Cancel detached background sub-agents bound to the app-lifetime context.
	if bgCancel != nil {
		bgCancel()
	}

	for _, stream := range streams {
		if stream != nil && stream.cancel != nil {
			stream.cancel()
		}
	}
	if cron != nil {
		cron.Stop()
	}
	if mcpManager != nil {
		mcpManager.DisconnectAll()
	}
	if recorder := a.captureService(); recorder != nil {
		_ = recorder.Stop()
	}
}

// backgroundContext returns the app-lifetime context for detached background
// work. It is cancelled by Shutdown.
func (a *Service) backgroundContext() context.Context {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.bgCtx != nil {
		return a.bgCtx
	}
	return context.Background()
}

func (a *Service) hostContext() context.Context {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ctx != nil {
		return a.ctx
	}
	return context.Background()
}

// cancelAllPendingPermissionsLocked denies every outstanding permission request
// so tools blocked on approval unwind instead of waiting out the 10-minute
// timeout during shutdown. Callers must hold a.mu.
func (a *Service) cancelAllPendingPermissionsLocked() {
	for id, pending := range a.pendingPermissions {
		select {
		case pending.ch <- DesktopPermissionDecision{
			RequestID: id,
			Decision:  "deny",
			Scope:     "once",
			Feedback:  "application shutting down",
		}:
		default:
		}
		delete(a.pendingPermissions, id)
	}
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
	ctx := a.hostContext()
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
		a.resolveRecordedApproval(context.Background(), decision.RequestID, decision.Decision)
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
	home := a.layout.Home
	repo := ToolRepository{
		ID:             id,
		Name:           name,
		Repository:     repoURL,
		LocalPath:      toolRepositorySkillDir(home, ToolRepository{ID: id, Name: name, Repository: repoURL}),
		RepositoryPath: toolRepositorySourceDir(home, ToolRepository{ID: id, Name: name, Repository: repoURL}),
		Category:       "Custom",
		Enabled:        true,
		Installed:      false,
	}

	if err := validateToolRepositoryPaths(home, repo); err != nil {
		return ToolRepository{}, err
	}

	a.mu.Lock()
	repo = normalizeToolRepository(repo, home)
	repositories := upsertToolRepository(a.settings.ToolRepositories, repo)
	a.settings.ToolRepositories = normalizeToolRepositories(repositories, a.layout.Home)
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
	home := a.layout.Home
	repo = normalizeToolRepository(repo, home)
	a.settings.ToolRepositories[index] = repo
	if !enabled {
		a.cancelToolRepositoryJobLocked(repo.ID)
		repo.Error = ""
		if err := a.disableToolRepositorySkill(home, repo); err != nil {
			a.mu.Unlock()
			return repo, err
		}
		repo.Installed = toolRepositoryCachedSkillExists(home, repo)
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
	if err := a.enableCachedToolRepositorySkill(home, repo); err != nil {
		return repo, err
	}
	repo.Installed = toolRepositorySkillExists(home, repo)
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
	// Not installed yet: the cached-skill enable did not yield a skill file, so
	// persist the state and kick off the async skill-creation job. (This is the
	// complement of the repo.Installed branch above, which already returned; the
	// previous code had an unreachable duplicate block here.)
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
		home := a.layout.Home
		if err := a.disableToolRepositorySkill(home, *removed); err != nil {
			a.mu.Unlock()
			return err
		}
		removed.Installed = toolRepositoryCachedSkillExists(home, *removed)
		next = append(next, *removed)
	}
	a.settings.ToolRepositories = next
	home := a.layout.Home
	err := a.saveSettings(a.settings)
	a.mu.Unlock()
	if err != nil {
		return err
	}
	_ = a.removeToolRepositorySkill(home, *removed)
	if !removed.BuiltIn {
		_ = a.removeToolRepositorySource(home, *removed)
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
	home := a.layout.Home
	repo = normalizeToolRepository(repo, home)
	repo.Enabled = true
	if err := a.enableCachedToolRepositorySkill(home, repo); err != nil {
		a.mu.Unlock()
		return repo, err
	}
	repo.Installed = toolRepositorySkillExists(home, repo)
	repo.Error = ""
	if !repo.Installed {
		_ = a.removeIncompleteToolRepositorySkill(home, repo)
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

// emitEvidenceRecorded forwards a freshly-saved evidence record to the UI so
// the evidence panel and badge update live while a task is still running.
func (a *Service) emitEvidenceRecorded(entry EvidenceEntry) {
	a.mu.Lock()
	emit := a.events.EmitEvidence
	a.mu.Unlock()
	if emit != nil {
		emit(entry)
	}
}

func (a *Service) emitChatEventForSession(sessionID string, message ChatMessage) {
	if a.memory != nil {
		sessionID, _ = a.memory.PersistDisplayEventForSession(sessionID, message)
		message.SessionID = sessionID
	}
	a.mu.Lock()
	emit := a.events.EmitChat
	internal := a.internalTurnIDs[message.TurnID]
	a.mu.Unlock()
	if emit != nil {
		emit(message)
	}
	if !internal {
		a.mirrorChatToActivity(sessionID, message)
	}
}

// mirrorChatToActivity projects the important chat events onto the task
// timeline so the engagement workspace shows what the agent did, not just the
// chat tab. Token-level deltas are intentionally skipped.
func (a *Service) mirrorChatToActivity(sessionID string, message ChatMessage) {
	if a.platform == nil || strings.TrimSpace(sessionID) == "" {
		return
	}
	activity := platform.Activity{SessionID: sessionID}
	switch message.Type {
	case "tool_call":
		activity.Kind = platform.ActivityTool
		activity.Title = "调用工具 " + message.ToolName
		activity.Detail = truncateRunes(strings.TrimSpace(message.ToolInput), 240)
		activity.Payload = map[string]any{"toolName": message.ToolName, "toolUseId": message.ToolUseID, "phase": "call"}
	case "tool":
		activity.Kind = platform.ActivityTool
		if message.IsError {
			activity.Kind = platform.ActivityError
		}
		activity.Title = "工具完成 " + message.ToolName
		if message.IsError {
			activity.Title = "工具失败 " + message.ToolName
		}
		activity.Detail = truncateRunes(strings.TrimSpace(message.Content), 280)
		activity.Payload = map[string]any{"toolName": message.ToolName, "toolUseId": message.ToolUseID, "isError": message.IsError}
	case "text":
		if strings.TrimSpace(message.Content) == "" {
			return
		}
		activity.Kind = platform.ActivityMessage
		if message.Role == "assistant" {
			activity.Title = "智能体回复"
		} else if message.Role == "user" {
			activity.Title = "用户指令"
		} else {
			return
		}
		activity.Detail = truncateRunes(strings.TrimSpace(message.Content), 400)
		activity.Payload = map[string]any{"turnId": message.TurnID, "role": message.Role}
	case "error":
		activity.Kind = platform.ActivityError
		activity.Title = "执行错误"
		activity.Detail = truncateRunes(strings.TrimSpace(message.Content), 400)
	default:
		return
	}
	task, err := a.platform.Store().TaskForSession(context.Background(), sessionID)
	if err != nil {
		return
	}
	activity.TaskID = task.ID
	_, _ = a.platform.RecordActivity(context.Background(), activity)

	// Tool output is also kept as content-addressed evidence so the 证据 tab
	// and reports can reference the original observation.
	if message.Type == "tool" && strings.TrimSpace(message.Content) != "" {
		content := message.Content
		if runes := []rune(content); len(runes) > 64*1024 {
			content = string(runes[:64*1024]) + "\n...[truncated]"
		}
		_, _ = a.platform.Store().AddEvidence(context.Background(), platform.Evidence{
			TaskID: task.ID, SessionID: sessionID, Kind: platform.EvidenceCommand,
			Title: message.ToolName, Content: content,
		})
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
