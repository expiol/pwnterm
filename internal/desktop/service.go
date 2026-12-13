package desktop

import (
	"context"
	"errors"
	"fmt"
	"os"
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
	"encoding/json"
	"path/filepath"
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

type DesktopTaskNotification = tasks.TaskNotification

// ToolRepository represents a user-installed external security tool repository.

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
