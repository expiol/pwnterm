// Package cli wires the pure-CLI red-team runtime: settings, provider client,
// engagement workspace, tool catalog, permission model and the agent loop.
package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/expiol/pwnterm/internal/agentruns"
	"github.com/expiol/pwnterm/internal/api"
	browserpkg "github.com/expiol/pwnterm/internal/browser"
	"github.com/expiol/pwnterm/internal/catalog"
	"github.com/expiol/pwnterm/internal/contextbudget"
	"github.com/expiol/pwnterm/internal/daemon"
	"github.com/expiol/pwnterm/internal/egress"
	"github.com/expiol/pwnterm/internal/hooks"
	"github.com/expiol/pwnterm/internal/orchestrator"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin"
	"github.com/expiol/pwnterm/internal/plugin/c2broker"
	"github.com/expiol/pwnterm/internal/prompt"
	providerpkg "github.com/expiol/pwnterm/internal/provider"
	"github.com/expiol/pwnterm/internal/query"
	rtpkg "github.com/expiol/pwnterm/internal/runtime"
	"github.com/expiol/pwnterm/internal/services/mcp"
	"github.com/expiol/pwnterm/internal/settings"
	"github.com/expiol/pwnterm/internal/state"
	"github.com/expiol/pwnterm/internal/storage"
	"github.com/expiol/pwnterm/internal/tasks"
	"github.com/expiol/pwnterm/internal/tools"
	"github.com/expiol/pwnterm/internal/types"
	"github.com/expiol/pwnterm/internal/update"
	"github.com/expiol/pwnterm/internal/utils"
)

// Config holds CLI runtime options (flags + derived configuration).
type Config struct {
	Debug                bool
	Verbose              bool
	PrintMode            bool
	JSON                 bool
	Profile              string
	Provider             string
	BaseURL              string
	APIKey               string
	Model                string
	PromptStyle          string
	Workflow             string
	PermissionMode       string
	Cwd                  string
	MaxTurns             int
	ContextWindow        int
	ContextReserveTokens int
	KeepRecentTokens     int
	TaskID               string
	SessionID            string
	// ContinueSession opens the most recent durable conversation for the bound
	// engagement (or globally when no engagement is bound).
	ContinueSession bool
	// ForkSession creates a new conversation under the target engagement seeded
	// with the current message surface; the source conversation is preserved.
	ForkSession bool
	// OpenExistingSession makes an explicit Config.SessionID fail when the
	// conversation does not exist (used by the `--session` flag). Legacy
	// callers that only set SessionID keep the historical open-or-create
	// behavior so explicit session IDs remain honored.
	OpenExistingSession bool
	AutoApprove         bool
	Fallbacks           string
	NoRetry             bool
	RetryMax            int
	RetryBaseMs         int
	RetryMaxDelayMs     int
	ProviderRetries     int
	ProxyURL            string
	ProxyIncludeLLM     bool
	ResumeRunID         string
	RoEFile             string
	PromptProfile       string
	ReadOnly            bool
	DisallowedTools     []string
	// SessionContinuous is deprecated. Conversations are now preserved by
	// default; task switches open the target engagement's own conversation.
	// When set it maps to fork semantics: the current message surface is
	// branched into a new conversation under the target engagement.
	SessionContinuous bool
	// BashSandbox is off|auto|required for the core Bash tool. Empty reads
	// PWNTERM_BASH_SANDBOX; default auto (sandbox when available).
	BashSandbox string
}

// App is the long-lived CLI session.
type App struct {
	config  *Config
	version string
	ctx     context.Context
	cancel  context.CancelFunc
	reader  *bufio.Reader

	settings  *settings.Config
	effective settings.Effective
	style     prompt.Style
	styleWhy  string

	apiClient      *api.Client
	queryEngine    *query.QueryEngine
	toolRegistry   *tools.Registry
	toolLoader     *tools.ToolLoader
	catalog        *catalog.Manager
	platform       *platform.Service
	egressGateway  *egress.Gateway
	proxyRouter    *egress.ProfileRouter
	browserEngine  *browserpkg.Manager
	browserMu      sync.Mutex
	sessionManager *rtpkg.SessionManager
	pluginRegistry *plugin.Registry
	pluginStore    *plugin.Store
	pluginMCP      *pluginMCPRuntime
	mcpManager     *mcp.ConnectionManager
	task           *platform.Task
	taskMu         sync.RWMutex
	taskManager    *tasks.Manager
	agentRuns      *agentruns.Registry
	goalManager    *state.GoalManager
	hookRegistry   *hooks.Registry
	// v3.3 C2 broker: fixed c2_* tools, adapter launch and c2_actions state
	// machine. Created lazily in c2BrokerOrNew (see internal/cli/c2_broker.go).
	c2Broker *c2broker.Broker

	permissionManager *utils.PermissionManager
	planMode          bool
	prePlanMode       types.PermissionMode
	approvedScopes    map[string]bool
	sessionID         string
	convMu            sync.RWMutex
	conversation      *platform.Conversation
	pendingSeedMsgs   []types.Message
	lineHistory       []string
	pendingPrompt     string
	promptHook        func(label string, secret bool) (string, error)
	pickOptionHook    func(title, subtitle string, options []string, allowCustom bool) (string, bool)
	asyncPromptHook   func(ctx context.Context, message, label string, secret bool) (string, error)
	approvalMu        sync.Mutex
	sessionAllowed    map[string]bool
	modifiedApprovals map[string]string
	bypassRatifiedAt  time.Time

	// v3.5.1 agent plugin_install: one-shot approval tickets issued ONLY after
	// the live operator approves a validated request in pluginInstallPrecheck.
	// The ticket is bound to the exact request fingerprint and consumed by
	// App.InstallPlugin; nothing installs without a fresh live prompt.
	pluginInstallMu        sync.Mutex
	pluginInstallApprovals map[string]time.Time
	pluginInstallExecMu    sync.Mutex

	// Agent tool_install: one-shot approval tickets for embedded catalog tools
	// plus cached host-PATH catalog summary (invalidated on tool install/uninstall
	// to keep per-turn prompt prefixes stable for KV caching).
	toolInstallMu        sync.Mutex
	toolInstallApprovals map[string]time.Time
	toolInstallExecMu    sync.Mutex
	catalogSummaryMu     sync.Mutex
	catalogSummaryCache  string
	catalogSummaryValid  bool

	webMu            sync.Mutex
	webServer        *daemon.Server
	webCancel        context.CancelFunc
	webToken         string
	webScheduler     *orchestrator.Scheduler
	hubClient        *daemon.RuntimeClient
	liveBuffer       *daemon.LiveTranscriptBuffer
	liveHydrated     bool
	remoteInputCh    chan remoteInputMsg
	remoteApprovalCh chan string

	artifactMu        sync.Mutex
	recentLinks       []recordedLink
	recentCodeBlocks  []string
	lastAssistantText string
	mouseSelectMode   bool

	rawPinnedProxyURL   string
	proxyAlertMu        sync.Mutex
	proxyDisconnectHook func(egress.UpstreamStatus, int)

	traceMu   sync.Mutex
	tracePath string

	engineMu    sync.RWMutex
	runMu       sync.Mutex
	activeRunID string
	runRecorder *storeRunRecorder
	leaseCancel context.CancelFunc
	leaseOwner  string

	taintMu           sync.RWMutex
	sessionTainted    bool
	injectionDetected bool
	taintSource       string

	// v3.3 Codex-style update UX state. installedVersion records the release
	// installed during this process (the running binary is still a.version);
	// updating serializes in-session self-updates. updateCheckFn/updateApplyFn
	// are test seams around internal/update.
	installedVersion string
	updating         atomic.Bool
	updateCheckFn    func(ctx context.Context, opts update.Options) (update.Result, error)
	updateApplyFn    func(ctx context.Context, opts update.ApplyOptions) (update.ApplyResult, error)
}

// NewApp constructs an uninitialized CLI app.
func NewApp(cfg *Config, version string) *App {
	if cfg != nil && !cfg.SessionContinuous {
		switch strings.ToLower(strings.TrimSpace(os.Getenv("PWNTERM_SESSION_CONTINUOUS"))) {
		case "1", "true", "on", "yes":
			cfg.SessionContinuous = true
		}
	}
	if cfg != nil && strings.TrimSpace(cfg.BashSandbox) == "" {
		cfg.BashSandbox = strings.TrimSpace(os.Getenv("PWNTERM_BASH_SANDBOX"))
	}
	ctx, cancel := context.WithCancel(context.Background())
	app := &App{
		config:          cfg,
		version:         version,
		ctx:             ctx,
		cancel:          cancel,
		reader:          bufio.NewReader(os.Stdin),
		mouseSelectMode: mouseSelectDefault(),
	}
	app.toolLoader = tools.NewToolLoader(nil, app.activeSessionTools)
	return app
}

func (a *App) resetSessionTaint() {
	if a == nil {
		return
	}
	a.taintMu.Lock()
	a.sessionTainted = false
	a.injectionDetected = false
	a.taintSource = ""
	a.taintMu.Unlock()
}

// mouseSelectDefault keeps native terminal trackpad/scrollback behavior as the
// default: enabling mouse tracking to implement drag-to-copy intercepts wheel
// events and stops native scrolling. Operators can opt in with
// PWNTERM_MOUSE_SELECT=1 or Alt+M.
func mouseSelectDefault() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("PWNTERM_MOUSE_SELECT"))) {
	case "1", "true", "on", "yes", "enable":
		return true
	default:
		return false
	}
}

// Initialize loads configuration, workspace state and builds the agent engine.
func (a *App) Initialize() error {
	layout := storage.Current()
	if err := layout.Ensure(); err != nil {
		return fmt.Errorf("prepare %s: %w", layout.Home, err)
	}
	a.configureLogging(layout)
	a.configureTrace(layout)
	a.loadPromptHistory(layout.PromptHistoryFile)

	cwd := a.config.Cwd
	if cwd == "" {
		var err error
		cwd, err = os.Getwd()
		if err != nil {
			return fmt.Errorf("get working directory: %w", err)
		}
	}
	a.config.Cwd = cwd

	cfg, err := settings.Load()
	if err != nil {
		return err
	}
	a.settings = cfg
	a.refreshResidentTools()

	if err := a.reloadRuntime(); err != nil {
		return err
	}

	a.taskManager = tasks.NewManager(types.NewAppStateStore())
	// Production cleanup entry: drop terminal background tasks older than the
	// retention window so stale jobs and their log files do not accumulate.
	a.taskManager.Cleanup(tasks.DefaultTaskRetention)
	a.agentRuns = agentruns.New()
	a.agentRuns.Subscribe(func(run types.AgentRun) {
		a.ensureLiveBuffer().PublishAgentRun(run)
	})
	a.goalManager = state.NewGoalManager()
	a.goalManager.SetEvaluator(a.evaluateGoalCompletion)
	a.hookRegistry = hooks.NewRegistry()
	a.hookRegistry.Register(hooks.HookEventStop, state.NewGoalStopHook(a.goalManager))

	a.catalog, err = catalog.NewManager()
	if err != nil {
		return fmt.Errorf("load tool catalog: %w", err)
	}
	if mgr := mcp.NewConnectionManager(); mgr != nil {
		if err := mgr.LoadConfig(); err == nil {
			a.mcpManager = mgr
		}
	}
	a.permissionManager = utils.NewPermissionManager()
	a.permissionManager.AddWorkingDirectory(a.config.Cwd, types.SourceCliArg)
	a.applyPermissionMode()

	if strings.TrimSpace(a.config.SessionID) != "" {
		a.sessionID = a.config.SessionID
	} else {
		a.sessionID = utils.GeneratePrefixedID(platform.ConversationIDPrefix)
	}
	if a.platform, err = openPlatform(layout.PlatformFile); err != nil {
		// Workspace is optional; the CLI still runs without it.
		a.platform = nil
	} else {
		a.runRecorder = newStoreRunRecorder(a, a.platform.Store())
		if err := a.initializeConversation(); err != nil {
			return err
		}
		if err := a.applyCLIProvidedRoE(); err != nil {
			return err
		}
	}
	if err := a.initEgressGateway(); err != nil {
		return err
	}
	a.sessionManager = rtpkg.NewSessionManager(tools.CommandEnvironment)
	if a.platform != nil {
		a.sessionManager.SetPersistence(newStoreRuntimePersistence(a.platform.Store()))
		_ = a.sessionManager.Reconcile(a.ctx)
	}
	// v3.3 plugin core: DomainPacks are compiled-in only. The legacy
	// ~/.pwnterm/plugins/*.json auto-load (unverified prompt/MCP injection) is
	// removed; hash-pinned, operator-installed content lives in plugin.Store.
	a.pluginRegistry = plugin.NewRegistry("")
	a.pluginStore = plugin.NewStore(layout.Home)
	a.pluginMCP = newPluginMCPRuntime(a)
	tools.SetPluginSkillProvider(a.AuthorizedPluginSkills)
	tools.SetCommandDistillHook(func(ctx context.Context, command string, raw []byte) string {
		a.taskMu.RLock()
		current := a.task
		a.taskMu.RUnlock()
		if current == nil || a.platform == nil {
			return string(raw)
		}
		res, derr := plugin.DistillAndIngest(ctx, a.platform.Store(), plugin.DistillRequest{
			TaskID:      current.ID,
			ToolName:    "Bash",
			CommandHint: command,
			RawOutput:   raw,
		})
		if derr != nil || res.DistilledText == "" {
			return string(raw)
		}
		return res.DistilledText
	})
	if err := a.rebuildEngine(); err != nil {
		return err
	}
	a.applyPendingSeedMessages()
	return nil
}

func (a *App) initEgressGateway() error {
	var trafficStore *platform.Store
	if a.platform != nil {
		trafficStore = a.platform.Store()
	}
	// currentTaskForEgress prefers an explicit task scope carried on the tool
	// call context (HTTP tools, Agent runs with task_id) before falling back to
	// the active UI task. This fixes explicit-task sub-agent calls using the
	// wrong task's RoE/ScopePolicy during direct gateway dials.
	currentTaskForEgress := func(ctx context.Context) (*platform.Task, error) {
		// A listener-bound task (per-task proxy credential or per-session
		// browser gateway) is authoritative; direct tool dials carry the run
		// task via ProxyRunScope. Only when neither is present do we fall back
		// to the UI-active task (legacy behaviour).
		taskID := strings.TrimSpace(egress.BoundTaskFromContext(ctx))
		if taskID == "" {
			taskID = strings.TrimSpace(tools.ProxyRunScopeFrom(ctx).TaskID)
		}
		if taskID != "" {
			if trafficStore != nil {
				if fresh, gerr := trafficStore.GetTask(ctx, taskID); gerr == nil {
					return &fresh, nil
				}
			}
			a.taskMu.RLock()
			if a.task != nil && (a.task.ID == taskID || strings.EqualFold(a.task.IssueKey, taskID)) {
				cp := *a.task
				a.taskMu.RUnlock()
				return &cp, nil
			}
			a.taskMu.RUnlock()
			// Fail closed: an explicitly bound task that cannot be loaded must
			// never degrade to "no task" (which would skip scope/RoE checks and
			// turn a profile listener into an open proxy).
			return nil, fmt.Errorf("egress task %q is not available; refusing to bypass scope/RoE enforcement", taskID)
		}
		a.taskMu.RLock()
		defer a.taskMu.RUnlock()
		if a.task == nil {
			return nil, nil
		}
		cp := *a.task
		return &cp, nil
	}
	gw, err := egress.New(a.ctx, egress.Config{
		TrafficStore: trafficStore,
		Resolver: func(ctx context.Context) (string, platform.ScopePolicy, bool, error) {
			current, cerr := currentTaskForEgress(ctx)
			if cerr != nil {
				return "", platform.ScopePolicy{}, false, cerr
			}
			if current == nil {
				return "", platform.ScopePolicy{}, false, nil
			}
			if trafficStore != nil {
				if fresh, gerr := trafficStore.GetTask(ctx, current.ID); gerr == nil {
					return fresh.ID, fresh.ScopePolicy, true, nil
				}
			}
			return current.ID, current.ScopePolicy, true, nil
		},
		RoEResolver: func(ctx context.Context) (string, *platform.RoEVersion, bool, error) {
			current, cerr := currentTaskForEgress(ctx)
			if cerr != nil {
				return "", nil, false, cerr
			}
			if current == nil || trafficStore == nil {
				return "", nil, false, nil
			}
			rv, rerr := trafficStore.GetActiveRoE(ctx, current.ID)
			if rerr != nil {
				return current.ID, nil, false, fmt.Errorf("load active RoE for task %s: %w", current.ID, rerr)
			}
			enforce := len(rv.RoE.Targets.Include) > 0 || len(rv.RoE.TimeWindows) > 0 ||
				len(rv.RoE.Targets.ForbiddenSystems) > 0 || rv.RoE.Authorization.KillSwitch ||
				strings.TrimSpace(rv.RoE.Authorization.ExpiresAt) != ""
			return current.ID, &rv, enforce, nil
		},
		OnPolicyDecision: func(taskID string, decision platform.PolicyDecision) {
			if decision.Outcome != platform.DecisionAllow {
				a.appendPolicyDecisionAudit(decision.Outcome, decision.RuleID, decision.Reason, "egress_gateway", decision.Technique)
			}
		},
		OnBlock: func(ev egress.BlockedEvent) {
			if a.platform != nil && ev.TaskID != "" {
				payload := map[string]any{"target": ev.Target, "reason": ev.Reason, "ruleId": ev.RuleID}
				detail := ev.Target + " — " + ev.Reason
				if ev.ProxyProfile != "" {
					payload["proxyProfile"] = ev.ProxyProfile
					detail = "[" + ev.ProxyProfile + "] " + detail
				}
				_, _ = a.platform.RecordActivity(context.Background(), platform.Activity{
					TaskID:  ev.TaskID,
					Kind:    platform.ActivityError,
					Title:   "出口网关拦截越界或风控请求",
					Detail:  detail,
					Payload: payload,
				})
			}
		},
		OnProxyDisconnect: a.handleProxyDisconnect,
	})
	if err != nil {
		return fmt.Errorf("start egress scope gateway: %w", err)
	}
	a.egressGateway = gw
	// v3.2 Proxy Profiles: operator-defined named egress routes. The router
	// shares the base gateway's policy resolvers, TrafficStore, audit hooks,
	// global lock and hostGuard/WAF state.
	if a.proxyRouter != nil {
		a.proxyRouter.Close()
		a.proxyRouter = nil
	}
	var profileDefs []egress.ProfileDefinition
	if a.settings != nil {
		for _, id := range a.settings.ProxyProfileNames() {
			p := a.settings.ProxyProfiles[id]
			profileDefs = append(profileDefs, egress.ProfileDefinition{
				ID:           id,
				URL:          p.URL,
				RemoteDNS:    p.RemoteDNS,
				IncludeLLM:   p.IncludeLLM,
				AllowedTasks: append([]string(nil), p.AllowedTasks...),
				Description:  p.Description,
			})
		}
	}
	if a.proxyRouter, err = egress.NewProfileRouter(a.ctx, gw, profileDefs); err != nil {
		_ = gw.Close()
		return fmt.Errorf("initialize proxy profiles: %w", err)
	}
	// Strip ${ENV} credential variables referenced by proxy profiles from every
	// child-process environment baseline (Bash, persistent sessions, MCP) before
	// applying the local gateway env; the model therefore cannot `env` them.
	commandEnv := func(env []string) []string {
		return gw.ApplyEnv(a.stripProxySecretEnv(env))
	}
	tools.SetCommandEnvHook(commandEnv)
	tools.SetEgressTransportHook(gw.HasPinnedUpstreamOrLock, func(ctx context.Context, targetForScope, addr string) (net.Conn, error) {
		conn, _, derr := gw.DialScoped(ctx, targetForScope, addr)
		return conn, derr
	})
	tools.SetScopedDialHook(func(ctx context.Context, targetForScope, addr string) (net.Conn, error) {
		conn, _, derr := gw.DialScoped(ctx, targetForScope, addr)
		return conn, derr
	})
	tools.SetWebFetchScopeHook(a.webFetchScopeCheck)
	tools.SetProxyRouteResolver(a)
	if a.mcpManager != nil {
		a.mcpManager.SetEnvHook(commandEnv)
	}

	initProxyURL := strings.TrimSpace(a.config.ProxyURL)
	initIncludeLLM := a.config.ProxyIncludeLLM
	if initProxyURL == "" && a.settings != nil && strings.TrimSpace(a.settings.Proxy.URL) != "" {
		initProxyURL = strings.TrimSpace(a.settings.Proxy.URL)
		initIncludeLLM = initIncludeLLM || a.settings.Proxy.IncludeLLM
	}
	if initProxyURL != "" {
		a.rawPinnedProxyURL = initProxyURL
		if _, perr := gw.SetUpstream(a.ctx, egress.UpstreamConfig{
			URL:        initProxyURL,
			IncludeLLM: initIncludeLLM,
		}, true); perr != nil {
			fmt.Fprintf(os.Stderr, "[proxy] %v — egress is LOCKED (fail-closed) until `/proxy reconnect` or `/proxy clear`\n", perr)
		}
	}
	return nil
}

// configureTrace sets up the optional structured model-request trace. Passing
// --debug enables the default trace under the PwnTerm home; PWNTERM_TRACE_FILE
// can point at an explicit JSONL path for eval or CI runs. Traces intentionally
// contain only sizes, fingerprints, tool names and token usage, never prompts,
// tool output or credentials.
func (a *App) configureTrace(layout storage.Layout) {
	path := strings.TrimSpace(os.Getenv("PWNTERM_TRACE_FILE"))
	if path == "" && a.config != nil && a.config.Debug {
		path = filepath.Join(layout.Home, "logs", "requests.jsonl")
	}
	if path == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "[trace] cannot create trace directory: %v\n", err)
		return
	}
	a.tracePath = path
	if a.config != nil && a.config.Debug {
		fmt.Fprintf(os.Stderr, "[debug] model request trace: %s\n", path)
	}
}

func (a *App) recordTrace(ev query.TraceEvent) {
	a.traceMu.Lock()
	path := a.tracePath
	a.traceMu.Unlock()
	if path == "" {
		return
	}
	if err := query.WriteTraceEventFile(path, ev); err != nil {
		fmt.Fprintf(os.Stderr, "[trace] trace write failed: %v\n", err)
	}
}

// RecordTrace appends a privacy-preserving model request/response TraceEvent
// when PWNTERM_TRACE_FILE or --debug request tracing is active.
func (a *App) RecordTrace(ev query.TraceEvent) {
	if a == nil {
		return
	}
	a.recordTrace(ev)
}

// reloadRuntime resolves effective provider/model/prompt settings and rebuilds
// the API client.
func (a *App) reloadRuntime() error {
	if err := a.validateExplicitConfig(); err != nil {
		return err
	}
	ov := settings.Overrides{
		Profile:              a.config.Profile,
		Provider:             a.config.Provider,
		BaseURL:              a.config.BaseURL,
		APIKey:               a.config.APIKey,
		Model:                a.config.Model,
		PromptStyle:          a.config.PromptStyle,
		ContextWindow:        a.config.ContextWindow,
		ContextReserveTokens: a.config.ContextReserveTokens,
		KeepRecentTokens:     a.config.KeepRecentTokens,
	}
	if strings.TrimSpace(a.config.Fallbacks) != "" {
		for _, part := range strings.Split(a.config.Fallbacks, ",") {
			if item := strings.TrimSpace(part); item != "" {
				ov.Fallbacks = append(ov.Fallbacks, item)
			}
		}
	}
	if a.config.NoRetry || a.config.RetryMax >= 0 || a.config.RetryBaseMs >= 0 || a.config.RetryMaxDelayMs >= 0 || a.config.ProviderRetries >= 0 {
		retry := a.settings.Retry
		if !retry.Disabled && retry.MaxRetries == 0 {
			retry = settings.DefaultRetrySettings()
		}
		if a.config.NoRetry {
			retry.Disabled = true
		}
		if a.config.RetryMax >= 0 {
			retry.MaxRetries = a.config.RetryMax
		}
		if a.config.RetryBaseMs >= 0 {
			retry.BaseDelayMs = a.config.RetryBaseMs
		}
		if a.config.RetryMaxDelayMs >= 0 {
			retry.MaxAgentDelayMs = a.config.RetryMaxDelayMs
		}
		if a.config.ProviderRetries >= 0 {
			retry.ProviderMaxRetries = a.config.ProviderRetries
		}
		ov.Retry = &retry
	}
	eff := a.settings.Resolve(ov)
	if err := validateResolvedProvider(eff.Provider, eff.Model, a.config.Provider); err != nil {
		return err
	}
	provider := api.ResolveProvider(eff.Provider)
	eff.Provider = provider
	if eff.BaseURL == "" {
		switch provider {
		case api.ProviderOpenAI:
			eff.BaseURL = api.DefaultOpenAIBaseURL
		case api.ProviderAnthropic:
			eff.BaseURL = api.DefaultAnthropicBaseURL
		}
	}
	if eff.Model == "" {
		eff.Model = api.DefaultModelForProvider(provider)
	}
	providerKey := eff.ProviderID
	if providerKey == "custom" && eff.ProfileName == "" && a.config.Provider == "" && a.config.Profile == "" &&
		strings.ToLower(strings.TrimSpace(eff.Provider)) != "custom" {
		// Fresh installs have no provider signal, so settings resolution cannot
		// infer a catalog ID; infer it now that protocol/endpoint/model defaults
		// have been applied.
		if inferred := providerpkg.InferID("", eff.Provider, eff.BaseURL, eff.Model); inferred != "" && inferred != "custom" {
			eff.ProviderID = inferred
			eff.Category = string(providerpkg.Classify(inferred, eff.BaseURL, eff.Model))
			providerKey = inferred
		}
	}
	if providerKey == "" {
		providerKey = eff.Provider
	}
	style, why := prompt.ResolveStyle(eff.PromptStyle, providerKey, eff.BaseURL, eff.Model)
	a.effective = eff
	a.style = style
	a.styleWhy = why
	a.apiClient = a.newAPIClient(eff)
	if a.config.PromptStyle != "" {
		a.settings.PromptStyle = a.config.PromptStyle
	}
	if a.config.Workflow != "" {
		a.settings.Workflow = a.config.Workflow
	}
	if a.config.PermissionMode != "" {
		a.settings.PermissionMode = a.config.PermissionMode
	}
	if a.config.MaxTurns > 0 {
		a.settings.MaxTurns = a.config.MaxTurns
	}
	if a.config.ContextWindow > 0 {
		a.settings.ContextWindow = a.config.ContextWindow
	}
	if a.config.ContextReserveTokens > 0 {
		a.settings.ContextReserveTokens = a.config.ContextReserveTokens
	}
	if a.config.KeepRecentTokens > 0 {
		a.settings.KeepRecentTokens = a.config.KeepRecentTokens
	}
	if a.permissionManager != nil {
		a.applyPermissionMode()
	}
	return nil
}

func (a *App) newAPIClient(eff settings.Effective) *api.Client {
	return api.NewClient(api.Config{
		Provider:   api.ResolveProvider(eff.Provider),
		APIKey:     eff.APIKey,
		BaseURL:    eff.BaseURL,
		MaxRetries: eff.Retry.ProviderMaxRetries,
		Timeout:    apiTimeoutFromEnv("PWNTERM_API_TIMEOUT"),
		// Streaming requests otherwise wait up to the 10-minute default before
		// surfacing a stalled provider. Bound the response headers separately
		// from body inactivity so a gateway that accepts the connection but
		// never answers fails fast, and a stream that stalls mid-way is cut
		// instead of consuming the whole run budget. Env overrides let
		// operators tune both for slower or faster providers.
		StreamTimeout:         apiTimeoutFromEnv("PWNTERM_STREAM_TIMEOUT"),
		ResponseHeaderTimeout: apiTimeoutFromEnv("PWNTERM_RESPONSE_HEADER_TIMEOUT"),
		StreamIdleTimeout:     apiTimeoutFromEnv("PWNTERM_STREAM_IDLE_TIMEOUT"),
		Debug:                 a.config != nil && a.config.Debug,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if a.egressGateway != nil {
				st := a.egressGateway.UpstreamStatus()
				if (st.Enabled || st.Locked) && st.IncludeLLM {
					dialCtx, cancel := context.WithTimeout(ctx, providerDialTimeout)
					defer cancel()
					return a.egressGateway.DialUpstreamOnly(dialCtx, network, addr)
				}
			}
			d := net.Dialer{Timeout: providerDialTimeout, KeepAlive: 30 * time.Second}
			return d.DialContext(ctx, network, addr)
		},
	})
}

// providerDialTimeout bounds TCP/egress-gateway dialing for model API calls.
// ResponseHeaderTimeout only starts after a connection exists, so an unbounded
// dial could still hold a streaming run until the overall StreamTimeout.
const providerDialTimeout = 30 * time.Second

// apiTimeoutFromEnv parses a positive Go duration (90s, 2m) or integer
// seconds from an environment variable. Zero means use the api package default.
func apiTimeoutFromEnv(name string) time.Duration {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return 0
	}
	if d, err := time.ParseDuration(raw); err == nil && d > 0 {
		return d
	}
	if secs, err := strconv.Atoi(raw); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	return 0
}

func (a *App) retryPolicy() query.RetryPolicy {
	r := a.effective.Retry
	if r.Disabled || r.MaxRetries <= 0 {
		return query.RetryPolicy{Enabled: false}
	}
	return query.RetryPolicy{
		Enabled:    true,
		MaxRetries: r.MaxRetries,
		BaseDelay:  time.Duration(r.BaseDelayMs) * time.Millisecond,
		MaxDelay:   time.Duration(r.MaxAgentDelayMs) * time.Millisecond,
	}
}

// buildModelTargets returns the active profile followed by configured fallback
// profiles, each with its own API client and prompt style.
func (a *App) buildModelTargets() []query.ModelTarget {
	return a.buildModelTargetsWithPrimary(a.effective)
}

func (a *App) buildModelTargetsForRole(role string) []query.ModelTarget {
	if a == nil || a.settings == nil {
		return nil
	}
	if prof := a.settings.ProfileForRole(role); prof != "" {
		primary := a.settings.Resolve(settings.Overrides{Profile: prof})
		return a.buildModelTargetsWithPrimary(primary)
	}
	return a.buildModelTargets()
}

func (a *App) buildModelTargetsWithPrimary(primary settings.Effective) []query.ModelTarget {
	var targets []query.ModelTarget
	seen := map[string]bool{}
	add := func(eff settings.Effective) {
		if eff.Provider == "" && eff.BaseURL == "" {
			return
		}
		key := eff.Provider + "|" + eff.BaseURL + "|" + eff.Model
		if seen[key] {
			return
		}
		seen[key] = true
		pk := eff.ProviderID
		if pk == "" {
			pk = eff.Provider
		}
		style, _ := prompt.ResolveStyle(eff.PromptStyle, pk, eff.BaseURL, eff.Model)
		targets = append(targets, query.ModelTarget{
			ProfileName: eff.ProfileName,
			Provider:    eff.Provider,
			ProviderID:  eff.ProviderID,
			BaseURL:     eff.BaseURL,
			Model:       eff.Model,
			PromptStyle: string(style),
			Caller:      a.newAPIClient(eff),
		})
	}
	add(primary)
	for _, name := range primary.Fallbacks {
		name = strings.TrimSpace(name)
		if name == "" || name == primary.ProfileName {
			continue
		}
		if _, ok := a.settings.Profiles[name]; !ok {
			continue
		}
		add(a.settings.Resolve(settings.Overrides{Profile: name}))
	}
	if primary.ProfileName != a.effective.ProfileName {
		add(a.effective)
	}
	return targets
}

// rebuildEngine re-registers tools and creates a fresh query engine from the
// current runtime settings.
func (a *App) rebuildEngine() error {
	return a.rebuildEngineInternal(true)
}

func (a *App) rebuildEngineInternal(preserveState bool) error {
	a.engineMu.Lock()
	defer a.engineMu.Unlock()

	a.toolRegistry = tools.NewToolRegistry()
	tools.RegisterHostTools(a.toolRegistry, a.hostTools())
	for _, mcpTool := range tools.NewMCPTools(a.mcpManager) {
		a.toolRegistry.Register(mcpTool)
	}

	workflow := a.settings.Workflow
	if workflow == "" {
		workflow = "attack"
	}
	maxTurns := a.settings.MaxTurns
	if maxTurns < 0 {
		maxTurns = 0
	}
	taskCtx := query.PromptTaskContext{InstalledTools: a.installedTools()}
	a.taskMu.RLock()
	if a.task != nil {
		taskCtx.TaskID = a.task.ID
		taskCtx.Goal = a.task.Goal
		taskCtx.Scope = append([]string(nil), a.task.Scope...)
	}
	a.taskMu.RUnlock()
	catalogSummary := a.catalogSummary()
	activeTools := a.visibleSessionTools()
	buildTaskCtx := func() query.PromptTaskContext {
		tid, goal, scope, installed := a.promptTaskContext()
		return query.PromptTaskContext{
			TaskID:         tid,
			Goal:           goal,
			Scope:          scope,
			InstalledTools: installed,
		}
	}
	nextEngine := query.NewQueryEngine(query.QueryEngineConfig{
		Cwd:                  a.config.Cwd,
		Tools:                activeTools,
		ToolsFunc:            a.visibleSessionTools,
		MaxTurns:             maxTurns,
		CostBudgetUSD:        a.costBudgetUSD,
		CostBudgetCNY:        a.costBudgetCNY,
		APIClient:            a.apiClient,
		APIProvider:          a.effective.Provider,
		APIBaseURL:           a.effective.BaseURL,
		HookRegistry:         a.hookRegistry,
		CanUseTool:           a.canUseTool,
		SessionID:            a.sessionID,
		PromptStyle:          string(a.style),
		WorkflowMode:         workflow,
		WorkflowModeFunc:     a.activeWorkflow,
		TaskContext:          taskCtx,
		TaskContextFunc:      buildTaskCtx,
		CatalogSummary:       catalogSummary,
		CatalogSummaryFunc:   a.catalogSummary,
		ContextWindowTokens:  a.effective.ContextWindow,
		ContextWindowSource:  a.effective.ContextWindowSource,
		ContextReserveTokens: a.effective.ContextReserveTokens,
		KeepRecentTokens:     a.effective.KeepRecentTokens,
		UserSpecifiedModel:   a.effective.Model,
		ModelTargets:         a.buildModelTargets(),
		RetryPolicy:          a.retryPolicy(),
		DynamicSections:      a.staticPromptSections,
		ContextSections:      a.dynamicContextSections,
		SkillSections:        tools.SkillPromptSections,
		SnapshotLoadedTools: func() []string {
			if a.toolLoader == nil {
				return nil
			}
			return a.toolLoader.LoadedNames()
		},
		RestoreLoadedTools: func(names []string) []string {
			if a.toolLoader == nil {
				return append([]string(nil), names...)
			}
			return a.toolLoader.RestoreLoaded(names)
		},
		Streaming:             true,
		OnTrace:               a.recordTrace,
		RunID:                 a.currentRunID(),
		EnsureRunID:           a.ensureActiveRun,
		Recorder:              a.activeRunRecorder(),
		PromptProfile:         a.effectivePromptProfile(),
		ActiveRoESummaryFunc:  a.activeRoEPromptSummary,
		EnableRefusalRecovery: true,
		MaxRefusalRecoveries:  2,
		GetAppState: func() *types.AppState {
			appState := &types.AppState{MainLoopModel: a.effective.Model}
			if a.permissionManager != nil {
				appState.ToolPermissionContext = a.permissionManager.GetContext()
			}
			return appState
		},
	})
	if preserveState && a.queryEngine != nil {
		nextEngine.ImportState(a.queryEngine.ExportState())
	}
	a.queryEngine = nextEngine
	return nil
}

// reloadAfterContextBudgetChange persists and applies token context-window,
// reserve and keep-recent changes.
func (a *App) reloadAfterContextBudgetChange() error {
	if err := settings.Save(a.settings); err != nil {
		return err
	}
	if err := a.reloadRuntime(); err != nil {
		return err
	}
	return a.rebuildEngine()
}

func ifZeroAuto(n int) string {
	if n <= 0 {
		return "auto"
	}
	return contextbudget.FormatTokens(n)
}

// resetEngine rebuilds the engine with fresh conversation state; used when
// switching to a different engagement task.
func (a *App) resetEngine() error {
	return a.rebuildEngineInternal(false)
}

func (a *App) setQueryEngineRunID(runID string) {
	if a == nil {
		return
	}
	a.engineMu.RLock()
	eng := a.queryEngine
	a.engineMu.RUnlock()
	if eng != nil {
		eng.SetRunID(runID)
	}
}

func (a *App) recordChildUsageOnActiveEngine(childUsage query.Usage, childCost query.CostState, apiDur int64) {
	if a == nil {
		return
	}
	a.engineMu.RLock()
	defer a.engineMu.RUnlock()
	if a.queryEngine != nil {
		a.queryEngine.RecordChildRunUsage(childUsage, childCost, apiDur)
	}
}

func (a *App) catalogSummary() string {
	if a == nil || a.catalog == nil {
		return ""
	}
	a.catalogSummaryMu.Lock()
	defer a.catalogSummaryMu.Unlock()
	if a.catalogSummaryValid {
		return a.catalogSummaryCache
	}
	a.catalogSummaryCache = a.catalog.Catalog().CatalogSummaryWithHostStatus()
	a.catalogSummaryValid = true
	return a.catalogSummaryCache
}

func (a *App) invalidateCatalogSummaryCache() {
	if a == nil {
		return
	}
	a.catalogSummaryMu.Lock()
	a.catalogSummaryValid = false
	a.catalogSummaryCache = ""
	a.catalogSummaryMu.Unlock()
}

func (a *App) installedTools() []string {
	if a.catalog == nil {
		return nil
	}
	return a.catalog.InstalledNames()
}

// staticPromptSections returns sections that belong in the system prompt and
// rarely change during a session (language preference, egress proxy mode).
func (a *App) staticPromptSections() []string {
	var sections []string
	if a.settings != nil && strings.TrimSpace(a.settings.Language) != "" {
		sections = append(sections, fmt.Sprintf("# Language\nAlways respond in %s. Keep technical identifiers and commands in their original form.", strings.TrimSpace(a.settings.Language)))
	}
	if a.egressGateway != nil {
		if up := a.egressGateway.UpstreamStatus(); up.Locked {
			sections = append(sections, fmt.Sprintf("# Outbound Egress Proxy Status: LOCKED (KILL-SWITCH ENGAGED)\nPinned outbound proxy `%s` disconnected (%s). All outbound tool/network connections are currently blocked (fail-closed) to prevent direct IP leakage. Inform the operator and wait for them to restore the proxy and run `/proxy reconnect` (or ask you to reconnect/clear it).", up.URL, up.LockReason))
		} else if up.Enabled {
			sections = append(sections, fmt.Sprintf("# Outbound Egress Proxy Status: PINNED\nAll tool and target network traffic routes strictly through `%s` (fail-closed kill-switch armed, remote DNS enabled, include_llm=%v).", up.URL, up.IncludeLLM))
		}
	}
	if a.proxyRouter != nil && a.settings != nil && len(a.settings.ProxyProfiles) > 0 {
		sections = append(sections, fmt.Sprintf("# Egress Proxy Profiles\nOperator-defined named egress profiles: %s. Network tools accept an optional `proxy_profile` id (single-execution/session/run override). Only ids authorized by the bound task's allowed_proxy_profiles (or its default) are accepted; unknown, unlisted, no-task, node/via-combined or globally-locked overrides fail closed. Never pass raw proxy URLs. Profile details and task binding are visible via `/proxy profiles`; the operator controls them, not the model.", strings.Join(a.settings.ProxyProfileNames(), ", ")))
	}
	return sections
}

// dynamicContextSections returns live world-graph context (the situation board
// and active playbooks). It is sent at the tail of each request, not in the
// system prompt, because every asset/hypothesis/traffic/finding mutation would
// otherwise invalidate the provider prompt-cache prefix for the whole session.
func (a *App) dynamicContextSections() []string {
	if a.platform == nil {
		return nil
	}
	a.taskMu.RLock()
	current := a.task
	a.taskMu.RUnlock()

	fleetRoster := a.renderOnlineFleetPromptSection(context.Background())
	if current == nil {
		if fleetRoster != "" {
			return []string{fleetRoster}
		}
		return nil
	}
	board, err := a.platform.Store().BuildSituationBoard(context.Background(), current.ID)
	if err != nil {
		if fleetRoster != "" {
			return []string{fleetRoster}
		}
		return nil
	}
	proxyURL := ""
	if a.egressGateway != nil {
		proxyURL = a.egressGateway.HTTPProxyURL()
	}
	sections := []string{orchestrator.RenderBoardForPromptWithContext(context.Background(), a.platform.Store(), a.sessionManager, board, proxyURL)}
	if coverage := a.coverageMemorySection(context.Background()); coverage != "" {
		sections = append(sections, coverage)
	}
	if wafPressure := a.wafPressureSection(context.Background()); wafPressure != "" {
		sections = append(sections, wafPressure)
	}
	if fleetRoster != "" {
		sections = append(sections, fleetRoster)
	}
	if a.pluginRegistry != nil {
		for _, pack := range a.pluginRegistry.SelectActivePacks(a.settings.Workflow, board) {
			if strings.TrimSpace(pack.Playbook) != "" {
				sections = append(sections, pack.Playbook)
			}
		}
	}
	return sections
}

func (a *App) applyPermissionMode() {
	mode := a.config.PermissionMode
	if mode == "" {
		mode = a.settings.PermissionMode
	}
	a.permissionManager.SetMode(parsePermissionMode(mode))
}

func parsePermissionMode(mode string) types.PermissionMode {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "acceptedits", "accept-edits":
		return types.PermissionModeAcceptEdits
	case "bypasspermissions", "bypass-permissions", "yolo":
		return types.PermissionModeBypassPermissions
	case "dontask", "dont-ask":
		return types.PermissionModeDontAsk
	case "plan":
		return types.PermissionModePlan
	default:
		return types.PermissionModeDefault
	}
}

// bindTask loads an engagement and associates the active conversation with it.
//
// Conversations are preserved across engagement switches: an unbound
// conversation is bound to the target task, while a conversation already
// bound to another task stays intact and the target engagement's most recent
// conversation (or a fresh one) becomes active. The previous run is closed
// and only a real conversation switch resets the query engine.
func (a *App) bindTask(taskID string) error {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		a.taskMu.RLock()
		prev := a.task
		a.taskMu.RUnlock()
		// Unbinding keeps the durable conversation intact. Conversation task
		// binding is immutable, so the chat history is never silently dropped.
		a.taskMu.Lock()
		a.task = nil
		a.taskMu.Unlock()
		if a.config != nil {
			a.config.TaskID = ""
		}
		if prev != nil {
			a.closeActiveRunOnTaskChange("task_unbound")
		}
		// No bound task: every pending one-shot C2/plugin/tool approval ticket is stale.
		if a.c2Broker != nil {
			a.c2Broker.DropApprovalsForTask("")
		}
		a.dropPluginInstallApprovals()
		a.dropToolInstallApprovals()
		// No bound task: no plugin is authorized, so kill live adapter processes.
		a.reconcilePluginMCP()
		return nil
	}
	if a.platform == nil {
		return fmt.Errorf("workspace database is unavailable")
	}
	ctx := context.Background()
	store := a.platform.Store()
	task, err := store.GetTask(ctx, taskID)
	if err != nil {
		return fmt.Errorf("load task %s: %w", taskID, err)
	}
	a.taskMu.RLock()
	prev := a.task
	a.taskMu.RUnlock()
	if prev != nil && prev.ID != task.ID {
		// Engagement switch: drop the previous task's pending C2/plugin/tool
		// approval tickets. The previous conversation and its run history remain.
		if a.c2Broker != nil {
			a.c2Broker.DropApprovalsForTask(prev.ID)
		}
		a.dropPluginInstallApprovals()
		a.dropToolInstallApprovals()
	}
	conv, err := a.ensureConversation(ctx)
	if err != nil {
		return err
	}
	switchedConversation := false
	switch {
	case strings.TrimSpace(conv.TaskID) == task.ID:
		// Already bound to this engagement; keep the conversation and make it
		// the task's active session pointer.
		if err := store.SetTaskSession(ctx, task.ID, conv.ID); err != nil {
			return err
		}
	case strings.TrimSpace(conv.TaskID) == "":
		// Brand-new or previously unbound conversation: bind it in place so the
		// current message surface continues into the target engagement.
		bound, berr := store.BindConversationToTask(ctx, conv.ID, task.ID, a.localRuntimeID())
		if berr != nil {
			return berr
		}
		a.cacheConversation(bound)
	default:
		// Current conversation belongs to another engagement. Keep it untouched
		// and open the target engagement's latest conversation, or create one.
		switchedConversation = true
		if a.config != nil && a.config.SessionContinuous {
			// Deprecated --session-continuous maps to fork semantics.
			source := conv
			if _, ferr := a.forkConversation(ctx, &source, task.ID, ""); ferr != nil {
				return ferr
			}
		} else {
			targetConv, lerr := store.LatestConversationForTask(ctx, task.ID)
			if lerr != nil {
				if !errors.Is(lerr, platform.ErrNotFound) {
					return lerr
				}
				targetConv, lerr = store.CreateConversation(ctx, platform.Conversation{
					TaskID:    task.ID,
					RuntimeID: a.localRuntimeID(),
				})
				if lerr != nil {
					return lerr
				}
			}
			if strings.TrimSpace(targetConv.TaskID) == "" {
				if bound, berr := store.BindConversationToTask(ctx, targetConv.ID, task.ID, a.localRuntimeID()); berr == nil {
					targetConv = bound
				}
			}
			if err := store.SetTaskSession(ctx, task.ID, targetConv.ID); err != nil {
				return err
			}
			// Switching to a different engagement closes out the previous run
			// so the next prompt allocates a run owned by the target task.
			a.closeActiveRunOnTaskChange("task_switched")
			if err := a.activateConversation(targetConv, true); err != nil {
				return err
			}
			a.seedEngineMessages(a.conversationSurface(ctx, targetConv.ID))
		}
	}
	if task.Status == platform.TaskQueued || task.Status == platform.TaskPaused {
		if updated, serr := store.SetTaskStatus(ctx, task.ID, platform.TaskRunning); serr == nil {
			task = updated
		}
	}
	a.taskMu.Lock()
	a.task = &task
	a.taskMu.Unlock()
	if a.config != nil {
		a.config.TaskID = task.ID
	}
	if !switchedConversation {
		// If the active run started unbound (Turn-0) and bound an engagement
		// mid-run via configure_engagement, adopt the run and its JSONL rollout
		// onto task.ID.
		if curRunID := a.currentRunID(); curRunID != "" {
			_, _ = store.BindRunToTask(ctx, curRunID, task.ID)
		}
	}
	// Task binding changed: kill adapter sessions no longer authorized for the
	// newly bound task. Re-authorization launches lazily on the next turn.
	a.reconcilePluginMCP()
	return nil
}

func openPlatform(path string) (*platform.Service, error) {
	store, err := platform.Open(path)
	if err != nil {
		return nil, err
	}
	return platform.NewService(store), nil
}

// refreshResidentTools keeps the progressive loader's always-resident set in
// sync with the active workflow. Recon uses a compact set; other workflows use
// the normal core set. Tools already loaded through ToolSearch remain loaded.
func (a *App) refreshResidentTools() {
	if a == nil || a.toolLoader == nil || a.settings == nil {
		return
	}
	a.toolLoader.SetResidentTools(tools.ResidentToolNamesForWorkflow(a.settings.Workflow))
}

func (a *App) hostTools() tools.HostTools {
	return tools.HostTools{
		TaskManager:       a.taskManager,
		BackgroundContext: a.ctx,
		SubAgentRunner:    a.newSubAgentRunner(),
		AskUser:           a.askUserQuestion,
		PlanController:    a,
		Catalog:           a.catalog,
		Platform:          a.platform,
		SessionID:         a.sessionID,
		SessionManager:    a.sessionManager,
		Engagement:        a,
		Runtime:           a,
		Fleet:             a.fleetBridge(),
		Browser:           a.browserManager(),
		ConfirmRoE:        a.confirmRoEProposal,
		ActiveTaskID:      a.activeTaskID,
		C2:                a.c2BrokerOrNew(),
		PluginAgent:       a,
		CatalogInstaller:  a,
		ReadOnly:          a.isReadOnlySession(),
		DisallowedTools:   a.disallowedTools(),
		BashSandboxMode:   a.bashSandboxMode(),
		MCPTools: func() []types.Tool {
			if a.mcpManager == nil {
				return nil
			}
			return tools.NewMCPTools(a.mcpManager)
		},
	}
}

func (a *App) bashSandboxMode() string {
	if a == nil || a.config == nil {
		return ""
	}
	return strings.TrimSpace(a.config.BashSandbox)
}

func (a *App) newSubAgentRunner() tools.AgentRunner {
	return a.runSubAgent
}

// browserManager lazily creates the process-wide controlled browser engine,
// always routed through the active PwnTerm egress gateway. Headless is the
// default; PWNTERM_BROWSER_HEADED=1 launches a visible local browser for
// desktop/takeover work. The browser tool's per-open `headed` option overrides
// that default for one session without changing this manager. Named persistent
// profiles are opt-in per open and live under <pwnterm home>/browser-profiles
// (PWNTERM_HOME or ~/.pwnterm) unless PWNTERM_BROWSER_PROFILES_DIR overrides
// the root; ephemeral sessions remain the default.
func (a *App) browserManager() *browserpkg.Manager {
	a.browserMu.Lock()
	defer a.browserMu.Unlock()
	if a.browserEngine != nil {
		return a.browserEngine
	}
	proxyURL := ""
	if a.egressGateway != nil {
		proxyURL = a.egressGateway.HTTPProxyURL()
	}
	headed := strings.EqualFold(strings.TrimSpace(os.Getenv("PWNTERM_BROWSER_HEADED")), "1") ||
		strings.EqualFold(strings.TrimSpace(os.Getenv("PWNTERM_BROWSER_HEADED")), "true")
	a.browserEngine = browserpkg.NewManager(browserpkg.Config{
		ProxyURL: proxyURL,
		Headless: !headed,
	})
	return a.browserEngine
}

// BrowserManager returns the process-wide controlled browser engine used by
// the agent browser tool and the read-only Web live view. It does not launch a
// browser until a session is requested.
func (a *App) BrowserManager() *browserpkg.Manager {
	if a == nil {
		return nil
	}
	return a.browserManager()
}

func (a *App) askUserQuestion(ctx context.Context, question string, suggestions []string) (string, error) {
	if a.config.PrintMode {
		return "", fmt.Errorf("running in non-interactive print mode")
	}
	if a.asyncPromptHook != nil || a.promptHook != nil {
		message := strings.TrimSpace(question)
		if len(suggestions) > 0 {
			message += "\nSuggestions: " + strings.Join(suggestions, " | ")
		}
		return a.askOperatorPrompt(ctx, message, "› ", false)
	}
	fmt.Printf("\n%s\n", question)
	if len(suggestions) > 0 {
		fmt.Printf("Suggestions: %s\n", strings.Join(suggestions, " | "))
	}
	fmt.Print("> ")
	type result struct {
		text string
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		line, err := a.reader.ReadString('\n')
		ch <- result{text: strings.TrimSpace(line), err: err}
	}()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case res := <-ch:
		if res.err != nil && res.text == "" {
			return "", res.err
		}
		return res.text, nil
	}
}

// hostToolsForCatalog returns host tools without platform binding; used by CLI
// subcommands that do not start a model session.
func (a *App) CatalogManager() *catalog.Manager { return a.catalog }
func (a *App) Settings() *settings.Config       { return a.settings }
func (a *App) Effective() settings.Effective    { return a.effective }
func (a *App) PromptStyle() (prompt.Style, string) {
	return a.style, a.styleWhy
}
func (a *App) APIClient() *api.Client { return a.apiClient }
func (a *App) AgentTools() []types.Tool {
	if a.toolRegistry == nil {
		return nil
	}
	return a.toolRegistry.List()
}

// activeSessionTools returns the full dynamically allowed tool surface for the
// active task and workflow posture, before progressive resident/deferred gating.
func (a *App) activeSessionTools() []types.Tool {
	if a.toolRegistry == nil {
		return nil
	}
	a.taskMu.RLock()
	hasTask := a.task != nil
	a.taskMu.RUnlock()
	wf := "attack"
	if a.settings != nil && a.settings.Workflow != "" {
		wf = a.settings.Workflow
	}
	// C2 visibility is resolved per call from FRESH task/plugin state for the
	// ACTIVE task (never a process-global singleton), so binding/switching/
	// unbinding a task or revoking a plugin immediately changes the surface.
	c2Visible := false
	if hasTask {
		c2Visible = a.c2ToolsAuthorized()
	}
	all := tools.FilterToolsForSessionWithC2(a.toolRegistry.List(), wf, hasTask, c2Visible)
	// v3.3 read-only plugin MCP tools are appended dynamically for the ACTIVE
	// task only: discovered from the launcher each turn (manifest-declared
	// read-only tools only), filtered by the task's plugin allowlist, and
	// absent when no plugin is installed/enabled/authorized so the default
	// tool footprint is unchanged.
	if pluginTools := a.PluginMCPTools(); len(pluginTools) > 0 {
		all = append(all, pluginTools...)
	}
	if a.isReadOnlySession() || len(a.disallowedTools()) > 0 {
		all = tools.FilterReadOnlyAndDisallowed(all, a.isReadOnlySession(), a.disallowedTools())
	}
	return all
}

func (a *App) isReadOnlySession() bool {
	return a != nil && a.config != nil && a.config.ReadOnly
}

func (a *App) disallowedTools() []string {
	if a == nil || a.config == nil || len(a.config.DisallowedTools) == 0 {
		return nil
	}
	return tools.NormalizeDisallowedTools(a.config.DisallowedTools)
}

// visibleSessionTools returns the tools actually sent to the model: the small
// resident core, ToolSearch, and any deferred tools loaded during this session.
func (a *App) visibleSessionTools() []types.Tool {
	var out []types.Tool
	if a.toolLoader == nil {
		out = a.activeSessionTools()
	} else {
		out = a.toolLoader.Visible()
	}
	if a.isReadOnlySession() || len(a.disallowedTools()) > 0 {
		out = tools.FilterReadOnlyAndDisallowed(out, a.isReadOnlySession(), a.disallowedTools())
	}
	return out
}
func (a *App) Platform() *platform.Service { return a.platform }
func (a *App) QueryEngine() *query.QueryEngine {
	a.engineMu.RLock()
	defer a.engineMu.RUnlock()
	return a.queryEngine
}
func (a *App) SessionID() string    { return a.sessionID }
func (a *App) Task() *platform.Task { return a.task }

// costBudgetUSD reads the live task-level max_cost_usd budget. The query engine
// calls it before each model request so budget updates via configure_engagement
// take effect without rebuilding the engine.
func (a *App) costBudgetUSD() float64 {
	a.taskMu.RLock()
	defer a.taskMu.RUnlock()
	if a.task == nil {
		return 0
	}
	return a.task.Budget.MaxCostUSD
}

// costBudgetCNY reads the live task-level max_cost_cny budget for native
// DeepSeek cost accounting.
func (a *App) costBudgetCNY() float64 {
	a.taskMu.RLock()
	defer a.taskMu.RUnlock()
	if a.task == nil {
		return 0
	}
	return a.task.Budget.MaxCostCNY
}
func (a *App) Version() string       { return a.version }
func (a *App) Config() *Config       { return a.config }
func (a *App) Reader() *bufio.Reader { return a.reader }

// Run starts the app in print or interactive mode.
func (a *App) Run(initialPrompt string) error {
	if a.taskManager != nil {
		a.taskManager.Cleanup(tasks.DefaultTaskRetention)
	}
	a.connectMCPTools()
	// Handle signals in a loop: the first interrupt cancels the active run
	// gracefully (so print/JSON modes emit an interrupted result and exit 130);
	// a second signal force-aborts subprocesses and exits immediately so a
	// wedged run cannot trap the operator.
	sigChan := make(chan os.Signal, 2)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	done := make(chan struct{})
	defer signal.Stop(sigChan)
	defer close(done)
	go func() {
		signals := 0
		for {
			select {
			case sig := <-sigChan:
				signals++
				a.cancel()
				if signals >= 2 {
					tools.AbortAllSubprocesses()
					code := 130
					if sig == syscall.SIGTERM {
						code = 143
					}
					os.Exit(code)
				}
			case <-done:
				return
			}
		}
	}()
	if a.config.PrintMode {
		return a.runPrintMode(initialPrompt)
	}
	return a.runInteractive(initialPrompt)
}

// connectMCPTools connects configured MCP servers and registers their tools
// with the agent. Connection failures are reported as warnings so a broken MCP
// server never prevents an engagement from starting.
func (a *App) connectMCPTools() {
	if a.mcpManager == nil || len(a.mcpManager.GetConnections()) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(a.ctx, 15*time.Second)
	defer cancel()
	if err := a.mcpManager.ConnectAll(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "[mcp] %v\n", err)
	}
	if len(a.mcpManager.GetTools()) == 0 {
		return
	}
	if err := a.rebuildEngine(); err != nil {
		fmt.Fprintf(os.Stderr, "[mcp] rebuild engine with MCP tools: %v\n", err)
	}
}

// EgressGateway exposes the active outbound scope gateway.
func (a *App) EgressGateway() *egress.Gateway        { return a.egressGateway }
func (a *App) SessionManager() *rtpkg.SessionManager { return a.sessionManager }
func (a *App) PluginRegistry() *plugin.Registry      { return a.pluginRegistry }
func (a *App) ModelTargets() []query.ModelTarget     { return a.buildModelTargets() }
func (a *App) ModelTargetsForRole(role string) []query.ModelTarget {
	return a.buildModelTargetsForRole(role)
}
func (a *App) PerAgentMaxCostUSD() float64 {
	if a == nil || a.settings == nil {
		return 0
	}
	return a.settings.PerAgentMaxCostUSD
}
func (a *App) EffectiveRetry() query.RetryPolicy { return a.retryPolicy() }
func (a *App) MCPTools() []types.Tool            { return tools.NewMCPTools(a.mcpManager) }
func (a *App) ConnectMCP()                       { a.connectMCPTools() }

// NeedsSetup reports whether no model credentials or local endpoint have been
// configured yet (first-run state).
func (a *App) NeedsSetup() bool {
	if a == nil || a.settings == nil {
		return false
	}
	if strings.TrimSpace(a.effective.APIKey) != "" {
		return false
	}
	if spec, ok := providerpkg.Lookup(a.activeProviderID()); ok && spec.KeyOptional {
		return false
	}
	base := strings.ToLower(strings.TrimSpace(a.effective.BaseURL))
	if strings.Contains(base, "127.0.0.1") || strings.Contains(base, "localhost") || strings.Contains(base, "[::1]") {
		return false
	}
	if a.config != nil && strings.TrimSpace(a.config.BaseURL) != "" {
		return false
	}
	return len(a.settings.Profiles) == 0
}

// providerCredentialStatus returns whether credentials are already available
// for a catalog provider (from a saved profile, environment variable, or
// optional-key local service) and the saved profile name if one exists.
func (a *App) providerCredentialStatus(providerID string) (savedProfile string, ready bool) {
	norm := providerpkg.NormalizeID(providerID)
	if a != nil && a.settings != nil {
		for _, name := range a.settings.ProfileNames() {
			p := a.settings.Profiles[name]
			pID := providerpkg.NormalizeID(p.ProviderID)
			if pID == "" {
				pID = providerpkg.NormalizeID(p.Provider)
			}
			if pID == norm {
				savedProfile = name
				if strings.TrimSpace(p.APIKey) != "" {
					return name, true
				}
			}
		}
	}
	if spec, ok := providerpkg.Lookup(norm); ok {
		if spec.KeyOptional {
			return savedProfile, true
		}
		if spec.KeyEnv != "" && strings.TrimSpace(os.Getenv(spec.KeyEnv)) != "" {
			return savedProfile, true
		}
	}
	return savedProfile, false
}

// Shutdown releases resources.
func (a *App) Shutdown() {
	a.releaseRunLease()
	// Drop any pending plugin-install approval tickets: nothing can install
	// after shutdown without a fresh live operator prompt.
	a.dropPluginInstallApprovals()
	a.dropToolInstallApprovals()
	a.disconnectRemoteHub()
	a.stopWebCompanion()
	if a.mcpManager != nil {
		a.mcpManager.DisconnectAll()
	}
	if a.pluginMCP != nil {
		a.pluginMCP.Close()
	}
	// Invalidate the C2 broker: pending one-shot approval tickets are dropped
	// and any C2 call after shutdown fails closed. (C2 adapters are per-call
	// child processes, so there is no persistent adapter session to kill.)
	if a.c2Broker != nil {
		a.c2Broker.Close()
	}
	if a.sessionManager != nil {
		a.sessionManager.CloseAll()
	}
	if a.browserEngine != nil {
		_ = a.browserEngine.CloseAll()
	}
	if a.egressGateway != nil {
		_ = a.egressGateway.Close()
	}
	if a.proxyRouter != nil {
		a.proxyRouter.Close()
		a.proxyRouter = nil
	}
	tools.SetProxyRouteResolver(nil)
	tools.SetCommandEnvHook(nil)
	tools.SetCommandDistillHook(nil)
	tools.SetEgressTransportHook(nil, nil)
	tools.SetScopedDialHook(nil)
	tools.SetWebFetchScopeHook(nil)
	tools.SetPluginSkillProvider(nil)
	if a.cancel != nil {
		a.cancel()
	}
}

func (a *App) currentRunID() string {
	a.runMu.Lock()
	defer a.runMu.Unlock()
	return a.activeRunID
}

func (a *App) activeRunRecorder() query.RunRecorder {
	if a.runRecorder == nil {
		return nil
	}
	return a.runRecorder
}

// MarshalJSONLine helper for machine-readable tool events.
func jsonLine(v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(data)
}
