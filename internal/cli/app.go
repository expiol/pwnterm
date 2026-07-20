package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"autopentest-go/internal/api"
	"autopentest-go/internal/commands"
	"autopentest-go/internal/hooks"
	"autopentest-go/internal/query"
	"autopentest-go/internal/services"
	"autopentest-go/internal/state"
	"autopentest-go/internal/storage"
	"autopentest-go/internal/tasks"
	"autopentest-go/internal/tools"
	"autopentest-go/internal/types"
	"autopentest-go/internal/ui"
	"autopentest-go/internal/utils"
)

// App represents the CLI application.
type App struct {
	config            *Config
	registry          *commands.Registry
	toolRegistry      *tools.Registry
	queryEngine       *query.QueryEngine
	apiClient         *api.Client
	taskManager       *tasks.Manager
	goalManager       *state.GoalManager
	hookRegistry      *hooks.Registry
	worktreeMgr       *services.WorktreeManager
	cronScheduler     *services.CronScheduler
	teammateBus       *tasks.TeammateBus
	teamManager       *tasks.TeamManager
	permissionManager *utils.PermissionManager
	planMode          bool
	prePlanMode       types.PermissionMode
	worktreeBase      string
	analytics         *services.AnalyticsService
	notifier          services.TerminalNotification
	notifyChannel     string
	ctx               context.Context
	cancel            context.CancelFunc
	initialPrompt     string
	version           string
}

// Config holds CLI configuration.
type Config struct {
	Debug          bool
	Verbose        bool
	PrintMode      bool
	Provider       string
	Model          string
	PermissionMode string
	Cwd            string
	MaxTurns       int
	APIKey         string
	BaseURL        string
}

// NewApp creates a new CLI application.
func NewApp(config *Config, version string) *App {
	ctx, cancel := context.WithCancel(context.Background())

	return &App{
		config:  config,
		ctx:     ctx,
		cancel:  cancel,
		version: version,
	}
}

// Initialize sets up all application components.
func (a *App) Initialize() error {
	layout := storage.Current()
	if err := storage.MigrateLegacyGlobal(layout); err != nil {
		return fmt.Errorf("failed to migrate legacy storage: %w", err)
	}
	// Get current working directory
	cwd := a.config.Cwd
	if cwd == "" {
		var err error
		cwd, err = os.Getwd()
		if err != nil {
			return fmt.Errorf("failed to get working directory: %w", err)
		}
	}
	if err := storage.MigrateLegacyProject(layout, cwd); err != nil {
		return fmt.Errorf("failed to migrate legacy project storage: %w", err)
	}

	// Initialize command registry
	a.registry = commands.NewRegistry()
	a.registerCommands()

	// Initialize tool registry. NewToolRegistry registers the full canonical
	// tool set, matching the Desktop service exactly.
	a.toolRegistry = tools.NewToolRegistry()

	// Initialize analytics (console sink, opt-in via env) and terminal notifier.
	a.analytics = services.GetAnalytics()
	if services.AnalyticsEnabledFromEnv() {
		a.analytics.AttachSink(services.NewConsoleAnalyticsSink("[analytics]"))
	} else {
		a.analytics.SetEnabled(false)
	}
	a.notifier = &services.DefaultTerminalNotification{}
	a.notifyChannel = services.NotifyChannelFromEnv()
	a.analytics.LogEvent("cli_start", services.EventMetadata{"version": a.version})

	// Initialize API client
	a.apiClient = api.NewClient(api.Config{
		Provider: a.config.Provider,
		APIKey:   a.config.APIKey,
		BaseURL:  a.config.BaseURL,
	})

	// Initialize the task manager and register the Agent tool so the main loop
	// can delegate focused work to sub-agents. The runner builds a sub-agent
	// QueryEngine with an agent-filtered tool set (no Agent tool, no recursion).
	a.taskManager = tasks.NewManager(types.NewAppStateStore())
	a.goalManager = state.NewGoalManager()
	a.goalManager.SetEvaluator(a.evaluateGoalCompletion)
	a.hookRegistry = hooks.NewRegistry()
	a.hookRegistry.Register(hooks.HookEventStop, state.NewGoalStopHook(a.goalManager))
	a.worktreeMgr = services.NewWorktreeManager("")
	a.teammateBus = tasks.NewTeammateBus()
	a.teamManager = tasks.NewTeamManager()
	a.permissionManager = utils.NewPermissionManager()
	a.permissionManager.SetMode(toCLIPermissionMode(a.config.PermissionMode))
	a.permissionManager.AddWorkingDirectory(cwd, types.SourceCliArg)
	a.cronScheduler = services.NewCronScheduler(layout.ScheduledTasksFile, a.runCronTask)
	_ = a.cronScheduler.Start()
	agentTool := tools.NewAgentTool(a.taskManager, a.newSubAgentRunner(cwd))
	agentTool.SetBackgroundContext(a.ctx)
	a.toolRegistry.Register(agentTool)
	a.toolRegistry.Register(tools.NewTaskGetTool(a.taskManager))
	a.toolRegistry.Register(tools.NewAskUserQuestionTool(a.askUserQuestion))
	a.toolRegistry.Register(tools.NewEnterPlanModeTool(a))
	a.toolRegistry.Register(tools.NewExitPlanModeTool(a))
	a.toolRegistry.Register(tools.NewEnterWorktreeTool(a.worktreeMgr, a))
	a.toolRegistry.Register(tools.NewExitWorktreeTool(a.worktreeMgr, a))
	a.toolRegistry.Register(tools.NewSendMessageTool(a.teammateBus))
	teamCreate := tools.NewTeamCreateTool(a.taskManager, a.teamManager, a.teammateBus, a.newSubAgentRunner(cwd))
	teamCreate.SetBackgroundContext(a.ctx)
	a.toolRegistry.Register(teamCreate)
	a.toolRegistry.Register(tools.NewTeamDeleteTool(a.taskManager, a.teamManager))
	a.toolRegistry.Register(tools.NewCronCreateTool(a.cronScheduler))
	a.toolRegistry.Register(tools.NewCronDeleteTool(a.cronScheduler))
	a.toolRegistry.Register(tools.NewCronListTool(a.cronScheduler))
	a.toolRegistry.Register(tools.NewSyntheticOutputTool())

	// Initialize query engine
	queryConfig := query.QueryEngineConfig{
		Cwd:          cwd,
		Tools:        a.toolRegistry.List(),
		MaxTurns:     a.config.MaxTurns,
		APIClient:    a.apiClient,
		APIProvider:  a.config.Provider,
		HookRegistry: a.hookRegistry,
		CanUseTool:   a.canUseTool,
		GetAppState: func() *types.AppState {
			appState := &types.AppState{MainLoopModel: a.config.Model}
			if a.permissionManager != nil {
				appState.ToolPermissionContext = a.permissionManager.GetContext()
			}
			return appState
		},
	}

	if a.config.Model != "" {
		queryConfig.UserSpecifiedModel = a.config.Model
	}

	a.queryEngine = query.NewQueryEngine(queryConfig)

	return nil
}

// askUserQuestion prompts the user on the terminal and returns their answer.
// In print (non-interactive) mode it returns an error so the agent learns the
// question could not be answered rather than blocking on stdin.
func (a *App) askUserQuestion(ctx context.Context, question string, suggestions []string) (string, error) {
	if a.config.PrintMode {
		return "", fmt.Errorf("running in non-interactive print mode")
	}

	fmt.Printf("\n%s\n", question)
	if len(suggestions) > 0 {
		fmt.Printf("Suggestions: %s\n", strings.Join(suggestions, " | "))
	}
	fmt.Print("> ")

	type readResult struct {
		text string
		err  error
	}
	resultCh := make(chan readResult, 1)
	go func() {
		reader := bufio.NewReader(os.Stdin)
		line, err := reader.ReadString('\n')
		resultCh <- readResult{text: strings.TrimSpace(line), err: err}
	}()

	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case res := <-resultCh:
		if res.err != nil && res.text == "" {
			return "", fmt.Errorf("failed to read answer: %w", res.err)
		}
		return res.text, nil
	}
}

// newSubAgentRunner builds an AgentRunner that runs a sub-agent prompt in a
// dedicated QueryEngine using an agent-filtered tool set (no Agent tool, so the
// sub-agent cannot recurse). Only the final consolidated text is returned.
func (a *App) newSubAgentRunner(cwd string) tools.AgentRunner {
	return func(ctx context.Context, agentType, prompt string) (string, error) {
		subRegistry := tools.NewToolRegistry()
		subRegistry.Register(tools.NewTaskGetTool(a.taskManager))
		subRegistry.Register(tools.NewSendMessageTool(a.teammateBus))
		subRegistry.Register(tools.NewEnterWorktreeTool(a.worktreeMgr, nil))
		subRegistry.Register(tools.NewExitWorktreeTool(a.worktreeMgr, nil))
		subTeamCreate := tools.NewTeamCreateTool(a.taskManager, a.teamManager, a.teammateBus, a.newSubAgentRunner(cwd))
		subTeamCreate.SetBackgroundContext(a.ctx)
		subRegistry.Register(subTeamCreate)
		subRegistry.Register(tools.NewTeamDeleteTool(a.taskManager, a.teamManager))
		subRegistry.Register(tools.NewCronCreateTool(a.cronScheduler))
		subRegistry.Register(tools.NewCronDeleteTool(a.cronScheduler))
		subRegistry.Register(tools.NewCronListTool(a.cronScheduler))
		subRegistry.Register(tools.NewSyntheticOutputTool())
		subAgentTools := subRegistry.FilterToolsForAgent(agentType)
		agentID := a.teammateBus.Register(agentType)

		engine := query.NewQueryEngine(query.QueryEngineConfig{
			Cwd:                cwd,
			Tools:              subAgentTools,
			MaxTurns:           a.config.MaxTurns,
			APIClient:          a.apiClient,
			APIProvider:        a.config.Provider,
			UserSpecifiedModel: a.config.Model,
			HookRegistry:       a.hookRegistry,
			CanUseTool:         a.canUseTool,
			AgentID:            agentID,
			DrainMessages: func() []string {
				return a.teammateBus.Drain(agentID)
			},
			GetAppState: func() *types.AppState {
				return &types.AppState{MainLoopModel: a.config.Model}
			},
		})

		return engine.RunToCompletion(ctx, prompt)
	}
}

// Run starts the application.
func (a *App) Run(initialPrompt string) error {
	a.initialPrompt = initialPrompt

	// Setup signal handling
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigChan
		a.cancel()
	}()

	if a.config.PrintMode {
		return a.runPrintMode()
	}
	return a.runInteractiveMode()
}

// runPrintMode runs in non-interactive mode.
func (a *App) runPrintMode() error {
	if a.initialPrompt == "" {
		return fmt.Errorf("no prompt provided in print mode")
	}

	// Process the prompt
	output, err := a.queryEngine.SubmitMessage(a.ctx, a.initialPrompt)
	if err != nil {
		return fmt.Errorf("failed to process prompt: %w", err)
	}

	// Collect and display results
	var queryErr error
	for msg := range output {
		switch m := msg.(type) {
		case query.SDKMessage:
			a.printSDKMessage(m)
			if errText := sdkSystemErrorText(m.Message); errText != "" && queryErr == nil {
				queryErr = fmt.Errorf("%s", errText)
			}
		case query.ResultMessage:
			a.printResultMessage(m)
			if m.IsError && queryErr == nil {
				queryErr = fmt.Errorf("%s", resultErrorText(m))
			}
		}
	}

	return queryErr
}

// runInteractiveMode runs the interactive UI.
func (a *App) runInteractiveMode() error {
	welcome := "Welcome to AutoPentest Go! How can I help you with your security assessment today?"
	return ui.RunUIWithConfig(a.queryEngine, ui.AppModelConfig{
		InitialPrompt:  a.initialPrompt,
		Welcome:        welcome,
		SlashCommand:   a.runSlashCommand,
		OnTurnComplete: a.onTurnComplete,
	})
}

// runSlashCommand executes a "/command" against the command registry. It
// returns the textual output and whether the command was recognized.
func (a *App) runSlashCommand(input string) (string, bool) {
	cmdName, args := commands.ParseCommand(input)
	if cmdName == "goal" {
		return a.runGoalCommand(args), true
	}
	cmd, ok := a.registry.Get(cmdName)
	if !ok {
		return "", false
	}
	ctx := &commands.CommandContext{
		Cwd:           a.config.Cwd,
		Args:          args,
		IsInteractive: !a.config.PrintMode,
		Verbose:       a.config.Verbose,
	}
	result, err := cmd.Execute(a.ctx, args, ctx)
	if err != nil {
		return fmt.Sprintf("Error: %v", err), true
	}
	if result.Type == "text" {
		return result.Value, true
	}
	return "", true
}

// onTurnComplete records analytics and fires a notification when a turn ends.
func (a *App) onTurnComplete(msg query.ResultMessage) {
	if a.analytics != nil {
		if msg.SessionID != "" {
			a.analytics.SetSessionID(msg.SessionID)
		}
		a.analytics.LogEvent("turn_complete", services.EventMetadata{
			"is_error":    msg.IsError,
			"subtype":     msg.Subtype,
			"num_turns":   msg.NumTurns,
			"duration_ms": msg.DurationMs,
		})
	}
	a.notifyTurnComplete(msg)
}

// notifyTurnComplete fires a terminal notification when a turn finishes.
func (a *App) notifyTurnComplete(msg query.ResultMessage) {
	if a.notifier == nil {
		return
	}
	if msg.Subtype == "interrupted" {
		// User-initiated cancel is not a failure; skip the terminal notification.
		return
	}
	message := fmt.Sprintf("Completed in %d turns, %.1fs", msg.NumTurns, float64(msg.DurationMs)/1000)
	notifyType := "turn_complete"
	if msg.IsError {
		message = "Turn failed: " + msg.Subtype
		notifyType = "turn_error"
	}
	_ = services.SendNotification(services.NotificationOptions{
		Message:          message,
		NotificationType: notifyType,
	}, a.notifier, a.notifyChannel)
}

// printSDKMessage prints an SDK message in print mode.
func (a *App) printSDKMessage(msg query.SDKMessage) {
	data, _ := json.MarshalIndent(msg, "", "  ")
	fmt.Println(string(data))
}

// printResultMessage prints a result message in print mode.
func (a *App) printResultMessage(msg query.ResultMessage) {
	if a.analytics != nil {
		if msg.SessionID != "" {
			a.analytics.SetSessionID(msg.SessionID)
		}
		a.analytics.LogEvent("turn_complete", services.EventMetadata{
			"is_error":    msg.IsError,
			"subtype":     msg.Subtype,
			"num_turns":   msg.NumTurns,
			"duration_ms": msg.DurationMs,
			"mode":        "print",
		})
	}
	fmt.Printf("\n--- Result ---\n")
	fmt.Printf("Status: %s\n", msg.Subtype)
	fmt.Printf("Duration: %.2fs\n", float64(msg.DurationMs)/1000)
	fmt.Printf("Turns: %d\n", msg.NumTurns)
	fmt.Printf("Cost: $%.6f\n", msg.TotalCostUsd)
	fmt.Printf("Tokens: %d input, %d output\n", msg.Usage.InputTokens, msg.Usage.OutputTokens)
}

func sdkSystemErrorText(message any) string {
	data, err := json.Marshal(message)
	if err != nil {
		return ""
	}
	var payload struct {
		Subtype string `json:"subtype"`
		Error   string `json:"error"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return ""
	}
	if payload.Subtype != "error" {
		return ""
	}
	return strings.TrimSpace(payload.Error)
}

func resultErrorText(msg query.ResultMessage) string {
	if text := strings.TrimSpace(msg.Result); text != "" {
		return text
	}
	if subtype := strings.TrimSpace(msg.Subtype); subtype != "" {
		return subtype
	}
	return "query failed"
}

// registerCommands registers all built-in commands.
func (a *App) registerCommands() {
	// Core interactive commands.
	a.registry.Register(commands.NewHelpCommand(a.registry))
	a.registry.Register(commands.NewExitCommand())
	a.registry.Register(commands.NewClearCommand())
	a.registry.Register(commands.NewModelCommand())
	a.registry.Register(commands.NewThemeCommand())
	a.registry.Register(commands.NewDoctorCommand())
	a.registry.Register(commands.NewLoginCommand())
	a.registry.Register(commands.NewLogoutCommand())
	a.registry.Register(commands.NewInitCommand())
	a.registry.Register(commands.NewStatusCommand())
	a.registry.Register(commands.NewMCPCommand())
	a.registry.Register(commands.NewPermissionCommand())
	a.registry.Register(commands.NewCompactCommand())

	// Prompt-template commands.
	a.registry.Register(commands.NewCommitCommand())
	a.registry.Register(commands.NewReviewCommand())
	a.registry.Register(commands.NewBriefCommand())
	a.registry.Register(commands.NewAdvisorCommand())
	a.registry.Register(commands.NewInsightsCommand())
	a.registry.Register(commands.NewSecurityReviewCommand())
	a.registry.Register(commands.NewFeedbackCommand())
	a.registry.Register(commands.NewVersionCommand(a.version))
}

// Shutdown cleans up resources.
func (a *App) Shutdown() {
	if a.cronScheduler != nil {
		a.cronScheduler.Stop()
	}
	if a.cancel != nil {
		a.cancel()
	}
}
