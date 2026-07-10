package desktop

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"autopentest-go/internal/services"
	"autopentest-go/internal/state"
	"autopentest-go/internal/types"
)

// GoalModeState is the UI-friendly snapshot of the current goal guard.
type GoalModeState struct {
	Active    bool   `json:"active"`
	Text      string `json:"text,omitempty"`
	Mode      string `json:"mode,omitempty"`
	Pattern   string `json:"pattern,omitempty"`
	Command   string `json:"command,omitempty"`
	MaxBlocks int    `json:"maxBlocks,omitempty"`
}

// GoalInput is submitted by the desktop composer goal control.
type GoalInput struct {
	Text      string `json:"text"`
	Mode      string `json:"mode,omitempty"`
	Pattern   string `json:"pattern,omitempty"`
	Command   string `json:"command,omitempty"`
	MaxBlocks int    `json:"maxBlocks,omitempty"`
}

// PlanModeState is the UI-friendly snapshot of plan mode.
type PlanModeState struct {
	Active  bool   `json:"active"`
	Mode    string `json:"mode,omitempty"`
	PreMode string `json:"preMode,omitempty"`
}

type permissionSessionContextKey struct{}

func contextWithPermissionSessionID(ctx context.Context, sessionID string) context.Context {
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return ctx
	}
	return context.WithValue(ctx, permissionSessionContextKey{}, sessionID)
}

func permissionSessionIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if sessionID, ok := ctx.Value(permissionSessionContextKey{}).(string); ok {
		return strings.TrimSpace(sessionID)
	}
	return ""
}

// CronTask is exposed through the desktop API for scheduled task UI.
type CronTask = services.CronTask

// CronTaskInput is submitted by the scheduled tasks settings UI.
type CronTaskInput struct {
	Name        string `json:"name,omitempty"`
	Schedule    string `json:"schedule"`
	Command     string `json:"command,omitempty"`
	AgentPrompt string `json:"agentPrompt,omitempty"`
}

// EnterPlanMode switches the desktop permission manager into plan mode.
func (a *Service) EnterPlanMode(ctx context.Context, goal string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.permissionManager == nil {
		a.configurePermissionManagerLocked()
	}
	if !a.planMode {
		a.prePlanMode = a.permissionManager.GetMode()
	}
	a.planMode = true
	a.permissionManager.SetMode(types.PermissionModePlan)
	return nil
}

// GetPlanModeState returns whether the desktop service is currently in plan mode.
func (a *Service) GetPlanModeState() PlanModeState {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.planModeStateLocked()
}

// SetPlanModeEnabled toggles plan mode from the desktop UI.
func (a *Service) SetPlanModeEnabled(enabled bool) (PlanModeState, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.permissionManager == nil {
		a.configurePermissionManagerLocked()
	}
	if enabled {
		if !a.planMode {
			current := a.permissionManager.GetMode()
			if current != types.PermissionModePlan {
				a.prePlanMode = current
			}
		}
		a.planMode = true
		a.permissionManager.SetMode(types.PermissionModePlan)
		return a.planModeStateLocked(), nil
	}

	if a.planMode || a.permissionManager.GetMode() == types.PermissionModePlan {
		mode := a.prePlanMode
		if mode == "" || mode == types.PermissionModePlan {
			mode = toInternalPermissionMode(a.withResolvedDefaults(a.settings).PermissionMode)
		}
		if mode == "" || mode == types.PermissionModePlan {
			mode = types.PermissionModeDefault
		}
		a.permissionManager.SetMode(mode)
	}
	a.planMode = false
	a.prePlanMode = ""
	return a.planModeStateLocked(), nil
}

func (a *Service) planModeStateLocked() PlanModeState {
	mode := types.PermissionModeDefault
	if a.permissionManager != nil {
		mode = a.permissionManager.GetMode()
	}
	active := a.planMode || mode == types.PermissionModePlan
	return PlanModeState{
		Active:  active,
		Mode:    string(mode),
		PreMode: string(a.prePlanMode),
	}
}

// ExitPlanMode asks the UI to approve the plan before restoring permissions.
func (a *Service) ExitPlanMode(ctx context.Context, planSummary string) (bool, error) {
	planSummary = strings.TrimSpace(planSummary)
	if planSummary == "" {
		return false, fmt.Errorf("plan summary is required to exit plan mode")
	}
	request := DesktopPermissionRequest{
		ID:          fmt.Sprintf("plan-%d", time.Now().UnixNano()),
		SessionID:   permissionSessionIDFromContext(ctx),
		ToolName:    "ExitPlanMode",
		ToolInput:   planSummary,
		RuleContent: planSummary,
		Message:     "Approve implementation plan?\n\n" + planSummary,
		RiskLevel:   string(types.RiskLevelLow),
		RiskReason:  "Plan mode exit requires user approval",
		Persistable: false,
		Timestamp:   time.Now().UnixMilli(),
	}
	decision, err := a.requestPermission(ctx, request)
	if err != nil {
		return false, err
	}
	if decision.Decision == "deny" {
		return false, nil
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.permissionManager == nil {
		a.configurePermissionManagerLocked()
	}
	// Restore the pre-plan mode, guarding against ever leaving the manager stuck
	// in plan mode (mirrors SetPlanModeEnabled's restoration logic).
	mode := a.prePlanMode
	if mode == "" || mode == types.PermissionModePlan {
		mode = toInternalPermissionMode(a.withResolvedDefaults(a.settings).PermissionMode)
	}
	if mode == "" || mode == types.PermissionModePlan {
		mode = types.PermissionModeDefault
	}
	a.permissionManager.SetMode(mode)
	a.planMode = false
	a.prePlanMode = ""
	return true, nil
}

// GetGoalState returns the active goal guard, if one exists.
func (a *Service) GetGoalState() GoalModeState {
	a.mu.Lock()
	manager := a.goalManager
	a.mu.Unlock()
	if manager == nil {
		return GoalModeState{}
	}
	goal, ok := manager.Current()
	return goalModeStateFromGoal(goal, ok)
}

// SetGoal installs a new goal guard from the desktop UI.
func (a *Service) SetGoal(input GoalInput) (GoalModeState, error) {
	goal, err := goalFromInput(input)
	if err != nil {
		return GoalModeState{}, err
	}
	a.mu.Lock()
	if a.goalManager == nil {
		a.goalManager = state.NewGoalManager()
	}
	manager := a.goalManager
	a.mu.Unlock()
	return goalModeStateFromGoal(manager.Set(goal), true), nil
}

// ClearGoal removes the active goal guard.
func (a *Service) ClearGoal() GoalModeState {
	a.mu.Lock()
	manager := a.goalManager
	a.mu.Unlock()
	if manager != nil {
		manager.Clear()
	}
	return GoalModeState{}
}

func goalFromInput(input GoalInput) (state.Goal, error) {
	mode := strings.TrimSpace(input.Mode)
	if mode == "" {
		mode = state.GoalModeKeyword
	}
	goal := state.Goal{
		Text:      strings.TrimSpace(input.Text),
		Mode:      mode,
		Pattern:   strings.TrimSpace(input.Pattern),
		Command:   strings.TrimSpace(input.Command),
		MaxBlocks: input.MaxBlocks,
	}
	switch goal.Mode {
	case state.GoalModeAgent:
		if goal.Text == "" {
			return state.Goal{}, fmt.Errorf("goal description is required for agent mode")
		}
	case state.GoalModeKeyword:
		if goal.Pattern == "" {
			goal.Pattern = goal.Text
		}
		if goal.Text == "" {
			goal.Text = goal.Pattern
		}
	case state.GoalModeRegex:
		if goal.Pattern == "" {
			goal.Pattern = goal.Text
		}
		if goal.Text == "" {
			goal.Text = goal.Pattern
		}
	case state.GoalModeCommand:
		if goal.Command == "" {
			goal.Command = goal.Text
		}
		if goal.Text == "" {
			goal.Text = goal.Command
		}
	default:
		return state.Goal{}, fmt.Errorf("unsupported goal mode %q", goal.Mode)
	}
	if goal.Text == "" && goal.Pattern == "" && goal.Command == "" {
		return state.Goal{}, fmt.Errorf("goal is required")
	}
	return goal, nil
}

func goalModeStateFromGoal(goal state.Goal, ok bool) GoalModeState {
	if !ok {
		return GoalModeState{}
	}
	text := strings.TrimSpace(goal.Text)
	if text == "" {
		if goal.Mode == state.GoalModeCommand {
			text = strings.TrimSpace(goal.Command)
		} else {
			text = strings.TrimSpace(goal.Pattern)
		}
	}
	return GoalModeState{
		Active:    true,
		Text:      text,
		Mode:      goal.Mode,
		Pattern:   goal.Pattern,
		Command:   goal.Command,
		MaxBlocks: goal.MaxBlocks,
	}
}

// EnterWorktree updates the desktop cwd so subsequent tool calls use it.
func (a *Service) EnterWorktree(path string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return fmt.Errorf("worktree path is required")
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.worktreeBase == "" {
		a.worktreeBase = a.settings.Cwd
	}
	a.settings.Cwd = absPath
	if a.permissionManager == nil {
		a.configurePermissionManagerLocked()
	} else {
		a.permissionManager.AddWorkingDirectory(absPath, types.SourceSession)
	}
	return nil
}

// ExitWorktree restores the cwd that was active before EnterWorktree.
func (a *Service) ExitWorktree(path string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.worktreeBase != "" {
		a.settings.Cwd = a.worktreeBase
		a.worktreeBase = ""
	}
	if a.permissionManager == nil {
		a.configurePermissionManagerLocked()
	}
	return nil
}

func (a *Service) runCronTask(ctx context.Context, task services.CronTask) error {
	if strings.TrimSpace(task.AgentPrompt) == "" {
		return nil
	}
	runner := a.newSubAgentRunner("cron-"+task.ID, "cron-"+task.ID)
	_, err := runner(ctx, "cron-agent", task.AgentPrompt)
	return err
}

// ListCronTasks returns configured scheduled tasks.
func (a *Service) ListCronTasks() []CronTask {
	a.mu.Lock()
	scheduler := a.cronScheduler
	a.mu.Unlock()
	if scheduler == nil {
		return []CronTask{}
	}
	return scheduler.List()
}

// CreateCronTask creates and persists a scheduled task.
func (a *Service) CreateCronTask(input CronTaskInput) (CronTask, error) {
	task := services.CronTask{
		Name:        strings.TrimSpace(input.Name),
		Schedule:    strings.TrimSpace(input.Schedule),
		Command:     strings.TrimSpace(input.Command),
		AgentPrompt: strings.TrimSpace(input.AgentPrompt),
		Enabled:     true,
	}
	a.mu.Lock()
	if task.Cwd == "" {
		task.Cwd = a.withResolvedDefaults(a.settings).Cwd
	}
	scheduler := a.cronScheduler
	a.mu.Unlock()
	if scheduler == nil {
		return CronTask{}, fmt.Errorf("cron scheduler is not available")
	}
	return scheduler.Create(task)
}

// DeleteCronTask removes a scheduled task.
func (a *Service) DeleteCronTask(id string) error {
	a.mu.Lock()
	scheduler := a.cronScheduler
	a.mu.Unlock()
	if scheduler == nil {
		return fmt.Errorf("cron scheduler is not available")
	}
	return scheduler.Delete(id)
}
