package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"autopentest-go/internal/constants"
	"autopentest-go/internal/services"
	"autopentest-go/internal/tasks"
	"autopentest-go/internal/types"
)

// PlanModeController is injected by hosts that support plan mode transitions.
type PlanModeController interface {
	EnterPlanMode(ctx context.Context, goal string) error
	ExitPlanMode(ctx context.Context, planSummary string) (bool, error)
}

// WorktreeController is injected by hosts that need to track the current cwd.
type WorktreeController interface {
	EnterWorktree(path string) error
	ExitWorktree(path string) error
}

// EnterPlanModeTool switches the session into plan permission mode.
type EnterPlanModeTool struct {
	*BaseTool
	controller PlanModeController
}

func NewEnterPlanModeTool(controller PlanModeController) *EnterPlanModeTool {
	return &EnterPlanModeTool{
		BaseTool: &BaseTool{
			name:        constants.ToolEnterPlanMode,
			description: constants.DescEnterPlanMode,
			inputSchema: convertSchema(constants.GetEnterPlanModeToolSchema()),
			isEnabled:   true,
			isReadOnly:  false,
		},
		controller: controller,
	}
}

func (t *EnterPlanModeTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		Goal string `json:"goal"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}
	if t.controller == nil {
		return &types.ToolResult{Error: fmt.Errorf("plan mode is not configured"), ToolUseID: toolUseID(toolCtx)}, nil
	}
	if err := t.controller.EnterPlanMode(ctx, input.Goal); err != nil {
		return &types.ToolResult{Error: err, ToolUseID: toolUseID(toolCtx)}, nil
	}
	return &types.ToolResult{Output: "Entered plan mode.", ToolUseID: toolUseID(toolCtx)}, nil
}

// ExitPlanModeTool requests approval and exits plan mode when approved.
type ExitPlanModeTool struct {
	*BaseTool
	controller PlanModeController
}

func NewExitPlanModeTool(controller PlanModeController) *ExitPlanModeTool {
	return &ExitPlanModeTool{
		BaseTool: &BaseTool{
			name:        constants.ToolExitPlanMode,
			description: constants.DescExitPlanMode,
			inputSchema: convertSchema(constants.GetExitPlanModeToolSchema()),
			isEnabled:   true,
			isReadOnly:  false,
		},
		controller: controller,
	}
}

func (t *ExitPlanModeTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		PlanSummary string `json:"plan_summary,omitempty"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}
	input.PlanSummary = strings.TrimSpace(input.PlanSummary)
	if input.PlanSummary == "" {
		return &types.ToolResult{Error: fmt.Errorf("plan_summary is required to exit plan mode"), ToolUseID: toolUseID(toolCtx)}, nil
	}
	if t.controller == nil {
		return &types.ToolResult{Error: fmt.Errorf("plan mode is not configured"), ToolUseID: toolUseID(toolCtx)}, nil
	}
	approved, err := t.controller.ExitPlanMode(ctx, input.PlanSummary)
	if err != nil {
		return &types.ToolResult{Error: err, ToolUseID: toolUseID(toolCtx)}, nil
	}
	if !approved {
		return &types.ToolResult{Output: "Plan mode remains active; approval was denied.", ToolUseID: toolUseID(toolCtx)}, nil
	}
	return &types.ToolResult{Output: "Plan approved. Exited plan mode.", ToolUseID: toolUseID(toolCtx)}, nil
}

// EnterWorktreeTool creates a git worktree and switches host cwd tracking.
type EnterWorktreeTool struct {
	*BaseTool
	manager    *services.WorktreeManager
	controller WorktreeController
}

func NewEnterWorktreeTool(manager *services.WorktreeManager, controller WorktreeController) *EnterWorktreeTool {
	return &EnterWorktreeTool{
		BaseTool: &BaseTool{
			name:        constants.ToolEnterWorktree,
			description: "Create a git worktree for isolated work and switch subsequent tool execution to that directory.",
			inputSchema: types.ToolInputJSONSchema{
				Type: "object",
				Properties: map[string]map[string]any{
					"name":     {"type": "string", "description": "Short worktree name"},
					"base_ref": {"type": "string", "description": "Base git ref, default HEAD"},
				},
			},
			isEnabled:  true,
			isReadOnly: false,
		},
		manager:    manager,
		controller: controller,
	}
}

func (t *EnterWorktreeTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		Name    string `json:"name,omitempty"`
		BaseRef string `json:"base_ref,omitempty"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}
	manager := t.manager
	if manager == nil {
		manager = services.NewWorktreeManager("")
	}
	info, err := manager.Create(ctx, cwdFromToolContext(toolCtx), input.BaseRef, input.Name)
	if err != nil {
		return &types.ToolResult{Error: err, ToolUseID: toolUseID(toolCtx)}, nil
	}
	if t.controller != nil {
		if err := t.controller.EnterWorktree(info.Path); err != nil {
			return &types.ToolResult{Error: err, ToolUseID: toolUseID(toolCtx)}, nil
		}
	}
	return &types.ToolResult{
		Output:    fmt.Sprintf("Created worktree.\nPath: %s\nBranch: %s", info.Path, info.Branch),
		ToolUseID: toolUseID(toolCtx),
	}, nil
}

// ExitWorktreeTool removes or leaves a worktree and restores host cwd tracking.
type ExitWorktreeTool struct {
	*BaseTool
	manager    *services.WorktreeManager
	controller WorktreeController
}

func NewExitWorktreeTool(manager *services.WorktreeManager, controller WorktreeController) *ExitWorktreeTool {
	return &ExitWorktreeTool{
		BaseTool: &BaseTool{
			name:        constants.ToolExitWorktree,
			description: "Exit the current git worktree. By default dirty worktrees are kept and clean worktrees may be removed when keep is false.",
			inputSchema: types.ToolInputJSONSchema{
				Type: "object",
				Properties: map[string]map[string]any{
					"path":  {"type": "string", "description": "Worktree path; defaults to current cwd"},
					"keep":  {"type": "boolean", "description": "Leave the worktree on disk"},
					"force": {"type": "boolean", "description": "Force removal even with uncommitted changes"},
				},
			},
			isEnabled:     true,
			isReadOnly:    false,
			isDestructive: true,
		},
		manager:    manager,
		controller: controller,
	}
}

func (t *ExitWorktreeTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		Path  string `json:"path,omitempty"`
		Keep  bool   `json:"keep,omitempty"`
		Force bool   `json:"force,omitempty"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}
	path := strings.TrimSpace(input.Path)
	if path == "" {
		path = cwdFromToolContext(toolCtx)
	}
	if !input.Keep {
		manager := t.manager
		if manager == nil {
			manager = services.NewWorktreeManager("")
		}
		if err := manager.Remove(ctx, cwdFromToolContext(toolCtx), path, input.Force); err != nil {
			return &types.ToolResult{Error: err, ToolUseID: toolUseID(toolCtx)}, nil
		}
	}
	if t.controller != nil {
		if err := t.controller.ExitWorktree(path); err != nil {
			return &types.ToolResult{Error: err, ToolUseID: toolUseID(toolCtx)}, nil
		}
	}
	if input.Keep {
		return &types.ToolResult{Output: "Exited worktree and kept it on disk.", ToolUseID: toolUseID(toolCtx)}, nil
	}
	return &types.ToolResult{Output: "Exited and removed worktree.", ToolUseID: toolUseID(toolCtx)}, nil
}

// SendMessageTool delivers messages through the teammate bus.
type SendMessageTool struct {
	*BaseTool
	bus *tasks.TeammateBus
}

func NewSendMessageTool(bus *tasks.TeammateBus) *SendMessageTool {
	return &SendMessageTool{
		BaseTool: &BaseTool{
			name:        constants.ToolSendMessage,
			description: "Send a message to an in-process teammate by name, or use to=\"*\" to broadcast.",
			inputSchema: types.ToolInputJSONSchema{
				Type: "object",
				Properties: map[string]map[string]any{
					"to":      {"type": "string", "description": "Recipient teammate name or *"},
					"from":    {"type": "string", "description": "Sender name"},
					"message": {"type": "string", "description": "Message content"},
				},
				Required: []string{"to", "message"},
			},
			isEnabled:  true,
			isReadOnly: false,
		},
		bus: bus,
	}
}

func (t *SendMessageTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		To      string `json:"to"`
		From    string `json:"from,omitempty"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}
	if t.bus == nil {
		return &types.ToolResult{Error: fmt.Errorf("teammate bus is not configured"), ToolUseID: toolUseID(toolCtx)}, nil
	}
	delivered, err := t.bus.Send(input.To, input.From, input.Message)
	if err != nil {
		return &types.ToolResult{Error: err, ToolUseID: toolUseID(toolCtx)}, nil
	}
	return &types.ToolResult{Output: fmt.Sprintf("Message delivered to %d teammate(s).", delivered), ToolUseID: toolUseID(toolCtx)}, nil
}

// TeamCreateTool starts a named set of background teammate agents.
type TeamCreateTool struct {
	*BaseTool
	manager     *tasks.Manager
	teamManager *tasks.TeamManager
	bus         *tasks.TeammateBus
	runner      AgentRunner
	// baseCtx bounds teammate execution to the app/session lifetime so teammates
	// are cancelled at shutdown instead of outliving the process. Mirrors
	// AgentTool.baseCtx; nil falls back to context.Background().
	baseCtx context.Context
}

// maxTeammatesPerTeam caps how many background teammates a single TeamCreate
// call may spawn, so one tool call cannot exhaust API quota, CPU, or file
// descriptors by launching an unbounded number of agent loops at once.
const maxTeammatesPerTeam = 8

// SetBackgroundContext injects an app-lifetime context used as the parent for
// teammate runs.
func (t *TeamCreateTool) SetBackgroundContext(ctx context.Context) {
	t.baseCtx = ctx
}

func (t *TeamCreateTool) backgroundContext() context.Context {
	if t.baseCtx != nil {
		return t.baseCtx
	}
	return context.Background()
}

func NewTeamCreateTool(manager *tasks.Manager, teamManager *tasks.TeamManager, bus *tasks.TeammateBus, runner AgentRunner) *TeamCreateTool {
	return &TeamCreateTool{
		BaseTool: &BaseTool{
			name:        constants.ToolTeamCreate,
			description: "Create a team of named background teammates. Each teammate runs its prompt as an in-process background agent and can receive SendMessage messages by name.",
			inputSchema: types.ToolInputJSONSchema{
				Type: "object",
				Properties: map[string]map[string]any{
					"team_name": {"type": "string", "description": "Team name"},
					"teammates": {"type": "array", "description": "Array of teammates with name and prompt fields"},
				},
				Required: []string{"team_name", "teammates"},
			},
			isEnabled:  true,
			isReadOnly: false,
		},
		manager:     manager,
		teamManager: teamManager,
		bus:         bus,
		runner:      runner,
	}
}

type teamCreateInput struct {
	TeamName  string `json:"team_name"`
	Teammates []struct {
		Name         string `json:"name"`
		Prompt       string `json:"prompt"`
		SubagentType string `json:"subagent_type,omitempty"`
	} `json:"teammates"`
}

func (t *TeamCreateTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input teamCreateInput
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}
	if t.manager == nil || t.teamManager == nil || t.runner == nil {
		return &types.ToolResult{Error: fmt.Errorf("team execution is not configured"), ToolUseID: toolUseID(toolCtx)}, nil
	}
	if strings.TrimSpace(input.TeamName) == "" {
		return &types.ToolResult{Error: fmt.Errorf("team_name is required"), ToolUseID: toolUseID(toolCtx)}, nil
	}
	if len(input.Teammates) == 0 {
		return &types.ToolResult{Error: fmt.Errorf("teammates is required"), ToolUseID: toolUseID(toolCtx)}, nil
	}
	if len(input.Teammates) > maxTeammatesPerTeam {
		return &types.ToolResult{Error: fmt.Errorf("too many teammates: %d (max %d per team)", len(input.Teammates), maxTeammatesPerTeam), ToolUseID: toolUseID(toolCtx)}, nil
	}

	var taskIDs []string
	var lines []string
	for _, teammate := range input.Teammates {
		name := strings.TrimSpace(teammate.Name)
		prompt := strings.TrimSpace(teammate.Prompt)
		if name == "" || prompt == "" {
			return &types.ToolResult{Error: fmt.Errorf("each teammate requires name and prompt"), ToolUseID: toolUseID(toolCtx)}, nil
		}
		if t.bus != nil {
			t.bus.Register(name)
		}
		description := fmt.Sprintf("%s/%s", input.TeamName, name)
		task, err := t.manager.SpawnLocalAgent(ctx, teammatePrompt(name, teammate.SubagentType, prompt), name, description, true)
		if err != nil {
			return &types.ToolResult{Error: err, ToolUseID: toolUseID(toolCtx)}, nil
		}
		runner := t.runner
		agentName := name
		taskPrompt := task.Prompt
		if err := t.manager.StartExecution(t.backgroundContext(), task.ID, func(execCtx context.Context, _ *tasks.LocalAgentTaskState) (any, error) {
			return runner(execCtx, agentName, taskPrompt)
		}); err != nil {
			return &types.ToolResult{Error: err, ToolUseID: toolUseID(toolCtx)}, nil
		}
		taskIDs = append(taskIDs, task.ID)
		lines = append(lines, fmt.Sprintf("- %s: %s", name, task.ID))
	}
	if err := t.teamManager.Create(input.TeamName, taskIDs); err != nil {
		return &types.ToolResult{Error: err, ToolUseID: toolUseID(toolCtx)}, nil
	}
	return &types.ToolResult{
		Output:    fmt.Sprintf("Team %q created with %d teammate(s).\n%s", input.TeamName, len(taskIDs), strings.Join(lines, "\n")),
		ToolUseID: toolUseID(toolCtx),
	}, nil
}

func teammatePrompt(name, subagentType, prompt string) string {
	if strings.TrimSpace(subagentType) == "" {
		return fmt.Sprintf("You are teammate %s.\n\n%s", name, prompt)
	}
	return fmt.Sprintf("You are teammate %s. Requested teammate type: %s.\n\n%s", name, strings.TrimSpace(subagentType), prompt)
}

// TeamDeleteTool kills tracked teammate tasks and removes the team.
type TeamDeleteTool struct {
	*BaseTool
	manager     *tasks.Manager
	teamManager *tasks.TeamManager
}

func NewTeamDeleteTool(manager *tasks.Manager, teamManager *tasks.TeamManager) *TeamDeleteTool {
	return &TeamDeleteTool{
		BaseTool: &BaseTool{
			name:        constants.ToolTeamDelete,
			description: "Delete a team and stop any tracked teammate tasks that are still running.",
			inputSchema: types.ToolInputJSONSchema{
				Type: "object",
				Properties: map[string]map[string]any{
					"team_name": {"type": "string", "description": "Team name"},
				},
				Required: []string{"team_name"},
			},
			isEnabled:     true,
			isReadOnly:    false,
			isDestructive: true,
		},
		manager:     manager,
		teamManager: teamManager,
	}
}

func (t *TeamDeleteTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		TeamName string `json:"team_name"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}
	if t.manager == nil || t.teamManager == nil {
		return &types.ToolResult{Error: fmt.Errorf("team execution is not configured"), ToolUseID: toolUseID(toolCtx)}, nil
	}
	taskIDs, err := t.teamManager.Delete(input.TeamName)
	if err != nil {
		return &types.ToolResult{Error: err, ToolUseID: toolUseID(toolCtx)}, nil
	}
	var killed, skipped int
	for _, taskID := range taskIDs {
		if err := t.manager.KillTask(taskID); err != nil {
			skipped++
			continue
		}
		killed++
	}
	return &types.ToolResult{
		Output:    fmt.Sprintf("Team %q deleted. Killed %d task(s), skipped %d non-running task(s).", input.TeamName, killed, skipped),
		ToolUseID: toolUseID(toolCtx),
	}, nil
}

// CronCreateTool creates a scheduled task.
type CronCreateTool struct {
	*BaseTool
	scheduler *services.CronScheduler
}

func NewCronCreateTool(scheduler *services.CronScheduler) *CronCreateTool {
	return &CronCreateTool{
		BaseTool: &BaseTool{
			name:        constants.ToolCronCreate,
			description: "Schedule a command or agent prompt using a five-field cron expression.",
			inputSchema: types.ToolInputJSONSchema{
				Type: "object",
				Properties: map[string]map[string]any{
					"name":         {"type": "string", "description": "Human readable name"},
					"schedule":     {"type": "string", "description": "Cron expression, for example */15 * * * *"},
					"command":      {"type": "string", "description": "Shell command to run"},
					"agent_prompt": {"type": "string", "description": "Agent prompt to run instead of command"},
				},
				Required: []string{"schedule"},
			},
			isEnabled:  true,
			isReadOnly: false,
		},
		scheduler: scheduler,
	}
}

func (t *CronCreateTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		Name        string `json:"name,omitempty"`
		Schedule    string `json:"schedule"`
		Command     string `json:"command,omitempty"`
		AgentPrompt string `json:"agent_prompt,omitempty"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}
	if t.scheduler == nil {
		return &types.ToolResult{Error: fmt.Errorf("cron scheduler is not configured"), ToolUseID: toolUseID(toolCtx)}, nil
	}
	if strings.TrimSpace(input.Schedule) == "" {
		return &types.ToolResult{Error: fmt.Errorf("schedule is required"), ToolUseID: toolUseID(toolCtx)}, nil
	}
	if strings.TrimSpace(input.Command) == "" && strings.TrimSpace(input.AgentPrompt) == "" {
		return &types.ToolResult{Error: fmt.Errorf("command or agent_prompt is required so the task has something to run"), ToolUseID: toolUseID(toolCtx)}, nil
	}
	task, err := t.scheduler.Create(services.CronTask{
		Name:        input.Name,
		Schedule:    input.Schedule,
		Command:     input.Command,
		AgentPrompt: input.AgentPrompt,
		Cwd:         cwdFromToolContext(toolCtx),
	})
	if err != nil {
		return &types.ToolResult{Error: err, ToolUseID: toolUseID(toolCtx)}, nil
	}
	return &types.ToolResult{Output: fmt.Sprintf("Cron task created.\nID: %s\nSchedule: %s", task.ID, task.Schedule), ToolUseID: toolUseID(toolCtx)}, nil
}

// CronDeleteTool deletes a scheduled task.
type CronDeleteTool struct {
	*BaseTool
	scheduler *services.CronScheduler
}

func NewCronDeleteTool(scheduler *services.CronScheduler) *CronDeleteTool {
	return &CronDeleteTool{
		BaseTool: &BaseTool{
			name:        constants.ToolCronDelete,
			description: "Delete a scheduled cron task by id.",
			inputSchema: types.ToolInputJSONSchema{
				Type:       "object",
				Properties: map[string]map[string]any{"id": {"type": "string", "description": "Cron task id"}},
				Required:   []string{"id"},
			},
			isEnabled:     true,
			isReadOnly:    false,
			isDestructive: true,
		},
		scheduler: scheduler,
	}
}

func (t *CronDeleteTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}
	if t.scheduler == nil {
		return &types.ToolResult{Error: fmt.Errorf("cron scheduler is not configured"), ToolUseID: toolUseID(toolCtx)}, nil
	}
	if err := t.scheduler.Delete(input.ID); err != nil {
		return &types.ToolResult{Error: err, ToolUseID: toolUseID(toolCtx)}, nil
	}
	return &types.ToolResult{Output: "Cron task deleted.", ToolUseID: toolUseID(toolCtx)}, nil
}

// CronListTool lists scheduled tasks.
type CronListTool struct {
	*BaseTool
	scheduler *services.CronScheduler
}

func NewCronListTool(scheduler *services.CronScheduler) *CronListTool {
	return &CronListTool{
		BaseTool: &BaseTool{
			name:        constants.ToolCronList,
			description: "List scheduled cron tasks.",
			inputSchema: types.ToolInputJSONSchema{
				Type:       "object",
				Properties: map[string]map[string]any{},
			},
			isEnabled:  true,
			isReadOnly: true,
		},
		scheduler: scheduler,
	}
}

func (t *CronListTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	if t.scheduler == nil {
		return &types.ToolResult{Error: fmt.Errorf("cron scheduler is not configured"), ToolUseID: toolUseID(toolCtx)}, nil
	}
	tasks := t.scheduler.List()
	if len(tasks) == 0 {
		return &types.ToolResult{Output: "No cron tasks scheduled.", ToolUseID: toolUseID(toolCtx)}, nil
	}
	var b strings.Builder
	for _, task := range tasks {
		fmt.Fprintf(&b, "- %s %s %s enabled=%t", task.ID, task.Schedule, task.Name, task.Enabled)
		if task.LastError != "" {
			fmt.Fprintf(&b, " last_error=%q", task.LastError)
		}
		b.WriteByte('\n')
	}
	return &types.ToolResult{Output: b.String(), ToolUseID: toolUseID(toolCtx)}, nil
}

// SyntheticOutputTool lets a coordinator produce structured synthetic output.
type SyntheticOutputTool struct {
	*BaseTool
}

func NewSyntheticOutputTool() *SyntheticOutputTool {
	return &SyntheticOutputTool{
		BaseTool: &BaseTool{
			name:        constants.ToolSyntheticOutput,
			description: "Emit a coordinator summary or synthesized status update.",
			inputSchema: types.ToolInputJSONSchema{
				Type: "object",
				Properties: map[string]map[string]any{
					"content": {"type": "string", "description": "Summary or synthesized output"},
				},
				Required: []string{"content"},
			},
			isEnabled:  true,
			isReadOnly: true,
		},
	}
}

func (t *SyntheticOutputTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		Content string `json:"content"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}
	return &types.ToolResult{Output: strings.TrimSpace(input.Content), ToolUseID: toolUseID(toolCtx)}, nil
}

func toolUseID(toolCtx *types.ToolContext) string {
	if toolCtx == nil {
		return ""
	}
	return toolCtx.ToolUseId
}

func cwdFromToolContext(toolCtx *types.ToolContext) string {
	if toolCtx == nil {
		return ""
	}
	return toolCtx.Options.Cwd
}
