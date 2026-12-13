package tools

import (
	"autopentest-go/internal/platform"
	"autopentest-go/internal/services"
	"autopentest-go/internal/tasks"
	"autopentest-go/internal/types"
)

// =============================================================================
// Host tool wiring
//
// Every host (desktop stream loop, CLI, sub-agent runners) assembles its tool
// surface through these two functions instead of repeating the registration
// list at each call site. NewToolRegistry provides the canonical base set;
// RegisterHostTools layers the host-injected tools on top.
// =============================================================================

// HostTools are the host-injected dependencies for the session tool surface.
// Zero-valued fields are tolerated: the corresponding tool registers itself and
// reports "not configured" when invoked, which keeps the tool surface stable.
type HostTools struct {
	TaskManager    *tasks.Manager
	SubAgentRunner AgentRunner
	AskUser        AskUserFunc
	PlanController PlanModeController
	Worktrees      *services.WorktreeManager
	WorktreeCtl    WorktreeController
	Cron           *services.CronScheduler
	// Platform is the engagement workspace (assets, findings, facts, traffic).
	// SessionID binds the platform tools to the chat session; when either is
	// empty the workspace tools are skipped.
	Platform  *platform.Service
	SessionID string
}

// RegisterHostTools registers the host-injected tools on top of the canonical
// base set from NewToolRegistry.
func RegisterHostTools(r *Registry, host HostTools) {
	if host.TaskManager != nil {
		agentTool := NewAgentTool(host.TaskManager, host.SubAgentRunner)
		r.Register(agentTool)
		r.Register(NewTaskGetTool(host.TaskManager))
	}
	r.Register(NewAskUserQuestionTool(host.AskUser))
	r.Register(NewEnterPlanModeTool(host.PlanController))
	r.Register(NewExitPlanModeTool(host.PlanController))
	r.Register(NewEnterWorktreeTool(host.Worktrees, host.WorktreeCtl))
	r.Register(NewExitWorktreeTool(host.Worktrees, host.WorktreeCtl))
	r.Register(NewCronCreateTool(host.Cron))
	r.Register(NewCronDeleteTool(host.Cron))
	r.Register(NewCronListTool(host.Cron))
	if host.Platform != nil && host.SessionID != "" {
		for _, platformTool := range NewPlatformTools(host.Platform, host.SessionID) {
			r.Register(platformTool)
		}
	}
}

// SubAgentTools builds the tool surface for a sub-agent: the canonical base
// set plus the host-injected tools, filtered down to the agent-allowed subset.
func SubAgentTools(host HostTools, agentType string) []types.Tool {
	registry := NewToolRegistry()
	RegisterHostTools(registry, host)
	return registry.FilterToolsForAgent(agentType)
}
