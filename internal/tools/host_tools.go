package tools

import (
	"autopentest-go/internal/catalog"
	"autopentest-go/internal/platform"
	"autopentest-go/internal/runtime"
	"autopentest-go/internal/tasks"
	"autopentest-go/internal/types"
)

// =============================================================================
// Host tool wiring
//
// Every host (interactive CLI, sub-agent runners) assembles its tool surface
// through these two functions instead of repeating the registration list at
// each call site. NewToolRegistry provides the canonical base set;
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
	// Catalog exposes the embedded red-team tool adapters for AI-assisted
	// selection and installation.
	Catalog *catalog.Manager
	// Platform is the engagement workspace (assets, findings, facts, traffic).
	// SessionID binds the platform tools to the chat session; when either is
	// empty the workspace tools are skipped.
	Platform       *platform.Service
	SessionID      string
	TaskID         string
	SessionManager *runtime.SessionManager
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
	for _, catalogTool := range NewCatalogTools(host.Catalog) {
		r.Register(catalogTool)
	}
	if host.Platform != nil && (host.SessionID != "" || host.TaskID != "") {
		for _, platformTool := range NewPlatformToolsForTask(host.Platform, host.SessionID, host.TaskID) {
			r.Register(platformTool)
		}
		set := &platformToolset{service: host.Platform, sessionID: host.SessionID, boundTaskID: host.TaskID}
		for _, wbTool := range NewWorkbenchTools(set, host.SessionManager) {
			r.Register(wbTool)
		}
	} else if host.SessionManager != nil {
		for _, wbTool := range NewWorkbenchTools(nil, host.SessionManager) {
			r.Register(wbTool)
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
