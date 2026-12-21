package tools

import (
	"context"
	"strings"

	browserpkg "github.com/expiol/pwnterm/internal/browser"
	"github.com/expiol/pwnterm/internal/catalog"
	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/fleet"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin/c2broker"
	"github.com/expiol/pwnterm/internal/runtime"
	"github.com/expiol/pwnterm/internal/tasks"
	"github.com/expiol/pwnterm/internal/types"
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
	TaskManager *tasks.Manager
	// BackgroundContext is the app-lifetime parent used by background shells
	// and agents (cancelled on app shutdown / proxy kill-switch).
	BackgroundContext context.Context
	SubAgentRunner    AgentRunner
	AskUser           AskUserFunc
	PlanController    PlanModeController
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
	Engagement     EngagementController
	Runtime        RuntimeController
	Fleet          fleet.FleetExecutor
	// Browser is the process-wide controlled Chrome/CDP manager. When non-nil,
	// the single "browser" action tool is registered for the session.
	Browser *browserpkg.Manager
	// PinnedNode / PinnedVia optionally pin all node-capable tools in this
	// session (used by node-pinned sub-agent workers spawned via dispatch_node_task).
	PinnedNode string
	PinnedVia  string
	// ConfirmRoE asks the operator to confirm a proposed Rules of Engagement
	// draft before it can become active.
	ConfirmRoE func(ctx context.Context, draft platform.RoEVersion) (bool, error)
	// ActiveTaskID reports the currently bound task ID for 2.0 world/session tools.
	ActiveTaskID func() string
	// MCPTools supplies the currently connected MCP tools. It is evaluated per
	// sub-agent run so newly connected servers are inherited without a restart.
	// Main-session registration may continue to add these directly to its
	// registry; sub-agents in particular rely on this provider.
	// Plugin-provided read-only MCP tools are NOT included here: the CLI runner
	// appends the delegated run task's authorized plugin tools separately
	// (App.PluginMCPToolsForTask) so they follow the run task, not the UI task.
	MCPTools func() []types.Tool
	// C2 is the fixed pwnterm-c2/1 broker. When non-nil the six c2_* tools are
	// registered; the task/plugin gate (including per-call interactive approval
	// for execute/stop) lives in the broker and the CLI permission precheck.
	C2 *c2broker.Broker
	// C2Visible reports whether the fixed c2_* broker tools are authorized for
	// THIS sub-agent run's task. SubAgentTools only adds them to the agent
	// surface when true (false/nil hides them: fail closed). The caller computes
	// it fresh from the delegated run task's plugin authorization; it is never
	// a process-wide flag.
	C2Visible bool
	// PluginAgent supplies the agent-facing plugin catalog search and the
	// approval-gated bundled installer (implemented by the CLI App). Both tools
	// register even when nil (they then report "unavailable"); the CLI
	// permission precheck enforces task authorization + live operator approval
	// for plugin_install, and SubAgentTools hides plugin_install entirely.
	PluginAgent PluginAgent
}

// RegisterHostTools registers the host-injected tools on top of the canonical
// base set from NewToolRegistry.
func RegisterHostTools(r *Registry, host HostTools) {
	var fallbackSet *platformToolset
	if host.Platform != nil && (host.SessionID != "" || host.TaskID != "") {
		fallbackSet = &platformToolset{
			service:     host.Platform,
			sessionID:   host.SessionID,
			boundTaskID: host.TaskID,
			fleet:       host.Fleet,
			pinnedNode:  host.PinnedNode,
			pinnedVia:   host.PinnedVia,
		}
	}
	activeTaskFn := resolveActiveTaskID(host, fallbackSet)

	if host.TaskManager != nil {
		bashTool := NewBashToolWithManager(host.TaskManager)
		bashTool.SetBackgroundContext(host.BackgroundContext)
		bashTool.SetFleet(host.Fleet, activeTaskFn, host.PinnedNode, host.PinnedVia)
		r.Register(bashTool)
		agentTool := NewAgentTool(host.TaskManager, host.SubAgentRunner)
		agentTool.SetBackgroundContext(host.BackgroundContext)
		agentTool.SetFleet(host.Fleet, activeTaskFn)
		r.Register(agentTool)
		r.Register(NewTaskGetTool(host.TaskManager))
		r.Register(NewTaskListTool(host.TaskManager))
		r.Register(NewTaskKillTool(host.TaskManager))
		browserAgentTool := NewBrowserAgentTool(host.TaskManager, host.SubAgentRunner)
		browserAgentTool.SetBackgroundContext(host.BackgroundContext)
		browserAgentTool.SetFleet(host.Fleet, activeTaskFn)
		r.Register(browserAgentTool)
	} else if host.Fleet != nil || host.PinnedNode != "" || host.PinnedVia != "" {
		bashTool := NewBashTool()
		bashTool.SetBackgroundContext(host.BackgroundContext)
		bashTool.SetFleet(host.Fleet, activeTaskFn, host.PinnedNode, host.PinnedVia)
		r.Register(bashTool)
	}
	r.Register(NewAskUserQuestionTool(host.AskUser))
	r.Register(NewEnterPlanModeTool(host.PlanController))
	r.Register(NewExitPlanModeTool(host.PlanController))
	for _, catalogTool := range NewCatalogTools(host.Catalog) {
		r.Register(catalogTool)
	}
	if engTool := NewConfigureEngagementTool(host.Engagement, fallbackSet); engTool != nil {
		r.Register(engTool)
	}
	if host.Browser != nil {
		browserTool := NewBrowserTool(host.Browser, host.Platform, activeTaskFn, host.SessionID)
		browserTool.SetFleet(host.Fleet, host.PinnedNode, host.PinnedVia)
		r.Register(browserTool)
	}
	if rtTool := NewConfigureRuntimeTool(host.Runtime); rtTool != nil {
		r.Register(rtTool)
	}
	if fallbackSet != nil {
		for _, platformTool := range NewPlatformToolsForFleet(host.Platform, host.SessionID, host.TaskID, host.Fleet, host.PinnedNode, host.PinnedVia) {
			r.Register(platformTool)
		}
		for _, wbTool := range NewWorkbenchTools(fallbackSet, nil) {
			r.Register(wbTool)
		}
	}
	if host.SessionManager != nil || host.Fleet != nil {
		for _, sessionTool := range NewSessionV2ToolsWithFleet(host.SessionManager, activeTaskFn, host.Fleet, host.PinnedNode, host.PinnedVia) {
			r.Register(sessionTool)
		}
	}
	if host.Platform != nil {
		for _, worldTool := range NewWorldV2ToolsWithProvenance(host.Platform.Store(), activeTaskFn, host.ConfirmRoE, host.PinnedNode, host.PinnedVia) {
			r.Register(worldTool)
		}
	}
	if host.C2 != nil {
		for _, c2Tool := range NewC2Tools(host.C2) {
			r.Register(c2Tool)
		}
	}
	// v3.5.1 agent plugin discovery: plugin_search (read-only, resident, main
	// + subagent) and plugin_install (main only; every call is gated by the
	// live-operator approval precheck in internal/cli/plugin_agent.go).
	for _, pluginTool := range NewPluginAgentTools(host.PluginAgent) {
		r.Register(pluginTool)
	}
}

// resolveActiveTaskID builds the task resolver shared by the 2.0 session and
// world-model tools. It prefers the host's live binding and falls back to the
// session/task-bound platform toolset.
func resolveActiveTaskID(host HostTools, fallbackSet *platformToolset) func() string {
	return func() string {
		if host.ActiveTaskID != nil {
			if id := strings.TrimSpace(host.ActiveTaskID()); id != "" {
				return id
			}
		}
		if fallbackSet != nil {
			if tid, err := fallbackSet.resolveTask(""); err == nil {
				return tid
			}
		}
		return ""
	}
}

// SubAgentTools builds the tool surface for the single general-purpose
// sub-agent: the canonical base set, host-injected tools, and connected MCP
// tools, filtered down to the agent-allowed subset.
func SubAgentTools(host HostTools) []types.Tool {
	registry := NewToolRegistry()
	RegisterHostTools(registry, host)
	if host.MCPTools != nil {
		for _, mcpTool := range host.MCPTools() {
			registry.Register(mcpTool)
		}
	}
	out := registry.FilterToolsForAgent()
	// The agent allowlist predates the v3.3 C2 broker, so the fixed c2_* tools
	// are not in it. Add them back only when the run task authorizes at least
	// one enabled c2-adapter plugin (C2Visible, resolved by the host for this
	// run); the broker + canUseTool re-validate every call against the run task.
	if host.C2 != nil && host.C2Visible {
		for _, name := range c2broker.ToolNames() {
			if tl, ok := registry.Get(name); ok && tl != nil && tl.IsEnabled() {
				out = append(out, tl)
			}
		}
	}
	return out
}

var coreAlwaysTools = map[string]bool{
	"Bash": true, "Read": true, "Write": true, "Edit": true, "MultiEdit": true,
	"Glob": true, "Grep": true, "WebFetch": true, "browser": true, "TodoWrite": true, "TaskGet": true,
	"TaskList": true, "TaskKill": true,
	"Skill": true, "Agent": true, "AskUserQuestion": true, "EnterPlanMode": true,
	"ExitPlanMode": true, toolCatalogName: true, toolConfigureEngagement: true, toolConfigureRuntime: true,
	// v3.5.1 agent plugin discovery: plugin_search is read-only; plugin_install
	// only PROPOSES a bundled install and is gated by the live-operator approval
	// precheck (the model can never install/enable/grant on its own).
	"plugin_search": true, "plugin_install": true,
}

var reportWorkflowTools = map[string]bool{
	"Read": true, "Write": true, "Edit": true, "MultiEdit": true, "Glob": true, "Grep": true,
	"TodoWrite": true, "Skill": true, "AskUserQuestion": true, toolConfigureEngagement: true, toolConfigureRuntime: true,
	"list_findings": true, "list_assets": true, "list_identities": true,
	"list_hypotheses": true, "traffic_search": true, "read_artifact_slice": true, "search_worker_traces": true,
	"attack_paths": true, "manage_criteria": true, "memory_note": true,
	"plugin_search": true, "plugin_install": true,
}

var auditWorkflowTools = map[string]bool{
	"Bash": true, "Read": true, "Write": true, "Edit": true, "MultiEdit": true,
	"Glob": true, "Grep": true, "WebFetch": true, "browser": true, "TodoWrite": true, "TaskGet": true,
	"TaskList": true, "TaskKill": true, "Skill": true,
	"Agent": true, "browser_agent": true, "AskUserQuestion": true, "EnterPlanMode": true, "ExitPlanMode": true,
	toolCatalogName: true, toolConfigureEngagement: true, toolConfigureRuntime: true,
	"report_finding": true, "list_findings": true, "insert_assets": true, "list_assets": true,
	"record_fact": true, "propose_hypothesis": true, "update_hypothesis": true,
	"list_hypotheses": true, "read_artifact_slice": true, "search_worker_traces": true, "goal_met": true,
	"manage_criteria": true, "record_evidence": true, "record_graph_edge": true,
	"attack_paths": true, "memory_note": true,
	"plugin_search": true, "plugin_install": true,
}

var analysisWorkflowTools = map[string]bool{
	"Read": true, "Glob": true, "Grep": true, "TodoWrite": true, "Skill": true,
	"Agent": true, "AskUserQuestion": true, "EnterPlanMode": true, "ExitPlanMode": true,
	toolCatalogName: true, toolConfigureEngagement: true, toolConfigureRuntime: true,
	"list_findings": true, "report_finding": true, "list_assets": true,
	"list_untested_assets": true, "list_identities": true, "traffic_search": true,
	"propose_hypothesis": true, "update_hypothesis": true, "list_hypotheses": true, "search_worker_traces": true,
	"read_artifact_slice": true, "record_fact": true, "goal_met": true,
	"manage_criteria": true, "record_evidence": true, "record_graph_edge": true,
	"attack_paths": true, "memory_note": true,
	"plugin_search": true, "plugin_install": true,
}

// FilterToolsForSession dynamically mounts only the tools relevant to the
// current task-binding and workflow posture, cutting unused tool-schema tokens
// by 35%–55% when unbound or running specialized workflows (audit/analysis/report).
//
// C2 broker tools are hidden by default: callers that resolved a per-task /
// per-run authorization predicate use FilterToolsForSessionWithC2 instead. There
// is intentionally no process-global visibility toggle, so one run's (or one
// App's) C2 authorization can never leak into another.
func FilterToolsForSession(all []types.Tool, workflow string, hasTask bool) []types.Tool {
	return filterToolsForSession(all, workflow, hasTask, false)
}

// FilterToolsForSessionWithC2 is FilterToolsForSession with an explicit,
// caller-resolved c2Visible flag. The host computes it fresh for the execution
// scope (active task for main-session tools, the delegated run task for a
// sub-agent) from the task's plugin authorization. false hides every c2_* tool
// (fail closed, and the default footprint when no c2-adapter is authorized).
func FilterToolsForSessionWithC2(all []types.Tool, workflow string, hasTask bool, c2Visible bool) []types.Tool {
	return filterToolsForSession(all, workflow, hasTask, c2Visible)
}

func filterToolsForSession(all []types.Tool, workflow string, hasTask bool, c2Visible bool) []types.Tool {
	wf := strings.ToLower(strings.TrimSpace(workflow))
	var allow map[string]bool
	switch {
	case !hasTask:
		allow = coreAlwaysTools
	case wf == "report":
		allow = reportWorkflowTools
	case wf == "audit":
		allow = auditWorkflowTools
	case wf == "analysis":
		allow = analysisWorkflowTools
	default:
		// "attack" and "recon" with an active task mount the full workbench,
		// except the fixed c2_* broker tools unless the execution scope's task
		// authorizes at least one enabled c2-adapter plugin (fresh-state
		// predicate resolved by the host for this call).
		if c2Visible {
			return all
		}
		out := make([]types.Tool, 0, len(all))
		for _, t := range all {
			if strings.HasPrefix(t.Name(), "c2_") {
				continue
			}
			out = append(out, t)
		}
		return out
	}
	out := make([]types.Tool, 0, len(allow)+4)
	for _, t := range all {
		name := t.Name()
		if allow[name] || strings.HasPrefix(name, constants.ToolMCP) {
			out = append(out, t)
		}
	}
	return out
}
