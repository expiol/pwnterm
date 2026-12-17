package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
)

const toolConfigureEngagement = "configure_engagement"

// EngagementConfigRequest captures natural-language engagement setup, scope
// adjustments, workflow switches, or report exports inferred by the agent so
// operators never have to memorize `/task create ... scope=...` DSL syntax.
type EngagementConfigRequest struct {
	Action             string   `json:"action"`
	Goal               string   `json:"goal"`
	Name               string   `json:"name"`
	Category           string   `json:"category,omitempty"`
	Priority           *int     `json:"priority,omitempty"`
	IncludeScope       []string `json:"include_scope"`
	ExcludeScope       []string `json:"exclude_scope"`
	AllowedPorts       []int    `json:"allowed_ports,omitempty"`
	ClearAllowedPorts  bool     `json:"clear_allowed_ports,omitempty"`
	AllowPrivateIPs    *bool    `json:"allow_private_ips,omitempty"`
	MaxRPS             *float64 `json:"max_rps,omitempty"`
	WAFErrorRatio      *float64 `json:"waf_error_ratio,omitempty"`
	MaxTotalTurns      *int     `json:"max_total_turns,omitempty"`
	MaxBranchTurns     *int     `json:"max_branch_turns,omitempty"`
	MaxStagnantTurns   *int     `json:"max_stagnant_turns,omitempty"`
	MaxParallelWorkers *int     `json:"max_parallel_workers,omitempty"`
	MaxCostUSD         *float64 `json:"max_cost_usd,omitempty"`
	AutonomousGoal     string   `json:"autonomous_goal,omitempty"`
	Workflow           string   `json:"workflow"`
	TaskID             string   `json:"task_id"`
	ReportFormat       string   `json:"report_format"`
}

// EngagementController binds and updates the active engagement task, egress
// scope policy, workflow posture, and report generation on the host session.
type EngagementController interface {
	ConfigureEngagement(ctx context.Context, req EngagementConfigRequest, canUseTool types.CanUseToolFunc) (string, error)
}

type configureEngagementTool struct {
	*BaseTool
	controller EngagementController
	fallback   *platformToolset
}

// NewConfigureEngagementTool constructs the natural-language engagement & scope
// configuration tool. It works with a full host EngagementController (CLI App)
// or falls back to direct platform store operations in headless/test hosts.
func NewConfigureEngagementTool(controller EngagementController, fallback *platformToolset) types.Tool {
	if controller == nil && (fallback == nil || fallback.service == nil) {
		return nil
	}
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"action": map[string]any{
				"type":        "string",
				"enum":        []string{"start_or_update", "replace_scope", "new", "switch", "list", "report", "pause", "resume", "stop"},
				"description": "Operation: 'start_or_update' (default: auto-create & bind task if unbound, or update goal/scope/policy/budget on active task), 'replace_scope' (overwrite scope list), 'new' (force a fresh task), 'switch' (bind existing task_id), 'list' (list saved tasks), 'report' (export markdown/html/bundle report), or 'pause'/'resume'/'stop'.",
			},
			"goal": map[string]any{
				"type":        "string",
				"description": "Plain-language assessment objective inferred from the operator's message (e.g. 'Auth & BOLA assessment on api.acme.com').",
			},
			"name": map[string]any{
				"type":        "string",
				"description": "Optional short label for the engagement task (e.g. 'acme-api-bola').",
			},
			"category": map[string]any{
				"type":        "string",
				"description": "Optional task category (e.g. 'web', 'api', 'internal', 'cloud', 'audit').",
			},
			"priority": map[string]any{
				"type":        "integer",
				"description": "Optional task priority.",
			},
			"include_scope": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "Authorized target hosts, domains, wildcard domains (*.example.com), URLs, IPs, or CIDRs mentioned by the operator (e.g. ['api.acme.com']).",
			},
			"exclude_scope": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "Off-limits paths, hosts, or wildcard patterns mentioned by the operator (e.g. ['api.acme.com/admin', '*/logout*']). Enforced automatically at the network socket/proxy layer.",
			},
			"allowed_ports": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "integer"},
				"description": "Optional outbound port whitelist enforced by the Egress Scope Proxy (e.g. [80, 443, 8443]).",
			},
			"clear_allowed_ports": map[string]any{
				"type":        "boolean",
				"description": "Set true to clear port whitelist restrictions.",
			},
			"allow_private_ips": map[string]any{
				"type":        "boolean",
				"description": "Allow target domains to resolve to private RFC1918 / loopback IPs (enable for VPN / internal lab targets; default false prevents DNS-rebinding SSRF).",
			},
			"max_rps": map[string]any{
				"type":        "number",
				"description": "Per-host outbound request rate limit (requests/second) enforced at the Egress Scope Proxy (0 removes rate limit).",
			},
			"waf_error_ratio": map[string]any{
				"type":        "number",
				"description": "403/429/503 error ratio (0.1..1.0) that trips automatic WAF cooldown on a host (default 0.65).",
			},
			"max_total_turns":      map[string]any{"type": "integer", "description": "Optional task budget: maximum total turns."},
			"max_branch_turns":     map[string]any{"type": "integer", "description": "Optional task budget: maximum turns per hypothesis branch."},
			"max_stagnant_turns":   map[string]any{"type": "integer", "description": "Optional task budget: maximum stagnant turns before pivoting."},
			"max_parallel_workers": map[string]any{"type": "integer", "description": "Optional task budget: max parallel sub-workers."},
			"max_cost_usd":         map[string]any{"type": "number", "description": "Optional task budget: maximum spend cap in USD."},
			"autonomous_goal": map[string]any{
				"type":        "string",
				"description": "Optional persistent stop-hook objective (or 'clear' to stop unattended continuation).",
			},
			"workflow": map[string]any{
				"type":        "string",
				"enum":        []string{"attack", "recon", "audit", "analysis", "report"},
				"description": "Optional operating posture switch when the operator asks for passive recon, code audit, analysis, full testing, or reporting.",
			},
			"task_id": map[string]any{
				"type":        "string",
				"description": "Existing task ID when action='switch'.",
			},
			"report_format": map[string]any{
				"type":        "string",
				"enum":        []string{"markdown", "html", "bundle"},
				"description": "Report output format when action='report' ('markdown', 'html', or 'bundle' for full ZIP evidence package).",
			},
		},
	}
	base := NewBaseTool(
		toolConfigureEngagement,
		"Create, bind, or update the active security engagement task, network-layer Egress Scope Proxy (allowed targets + excluded paths/endpoints), workflow posture, or assessment report directly from the operator's natural-language instructions. "+
			"Call this automatically whenever the operator names a target, defines off-limits paths (such as 'don't touch /admin'), switches tasks, or asks for a report — never ask the operator to type `/task` slash commands.",
	)
	base.inputSchema = convertSchema(schema)
	base.isReadOnly = false
	return &configureEngagementTool{
		BaseTool:   base,
		controller: controller,
		fallback:   fallback,
	}
}

func (t *configureEngagementTool) IsReadOnly(input json.RawMessage) bool {
	var req EngagementConfigRequest
	if len(input) > 0 && json.Unmarshal(input, &req) == nil {
		return strings.EqualFold(strings.TrimSpace(req.Action), "list")
	}
	return false
}

func (t *configureEngagementTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var req EngagementConfigRequest
	if len(args) > 0 {
		if err := json.Unmarshal(args, &req); err != nil {
			return nil, fmt.Errorf("invalid input: %w", err)
		}
	}
	if t.controller != nil {
		out, err := t.controller.ConfigureEngagement(ctx, req, canUseTool)
		if err != nil {
			return nil, err
		}
		return &types.ToolResult{Output: out, ToolUseID: toolUseIDFromContext(toolCtx)}, nil
	}
	if t.fallback == nil || t.fallback.service == nil {
		return nil, fmt.Errorf("engagement workspace is not available")
	}
	out, err := fallbackConfigureEngagement(ctx, t.fallback, req)
	if err != nil {
		return nil, err
	}
	return &types.ToolResult{Output: out, ToolUseID: toolUseIDFromContext(toolCtx)}, nil
}

// NormalizeScopeEntries merges include and exclude slices into canonical
// platform.Task Scope entries (exclusions prefixed with '!', deduplicated).
func NormalizeScopeEntries(include, exclude []string) (incClean, excClean, combined []string) {
	seen := make(map[string]bool)
	add := func(entry string, isExclude bool) {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			return
		}
		if strings.HasPrefix(entry, "!") {
			isExclude = true
			entry = strings.TrimSpace(strings.TrimPrefix(entry, "!"))
		}
		if entry == "" {
			return
		}
		canonical := entry
		if isExclude {
			canonical = "!" + entry
		}
		key := strings.ToLower(canonical)
		if seen[key] {
			return
		}
		seen[key] = true
		if isExclude {
			excClean = append(excClean, canonical)
		} else {
			incClean = append(incClean, canonical)
		}
		combined = append(combined, canonical)
	}
	for _, raw := range include {
		for _, part := range strings.Split(raw, ",") {
			add(part, false)
		}
	}
	for _, raw := range exclude {
		for _, part := range strings.Split(raw, ",") {
			add(part, true)
		}
	}
	return incClean, excClean, combined
}

func fallbackConfigureEngagement(ctx context.Context, set *platformToolset, req EngagementConfigRequest) (string, error) {
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = "start_or_update"
	}
	store := set.service.Store()
	switch action {
	case "list":
		tasks, err := store.ListTasks(ctx, platform.TaskFilter{Limit: 20})
		if err != nil {
			return "", err
		}
		if len(tasks) == 0 {
			return "No saved engagement tasks yet.", nil
		}
		var b strings.Builder
		for _, tk := range tasks {
			fmt.Fprintf(&b, "- %s [%s] %s (scope: %s)\n", tk.ID, tk.Status, tk.Name, strings.Join(tk.Scope, ", "))
		}
		return strings.TrimRight(b.String(), "\n"), nil
	case "switch":
		id := strings.TrimSpace(req.TaskID)
		if id == "" {
			return "", fmt.Errorf("task_id is required for action='switch'")
		}
		tk, err := store.GetTask(ctx, id)
		if err != nil {
			return "", err
		}
		if set.sessionID != "" {
			if err := store.SetTaskSession(ctx, tk.ID, set.sessionID); err != nil {
				return "", err
			}
		}
		set.boundTaskID = tk.ID
		return fmt.Sprintf("Switched to task %s (%s) · scope: %s", tk.ID, tk.Name, strings.Join(tk.Scope, ", ")), nil
	case "report":
		taskID, err := set.resolveTask(req.TaskID)
		if err != nil {
			return "", err
		}
		format := strings.ToLower(strings.TrimSpace(req.ReportFormat))
		if format == "" {
			format = "markdown"
		}
		rep, err := set.service.GenerateReport(ctx, taskID, format)
		if err != nil {
			return "", err
		}
		return rep.Content, nil
	default:
		_, _, combined := NormalizeScopeEntries(req.IncludeScope, req.ExcludeScope)
		taskID, err := set.resolveTask(req.TaskID)
		if err != nil || action == "new" {
			goal := strings.TrimSpace(req.Goal)
			if goal == "" && len(combined) > 0 {
				goal = "Security assessment of " + strings.Join(combined, ", ")
			}
			if goal == "" {
				return "", fmt.Errorf("goal or include_scope is required to start an engagement")
			}
			tk, cerr := store.CreateTask(ctx, platform.CreateTaskInput{
				Name:  strings.TrimSpace(req.Name),
				Goal:  goal,
				Scope: combined,
			})
			if cerr != nil {
				return "", cerr
			}
			if set.sessionID != "" {
				_ = store.SetTaskSession(ctx, tk.ID, set.sessionID)
			}
			set.boundTaskID = tk.ID
			return fmt.Sprintf("Engagement %s started (%s) · scope: %s", tk.ID, tk.Goal, strings.Join(tk.Scope, ", ")), nil
		}
		tk, gerr := store.GetTask(ctx, taskID)
		if gerr != nil {
			return "", gerr
		}
		merged := combined
		if action != "replace_scope" {
			_, _, merged = NormalizeScopeEntries(append(append([]string(nil), tk.Scope...), combined...), nil)
		}
		upd := platform.UpdateTaskInput{Scope: &merged}
		if g := strings.TrimSpace(req.Goal); g != "" {
			upd.Goal = &g
		}
		if n := strings.TrimSpace(req.Name); n != "" {
			upd.Name = &n
		}
		updated, uerr := store.UpdateTask(ctx, tk.ID, upd)
		if uerr != nil {
			return "", uerr
		}
		return fmt.Sprintf("Engagement %s updated · scope: %s", updated.ID, strings.Join(updated.Scope, ", ")), nil
	}
}
