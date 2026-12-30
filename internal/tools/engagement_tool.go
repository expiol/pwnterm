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
	MaxCostCNY         *float64 `json:"max_cost_cny,omitempty"`
	MaxTokens          *int64   `json:"max_tokens,omitempty"`
	MaxLLMTurns        *int     `json:"max_llm_turns,omitempty"`
	MaxIntentTokens    *int64   `json:"max_intent_tokens,omitempty"`
	MaxIntentTurns     *int     `json:"max_intent_turns,omitempty"`
	MaxIntentCostUSD   *float64 `json:"max_intent_cost_usd,omitempty"`
	MaxIntentCostCNY   *float64 `json:"max_intent_cost_cny,omitempty"`
	AutonomousGoal     string   `json:"autonomous_goal,omitempty"`
	Workflow           string   `json:"workflow"`
	TaskID             string   `json:"task_id"`
	BoardStatus        string   `json:"board_status,omitempty"`
	ParentTask         string   `json:"parent_task,omitempty"`
	AssigneeRuntime    string   `json:"assignee_runtime,omitempty"`
	Comment            string   `json:"comment,omitempty"`
	Milestone          string   `json:"milestone,omitempty"`
	ReportFormat       string   `json:"report_format"`
	ReportTemplate     string   `json:"report_template,omitempty"`
	// v3.2 task-level egress proxy binding. Changing these requires interactive
	// operator confirmation (the model can request it but cannot widen its own
	// egress authorization; --yes/AutoApprove/bypassPermissions cannot bypass).
	DefaultProxyProfile  *string   `json:"default_proxy_profile,omitempty"`
	AllowedProxyProfiles *[]string `json:"allowed_proxy_profiles,omitempty"`
	// P1-B target approval gate switch. The gate defaults ON; disabling it
	// requires interactive-only operator confirmation (--yes/bypass cannot).
	// The agent can request it but cannot silently widen egress authorization.
	TargetGateEnabled *bool `json:"target_gate_enabled,omitempty"`
	// v3.3 plugin task allowlist. Operator-only: changing it always requires
	// live interactive confirmation (--yes/AutoApprove/bypassPermissions cannot
	// widen it). The model may only select plugin ids already present here.
	AllowedPlugins *[]string `json:"allowed_plugins,omitempty"`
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
				"enum":        []string{"start_or_update", "replace_scope", "new", "subtask", "comment", "switch", "list", "report", "pause", "resume", "stop"},
				"description": "Operation: 'start_or_update' (default: auto-create & bind PWN-N issue if unbound, or update goal/scope/board_status/comment on active issue), 'subtask' (create a child PWN-N sub-issue under active task or parent_task), 'comment' (post a milestone progress update onto the issue timeline), 'replace_scope', 'new', 'switch' (bind by PWN-N or task_id), 'list', 'report', or 'pause'/'resume'/'stop'.",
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
			"max_cost_usd":         map[string]any{"type": "number", "description": "Optional task budget: maximum estimated spend cap in USD (compatibility field; DeepSeek native budget is max_cost_cny)."},
			"max_cost_cny":         map[string]any{"type": "number", "description": "Optional task budget: maximum estimated spend cap in CNY for DeepSeek-costed sessions; checked before the next model call."},
			"max_tokens":           map[string]any{"type": "integer", "description": "Optional ARTEX-style task budget: maximum prompt+output tokens across all workers (0/absent = unlimited)."},
			"max_llm_turns":        map[string]any{"type": "integer", "description": "Optional ARTEX-style task budget: maximum model turns across all workers (0/absent = unlimited)."},
			"max_intent_tokens":    map[string]any{"type": "integer", "description": "Optional per-intent/worker token budget (0/absent = unlimited)."},
			"max_intent_turns":     map[string]any{"type": "integer", "description": "Optional per-intent/worker turn budget (0/absent = unlimited)."},
			"max_intent_cost_usd":  map[string]any{"type": "number", "description": "Optional per-intent/worker estimated USD cap."},
			"max_intent_cost_cny":  map[string]any{"type": "number", "description": "Optional per-intent/worker estimated CNY cap."},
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
				"description": "Issue key (e.g. 'PWN-1') or task ID.",
			},
			"board_status": map[string]any{
				"type":        "string",
				"enum":        []string{"backlog", "todo", "in_progress", "in_review", "blocked", "done", "cancelled"},
				"description": "Kanban column for the issue: backlog, todo, in_progress, in_review, blocked, done, cancelled.",
			},
			"parent_task": map[string]any{
				"type":        "string",
				"description": "Optional parent issue key (e.g. 'PWN-1') when decomposing a large engagement into sub-issues.",
			},
			"assignee_runtime": map[string]any{
				"type":        "string",
				"description": "Optional connected runtime ID/name to assign this issue to.",
			},
			"comment": map[string]any{
				"type":        "string",
				"description": "Markdown progress update or milestone report posted onto the PWN-N issue timeline (visible in local & cloud /remote Kanban board).",
			},
			"milestone": map[string]any{
				"type":        "string",
				"description": "Optional milestone tag for comments, e.g. 'surface_mapped', 'in_review', 'completed'.",
			},
			"report_format": map[string]any{
				"type":        "string",
				"enum":        []string{"markdown", "html", "bundle"},
				"description": "Format for action='report': markdown, html, bundle.",
			},
			"report_template": map[string]any{
				"type":        "string",
				"enum":        []string{"standard", "executive", "technical"},
				"description": "Report template for action='report': standard (default), executive, technical.",
			},
			"default_proxy_profile": map[string]any{
				"type":        "string",
				"description": "Task egress proxy profile id (operator-confirmed).",
			},
			"allowed_proxy_profiles": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "Allowed proxy override ids ([] clears; operator-confirmed).",
			},
			"target_gate_enabled": map[string]any{
				"type":        "boolean",
				"description": "New-host approval gate (default true).",
			},
			"allowed_plugins": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "Operator-only plugin ids (live confirm; [] clears).",
			},
		},
	}
	base := NewBaseTool(
		toolConfigureEngagement,
		"Create, bind, or update the active security engagement task, Egress Scope Proxy (allowed targets + exclusions), workflow posture, or assessment report from the operator's natural-language instructions. "+
			"Call this automatically whenever the operator names a target, defines off-limits paths (e.g. 'don't touch /admin'), switches tasks, or asks for a report.",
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
	// P1-B: without the interactive host controller there is no way to obtain
	// the required operator confirmation, so target gate mutations (especially
	// disabling) are rejected outright rather than silently applied.
	if req.TargetGateEnabled != nil {
		return "", fmt.Errorf("target_gate_enabled requires interactive operator confirmation; it cannot be changed through the headless configure_engagement fallback (use `pwnterm target ...` or an interactive PwnTerm session)")
	}
	if req.AllowedPlugins != nil {
		return "", fmt.Errorf("allowed_plugins requires interactive operator confirmation; it cannot be changed through the headless configure_engagement fallback (use `pwnterm plugin task allow|deny` or an interactive PwnTerm session)")
	}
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
			fmt.Fprintf(&b, "- %s (%s) [%s] %s (scope: %s)\n", tk.IssueKey, tk.ID, tk.BoardStatus, tk.Name, strings.Join(tk.Scope, ", "))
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
		rep, err := set.service.GenerateReportWithOptions(ctx, taskID, format, platform.ReportOptions{Template: req.ReportTemplate})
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
		if req.BoardStatus != "" {
			if strings.EqualFold(strings.TrimSpace(req.BoardStatus), platform.BoardDone) {
				if gate, gerr := store.EvaluateGoalGate(ctx, tk.ID); gerr == nil && !gate.Allowed {
					reasons := append([]string(nil), gate.Blockers...)
					if len(gate.Remaining) > 0 {
						for _, c := range gate.Remaining {
							reasons = append(reasons, fmt.Sprintf("[%s] %s: %s", c.Status, c.ID, c.Statement))
						}
					}
					return "", fmt.Errorf("board_status=done blocked by GoalGate (%d/%d required verified; recommended=%s): %s; complete trusted verification/criteria first, or use board_status=in_review / action=report for review",
						gate.VerifiedRequired, gate.TotalRequired, gate.RecommendedStatus, strings.Join(reasons, "; "))
				}
			}
			bs := req.BoardStatus
			upd.BoardStatus = &bs
		}
		if req.ParentTask != "" {
			pt := req.ParentTask
			upd.ParentID = &pt
		}
		updated, uerr := store.UpdateTask(ctx, tk.ID, upd)
		if uerr != nil {
			return "", uerr
		}
		if strings.TrimSpace(req.Comment) != "" {
			kind := "comment"
			if strings.TrimSpace(req.Milestone) != "" {
				kind = "milestone"
			}
			_, _ = set.service.PostTaskComment(ctx, platform.TaskComment{
				TaskID:     updated.ID,
				AuthorType: "agent",
				AuthorName: "pwnterm",
				Kind:       kind,
				Milestone:  strings.TrimSpace(req.Milestone),
				Body:       req.Comment,
			})
		}
		out := fmt.Sprintf("Engagement %s (%s) [%s] updated · scope: %s", updated.IssueKey, updated.ID, updated.BoardStatus, strings.Join(updated.Scope, ", "))
		out += fallbackMilestoneBoardWarning(req.Milestone, req.BoardStatus, updated.BoardStatus)
		return out, nil
	}
}

// fallbackMilestoneBoardWarning mirrors the CLI comment warning for the
// headless fallback: posting an in_review/completed milestone comment does not
// itself move the board or generate a deliverable report artifact.
func fallbackMilestoneBoardWarning(milestone, boardStatus, current string) string {
	if strings.TrimSpace(boardStatus) != "" {
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(milestone)) {
	case "in_review", "completed":
	default:
		return ""
	}
	state := "the board status was not changed"
	if strings.TrimSpace(current) != "" {
		state = "the board status was not changed (still " + strings.TrimSpace(current) + ")"
	}
	return fmt.Sprintf(" Warning: %s and no report artifact was generated; a milestone comment does not close the engagement. Run configure_engagement action=report to generate the deliverable and move the board to in_review, or pass board_status explicitly (e.g. board_status=in_review for review, board_status=done when completed).", state)
}
