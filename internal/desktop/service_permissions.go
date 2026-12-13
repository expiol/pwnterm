package desktop

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"autopentest-go/internal/memory"
	"autopentest-go/internal/platform"
	"autopentest-go/internal/types"
	"autopentest-go/internal/utils"
	"encoding/json"
	"path/filepath"
)

func (a *Service) checkToolPermission(ctx context.Context, sessionID, turnID, toolUseID, toolName string, input json.RawMessage) (*types.PermissionDecision, error) {
	ruleContent := permissionRuleContent(toolName, input)
	riskLevel, riskReason := a.classifyToolRisk(toolName, input)
	settings := a.GetSettings()
	start := time.Now()

	audit := desktopAuditEvent{
		Timestamp: time.Now().UnixMilli(),
		Type:      "permission_decision",
		SessionID: sessionID,
		TurnID:    turnID,
		ToolUseID: toolUseID,
		ToolName:  toolName,
		ToolInput: string(input),
		RiskLevel: string(riskLevel),
		Reason:    riskReason,
	}
	defer func() {
		audit.Duration = time.Since(start).Milliseconds()
		a.appendAuditEvent(audit)
	}()

	if settings.PermissionMode == desktopPermissionModeFull {
		a.mu.Lock()
		if a.permissionManager == nil {
			a.configurePermissionManagerLocked()
		}
		manager := a.permissionManager
		planModeActive := manager != nil && manager.GetMode() == types.PermissionModePlan
		a.mu.Unlock()
		if !planModeActive {
			audit.Decision = "allow"
			audit.Behavior = string(types.PermissionBehaviorAllow)
			audit.Source = "full_access"
			return &types.PermissionDecision{Behavior: types.PermissionBehaviorAllow}, nil
		}
	}

	if err := a.validateToolScope(toolName, input); err != nil {
		audit.Decision = "deny"
		audit.Behavior = string(types.PermissionBehaviorDeny)
		audit.Source = "sandbox"
		audit.Error = err.Error()
		return &types.PermissionDecision{
			Behavior: types.PermissionBehaviorDeny,
			Message:  err.Error(),
		}, nil
	}

	toolCtx := &types.ToolContext{ToolUseId: toolUseID}
	a.mu.Lock()
	if a.permissionManager == nil {
		a.configurePermissionManagerLocked()
	}
	manager := a.permissionManager
	a.mu.Unlock()

	permission, err := manager.CheckPermission(ctx, toolName, input, toolCtx)
	if err != nil {
		audit.Decision = "deny"
		audit.Behavior = string(types.PermissionBehaviorDeny)
		audit.Source = "manager_error"
		audit.Error = err.Error()
		return nil, err
	}
	if permission != nil {
		audit.Behavior = string(permission.Behavior)
		if permission.DecisionReason != nil && permission.DecisionReason.Type != "" {
			audit.Source = permission.DecisionReason.Type
		}
	}

	if permission != nil && permission.Behavior == types.PermissionBehaviorDeny {
		audit.Decision = "deny"
		return &types.PermissionDecision{
			Behavior:       types.PermissionBehaviorDeny,
			Message:        nonEmpty(permission.Message, fmt.Sprintf("Permission denied for %s", toolName)),
			DecisionReason: permission.DecisionReason,
		}, nil
	}

	requiresPrompt := permission == nil || permission.Behavior == types.PermissionBehaviorAsk
	if settings.PermissionMode == desktopPermissionModeApprove {
		requiresPrompt = riskLevel == types.RiskLevelHigh
		audit.Source = "approve_for_me"
	}
	if riskLevel == types.RiskLevelHigh && settings.DangerousCommandConfirm {
		requiresPrompt = true
		audit.Source = "dangerous_command"
	}
	if !requiresPrompt {
		audit.Decision = "allow"
		return &types.PermissionDecision{Behavior: types.PermissionBehaviorAllow}, nil
	}

	request := DesktopPermissionRequest{
		ID:          fmt.Sprintf("perm-%d", time.Now().UnixNano()),
		SessionID:   sessionID,
		TurnID:      turnID,
		ToolUseID:   toolUseID,
		ToolName:    toolName,
		ToolInput:   string(input),
		RuleContent: ruleContent,
		Message:     permissionPromptMessage(toolName, riskLevel, riskReason),
		RiskLevel:   string(riskLevel),
		RiskReason:  riskReason,
		Dangerous:   riskLevel == types.RiskLevelHigh,
		Persistable: true,
		Timestamp:   time.Now().UnixMilli(),
	}
	a.recordPendingApproval(ctx, request)
	decision, err := a.requestPermission(ctx, request)
	if err != nil {
		audit.Decision = "deny"
		audit.Behavior = string(types.PermissionBehaviorDeny)
		audit.Source = "prompt"
		audit.Error = err.Error()
		a.resolveRecordedApproval(ctx, request.ID, "deny")
		return &types.PermissionDecision{
			Behavior: types.PermissionBehaviorDeny,
			Message:  err.Error(),
		}, nil
	}

	audit.Decision = decision.Decision
	audit.Source = "prompt"
	if decision.Decision == "deny" {
		message := fmt.Sprintf("Permission denied for %s", toolName)
		if decision.Feedback != "" {
			message = fmt.Sprintf("%s. User feedback: %s", message, decision.Feedback)
		}
		return &types.PermissionDecision{
			Behavior: types.PermissionBehaviorDeny,
			Message:  message,
		}, nil
	}

	a.resolveRecordedApproval(ctx, request.ID, decision.Decision)
	if decision.Scope == "session" || decision.Scope == "project" {
		if err := a.rememberPermissionDecision(decision.Scope, types.PermissionBehaviorAllow, toolName, ruleContent); err != nil {
			audit.Error = err.Error()
		}
	}
	return &types.PermissionDecision{Behavior: types.PermissionBehaviorAllow}, nil
}

// recordPendingApproval mirrors a live permission prompt into the workspace
// timeline so approvals survive restarts and are reviewable per task.
func (a *Service) recordPendingApproval(ctx context.Context, request DesktopPermissionRequest) {
	if a.platform == nil {
		return
	}
	taskID, taskName := "", ""
	if task, err := a.platform.Store().TaskForSession(ctx, request.SessionID); err == nil {
		taskID, taskName = task.ID, task.Name
	}
	a.notifyApproval(request, taskID, taskName)
	_, _ = a.platform.Store().CreateApproval(ctx, platform.Approval{
		ID:         request.ID,
		TaskID:     taskID,
		SessionID:  request.SessionID,
		TurnID:     request.TurnID,
		ToolUseID:  request.ToolUseID,
		ToolName:   request.ToolName,
		ToolInput:  request.ToolInput,
		RiskLevel:  request.RiskLevel,
		RiskReason: request.RiskReason,
	})
}

func (a *Service) resolveRecordedApproval(ctx context.Context, id, decision string) {
	if a.platform == nil {
		return
	}
	platformDecision := platform.ApprovalDenied
	if decision == "allow" {
		platformDecision = platform.ApprovalApproved
	}
	_, _ = a.platform.Store().DecideApproval(ctx, id, platformDecision, "operator", "")
}

func (a *Service) requestPermission(ctx context.Context, request DesktopPermissionRequest) (DesktopPermissionDecision, error) {
	ch := make(chan DesktopPermissionDecision, 1)
	a.mu.Lock()
	if a.pendingPermissions == nil {
		a.pendingPermissions = make(map[string]pendingPermission)
	}
	a.pendingPermissions[request.ID] = pendingPermission{sessionID: request.SessionID, ch: ch}
	a.mu.Unlock()

	a.mu.Lock()
	emit := a.events.EmitPermissionRequest
	a.mu.Unlock()
	if emit == nil {
		a.mu.Lock()
		delete(a.pendingPermissions, request.ID)
		a.mu.Unlock()
		return DesktopPermissionDecision{}, fmt.Errorf("permission request cannot be approved without desktop UI")
	}
	emit(request)

	// NewTimer + Stop rather than time.After so the 10-minute timer is released
	// as soon as the prompt is answered or cancelled; time.After would keep one
	// live timer per prompt until it fires.
	timeout := time.NewTimer(10 * time.Minute)
	defer timeout.Stop()

	select {
	case decision := <-ch:
		a.mu.Lock()
		delete(a.pendingPermissions, request.ID)
		a.mu.Unlock()
		decision.Decision = strings.ToLower(strings.TrimSpace(decision.Decision))
		decision.Scope = strings.ToLower(strings.TrimSpace(decision.Scope))
		if decision.Scope == "" {
			decision.Scope = "once"
		}
		decision.Feedback = strings.TrimSpace(decision.Feedback)
		return decision, nil
	case <-ctx.Done():
		a.mu.Lock()
		delete(a.pendingPermissions, request.ID)
		a.mu.Unlock()
		return DesktopPermissionDecision{}, fmt.Errorf("permission request cancelled")
	case <-timeout.C:
		a.mu.Lock()
		delete(a.pendingPermissions, request.ID)
		a.mu.Unlock()
		return DesktopPermissionDecision{}, fmt.Errorf("permission request timed out")
	}
}

func (a *Service) rememberPermissionDecision(scope string, behavior types.PermissionBehavior, toolName, ruleContent string) error {
	rule := DesktopPermissionRule{
		ID:          fmt.Sprintf("rule-%d", time.Now().UnixNano()),
		Source:      normalizedRuleSource(scope, "session"),
		Behavior:    string(behavior),
		ToolName:    toolName,
		RuleContent: ruleContent,
		CreatedAt:   time.Now().UnixMilli(),
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if scope == "project" {
		a.settings.PermissionRules = upsertPermissionRule(a.settings.PermissionRules, rule)
		a.settings.PermissionRules = normalizeDesktopPermissionRules(a.settings.PermissionRules, "project")
		a.configurePermissionManagerLocked()
		return a.saveSettings(a.settings)
	}
	a.sessionPermissionRules = upsertPermissionRule(a.sessionPermissionRules, rule)
	a.sessionPermissionRules = normalizeDesktopPermissionRules(a.sessionPermissionRules, "session")
	a.configurePermissionManagerLocked()
	return nil
}

func (a *Service) configurePermissionManagerLocked() {
	manager := utils.NewPermissionManager()
	settings := a.withResolvedDefaults(a.settings)
	manager.SetMode(toInternalPermissionMode(settings.PermissionMode))
	if settings.Cwd != "" {
		manager.AddWorkingDirectory(settings.Cwd, types.SourceProjectSettings)
	}
	if a.layout.Home != "" {
		manager.AddWorkingDirectory(a.layout.Home, types.SourceUserSettings)
	}

	for _, rule := range normalizeDesktopPermissionRules(settings.PermissionRules, "project") {
		addRuleToPermissionManager(manager, rule)
	}
	for _, rule := range normalizeDesktopPermissionRules(a.sessionPermissionRules, "session") {
		addRuleToPermissionManager(manager, rule)
	}
	a.permissionManager = manager
}

func addRuleToPermissionManager(manager *utils.PermissionManager, rule DesktopPermissionRule) {
	ruleText := formatDesktopPermissionRule(rule)
	source := toInternalRuleSource(rule.Source)
	switch strings.ToLower(rule.Behavior) {
	case "allow":
		manager.AddAllowRule(source, ruleText)
	case "deny":
		manager.AddDenyRule(source, ruleText)
	case "ask":
		manager.AddAskRule(source, ruleText)
	}
}

func (a *Service) validateToolScope(toolName string, input json.RawMessage) error {
	settings := a.GetSettings()
	if settings.PermissionMode == desktopPermissionModeFull || settings.SandboxMode == "off" {
		return nil
	}
	if toolName == "Bash" {
		var args struct {
			Command string `json:"command"`
		}
		if err := json.Unmarshal(input, &args); err == nil && args.Command != "" {
			security := utils.BashCommandIsSafe(args.Command)
			// Inside a sandbox the static analysis is a hard gate, not advice:
			// fail closed on both explicit denials and "ask" results (command
			// substitution, eval-like builtins, curl|sh, etc.). "off" already
			// returned above, so any command reaching here is under a sandbox.
			if security.Behavior == "deny" || security.Behavior == "ask" {
				return fmt.Errorf("command blocked by shell safety policy: %s", security.Message)
			}
			if settings.SandboxMode == "strict" && commandEscapesAllowedRoots(args.Command, settings.Cwd, a.layout.Home) {
				return fmt.Errorf("sandbox blocked command outside workspace scope")
			}
		}
	}
	for _, path := range extractToolPaths(input) {
		workspaceErr := pathWithinWorkspace(path, settings.Cwd)
		if workspaceErr == nil {
			continue
		}
		if err := pathWithinWorkspace(path, a.layout.Home); err != nil {
			return workspaceErr
		}
	}
	return nil
}

func (a *Service) classifyToolRisk(toolName string, input json.RawMessage) (types.RiskLevel, string) {
	if toolName == "Bash" {
		var args struct {
			Command string `json:"command"`
		}
		if err := json.Unmarshal(input, &args); err == nil {
			// permissionManager is swapped under a.mu by
			// configurePermissionManagerLocked, so read it under the lock.
			a.mu.Lock()
			manager := a.permissionManager
			a.mu.Unlock()
			if manager == nil {
				manager = utils.NewPermissionManager()
			}
			return manager.ClassifyBashCommand(args.Command)
		}
		return types.RiskLevelMedium, "Unable to parse command"
	}
	if toolName == "Write" || toolName == "Edit" || toolName == "MultiEdit" {
		return types.RiskLevelMedium, "Tool may modify local files"
	}
	if toolName == "WebFetch" {
		return types.RiskLevelLow, "Tool accesses network information"
	}
	if toolName == "http_request" {
		return types.RiskLevelMedium, "Sends an HTTP request to a target"
	}
	if toolName == "add_task_scope" {
		return types.RiskLevelHigh, "Expands the authorized assessment scope"
	}
	return types.RiskLevelLow, "Standard tool invocation"
}

func (a *Service) appendAuditEvent(event desktopAuditEvent) {
	if event.Timestamp == 0 {
		event.Timestamp = time.Now().UnixMilli()
	}
	if event.SessionID == "" {
		if a.memory != nil {
			event.SessionID = a.memory.CurrentSessionID()
		}
	}
	event.ToolInput = memory.RedactSensitiveText(event.ToolInput)
	event.Reason = memory.RedactSensitiveText(event.Reason)
	event.Content = memory.RedactSensitiveText(event.Content)
	event.Error = memory.RedactSensitiveText(event.Error)
	data, err := json.Marshal(event)
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(a.auditPath), 0755); err != nil {
		return
	}
	f, err := os.OpenFile(a.auditPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(data, '\n'))
}

type DesktopPermissionRule struct {
	ID          string `json:"id,omitempty"`
	Source      string `json:"source"`
	Behavior    string `json:"behavior"`
	ToolName    string `json:"toolName"`
	RuleContent string `json:"ruleContent,omitempty"`
	CreatedAt   int64  `json:"createdAt,omitempty"`
}

// DesktopPermissionRequest is sent to the frontend when a tool needs approval.

type DesktopPermissionRequest struct {
	ID          string `json:"id"`
	SessionID   string `json:"sessionId,omitempty"`
	TurnID      string `json:"turnId,omitempty"`
	ToolUseID   string `json:"toolUseId,omitempty"`
	ToolName    string `json:"toolName"`
	ToolInput   string `json:"toolInput"`
	RuleContent string `json:"ruleContent,omitempty"`
	Message     string `json:"message,omitempty"`
	RiskLevel   string `json:"riskLevel,omitempty"`
	RiskReason  string `json:"riskReason,omitempty"`
	Dangerous   bool   `json:"dangerous"`
	Persistable bool   `json:"persistable"`
	Timestamp   int64  `json:"timestamp"`
}

type pendingPermission struct {
	sessionID string
	ch        chan DesktopPermissionDecision
}

// DesktopPermissionDecision is returned by the frontend for a pending request.

type DesktopPermissionDecision struct {
	RequestID string `json:"requestId"`
	Decision  string `json:"decision"`
	Scope     string `json:"scope,omitempty"`
	Feedback  string `json:"feedback,omitempty"`
}

// DesktopTaskNotification is emitted when a background task changes state.

func (a *Service) cancelAllPendingPermissionsLocked() {
	for id, pending := range a.pendingPermissions {
		select {
		case pending.ch <- DesktopPermissionDecision{
			RequestID: id,
			Decision:  "deny",
			Scope:     "once",
			Feedback:  "application shutting down",
		}:
		default:
		}
		delete(a.pendingPermissions, id)
	}
}

func (a *Service) cancelPendingPermissionsForSessionLocked(sessionID string) {
	if a.pendingPermissions == nil {
		return
	}
	for id, pending := range a.pendingPermissions {
		if pending.sessionID != "" && pending.sessionID != sessionID {
			continue
		}
		select {
		case pending.ch <- DesktopPermissionDecision{
			RequestID: id,
			Decision:  "deny",
			Scope:     "once",
			Feedback:  "session stopped",
		}:
		default:
		}
		delete(a.pendingPermissions, id)
	}
}

// StartSession creates an empty chat session and makes it active.

func (a *Service) GetPermissionRules() []DesktopPermissionRule {
	a.mu.Lock()
	defer a.mu.Unlock()

	rules := make([]DesktopPermissionRule, 0, len(a.settings.PermissionRules)+len(a.sessionPermissionRules))
	rules = append(rules, a.settings.PermissionRules...)
	rules = append(rules, a.sessionPermissionRules...)
	return normalizeDesktopPermissionRules(rules, "project")
}

// SavePermissionRules replaces persisted project-level permission rules.

func (a *Service) SavePermissionRules(rules []DesktopPermissionRule) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	projectRules := make([]DesktopPermissionRule, 0, len(rules))
	for _, rule := range rules {
		source := normalizedRuleSource(rule.Source, "project")
		if source == "session" {
			continue
		}
		rule.Source = source
		projectRules = append(projectRules, rule)
	}
	a.settings.PermissionRules = normalizeDesktopPermissionRules(projectRules, "project")
	a.configurePermissionManagerLocked()
	return a.saveSettings(a.settings)
}

// RespondPermission resolves a pending permission request from the frontend.

func (a *Service) RespondPermission(decision DesktopPermissionDecision) error {
	if decision.RequestID == "" {
		return fmt.Errorf("permission request id is required")
	}
	decision.Decision = strings.ToLower(strings.TrimSpace(decision.Decision))
	if decision.Decision != "allow" && decision.Decision != "deny" {
		return fmt.Errorf("permission decision must be allow or deny")
	}
	decision.Scope = strings.ToLower(strings.TrimSpace(decision.Scope))
	if decision.Scope == "" {
		decision.Scope = "once"
	}
	decision.Feedback = strings.TrimSpace(decision.Feedback)

	a.mu.Lock()
	pending, ok := a.pendingPermissions[decision.RequestID]
	a.mu.Unlock()
	if !ok {
		return fmt.Errorf("permission request is no longer pending")
	}

	select {
	case pending.ch <- decision:
		a.resolveRecordedApproval(context.Background(), decision.RequestID, decision.Decision)
		return nil
	default:
		return fmt.Errorf("permission request already resolved")
	}
}

// AddToolRepository registers a user-provided Go/security tool repository as a project skill.
