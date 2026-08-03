package desktop

import (
	"autopentest-go/internal/api"
	"autopentest-go/internal/constants"
	"autopentest-go/internal/query"
	"autopentest-go/internal/tools"
	"autopentest-go/internal/types"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

func (a *Service) emitToolRepositoryProgress(id, phase, message string, running bool, repo *ToolRepository, eventErr error) {
	event := ToolRepositoryProgressEvent{
		ID:        id,
		Phase:     phase,
		Message:   message,
		Running:   running,
		Timestamp: time.Now().UnixMilli(),
	}
	if repo != nil {
		copyRepo := *repo
		event.Repository = &copyRepo
	}
	if eventErr != nil {
		event.Error = eventErr.Error()
		if event.Message == "" {
			event.Message = event.Error
		}
	}
	a.mu.Lock()
	emit := a.events.EmitToolRepositoryProgress
	a.mu.Unlock()
	if emit != nil {
		emit(event)
	}
}

type toolRepositoryAgentRunner func(ctx context.Context, repo ToolRepository, mode string) error

type toolRepositoryJob struct {
	runID  string
	cancel context.CancelFunc
}

const toolRepositoryAgentMaxAttempts = 3

var toolRepositoryRetryBackoff = func(attempt int) time.Duration {
	if attempt <= 0 {
		return 0
	}
	return time.Duration(attempt) * 750 * time.Millisecond
}

func (a *Service) startToolRepositorySkillJob(repo ToolRepository, mode string) {
	repo = normalizeToolRepository(repo, a.layout.Home)
	if repo.ID == "" {
		return
	}
	a.mu.Lock()
	if a.toolRepositoryJobs == nil {
		a.toolRepositoryJobs = make(map[string]toolRepositoryJob)
	}
	a.cancelToolRepositoryJobLocked(repo.ID)
	baseCtx := a.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, cancel := context.WithCancel(baseCtx)
	runID := fmt.Sprintf("%d", time.Now().UnixNano())
	a.toolRepositoryJobs[repo.ID] = toolRepositoryJob{runID: runID, cancel: cancel}
	a.mu.Unlock()

	a.emitToolRepositoryProgress(repo.ID, "preparing", toolRepositoryStartMessage(mode), true, &repo, nil)
	go func() {
		err := a.runToolRepositorySkillJob(ctx, repo, mode)
		a.mu.Lock()
		if current, ok := a.toolRepositoryJobs[repo.ID]; ok && current.runID == runID {
			delete(a.toolRepositoryJobs, repo.ID)
		}
		a.mu.Unlock()
		if err != nil {
			return
		}
	}()
}

func (a *Service) cancelToolRepositoryJobLocked(id string) {
	if a.toolRepositoryJobs == nil || id == "" {
		return
	}
	if job := a.toolRepositoryJobs[id]; job.cancel != nil {
		job.cancel()
	}
	delete(a.toolRepositoryJobs, id)
}

func (a *Service) runToolRepositorySkillJob(ctx context.Context, repo ToolRepository, mode string) error {
	runner := a.toolRepositoryRunner
	if runner == nil {
		runner = a.runToolRepositorySkillAgent
	}
	var err error
	for attempt := 1; attempt <= toolRepositoryAgentMaxAttempts; attempt++ {
		err = runner(ctx, repo, mode)
		if err == nil {
			break
		}
		if errors.Is(ctx.Err(), context.Canceled) {
			return err
		}
		if !isTransientToolRepositoryAgentError(err) || attempt == toolRepositoryAgentMaxAttempts {
			a.finishToolRepositorySkillJob(repo.ID, func(current ToolRepository) ToolRepository {
				current.Error = err.Error()
				current.Installed = toolRepositorySkillFileExists(current.LocalPath, current)
				current.LastUpdated = time.Now().UnixMilli()
				return current
			}, "error", toolRepositoryErrorMessage(mode), false, err)
			return err
		}
		a.emitToolRepositoryProgress(repo.ID, "retrying", toolRepositoryRetryMessage(attempt+1, toolRepositoryAgentMaxAttempts), true, &repo, nil)
		if delay := toolRepositoryRetryBackoff(attempt); delay > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(delay):
			}
		}
	}
	updated, err := a.validateGeneratedToolRepositorySkill(repo)
	if err != nil {
		a.finishToolRepositorySkillJob(repo.ID, func(current ToolRepository) ToolRepository {
			current.Error = err.Error()
			current.Installed = toolRepositorySkillFileExists(current.LocalPath, current)
			current.LastUpdated = time.Now().UnixMilli()
			return current
		}, "error", toolRepositoryErrorMessage(mode), false, err)
		return err
	}
	a.finishToolRepositorySkillJob(repo.ID, func(current ToolRepository) ToolRepository {
		current = mergeToolRepositoryMetadata(current, updated)
		current.Error = ""
		current.Installed = true
		current.Enabled = true
		current.LastUpdated = time.Now().UnixMilli()
		return current
	}, "complete", toolRepositoryCompleteMessage(mode), false, nil)
	return nil
}

func (a *Service) finishToolRepositorySkillJob(id string, mutate func(ToolRepository) ToolRepository, phase, message string, running bool, eventErr error) ToolRepository {
	a.mu.Lock()
	home := a.layout.Home
	var updated ToolRepository
	found := false
	for i := range a.settings.ToolRepositories {
		if a.settings.ToolRepositories[i].ID != id {
			continue
		}
		updated = normalizeToolRepository(a.settings.ToolRepositories[i], home)
		if mutate != nil {
			updated = mutate(updated)
		}
		updated = normalizeToolRepository(updated, home)
		a.settings.ToolRepositories[i] = updated
		found = true
		break
	}
	if found {
		_ = a.saveSettings(a.settings)
	}
	a.mu.Unlock()
	if found {
		a.emitToolRepositoryProgress(id, phase, message, running, &updated, eventErr)
	}
	return updated
}

func (a *Service) runToolRepositorySkillAgent(ctx context.Context, repo ToolRepository, mode string) error {
	settings := a.GetSettings()
	repo = normalizeToolRepository(repo, a.layout.Home)
	if err := validateToolRepositoryPaths(a.layout.Home, repo); err != nil {
		return err
	}
	registry := tools.NewToolRegistry()
	client := api.NewClient(api.Config{
		Provider: settings.Provider,
		APIKey:   settings.APIKey,
		BaseURL:  settings.BaseURL,
	})
	var commandVerification toolRepositoryCommandVerification
	engine := query.NewQueryEngine(query.QueryEngineConfig{
		Cwd:                settings.Cwd,
		Tools:              registry.List(),
		MaxTurns:           settings.MaxTurns,
		APIClient:          client,
		APIProvider:        settings.Provider,
		CustomSystemPrompt: toolRepositoryAgentSystemPrompt(settings),
		CanUseTool: func(ctx context.Context, toolName string, input json.RawMessage) (*types.PermissionDecision, error) {
			return a.checkToolPermission(ctx, repo.ID, repo.ID, "", toolName, input)
		},
		OnToolCall: func(event query.ToolCallEvent) {
			commandVerification.Observe(event, toolRepositoryCommandName(repo))
			a.emitToolRepositoryProgress(repo.ID, toolRepositoryPhaseForTool(event.ToolName, event.ToolInput), toolRepositoryMessageForTool(event.ToolName, event.ToolInput), true, nil, nil)
			a.appendAuditEvent(desktopAuditEvent{
				Timestamp: time.Now().UnixMilli(),
				Type:      "tool_call",
				TurnID:    repo.ID,
				ToolUseID: event.ToolUseID,
				ToolName:  event.ToolName,
				ToolInput: event.ToolInput,
				Decision:  event.Decision,
				Duration:  event.DurationMs,
				Error:     event.Error,
			})
		},
		GetAppState: func() *types.AppState {
			return &types.AppState{MainLoopModel: settings.Model}
		},
		UserSpecifiedModel: settings.Model,
	})

	output, err := engine.SubmitMessage(ctx, toolRepositoryAgentPrompt(settings.Cwd, a.layout.Home, repo, mode))
	if err != nil {
		return err
	}
	for event := range output {
		switch msg := event.(type) {
		case query.SDKMessage:
			if msg.Type == "system" {
				if systemErr := sdkSystemError(msg.Message); systemErr != "" {
					return fmt.Errorf("%s", systemErr)
				}
			}
		case query.ResultMessage:
			if msg.IsError {
				if strings.TrimSpace(msg.Result) != "" {
					return fmt.Errorf("%s", msg.Result)
				}
				return fmt.Errorf("tool repository skill agent stopped before completion")
			}
		}
	}
	commandName := toolRepositoryCommandName(repo)
	if err := commandVerification.Validate(commandName); err != nil {
		return err
	}
	return commandVerification.ValidateSkillExamples(filepath.Join(repo.LocalPath, "SKILL.md"), commandName)
}

type toolRepositoryCommandVerification struct {
	mu               sync.Mutex
	resolved         bool
	resolutionOutput string
	executable       string
	executableDrift  bool
	identity         bool
	help             bool
	parser           bool
	probes           [][]string
}

func (v *toolRepositoryCommandVerification) Observe(event query.ToolCallEvent, commandName string) {
	if v == nil || strings.TrimSpace(commandName) == "" || strings.TrimSpace(event.Error) != "" {
		return
	}
	if event.ToolName != constants.ToolBash && event.ToolName != constants.ToolPowerShell {
		return
	}
	var input struct {
		Command string `json:"command"`
	}
	if err := json.Unmarshal([]byte(event.ToolInput), &input); err != nil {
		return
	}

	segments := toolRepositoryCommandSegments(input.Command)
	if len(segments) != 1 {
		return
	}
	tokens := toolRepositoryCommandTokens(segments[0])
	executableIndex := toolRepositoryExecutableIndex(tokens, commandName)
	if executableIndex < 0 {
		return
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	if toolRepositoryResolutionCommand(tokens, executableIndex) {
		v.resolved = true
		v.resolutionOutput += "\n" + strings.TrimSpace(event.Output)
		return
	}

	executable := tokens[executableIndex]
	if !filepath.IsAbs(executable) {
		return
	}
	args := tokens[executableIndex+1:]
	hasIdentity := toolRepositoryHasArgument(args, "-version", "--version", "-v", "version") &&
		strings.Contains(strings.ToLower(event.Output), strings.ToLower(commandName))
	hasHelp := toolRepositoryHasArgument(args, "-h", "--help", "help")
	hasParser := hasHelp && toolRepositoryHasParserProbeArgument(args)
	if !hasIdentity && !hasHelp {
		return
	}
	if v.executable == "" {
		v.executable = filepath.Clean(executable)
	} else if v.executable != filepath.Clean(executable) {
		v.executableDrift = true
		return
	}
	v.identity = v.identity || hasIdentity
	v.help = v.help || hasHelp
	v.parser = v.parser || hasParser
	if hasIdentity || hasHelp {
		v.probes = append(v.probes, append([]string(nil), args...))
	}
}

func (v *toolRepositoryCommandVerification) Validate(commandName string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	var missing []string
	if !v.resolved {
		missing = append(missing, "PATH resolution")
	}
	if v.executable == "" {
		missing = append(missing, "absolute executable selection")
	} else if !strings.Contains(v.resolutionOutput, v.executable) {
		missing = append(missing, "selected executable in PATH resolution output")
	}
	if v.executableDrift {
		missing = append(missing, "same executable across checks")
	}
	if !v.identity {
		missing = append(missing, "identity/version output")
	}
	if !v.help {
		missing = append(missing, "help check")
	}
	if !v.parser {
		missing = append(missing, "harmless parser probe")
	}
	if len(missing) > 0 {
		return fmt.Errorf("tool repository agent did not successfully verify %q: missing %s", commandName, strings.Join(missing, ", "))
	}
	return nil
}

func (v *toolRepositoryCommandVerification) ValidateSkillExamples(skillPath, commandName string) error {
	data, err := os.ReadFile(skillPath)
	if err != nil {
		return fmt.Errorf("read generated Skill examples: %w", err)
	}
	examples := toolRepositorySkillExamples(string(data), commandName)
	if len(examples) == 0 {
		return fmt.Errorf("generated SKILL.md contains no shell-fenced %s examples", commandName)
	}

	v.mu.Lock()
	probes := make([][]string, len(v.probes))
	for i := range v.probes {
		probes[i] = append([]string(nil), v.probes[i]...)
	}
	v.mu.Unlock()

	for _, example := range examples {
		signature := toolRepositoryCommandSignature(example.args)
		verified := false
		for _, probe := range probes {
			if toolRepositorySignaturesMatch(signature, toolRepositoryCommandSignature(probe)) {
				verified = true
				break
			}
		}
		if !verified {
			return fmt.Errorf("generated SKILL.md command example was not successfully parser-verified: %s", example.command)
		}
	}
	return nil
}

type toolRepositorySkillExample struct {
	command string
	args    []string
}

func toolRepositorySkillExamples(content, commandName string) []toolRepositorySkillExample {
	var examples []toolRepositorySkillExample
	for _, command := range toolRepositoryShellFenceCommands(content) {
		for _, segment := range toolRepositoryExampleCommandSegments(command) {
			tokens := toolRepositoryCommandTokens(segment)
			executableIndex := toolRepositoryExecutableIndex(tokens, commandName)
			if executableIndex < 0 {
				continue
			}
			examples = append(examples, toolRepositorySkillExample{
				command: strings.TrimSpace(segment),
				args:    append([]string(nil), tokens[executableIndex+1:]...),
			})
		}
	}
	return examples
}

func toolRepositoryShellFenceCommands(content string) []string {
	var commands []string
	var current strings.Builder
	inShellFence := false
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			if inShellFence && current.Len() > 0 {
				commands = append(commands, strings.TrimSpace(current.String()))
				current.Reset()
			}
			if inShellFence {
				inShellFence = false
				continue
			}
			language := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(trimmed, "```")))
			switch language {
			case "bash", "sh", "shell", "zsh", "powershell", "ps1":
				inShellFence = true
			}
			continue
		}
		if !inShellFence || trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		continued := strings.HasSuffix(trimmed, `\`) || strings.HasSuffix(trimmed, "`")
		if continued {
			trimmed = strings.TrimSpace(trimmed[:len(trimmed)-1])
		}
		if current.Len() > 0 {
			current.WriteByte(' ')
		}
		current.WriteString(trimmed)
		if !continued {
			commands = append(commands, strings.TrimSpace(current.String()))
			current.Reset()
		}
	}
	if inShellFence && current.Len() > 0 {
		commands = append(commands, strings.TrimSpace(current.String()))
	}
	return commands
}

func toolRepositoryExampleCommandSegments(command string) []string {
	command = strings.ReplaceAll(command, "||", ";")
	command = strings.ReplaceAll(command, "&&", ";")
	command = strings.ReplaceAll(command, "|", ";")
	return strings.FieldsFunc(command, func(r rune) bool {
		return r == ';' || r == '\n' || r == '\r'
	})
}

func toolRepositoryCommandSignature(args []string) []string {
	signature := make([]string, 0, len(args))
	for _, arg := range args {
		arg = strings.TrimSpace(arg)
		if arg == "" || strings.HasPrefix(arg, "#") {
			break
		}
		if toolRepositoryHasArgument([]string{arg}, "-h", "--help", "help") {
			continue
		}
		if toolRepositoryArgumentIsPlaceholder(arg) {
			signature = append(signature, "*")
			continue
		}
		if strings.Contains(arg, ">&") || strings.HasPrefix(arg, ">") || strings.HasPrefix(arg, "<") {
			continue
		}
		signature = append(signature, arg)
	}
	return signature
}

func toolRepositoryArgumentIsPlaceholder(arg string) bool {
	return strings.Contains(arg, "<") ||
		strings.Contains(arg, ">") ||
		strings.Contains(arg, "{{") ||
		strings.HasPrefix(arg, "$") ||
		(strings.HasPrefix(arg, "[") && strings.HasSuffix(arg, "]"))
}

func toolRepositorySignaturesMatch(example, probe []string) bool {
	if len(example) != len(probe) {
		return false
	}
	for i := range example {
		if example[i] != "*" && example[i] != probe[i] {
			return false
		}
	}
	return true
}

func toolRepositoryCommandSegments(command string) []string {
	command = strings.ReplaceAll(command, "&&", ";")
	command = strings.ReplaceAll(command, "||", ";")
	return strings.FieldsFunc(command, func(r rune) bool {
		return r == ';' || r == '\n' || r == '\r'
	})
}

func toolRepositoryCommandTokens(command string) []string {
	fields := strings.Fields(command)
	tokens := make([]string, 0, len(fields))
	for _, field := range fields {
		token := strings.Trim(field, "\"'`()[]{}|&,")
		if token != "" {
			tokens = append(tokens, token)
		}
	}
	return tokens
}

func toolRepositoryExecutableIndex(tokens []string, commandName string) int {
	for i, token := range tokens {
		base := strings.TrimSuffix(filepath.Base(token), ".exe")
		if strings.EqualFold(base, commandName) {
			return i
		}
	}
	return -1
}

func toolRepositoryResolutionCommand(tokens []string, executableIndex int) bool {
	if executableIndex >= 2 &&
		strings.EqualFold(tokens[executableIndex-2], "command") &&
		strings.EqualFold(tokens[executableIndex-1], "-v") {
		return true
	}
	if executableIndex >= 2 &&
		strings.EqualFold(tokens[executableIndex-2], "type") &&
		strings.EqualFold(tokens[executableIndex-1], "-a") {
		return true
	}
	if executableIndex >= 1 && strings.EqualFold(tokens[executableIndex-1], "which") {
		return true
	}
	return executableIndex >= 1 && strings.EqualFold(tokens[executableIndex-1], "Get-Command")
}

func toolRepositoryHasArgument(tokens []string, candidates ...string) bool {
	for _, token := range tokens {
		for _, candidate := range candidates {
			if strings.EqualFold(token, candidate) {
				return true
			}
		}
	}
	return false
}

func toolRepositoryHasParserProbeArgument(tokens []string) bool {
	for _, token := range tokens {
		if !strings.HasPrefix(token, "-") {
			continue
		}
		if toolRepositoryHasArgument([]string{token}, "-h", "--help", "-version", "--version", "-v") {
			continue
		}
		return true
	}
	return false
}

func sdkSystemError(message any) string {
	data, err := json.Marshal(message)
	if err != nil {
		return ""
	}
	var payload map[string]string
	if err := json.Unmarshal(data, &payload); err != nil {
		return ""
	}
	if payload["subtype"] == "error" {
		return payload["error"]
	}
	return ""
}

func (a *Service) validateGeneratedToolRepositorySkill(repo ToolRepository) (ToolRepository, error) {
	settings := a.GetSettings()
	repo = normalizeToolRepository(repo, a.layout.Home)
	if err := validateToolRepositoryPaths(a.layout.Home, repo); err != nil {
		return repo, err
	}
	skillPath := filepath.Join(repo.LocalPath, "SKILL.md")
	data, err := os.ReadFile(skillPath)
	if err != nil {
		return repo, fmt.Errorf("generated SKILL.md is missing: %w", err)
	}
	skill, err := parseGeneratedSkillDefinition(skillPath, data)
	if err != nil {
		return repo, err
	}
	if skill.Name != toolRepositorySkillName(repo) {
		return repo, fmt.Errorf("generated skill name %q does not match expected %q", skill.Name, toolRepositorySkillName(repo))
	}
	normalizedContent := strings.ReplaceAll(string(data), `\`, "/")
	if strings.Contains(normalizedContent, constants.LegacyProjectToolRepositoryPath) ||
		strings.Contains(normalizedContent, constants.LegacySkillToolRepositoryPath) {
		return repo, fmt.Errorf("generated SKILL.md contains a legacy tool repository path; use %s", constants.ToolRepositoryDirectoryPlaceholder)
	}
	description, err := tools.NewSkillTool().Description(context.Background(), nil, types.ToolOptions{Cwd: settings.Cwd})
	if err != nil {
		return repo, err
	}
	if !strings.Contains(description, skill.Name+":") && !strings.Contains(description, skill.Name) {
		return repo, fmt.Errorf("generated skill %q is not discoverable", skill.Name)
	}
	return repo, nil
}

func toolRepositoryAgentSystemPrompt(settings AppSettings) string {
	return fmt.Sprintf(`You are AutoPentest Go's background Skill creation agent.

Current working directory: %s

Operate without opening a user-visible chat. Use tools to inspect repository contents, install or verify local commands when allowed, and write globally reusable AutoPentest Go Skills under the unified application home. Prefer concrete repository evidence over generic security-tool advice. Keep generated files concise and directly useful. For Python tools, create or reuse a repository-local virtual environment such as .venv and run pip/python through that environment instead of installing into the global interpreter. If a tool command is blocked or denied, continue by documenting the exact blocked step in the generated Skill.`, settings.Cwd)
}

func toolRepositoryAgentPrompt(cwd, home string, repo ToolRepository, mode string) string {
	repo = normalizeToolRepository(repo, home)
	skillName := toolRepositorySkillName(repo)
	commandName := toolRepositoryCommandName(repo)
	pathContract := fmt.Sprintf(
		"Use %s for the current repository cache and %s for bundled Skill resources. Never write project-local %s paths.",
		constants.ToolRepositoryDirectoryPlaceholder,
		constants.SkillDirectoryPlaceholder,
		strings.TrimSuffix(constants.LegacyProjectToolRepositoryPath, "/"),
	)
	return fmt.Sprintf(`Create or refresh a globally reusable AutoPentest Go Skill for this security tool repository.

Mode: %s
Repository display name: %s
Repository URL or path: %s
Expected command name: %s
Project root: %s
Repository cache path: %s
Skill directory: %s
Skill name: %s
Installation policy: try to install or verify the tool as autonomously as current permissions allow. For Python repositories, create or reuse a repository-local virtual environment such as .venv, install requirements with .venv/bin/python -m pip or the platform-equivalent interpreter, and verify commands through that venv. Do not use global pip installs unless the repository explicitly requires them and the Skill records why. If an install/build/package-manager command is denied or fails, do not stop; record the exact missing command and status in the Skill.

Required workflow:
1. Create or reuse the repository cache path under the global AutoPentest Go home. If the repository is a remote Git URL, clone it there or fetch/update the existing checkout. If it is a local path, inspect it and copy or reference only what is needed from inside the global repository cache.
2. If this is a retry or recovery run, first inspect the existing repository cache and any partially-created Skill directory. Continue from files already present instead of deleting them or cloning from scratch.
3. Read repository docs and manifests: README files, install docs, CLI help, config examples, package/build manifests, autopentest-tool.json, and .autopentest/tool.json when present.
4. Verify the command with PATH checks and repo-provided CLI help. Explicitly detect command-name collisions by running type -a, command -v, Get-Command, or the platform equivalent in its own tool call, then invoke the selected executable by the same absolute path for identity/version and help checks in separate tool calls. Do not combine verification steps with semicolons, newlines, || fallbacks, or a trailing success command. Build or install when the repository documents a reasonable local install path and permissions allow it. For venv-backed Python tools, prefer the venv executable path.
5. Before documenting flags, check the exact installed version's help output. Put every concrete command example in a language-labelled shell fence. You must verify every concrete command example by running a successful harmless parser probe in its own tool call with the same argument sequence, replacing placeholders with benign values and adding -h/--help. Every example must have its own successful evidence instead of relying on one representative probe. For repeatable enum flags, confirm whether the installed version expects repeated flags or comma-separated values.
6. Write %s/SKILL.md with valid YAML frontmatter containing only name and description. The body must include concrete triggers, command usage, install/verification status, repository-specific workflow, target-scope and operational safety boundaries, venv activation/execution notes when Python is involved, and any exact blocked install commands. %s
7. Add bundled resources only when they are clearly useful, such as concise references or helper scripts derived from repository facts. Avoid generic docs and placeholder files.
8. Validate discovery by loading or checking that the global Skill tool description lists %s after writing.

Do not create a fixed generic template. The final Skill must reflect the repository contents you inspected.`, mode, repo.Name, repo.Repository, commandName, cwd, repo.RepositoryPath, repo.LocalPath, skillName, repo.LocalPath, pathContract, skillName)
}

func toolRepositoryStartMessage(mode string) string {
	switch mode {
	case "refresh":
		return "准备刷新工具 Skill..."
	case "enable":
		return "准备启用工具 Skill..."
	default:
		return "准备创建工具 Skill..."
	}
}

func toolRepositoryCompleteMessage(mode string) string {
	switch mode {
	case "refresh":
		return "工具 Skill 已刷新"
	case "enable":
		return "工具 Skill 已启用"
	default:
		return "工具 Skill 已添加"
	}
}

func toolRepositoryErrorMessage(mode string) string {
	switch mode {
	case "refresh":
		return "工具 Skill 刷新失败"
	default:
		return "工具 Skill 创建失败"
	}
}

func toolRepositoryRetryMessage(attempt, maxAttempts int) string {
	return fmt.Sprintf("模型接口临时异常，正在重试工具 Skill Agent（%d/%d）...", attempt, maxAttempts)
}

func isTransientToolRepositoryAgentError(err error) bool {
	if err == nil {
		return false
	}
	text := strings.ToLower(err.Error())
	transientPatterns := []string{
		"tls: bad record mac",
		"connection reset",
		"connection refused",
		"connection aborted",
		"broken pipe",
		"unexpected eof",
		"stream interrupted",
		"timeout",
		"timed out",
		"temporarily unavailable",
		"temporary failure",
		"too many requests",
		"rate limit",
		"429",
		"500 internal server error",
		"502 bad gateway",
		"503 service unavailable",
		"504 gateway timeout",
	}
	for _, pattern := range transientPatterns {
		if strings.Contains(text, pattern) {
			return true
		}
	}
	return false
}

func toolRepositoryPhaseForTool(toolName, input string) string {
	switch toolName {
	case "Write", "Edit", "MultiEdit":
		if strings.Contains(input, "SKILL.md") {
			return "writing-skill"
		}
		return "writing"
	case "Read", "Grep", "Glob", "Skill":
		return "reading"
	case "Bash":
		lower := strings.ToLower(input)
		switch {
		case strings.Contains(lower, "git clone"), strings.Contains(lower, "git fetch"), strings.Contains(lower, "git pull"):
			return "cloning"
		case strings.Contains(lower, " install"), strings.Contains(lower, "go install"), strings.Contains(lower, "npm install"), strings.Contains(lower, "pip install"), strings.Contains(lower, "brew install"):
			return "installing"
		case strings.Contains(lower, "command -v"), strings.Contains(lower, " --help"), strings.Contains(lower, " -h"):
			return "validating"
		default:
			return "running"
		}
	default:
		return "running"
	}
}

func toolRepositoryMessageForTool(toolName, input string) string {
	switch toolRepositoryPhaseForTool(toolName, input) {
	case "cloning":
		return "正在下载或更新工具仓库..."
	case "installing":
		return "正在安装或验证工具依赖..."
	case "reading":
		return "正在读取仓库内容..."
	case "writing-skill":
		return "正在写入 SKILL.md..."
	case "validating":
		return "正在验证工具 Skill..."
	default:
		return fmt.Sprintf("正在执行 %s...", toolName)
	}
}
