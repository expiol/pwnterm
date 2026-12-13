package desktop

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"autopentest-go/internal/api"
	"autopentest-go/internal/constants"
	"autopentest-go/internal/query"
	"autopentest-go/internal/tools"
	"autopentest-go/internal/types"
	"encoding/json"
	"path/filepath"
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
	if err := commandVerification.ValidateRepositoryIdentity(repo, commandName); err != nil {
		return err
	}
	return commandVerification.ValidateSkillExamples(filepath.Join(repo.LocalPath, "SKILL.md"), commandName)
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
4. Verify the command with PATH checks and repo-provided CLI help. Explicitly detect command-name collisions by running type -a, command -v, Get-Command, or the platform equivalent in its own tool call, then invoke the selected executable by the same absolute path for identity/version and help checks in separate tool calls. Prove repository identity from that exact executable: for Go binaries use go version -m, for Python entry points inspect package/entry-point metadata, and for native builds use repository build metadata or a repo-local executable path. The proof output must contain the repository owner/name, not merely the command name. Do not combine verification steps with semicolons, newlines, || fallbacks, or a trailing success command. Build or install when the repository documents a reasonable local install path and permissions allow it. For venv-backed Python tools, prefer the venv executable path.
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

type ToolRepository struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Repository     string `json:"repository"`
	LocalPath      string `json:"localPath,omitempty"`
	RepositoryPath string `json:"repositoryPath,omitempty"`
	IconPath       string `json:"iconPath,omitempty"`
	IconData       string `json:"iconData,omitempty"`
	Category       string `json:"category,omitempty"`
	Enabled        bool   `json:"enabled"`
	Installed      bool   `json:"installed"`
	BuiltIn        bool   `json:"builtIn,omitempty"`
	Description    string `json:"description,omitempty"`
	LastUpdated    int64  `json:"lastUpdated,omitempty"`
	Error          string `json:"error,omitempty"`
}

// ToolRepositoryProgressEvent is emitted while a repository-backed skill is
// created, refreshed, or persisted so the settings UI can show live progress.

type ToolRepositoryProgressEvent struct {
	ID         string          `json:"id"`
	Phase      string          `json:"phase"`
	Message    string          `json:"message"`
	Running    bool            `json:"running"`
	Repository *ToolRepository `json:"repository,omitempty"`
	Error      string          `json:"error,omitempty"`
	Timestamp  int64           `json:"timestamp"`
}

// ToolRepositoryInput is used when adding a new external tool repository.

type ToolRepositoryInput struct {
	Name       string `json:"name"`
	Repository string `json:"repository"`
}

func (a *Service) AddToolRepository(input ToolRepositoryInput) (ToolRepository, error) {
	repoURL := strings.TrimSpace(input.Repository)
	if repoURL == "" {
		return ToolRepository{}, fmt.Errorf("repository URL is required")
	}
	if !isAllowedToolRepository(repoURL) {
		return ToolRepository{}, fmt.Errorf("only http(s), ssh, git, or local repository paths are supported")
	}

	name := strings.TrimSpace(input.Name)
	if name == "" {
		name = repoNameFromURL(repoURL)
	}
	id := stableRepoID(name, repoURL)
	home := a.layout.Home
	repo := ToolRepository{
		ID:             id,
		Name:           name,
		Repository:     repoURL,
		LocalPath:      toolRepositorySkillDir(home, ToolRepository{ID: id, Name: name, Repository: repoURL}),
		RepositoryPath: toolRepositorySourceDir(home, ToolRepository{ID: id, Name: name, Repository: repoURL}),
		Category:       "Custom",
		Enabled:        true,
		Installed:      false,
	}

	if err := validateToolRepositoryPaths(home, repo); err != nil {
		return ToolRepository{}, err
	}

	a.mu.Lock()
	repo = normalizeToolRepository(repo, home)
	repositories := upsertToolRepository(a.settings.ToolRepositories, repo)
	a.settings.ToolRepositories = normalizeToolRepositories(repositories, a.layout.Home)
	if err := a.saveSettings(a.settings); err != nil {
		a.mu.Unlock()
		return ToolRepository{}, err
	}
	a.mu.Unlock()
	a.startToolRepositorySkillJob(repo, "create")
	return repo, nil
}

// SetToolRepositoryEnabled toggles an installed external tool repository.

func (a *Service) SetToolRepositoryEnabled(id string, enabled bool) (ToolRepository, error) {
	a.mu.Lock()
	index := -1
	for i := range a.settings.ToolRepositories {
		if a.settings.ToolRepositories[i].ID == id {
			index = i
			break
		}
	}
	if index == -1 {
		a.mu.Unlock()
		return ToolRepository{}, fmt.Errorf("tool repository not found")
	}
	repo := a.settings.ToolRepositories[index]
	repo.Enabled = enabled
	home := a.layout.Home
	repo = normalizeToolRepository(repo, home)
	a.settings.ToolRepositories[index] = repo
	if !enabled {
		a.cancelToolRepositoryJobLocked(repo.ID)
		repo.Error = ""
		if err := a.disableToolRepositorySkill(home, repo); err != nil {
			a.mu.Unlock()
			return repo, err
		}
		repo.Installed = toolRepositoryCachedSkillExists(home, repo)
		a.settings.ToolRepositories[index] = repo
		err := a.saveSettings(a.settings)
		a.mu.Unlock()
		if err == nil {
			a.emitToolRepositoryProgress(repo.ID, "complete", "工具 Skill 已关闭", false, &repo, nil)
		}
		return repo, err
	}
	a.mu.Unlock()

	a.emitToolRepositoryProgress(repo.ID, "prepare", "准备启用工具 Skill...", true, nil, nil)
	if err := a.enableCachedToolRepositorySkill(home, repo); err != nil {
		return repo, err
	}
	repo.Installed = toolRepositorySkillExists(home, repo)
	if repo.Installed {
		repo.Error = ""
		repo.LastUpdated = time.Now().UnixMilli()
		a.mu.Lock()
		for i := range a.settings.ToolRepositories {
			if a.settings.ToolRepositories[i].ID == id {
				a.settings.ToolRepositories[i] = repo
				break
			}
		}
		err := a.saveSettings(a.settings)
		a.mu.Unlock()
		if err != nil {
			return repo, err
		}
		a.emitToolRepositoryProgress(repo.ID, "complete", "工具 Skill 已启用", false, &repo, nil)
		return repo, nil
	}
	// Not installed yet: the cached-skill enable did not yield a skill file, so
	// persist the state and kick off the async skill-creation job. (This is the
	// complement of the repo.Installed branch above, which already returned; the
	// previous code had an unreachable duplicate block here.)
	repo.Error = ""
	repo.Installed = false
	a.mu.Lock()
	for i := range a.settings.ToolRepositories {
		if a.settings.ToolRepositories[i].ID == id {
			a.settings.ToolRepositories[i] = repo
			break
		}
	}
	err := a.saveSettings(a.settings)
	a.mu.Unlock()
	if err != nil {
		return repo, err
	}
	a.startToolRepositorySkillJob(repo, "enable")
	return repo, nil
}

// RemoveToolRepository unregisters an external tool repository.

func (a *Service) RemoveToolRepository(id string) error {
	a.mu.Lock()
	var removed *ToolRepository
	next := make([]ToolRepository, 0, len(a.settings.ToolRepositories))
	for _, repo := range a.settings.ToolRepositories {
		if repo.ID == id {
			copyRepo := repo
			removed = &copyRepo
			continue
		}
		next = append(next, repo)
	}
	if removed == nil {
		a.mu.Unlock()
		return fmt.Errorf("tool repository not found")
	}
	// Cancel any in-flight skill job for this repository (once, for any kind).
	a.cancelToolRepositoryJobLocked(removed.ID)
	if removed.BuiltIn {
		removed.Enabled = false
		removed.Error = ""
		home := a.layout.Home
		if err := a.disableToolRepositorySkill(home, *removed); err != nil {
			a.mu.Unlock()
			return err
		}
		removed.Installed = toolRepositoryCachedSkillExists(home, *removed)
		next = append(next, *removed)
	}
	a.settings.ToolRepositories = next
	home := a.layout.Home
	err := a.saveSettings(a.settings)
	a.mu.Unlock()
	if err != nil {
		return err
	}
	_ = a.removeToolRepositorySkill(home, *removed)
	if !removed.BuiltIn {
		_ = a.removeToolRepositorySource(home, *removed)
	}
	return nil
}

// RefreshToolRepository refreshes the generated project skill for a registered repository.

func (a *Service) RefreshToolRepository(id string) (ToolRepository, error) {
	a.mu.Lock()
	index := -1
	for i := range a.settings.ToolRepositories {
		if a.settings.ToolRepositories[i].ID == id {
			index = i
			break
		}
	}
	if index == -1 {
		a.mu.Unlock()
		return ToolRepository{}, fmt.Errorf("tool repository not found")
	}
	repo := a.settings.ToolRepositories[index]
	home := a.layout.Home
	repo = normalizeToolRepository(repo, home)
	repo.Enabled = true
	if err := a.enableCachedToolRepositorySkill(home, repo); err != nil {
		a.mu.Unlock()
		return repo, err
	}
	repo.Installed = toolRepositorySkillExists(home, repo)
	repo.Error = ""
	if !repo.Installed {
		_ = a.removeIncompleteToolRepositorySkill(home, repo)
	}
	a.settings.ToolRepositories[index] = repo
	err := a.saveSettings(a.settings)
	a.mu.Unlock()
	if err != nil {
		return repo, err
	}
	a.startToolRepositorySkillJob(repo, "refresh")
	return repo, nil
}
