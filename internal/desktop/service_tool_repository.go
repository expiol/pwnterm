package desktop

import (
	"autopentest-go/internal/query"
	"autopentest-go/internal/tools"
	"autopentest-go/internal/types"
	"autopentest-go/pkg/api"
	"context"
	"crypto/sha1"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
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
	repo = normalizeToolRepository(repo, a.GetSettings().Cwd)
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
	cwd := a.settings.Cwd
	var updated ToolRepository
	found := false
	for i := range a.settings.ToolRepositories {
		if a.settings.ToolRepositories[i].ID != id {
			continue
		}
		updated = normalizeToolRepository(a.settings.ToolRepositories[i], cwd)
		if mutate != nil {
			updated = mutate(updated)
		}
		updated = normalizeToolRepository(updated, cwd)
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
	repo = normalizeToolRepository(repo, settings.Cwd)
	if err := validateToolRepositoryPaths(settings.Cwd, repo); err != nil {
		return err
	}
	registry := tools.NewToolRegistry()
	client := api.NewClient(api.Config{
		Provider: settings.Provider,
		APIKey:   settings.APIKey,
		BaseURL:  settings.BaseURL,
	})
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

	output, err := engine.SubmitMessage(ctx, toolRepositoryAgentPrompt(settings.Cwd, repo, mode))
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
	return nil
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
	repo = normalizeToolRepository(repo, settings.Cwd)
	if err := validateToolRepositoryPaths(settings.Cwd, repo); err != nil {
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

Operate without opening a user-visible chat. Use tools to inspect repository contents, install or verify local commands when allowed, and write project-scoped Codex Agent Skills. Prefer concrete repository evidence over generic security-tool advice. Keep generated files concise and directly useful. For Python tools, create or reuse a repository-local virtual environment such as .venv and run pip/python through that environment instead of installing into the global interpreter. If a tool command is blocked or denied, continue by documenting the exact blocked step in the generated Skill.`, settings.Cwd)
}

func toolRepositoryAgentPrompt(cwd string, repo ToolRepository, mode string) string {
	repo = normalizeToolRepository(repo, cwd)
	skillName := toolRepositorySkillName(repo)
	commandName := toolRepositoryCommandName(repo)
	return fmt.Sprintf(`Create or refresh an AutoPentest Go project Skill for this authorized security tool repository.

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
1. Create or reuse the repository cache path under .agents/tool-repos. If the repository is a remote Git URL, clone it there or fetch/update the existing checkout. If it is a local path, inspect it and copy or reference only what is needed from inside the project cache path.
2. If this is a retry or recovery run, first inspect the existing repository cache and any partially-created Skill directory. Continue from files already present instead of deleting them or cloning from scratch.
3. Read repository docs and manifests: README files, install docs, CLI help, config examples, package/build manifests, autopentest-tool.json, and .autopentest/tool.json when present.
4. Verify the command with PATH checks and repo-provided CLI help. Build or install when the repository documents a reasonable local install path and permissions allow it. For venv-backed Python tools, prefer the venv executable path or an explicit activation-plus-command sequence.
5. Write %s/SKILL.md with valid YAML frontmatter containing only name and description. The body must include concrete triggers, command usage, install/verification status, repository-specific workflow, safety boundaries for authorized testing, venv activation/execution notes when Python is involved, and any exact blocked install commands.
6. Add bundled resources only when they are clearly useful, such as concise references or helper scripts derived from repository facts. Avoid generic docs and placeholder files.
7. Validate discovery by loading or checking that the Skill tool description for this project lists %s after writing.

Do not create a fixed generic template. The final Skill must reflect the repository contents you inspected.`, mode, repo.Name, repo.Repository, commandName, cwd, repo.RepositoryPath, repo.LocalPath, skillName, repo.LocalPath, skillName)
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

func (a *Service) syncToolRepositorySkills(cwd string, repositories []ToolRepository) []ToolRepository {
	updated := make([]ToolRepository, 0, len(repositories))
	for _, repo := range repositories {
		repo = normalizeToolRepository(repo, cwd)
		if repo.Enabled {
			if toolRepositorySkillExists(cwd, repo) {
				repo.Installed = true
				if repo.LastUpdated == 0 {
					repo.LastUpdated = time.Now().UnixMilli()
				}
			} else {
				repo.Installed = false
			}
		} else {
			repo.Installed = toolRepositoryCachedSkillExists(cwd, repo)
			repo.Error = ""
		}
		updated = append(updated, repo)
	}
	return updated
}

func (a *Service) removeToolRepositorySkill(cwd string, repo ToolRepository) error {
	skillDir := toolRepositorySkillDir(cwd, repo)
	if !pathInsideDir(skillDir, toolRepositorySkillRoot(cwd)) {
		return fmt.Errorf("tool skill path must stay inside .agents/skills")
	}
	return os.RemoveAll(skillDir)
}

func (a *Service) removeIncompleteToolRepositorySkill(cwd string, repo ToolRepository) error {
	repo = normalizeToolRepository(repo, cwd)
	skillDir := toolRepositorySkillDir(cwd, repo)
	if !pathInsideDir(skillDir, toolRepositorySkillRoot(cwd)) {
		return fmt.Errorf("tool skill path must stay inside .agents/skills")
	}
	if _, err := os.Stat(skillDir); os.IsNotExist(err) {
		return nil
	}
	if toolRepositorySkillExists(cwd, repo) {
		return nil
	}
	return os.RemoveAll(skillDir)
}

func (a *Service) disableToolRepositorySkill(cwd string, repo ToolRepository) error {
	repo = normalizeToolRepository(repo, cwd)
	source := toolRepositorySkillDir(cwd, repo)
	if !pathInsideDir(source, toolRepositorySkillRoot(cwd)) {
		return fmt.Errorf("tool skill path must stay inside .agents/skills")
	}
	if !toolRepositorySkillExists(cwd, repo) {
		return nil
	}
	target := toolRepositoryDisabledSkillDir(cwd, repo)
	if !pathInsideDir(target, toolRepositoryDisabledSkillRoot(cwd)) {
		return fmt.Errorf("disabled tool skill path must stay inside .agents/disabled-skills")
	}
	if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
		return err
	}
	_ = os.RemoveAll(target)
	if err := os.Rename(source, target); err != nil {
		if err := copyDir(source, target); err != nil {
			return err
		}
		return os.RemoveAll(source)
	}
	return nil
}

func (a *Service) enableCachedToolRepositorySkill(cwd string, repo ToolRepository) error {
	repo = normalizeToolRepository(repo, cwd)
	if toolRepositorySkillExists(cwd, repo) {
		return nil
	}
	source := toolRepositoryDisabledSkillDir(cwd, repo)
	if !pathInsideDir(source, toolRepositoryDisabledSkillRoot(cwd)) {
		return fmt.Errorf("disabled tool skill path must stay inside .agents/disabled-skills")
	}
	if !toolRepositorySkillFileExists(source, repo) {
		return nil
	}
	target := toolRepositorySkillDir(cwd, repo)
	if !pathInsideDir(target, toolRepositorySkillRoot(cwd)) {
		return fmt.Errorf("tool skill path must stay inside .agents/skills")
	}
	_ = os.RemoveAll(target)
	if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
		return err
	}
	if err := os.Rename(source, target); err != nil {
		if err := copyDir(source, target); err != nil {
			return err
		}
		return os.RemoveAll(source)
	}
	return nil
}

func copyDir(source, target string) error {
	info, err := os.Stat(source)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", source)
	}
	return filepath.WalkDir(source, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return os.MkdirAll(target, info.Mode().Perm())
		}
		destination := filepath.Join(target, rel)
		if entry.IsDir() {
			entryInfo, err := entry.Info()
			if err != nil {
				return err
			}
			return os.MkdirAll(destination, entryInfo.Mode().Perm())
		}
		entryInfo, err := entry.Info()
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(destination, data, entryInfo.Mode().Perm())
	})
}

func (a *Service) removeToolRepositorySource(cwd string, repo ToolRepository) error {
	sourceDir := toolRepositorySourceDir(cwd, repo)
	if !pathInsideDir(sourceDir, toolRepositorySourceRoot(cwd)) {
		return fmt.Errorf("tool repository cache path must stay inside .agents/tool-repos")
	}
	return os.RemoveAll(sourceDir)
}

func toolRepositorySkillRoot(cwd string) string {
	cwd = strings.TrimSpace(cwd)
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	return filepath.Join(cwd, ".agents", "skills")
}

func toolRepositoryDisabledSkillRoot(cwd string) string {
	cwd = strings.TrimSpace(cwd)
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	return filepath.Join(cwd, ".agents", "disabled-skills")
}

func toolRepositorySourceRoot(cwd string) string {
	cwd = strings.TrimSpace(cwd)
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	return filepath.Join(cwd, ".agents", "tool-repos")
}

func toolRepositorySkillDir(cwd string, repo ToolRepository) string {
	return filepath.Join(toolRepositorySkillRoot(cwd), toolRepositorySkillName(repo))
}

func toolRepositoryDisabledSkillDir(cwd string, repo ToolRepository) string {
	return filepath.Join(toolRepositoryDisabledSkillRoot(cwd), toolRepositorySkillName(repo))
}

func toolRepositorySourceDir(cwd string, repo ToolRepository) string {
	return filepath.Join(toolRepositorySourceRoot(cwd), toolRepositorySkillName(repo))
}

func toolRepositorySkillName(repo ToolRepository) string {
	source := strings.TrimSpace(repo.ID)
	if source == "" {
		source = stableRepoID(repo.Name, repo.Repository)
	}
	slug := strings.ToLower(source)
	slug = strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			return r
		}
		return '-'
	}, slug)
	slug = strings.Join(strings.FieldsFunc(slug, func(r rune) bool { return r == '-' }), "-")
	if slug == "" {
		slug = "tool"
	}
	if !strings.HasPrefix(slug, "autopentest-") {
		slug = "autopentest-" + slug
	}
	if len(slug) > 64 {
		sum := sha1.Sum([]byte(source))
		suffix := fmt.Sprintf("-%x", sum[:4])
		prefixLen := 64 - len(suffix)
		slug = strings.TrimRight(slug[:prefixLen], "-") + suffix
	}
	return slug
}

func normalizeToolRepository(repo ToolRepository, cwd string) ToolRepository {
	repo.Repository = strings.TrimSpace(repo.Repository)
	repo.Name = strings.TrimSpace(repo.Name)
	if repo.Name == "" {
		repo.Name = repoNameFromURL(repo.Repository)
	}
	if repo.ID == "" {
		repo.ID = stableRepoID(repo.Name, repo.Repository)
	}
	repo.LocalPath = toolRepositorySkillDir(cwd, repo)
	repo.RepositoryPath = toolRepositorySourceDir(cwd, repo)
	return repo
}

func validateToolRepositoryPaths(cwd string, repo ToolRepository) error {
	repo = normalizeToolRepository(repo, cwd)
	if !pathInsideDir(repo.LocalPath, toolRepositorySkillRoot(cwd)) {
		return fmt.Errorf("tool skill path must stay inside .agents/skills")
	}
	if !pathInsideDir(repo.RepositoryPath, toolRepositorySourceRoot(cwd)) {
		return fmt.Errorf("tool repository cache path must stay inside .agents/tool-repos")
	}
	return nil
}

func toolRepositorySkillExists(cwd string, repo ToolRepository) bool {
	repo = normalizeToolRepository(repo, cwd)
	if err := validateToolRepositoryPaths(cwd, repo); err != nil {
		return false
	}
	return toolRepositorySkillFileExists(repo.LocalPath, repo)
}

func toolRepositoryCachedSkillExists(cwd string, repo ToolRepository) bool {
	repo = normalizeToolRepository(repo, cwd)
	if toolRepositorySkillExists(cwd, repo) {
		return true
	}
	disabledDir := toolRepositoryDisabledSkillDir(cwd, repo)
	if !pathInsideDir(disabledDir, toolRepositoryDisabledSkillRoot(cwd)) {
		return false
	}
	return toolRepositorySkillFileExists(disabledDir, repo)
}

func toolRepositorySkillFileExists(dir string, repo ToolRepository) bool {
	skill, err := parseGeneratedSkillFile(filepath.Join(dir, "SKILL.md"))
	return err == nil && skill.Name == toolRepositorySkillName(repo)
}

func parseGeneratedSkillFile(path string) (SkillFrontmatter, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return SkillFrontmatter{}, err
	}
	return parseGeneratedSkillDefinition(path, data)
}

type SkillFrontmatter struct {
	Name        string
	Description string
}

func parseGeneratedSkillDefinition(path string, data []byte) (SkillFrontmatter, error) {
	content := strings.ReplaceAll(string(data), "\r\n", "\n")
	lines := strings.Split(content, "\n")
	if len(lines) < 3 || strings.TrimSpace(lines[0]) != "---" {
		return SkillFrontmatter{}, fmt.Errorf("skill %s missing frontmatter", path)
	}
	closeLine := -1
	for i := 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "---" {
			closeLine = i
			break
		}
	}
	if closeLine == -1 {
		return SkillFrontmatter{}, fmt.Errorf("skill %s has unterminated frontmatter", path)
	}
	fields := make(map[string]string)
	for _, line := range lines[1:closeLine] {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		fields[strings.TrimSpace(key)] = trimGeneratedSkillScalar(value)
	}
	name := fields["name"]
	description := fields["description"]
	if name == "" {
		return SkillFrontmatter{}, fmt.Errorf("skill %s missing required frontmatter field name", path)
	}
	if description == "" {
		return SkillFrontmatter{}, fmt.Errorf("skill %s missing required frontmatter field description", path)
	}
	return SkillFrontmatter{Name: name, Description: description}, nil
}

func trimGeneratedSkillScalar(value string) string {
	value = strings.TrimSpace(value)
	if len(value) >= 2 {
		first := value[0]
		last := value[len(value)-1]
		if (first == '"' && last == '"') || (first == '\'' && last == '\'') {
			return value[1 : len(value)-1]
		}
	}
	return value
}

func mergeToolRepositoryMetadata(current, updated ToolRepository) ToolRepository {
	if updated.Name != "" {
		current.Name = updated.Name
	}
	if updated.Repository != "" {
		current.Repository = updated.Repository
	}
	if updated.LocalPath != "" {
		current.LocalPath = updated.LocalPath
	}
	if updated.RepositoryPath != "" {
		current.RepositoryPath = updated.RepositoryPath
	}
	if updated.IconPath != "" {
		current.IconPath = updated.IconPath
	}
	if updated.IconData != "" {
		current.IconData = updated.IconData
	}
	if updated.Category != "" {
		current.Category = updated.Category
	}
	if updated.Description != "" {
		current.Description = updated.Description
	}
	return current
}

func toolRepositoryCommandName(repo ToolRepository) string {
	switch strings.TrimSpace(repo.ID) {
	case "builtin-nuclei":
		return "nuclei"
	case "builtin-httpx":
		return "httpx"
	case "builtin-subfinder":
		return "subfinder"
	case "builtin-naabu":
		return "naabu"
	case "builtin-katana":
		return "katana"
	case "builtin-amass":
		return "amass"
	case "builtin-ffuf":
		return "ffuf"
	case "builtin-gowitness":
		return "gowitness"
	}
	name := strings.ToLower(strings.TrimSpace(repo.Name))
	name = strings.TrimPrefix(name, "owasp ")
	name = strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '-'
	}, name)
	name = strings.Trim(name, "-_")
	if name == "" {
		name = strings.ToLower(repoNameFromURL(repo.Repository))
		name = strings.Map(func(r rune) rune {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
				return r
			}
			return '-'
		}, name)
		name = strings.Trim(name, "-_")
	}
	return name
}

func pathInsideDir(path, dir string) bool {
	path = strings.TrimSpace(path)
	dir = strings.TrimSpace(dir)
	if path == "" || dir == "" {
		return false
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(absDir, absPath)
	if err != nil {
		return false
	}
	return rel != "." && rel != ".." && !filepath.IsAbs(rel) && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func normalizeToolRepositories(repositories []ToolRepository, cwd string) []ToolRepository {
	withDefaults := defaultToolRepositories(cwd)
	withDefaults = mergeToolRepositories(withDefaults, repositories)
	normalized := make([]ToolRepository, 0, len(withDefaults))
	seen := make(map[string]bool)
	for _, repo := range withDefaults {
		repo.Repository = strings.TrimSpace(repo.Repository)
		if repo.Repository == "" {
			continue
		}
		repo = normalizeToolRepository(repo, cwd)
		if seen[repo.ID] {
			continue
		}
		seen[repo.ID] = true
		normalized = append(normalized, repo)
	}
	sort.SliceStable(normalized, func(i, j int) bool {
		return strings.ToLower(normalized[i].Name) < strings.ToLower(normalized[j].Name)
	})
	return normalized
}

func defaultToolRepositories(cwd string) []ToolRepository {
	tools := []ToolRepository{
		{
			ID:          "builtin-nuclei",
			Name:        "Nuclei",
			Repository:  "https://github.com/projectdiscovery/nuclei.git",
			Category:    "Vulnerability scanning",
			Description: "Template-based vulnerability scanner for modern attack surface validation.",
			BuiltIn:     true,
		},
		{
			ID:          "builtin-httpx",
			Name:        "HTTPX",
			Repository:  "https://github.com/projectdiscovery/httpx.git",
			Category:    "HTTP probing",
			Description: "Fast HTTP toolkit for probing live hosts and collecting web metadata.",
			BuiltIn:     true,
		},
		{
			ID:          "builtin-subfinder",
			Name:        "Subfinder",
			Repository:  "https://github.com/projectdiscovery/subfinder.git",
			Category:    "Reconnaissance",
			Description: "Passive subdomain discovery tool for authorized reconnaissance.",
			BuiltIn:     true,
		},
		{
			ID:          "builtin-naabu",
			Name:        "Naabu",
			Repository:  "https://github.com/projectdiscovery/naabu.git",
			Category:    "Port scanning",
			Description: "Fast port scanner focused on reliable host and service discovery.",
			BuiltIn:     true,
		},
		{
			ID:          "builtin-katana",
			Name:        "Katana",
			Repository:  "https://github.com/projectdiscovery/katana.git",
			Category:    "Crawling",
			Description: "Next-generation crawling and spidering framework for web attack surface mapping.",
			BuiltIn:     true,
		},
		{
			ID:          "builtin-amass",
			Name:        "OWASP Amass",
			Repository:  "https://github.com/owasp-amass/amass.git",
			Category:    "Attack surface",
			Description: "In-depth DNS enumeration and external attack surface mapping.",
			BuiltIn:     true,
		},
		{
			ID:          "builtin-ffuf",
			Name:        "ffuf",
			Repository:  "https://github.com/ffuf/ffuf.git",
			Category:    "Fuzzing",
			Description: "Fast web fuzzer for content discovery and parameter testing.",
			BuiltIn:     true,
		},
		{
			ID:          "builtin-gowitness",
			Name:        "gowitness",
			Repository:  "https://github.com/sensepost/gowitness.git",
			Category:    "Screenshots",
			Description: "Website screenshot and reporting utility for web reconnaissance.",
			BuiltIn:     true,
		},
	}
	for i := range tools {
		tools[i] = normalizeToolRepository(tools[i], cwd)
	}
	return tools
}

func mergeToolRepositories(base, overrides []ToolRepository) []ToolRepository {
	merged := append([]ToolRepository(nil), base...)
	indexByKey := make(map[string]int)
	for i, repo := range merged {
		indexByKey[repo.ID] = i
		indexByKey[repo.Repository] = i
	}
	for _, repo := range overrides {
		key := repo.ID
		if key == "" {
			key = repo.Repository
		}
		if i, ok := indexByKey[key]; ok {
			if merged[i].Name == "" {
				merged[i].Name = repo.Name
			}
			if repo.Name != "" {
				merged[i].Name = repo.Name
			}
			if repo.LocalPath != "" {
				merged[i].LocalPath = repo.LocalPath
			}
			if repo.RepositoryPath != "" {
				merged[i].RepositoryPath = repo.RepositoryPath
			}
			if repo.IconPath != "" {
				merged[i].IconPath = repo.IconPath
			}
			if repo.IconData != "" {
				merged[i].IconData = repo.IconData
			}
			if repo.Category != "" {
				merged[i].Category = repo.Category
			}
			if repo.Description != "" {
				merged[i].Description = repo.Description
			}
			merged[i].Enabled = repo.Enabled
			merged[i].Installed = repo.Installed
			merged[i].LastUpdated = repo.LastUpdated
			merged[i].Error = repo.Error
			continue
		}
		merged = append(merged, repo)
		indexByKey[repo.ID] = len(merged) - 1
		indexByKey[repo.Repository] = len(merged) - 1
	}
	return merged
}

func upsertToolRepository(repositories []ToolRepository, repo ToolRepository) []ToolRepository {
	for i := range repositories {
		if repositories[i].ID == repo.ID || repositories[i].Repository == repo.Repository {
			repositories[i] = repo
			return repositories
		}
	}
	return append(repositories, repo)
}

func isAllowedToolRepository(repository string) bool {
	repository = strings.TrimSpace(repository)
	if repository == "" || strings.Contains(repository, "\x00") {
		return false
	}
	lower := strings.ToLower(repository)
	if strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "http://") ||
		strings.HasPrefix(lower, "ssh://") ||
		strings.HasPrefix(lower, "git://") ||
		strings.HasPrefix(lower, "git@") {
		return true
	}
	if strings.HasPrefix(repository, "/") || strings.HasPrefix(repository, "./") || strings.HasPrefix(repository, "../") {
		return true
	}
	return false
}

func repoNameFromURL(repository string) string {
	repository = strings.TrimSuffix(strings.TrimSpace(repository), "/")
	if repository == "" {
		return "security-tool"
	}
	base := filepath.Base(repository)
	base = strings.TrimSuffix(base, ".git")
	base = strings.TrimSpace(base)
	if base == "." || base == "/" || base == "" {
		return "security-tool"
	}
	return base
}

func stableRepoID(name, repository string) string {
	raw := strings.ToLower(strings.TrimSpace(name)) + "\x00" + strings.TrimSpace(repository)
	sum := sha1.Sum([]byte(raw))
	slug := strings.ToLower(repoNameFromURL(name))
	slug = strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '-'
	}, slug)
	slug = strings.Trim(slug, "-")
	if slug == "" {
		slug = "tool"
	}
	return fmt.Sprintf("%s-%x", slug, sum[:4])
}
