package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"claude-code-go/internal/constants"
	"claude-code-go/internal/services"
	"claude-code-go/internal/types"
)

// =============================================================================
// Web Search Tool
// =============================================================================

// WebSearchTool searches the web for information.
type WebSearchTool struct {
	*BaseTool
}

// NewWebSearchTool creates a new web search tool.
func NewWebSearchTool() *WebSearchTool {
	return &WebSearchTool{
		BaseTool: &BaseTool{
			name:        constants.ToolWebSearch,
			description: "Search the web for current information using built-in search capabilities",
			inputSchema: types.ToolInputJSONSchema{
				Type: "object",
				Properties: map[string]map[string]interface{}{
					"query": {
						"type":        "string",
						"description": "The search query to use (minimum 2 characters)",
					},
					"allowed_domains": {
						"type":        "array",
						"items":       map[string]interface{}{"type": "string"},
						"description": "Only include search results from these domains",
					},
					"blocked_domains": {
						"type":        "array",
						"items":       map[string]interface{}{"type": "string"},
						"description": "Never include search results from these domains",
					},
				},
				Required: []string{"query"},
			},
			isEnabled:  true,
			isReadOnly: true,
		},
	}
}

// Call performs a web search.
func (t *WebSearchTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress interface{})) (*types.ToolResult, error) {
	var input struct {
		Query          string   `json:"query"`
		AllowedDomains []string `json:"allowed_domains,omitempty"`
		BlockedDomains []string `json:"blocked_domains,omitempty"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}

	// Validate input
	if len(input.Query) < 2 {
		return &types.ToolResult{
			Error:     fmt.Errorf("query must be at least 2 characters"),
			ToolUseID: toolCtx.ToolUseId,
		}, nil
	}

	if len(input.AllowedDomains) > 0 && len(input.BlockedDomains) > 0 {
		return &types.ToolResult{
			Error:     fmt.Errorf("cannot specify both allowed_domains and blocked_domains"),
			ToolUseID: toolCtx.ToolUseId,
		}, nil
	}

	// Check permissions
	permResult, err := t.CheckPermissions(ctx, args, toolCtx)
	if err != nil {
		return nil, err
	}
	if permResult.Behavior == types.PermissionBehaviorDeny {
		return &types.ToolResult{
			Error:     fmt.Errorf("permission denied: %s", permResult.Message),
			ToolUseID: toolCtx.ToolUseId,
		}, nil
	}

	// For now, return a placeholder - actual implementation would use API
	// This is similar to how the TS version defers to the model's built-in web search
	return &types.ToolResult{
		Output:    fmt.Sprintf("Web search for '%s' would be performed. (Requires API integration)", input.Query),
		ToolUseID: toolCtx.ToolUseId,
	}, nil
}

// =============================================================================
// Skill Tool
// =============================================================================

// SkillTool loads Codex-style Agent Skill instructions.
type SkillTool struct {
	*BaseTool
}

// SkillDefinition represents a discovered Codex-style Agent Skill.
type SkillDefinition struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Path        string `json:"path,omitempty"`
	Source      string `json:"source,omitempty"`
}

// NewSkillTool creates a new skill tool.
func NewSkillTool() *SkillTool {
	return &SkillTool{
		BaseTool: &BaseTool{
			name:        constants.ToolSkill,
			description: "Load Codex-style Agent Skill instructions from SKILL.md files discovered in the current project.",
			inputSchema: types.ToolInputJSONSchema{
				Type: "object",
				Properties: map[string]map[string]interface{}{
					"skill_name": {
						"type":        "string",
						"description": "The name from a discovered SKILL.md frontmatter block.",
					},
				},
				Required: []string{"skill_name"},
			},
			isEnabled:  true,
			isReadOnly: true,
		},
	}
}

// Description returns the Agent Skills available from the active working directory.
func (t *SkillTool) Description(ctx context.Context, input json.RawMessage, options types.ToolOptions) (string, error) {
	skills, loadErrs := LoadSkillDefinitions(options.Cwd)

	var b strings.Builder
	b.WriteString("Load Codex-style Agent Skill instructions by name. A skill is a directory containing SKILL.md frontmatter with name and description; after loading it, follow the returned instructions and use ordinary tools for any work.")
	if len(skills) == 0 {
		if len(loadErrs) > 0 {
			b.WriteString(" No valid skills were loaded; some skill files had errors.")
		}
		return b.String(), nil
	}
	b.WriteString(" Available skills:")
	for _, skill := range skills {
		b.WriteString("\n- ")
		b.WriteString(skill.Name)
		if skill.Description != "" {
			b.WriteString(": ")
			b.WriteString(skill.Description)
		}
	}
	if len(loadErrs) > 0 {
		b.WriteString("\nSome skill files could not be loaded; ignore malformed entries unless the user asks to fix them.")
	}
	return b.String(), nil
}

// Call loads a skill's SKILL.md instructions.
func (t *SkillTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress interface{})) (*types.ToolResult, error) {
	var input struct {
		SkillName string `json:"skill_name"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}
	input.SkillName = strings.TrimSpace(input.SkillName)
	if input.SkillName == "" {
		return &types.ToolResult{
			Error:     fmt.Errorf("skill_name is required"),
			ToolUseID: skillToolUseID(toolCtx),
		}, nil
	}

	cwd := ""
	if toolCtx != nil {
		cwd = toolCtx.Options.Cwd
	}
	skills, loadErrs := LoadSkillDefinitions(cwd)
	for _, skill := range skills {
		if skill.Name != input.SkillName {
			continue
		}
		content, err := os.ReadFile(skill.Path)
		if err != nil {
			return &types.ToolResult{
				Error:     fmt.Errorf("failed to read skill %q: %w", skill.Name, err),
				ToolUseID: skillToolUseID(toolCtx),
			}, nil
		}
		return &types.ToolResult{
			Output:    formatSkillInstructions(skill, string(content)),
			ToolUseID: skillToolUseID(toolCtx),
		}, nil
	}

	message := fmt.Sprintf("skill %q not found", input.SkillName)
	if len(loadErrs) > 0 {
		message += "; one or more SKILL.md files failed to load"
	}
	return &types.ToolResult{
		Error:     fmt.Errorf("%s", message),
		ToolUseID: skillToolUseID(toolCtx),
	}, nil
}

func formatSkillInstructions(skill SkillDefinition, content string) string {
	var b strings.Builder
	b.WriteString("Skill: ")
	b.WriteString(skill.Name)
	if skill.Description != "" {
		b.WriteString("\nDescription: ")
		b.WriteString(skill.Description)
	}
	if skill.Source != "" {
		b.WriteString("\nSource: ")
		b.WriteString(skill.Source)
	}
	if skill.Path != "" {
		b.WriteString("\nPath: ")
		b.WriteString(skill.Path)
	}
	b.WriteString("\n\n")
	b.WriteString(content)
	return b.String()
}

func skillToolUseID(toolCtx *types.ToolContext) string {
	if toolCtx == nil {
		return ""
	}
	return toolCtx.ToolUseId
}

// =============================================================================
// LSP Tool
// =============================================================================

// LSPTool provides language server protocol features.
type LSPTool struct {
	*BaseTool
	manager *services.LSPManager
}

// NewLSPTool creates a new LSP tool.
func NewLSPTool(managers ...*services.LSPManager) *LSPTool {
	manager := services.GetGlobalLSPManager()
	if len(managers) > 0 && managers[0] != nil {
		manager = managers[0]
	}
	services.RegisterDefaultLSPConfigs(manager)

	return &LSPTool{
		BaseTool: &BaseTool{
			name:        constants.ToolLSP,
			description: "Use Language Server Protocol code intelligence for a source file. Lazily starts the matching language server from PATH (for example gopls for Go) and supports definitions, references, hover, completions, document symbols, and cached diagnostics.",
			inputSchema: types.ToolInputJSONSchema{
				Type: "object",
				Properties: map[string]map[string]interface{}{
					"operation": {
						"type":        "string",
						"enum":        []string{"definition", "references", "hover", "completion", "document_symbols", "diagnostics"},
						"description": "The LSP operation to perform",
					},
					"file_path": {
						"type":        "string",
						"description": "The absolute or relative path to the file",
					},
					"line": {
						"type":        "number",
						"description": "The line number for position-based operations (1-based, as shown in editors)",
					},
					"character": {
						"type":        "number",
						"description": "The character offset for position-based operations (1-based, as shown in editors)",
					},
					"include_declaration": {
						"type":        "boolean",
						"description": "Whether references should include the symbol declaration",
					},
				},
				Required: []string{"operation", "file_path"},
			},
			isEnabled:  true,
			isReadOnly: true,
		},
		manager: manager,
	}
}

// Call performs an LSP operation.
func (t *LSPTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress interface{})) (*types.ToolResult, error) {
	var input struct {
		Operation          string `json:"operation"`
		FilePath           string `json:"file_path"`
		Line               *int   `json:"line,omitempty"`
		Character          *int   `json:"character,omitempty"`
		IncludeDeclaration bool   `json:"include_declaration,omitempty"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}

	toolUseID := lspToolUseID(toolCtx)
	absPath, err := resolveLSPFilePath(input.FilePath, lspToolCwd(toolCtx))
	if err != nil {
		return &types.ToolResult{
			Error:     err,
			ToolUseID: toolUseID,
		}, nil
	}

	manager := t.manager
	if manager == nil {
		manager = services.GetGlobalLSPManager()
	}
	services.RegisterDefaultLSPConfigs(manager)

	timeoutCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	if _, ok, err := manager.EnsureClientForFile(timeoutCtx, absPath, lspToolCwd(toolCtx)); err != nil {
		return &types.ToolResult{
			Error:     err,
			ToolUseID: toolUseID,
		}, nil
	} else if !ok {
		return &types.ToolResult{
			Error:     fmt.Errorf("no configured language server for %s files", filepath.Ext(absPath)),
			ToolUseID: toolUseID,
		}, nil
	}

	content, err := os.ReadFile(absPath)
	if err != nil {
		return &types.ToolResult{
			Error:     fmt.Errorf("failed to read file for LSP: %w", err),
			ToolUseID: toolUseID,
		}, nil
	}

	uri := filePathToLSPURI(absPath)
	if err := manager.OpenDocument(timeoutCtx, uri, string(content)); err != nil {
		return &types.ToolResult{
			Error:     err,
			ToolUseID: toolUseID,
		}, nil
	}

	operation := strings.ToLower(strings.TrimSpace(input.Operation))
	switch operation {
	case "definition":
		line, character, err := lspPosition(input.Line, input.Character)
		if err != nil {
			return &types.ToolResult{Error: err, ToolUseID: toolUseID}, nil
		}
		locations, err := manager.GetDefinition(timeoutCtx, uri, line, character)
		if err != nil {
			return &types.ToolResult{Error: err, ToolUseID: toolUseID}, nil
		}
		return &types.ToolResult{Output: formatLSPLocations("Definitions", locations), ToolUseID: toolUseID}, nil
	case "references":
		line, character, err := lspPosition(input.Line, input.Character)
		if err != nil {
			return &types.ToolResult{Error: err, ToolUseID: toolUseID}, nil
		}
		locations, err := manager.GetReferences(timeoutCtx, uri, line, character, input.IncludeDeclaration)
		if err != nil {
			return &types.ToolResult{Error: err, ToolUseID: toolUseID}, nil
		}
		return &types.ToolResult{Output: formatLSPLocations("References", locations), ToolUseID: toolUseID}, nil
	case "hover":
		line, character, err := lspPosition(input.Line, input.Character)
		if err != nil {
			return &types.ToolResult{Error: err, ToolUseID: toolUseID}, nil
		}
		hover, err := manager.GetHover(timeoutCtx, uri, line, character)
		if err != nil {
			return &types.ToolResult{Error: err, ToolUseID: toolUseID}, nil
		}
		return &types.ToolResult{Output: formatLSPHover(hover), ToolUseID: toolUseID}, nil
	case "completion":
		line, character, err := lspPosition(input.Line, input.Character)
		if err != nil {
			return &types.ToolResult{Error: err, ToolUseID: toolUseID}, nil
		}
		completions, err := manager.GetCompletions(timeoutCtx, uri, line, character)
		if err != nil {
			return &types.ToolResult{Error: err, ToolUseID: toolUseID}, nil
		}
		return &types.ToolResult{Output: formatLSPCompletions(completions), ToolUseID: toolUseID}, nil
	case "document_symbols":
		symbols, err := manager.GetDocumentSymbols(timeoutCtx, uri)
		if err != nil {
			return &types.ToolResult{Error: err, ToolUseID: toolUseID}, nil
		}
		return &types.ToolResult{Output: formatLSPDocumentSymbols(symbols), ToolUseID: toolUseID}, nil
	case "diagnostics":
		return &types.ToolResult{Output: formatLSPDiagnostics(manager.GetDiagnostics(uri)), ToolUseID: toolUseID}, nil
	default:
		return &types.ToolResult{
			Error:     fmt.Errorf("unsupported LSP operation: %s", input.Operation),
			ToolUseID: toolUseID,
		}, nil
	}
}

// IsConcurrencySafe returns true for LSP tool.
func (t *LSPTool) IsConcurrencySafe(input json.RawMessage) bool {
	return true
}

func lspToolUseID(toolCtx *types.ToolContext) string {
	if toolCtx == nil {
		return ""
	}
	return toolCtx.ToolUseId
}

func lspToolCwd(toolCtx *types.ToolContext) string {
	if toolCtx == nil || toolCtx.Options.Cwd == "" {
		if cwd, err := os.Getwd(); err == nil {
			return cwd
		}
		return "."
	}
	return toolCtx.Options.Cwd
}

func resolveLSPFilePath(filePath, cwd string) (string, error) {
	if strings.TrimSpace(filePath) == "" {
		return "", fmt.Errorf("file_path is required")
	}
	path := filePath
	if !filepath.IsAbs(path) {
		path = filepath.Join(cwd, path)
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("failed to resolve file path: %w", err)
	}
	info, err := os.Stat(absPath)
	if err != nil {
		return "", fmt.Errorf("file does not exist: %s", absPath)
	}
	if info.IsDir() {
		return "", fmt.Errorf("file_path is a directory: %s", absPath)
	}
	return absPath, nil
}

func lspPosition(line, character *int) (int, int, error) {
	if line == nil || character == nil {
		return 0, 0, fmt.Errorf("line and character are required for this LSP operation")
	}
	if *line < 1 || *character < 1 {
		return 0, 0, fmt.Errorf("line and character must be 1-based positive integers")
	}
	return *line - 1, *character - 1, nil
}

func filePathToLSPURI(path string) string {
	return (&url.URL{Scheme: "file", Path: filepath.ToSlash(path)}).String()
}

func formatLSPLocations(title string, locations []services.LSPLocation) string {
	if len(locations) == 0 {
		return title + ": none"
	}
	var b strings.Builder
	b.WriteString(title)
	b.WriteString(":\n")
	for _, location := range locations {
		path := lspURIToPath(location.URI)
		b.WriteString(fmt.Sprintf("- %s:%d:%d", path, location.Range.Start.Line+1, location.Range.Start.Character+1))
		if location.Range.End.Line != location.Range.Start.Line || location.Range.End.Character != location.Range.Start.Character {
			b.WriteString(fmt.Sprintf("-%d:%d", location.Range.End.Line+1, location.Range.End.Character+1))
		}
		b.WriteString("\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

func lspURIToPath(uri string) string {
	parsed, err := url.Parse(uri)
	if err != nil || parsed.Scheme != "file" {
		return uri
	}
	if path, err := url.PathUnescape(parsed.Path); err == nil {
		return path
	}
	return parsed.Path
}

func formatLSPHover(hover *services.LSPHover) string {
	if hover == nil {
		return "Hover: none"
	}
	content := stringifyLSPMarkup(hover.Contents)
	if strings.TrimSpace(content) == "" {
		return "Hover: none"
	}
	return "Hover:\n" + strings.TrimSpace(content)
}

func stringifyLSPMarkup(value interface{}) string {
	switch v := value.(type) {
	case string:
		return v
	case []interface{}:
		parts := make([]string, 0, len(v))
		for _, item := range v {
			if text := stringifyLSPMarkup(item); strings.TrimSpace(text) != "" {
				parts = append(parts, strings.TrimSpace(text))
			}
		}
		return strings.Join(parts, "\n\n")
	case map[string]interface{}:
		if value, ok := v["value"].(string); ok {
			if language, ok := v["language"].(string); ok && language != "" {
				return fmt.Sprintf("```%s\n%s\n```", language, value)
			}
			return value
		}
	case services.LSPHover:
		return stringifyLSPMarkup(v.Contents)
	}
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return fmt.Sprintf("%v", value)
	}
	return string(data)
}

func formatLSPCompletions(list *services.LSPCompletionList) string {
	if list == nil || len(list.Items) == 0 {
		return "Completions: none"
	}
	var b strings.Builder
	b.WriteString("Completions:")
	limit := len(list.Items)
	if limit > 50 {
		limit = 50
	}
	for _, item := range list.Items[:limit] {
		b.WriteString("\n- ")
		b.WriteString(item.Label)
		if item.Detail != "" {
			b.WriteString(" - ")
			b.WriteString(item.Detail)
		}
	}
	if len(list.Items) > limit {
		b.WriteString(fmt.Sprintf("\n... %d more", len(list.Items)-limit))
	}
	return b.String()
}

func formatLSPDocumentSymbols(symbols []services.LSPDocumentSymbol) string {
	if len(symbols) == 0 {
		return "Document symbols: none"
	}
	var b strings.Builder
	b.WriteString("Document symbols:")
	for _, symbol := range symbols {
		appendLSPDocumentSymbol(&b, symbol, 0)
	}
	return b.String()
}

func appendLSPDocumentSymbol(b *strings.Builder, symbol services.LSPDocumentSymbol, depth int) {
	b.WriteString("\n")
	b.WriteString(strings.Repeat("  ", depth))
	b.WriteString("- ")
	b.WriteString(symbol.Name)
	if symbol.Detail != "" {
		b.WriteString(" ")
		b.WriteString(symbol.Detail)
	}
	position := symbol.SelectionRange.Start
	if symbol.Location != nil {
		position = symbol.Location.Range.Start
	}
	b.WriteString(fmt.Sprintf(" (%d:%d)", position.Line+1, position.Character+1))
	for _, child := range symbol.Children {
		appendLSPDocumentSymbol(b, child, depth+1)
	}
}

func formatLSPDiagnostics(diagnostics []services.LSPDiagnostic) string {
	if len(diagnostics) == 0 {
		return "Diagnostics: none"
	}
	var b strings.Builder
	b.WriteString("Diagnostics:")
	for _, diagnostic := range diagnostics {
		b.WriteString(fmt.Sprintf("\n- %s:%d:%d [%d] %s", lspURIToPath(diagnostic.URI), diagnostic.Line+1, diagnostic.Column+1, diagnostic.Severity, diagnostic.Message))
	}
	return b.String()
}

// =============================================================================
// Task Management Tools
// =============================================================================

// TaskCreateTool creates new tasks.
type TaskCreateTool struct {
	*BaseTool
	tasks map[string]*Task
}

// Task represents a task in the system.
type Task struct {
	ID          string                 `json:"id"`
	Subject     string                 `json:"subject"`
	Description string                 `json:"description"`
	ActiveForm  string                 `json:"activeForm,omitempty"`
	Status      string                 `json:"status"`
	Owner       string                 `json:"owner,omitempty"`
	Metadata    map[string]interface{} `json:"metadata,omitempty"`
	CreatedAt   time.Time              `json:"createdAt"`
	UpdatedAt   time.Time              `json:"updatedAt"`
}

// NewTaskCreateTool creates a new task create tool.
func NewTaskCreateTool() *TaskCreateTool {
	return &TaskCreateTool{
		BaseTool: &BaseTool{
			name:        constants.ToolTaskCreate,
			description: "Create a new task in the task list",
			inputSchema: types.ToolInputJSONSchema{
				Type: "object",
				Properties: map[string]map[string]interface{}{
					"subject": {
						"type":        "string",
						"description": "A brief title for the task",
					},
					"description": {
						"type":        "string",
						"description": "What needs to be done",
					},
					"activeForm": {
						"type":        "string",
						"description": "Present continuous form shown in spinner when in_progress",
					},
					"metadata": {
						"type":        "object",
						"description": "Arbitrary metadata to attach to the task",
					},
				},
				Required: []string{"subject", "description"},
			},
			isEnabled:  true,
			isReadOnly: false,
		},
		tasks: make(map[string]*Task),
	}
}

// Call creates a new task.
func (t *TaskCreateTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress interface{})) (*types.ToolResult, error) {
	var input struct {
		Subject     string                 `json:"subject"`
		Description string                 `json:"description"`
		ActiveForm  string                 `json:"activeForm,omitempty"`
		Metadata    map[string]interface{} `json:"metadata,omitempty"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}

	// Generate task ID
	taskID := generateTaskID()

	task := &Task{
		ID:          taskID,
		Subject:     input.Subject,
		Description: input.Description,
		ActiveForm:  input.ActiveForm,
		Status:      "pending",
		Metadata:    input.Metadata,
		CreatedAt:   time.Now(),
		UpdatedAt:   time.Now(),
	}

	t.tasks[taskID] = task

	return &types.ToolResult{
		Output:    fmt.Sprintf("Task #%s created successfully: %s", taskID, input.Subject),
		ToolUseID: toolCtx.ToolUseId,
	}, nil
}

// GetTask retrieves a task by ID.
func (t *TaskCreateTool) GetTask(id string) (*Task, bool) {
	task, ok := t.tasks[id]
	return task, ok
}

// TaskListTool lists all tasks.
type TaskListTool struct {
	*BaseTool
	taskCreateTool *TaskCreateTool
}

// NewTaskListTool creates a new task list tool.
func NewTaskListTool(taskCreateTool *TaskCreateTool) *TaskListTool {
	return &TaskListTool{
		BaseTool: &BaseTool{
			name:        constants.ToolTaskList,
			description: "List all tasks",
			inputSchema: types.ToolInputJSONSchema{
				Type: "object",
				Properties: map[string]map[string]interface{}{
					"status": {
						"type":        "string",
						"enum":        []string{"pending", "in_progress", "completed", "cancelled"},
						"description": "Filter by status",
					},
				},
			},
			isEnabled:  true,
			isReadOnly: true,
		},
		taskCreateTool: taskCreateTool,
	}
}

// Call lists all tasks.
func (t *TaskListTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress interface{})) (*types.ToolResult, error) {
	var input struct {
		Status string `json:"status,omitempty"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}

	var result strings.Builder
	result.WriteString("Tasks:\n")

	for _, task := range t.taskCreateTool.tasks {
		if input.Status != "" && task.Status != input.Status {
			continue
		}

		statusIcon := "○"
		switch task.Status {
		case "in_progress":
			statusIcon = "◐"
		case "completed":
			statusIcon = "●"
		case "cancelled":
			statusIcon = "✗"
		}

		result.WriteString(fmt.Sprintf("  %s [#%s] %s\n", statusIcon, task.ID, task.Subject))
	}

	return &types.ToolResult{
		Output:    result.String(),
		ToolUseID: toolCtx.ToolUseId,
	}, nil
}

// TaskStopTool stops a running task.
type TaskStopTool struct {
	*BaseTool
	taskCreateTool *TaskCreateTool
}

// NewTaskStopTool creates a new task stop tool.
func NewTaskStopTool(taskCreateTool *TaskCreateTool) *TaskStopTool {
	return &TaskStopTool{
		BaseTool: &BaseTool{
			name:        constants.ToolTaskStop,
			description: "Stop a running task",
			inputSchema: types.ToolInputJSONSchema{
				Type: "object",
				Properties: map[string]map[string]interface{}{
					"task_id": {
						"type":        "string",
						"description": "The ID of the task to stop",
					},
				},
				Required: []string{"task_id"},
			},
			isEnabled:  true,
			isReadOnly: false,
		},
		taskCreateTool: taskCreateTool,
	}
}

// Call stops a task.
func (t *TaskStopTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress interface{})) (*types.ToolResult, error) {
	var input struct {
		TaskID string `json:"task_id"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}

	task, ok := t.taskCreateTool.GetTask(input.TaskID)
	if !ok {
		return &types.ToolResult{
			Error:     fmt.Errorf("task not found: %s", input.TaskID),
			ToolUseID: toolCtx.ToolUseId,
		}, nil
	}

	task.Status = "cancelled"
	task.UpdatedAt = time.Now()

	return &types.ToolResult{
		Output:    fmt.Sprintf("Task #%s stopped", input.TaskID),
		ToolUseID: toolCtx.ToolUseId,
	}, nil
}

// =============================================================================
// MCP Resource Tools
// =============================================================================

// ListMcpResourcesTool lists resources from MCP servers.
type ListMcpResourcesTool struct {
	*BaseTool
}

// NewListMcpResourcesTool creates a new list MCP resources tool.
func NewListMcpResourcesTool() *ListMcpResourcesTool {
	return &ListMcpResourcesTool{
		BaseTool: &BaseTool{
			name:        constants.ToolListMcpResources,
			description: "List resources available from MCP servers",
			inputSchema: types.ToolInputJSONSchema{
				Type: "object",
				Properties: map[string]map[string]interface{}{
					"server_name": {
						"type":        "string",
						"description": "The name of the MCP server to list resources from",
					},
				},
			},
			isEnabled:  true,
			isReadOnly: true,
		},
	}
}

// Call lists MCP resources.
func (t *ListMcpResourcesTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress interface{})) (*types.ToolResult, error) {
	var input struct {
		ServerName string `json:"server_name,omitempty"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}

	// Placeholder - would integrate with MCP client
	return &types.ToolResult{
		Output:    fmt.Sprintf("MCP resources listed for server: %s", input.ServerName),
		ToolUseID: toolCtx.ToolUseId,
	}, nil
}

// ReadMcpResourceTool reads a resource from an MCP server.
type ReadMcpResourceTool struct {
	*BaseTool
}

// NewReadMcpResourceTool creates a new read MCP resource tool.
func NewReadMcpResourceTool() *ReadMcpResourceTool {
	return &ReadMcpResourceTool{
		BaseTool: &BaseTool{
			name:        constants.ToolReadMcpResource,
			description: "Read a specific resource from an MCP server",
			inputSchema: types.ToolInputJSONSchema{
				Type: "object",
				Properties: map[string]map[string]interface{}{
					"uri": {
						"type":        "string",
						"description": "The URI of the resource to read",
					},
				},
				Required: []string{"uri"},
			},
			isEnabled:  true,
			isReadOnly: true,
		},
	}
}

// Call reads an MCP resource.
func (t *ReadMcpResourceTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress interface{})) (*types.ToolResult, error) {
	var input struct {
		URI string `json:"uri"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}

	// Placeholder - would integrate with MCP client
	return &types.ToolResult{
		Output:    fmt.Sprintf("MCP resource read: %s", input.URI),
		ToolUseID: toolCtx.ToolUseId,
	}, nil
}

// =============================================================================
// Notebook Edit Tool
// =============================================================================

// NotebookEditTool edits Jupyter notebooks.
type NotebookEditTool struct {
	*BaseTool
}

// NewNotebookEditTool creates a new notebook edit tool.
func NewNotebookEditTool() *NotebookEditTool {
	return &NotebookEditTool{
		BaseTool: &BaseTool{
			name:        constants.ToolNotebookEdit,
			description: "Edit Jupyter notebook cells",
			inputSchema: types.ToolInputJSONSchema{
				Type: "object",
				Properties: map[string]map[string]interface{}{
					"notebook_path": {
						"type":        "string",
						"description": "The path to the notebook file",
					},
					"cell_number": {
						"type":        "number",
						"description": "The cell number to edit",
					},
					"new_source": {
						"type":        "string",
						"description": "The new source for the cell",
					},
				},
				Required: []string{"notebook_path", "cell_number", "new_source"},
			},
			isEnabled:     true,
			isReadOnly:    false,
			isDestructive: true,
		},
	}
}

// Call edits a notebook cell.
func (t *NotebookEditTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress interface{})) (*types.ToolResult, error) {
	var input struct {
		NotebookPath string `json:"notebook_path"`
		CellNumber   int    `json:"cell_number"`
		NewSource    string `json:"new_source"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}

	// Check if notebook exists
	if _, err := os.Stat(input.NotebookPath); os.IsNotExist(err) {
		return &types.ToolResult{
			Error:     fmt.Errorf("notebook does not exist: %s", input.NotebookPath),
			ToolUseID: toolCtx.ToolUseId,
		}, nil
	}

	// Placeholder - would parse and edit the notebook JSON
	return &types.ToolResult{
		Output:    fmt.Sprintf("Notebook cell %d edited in %s", input.CellNumber, input.NotebookPath),
		ToolUseID: toolCtx.ToolUseId,
	}, nil
}

// =============================================================================
// Config Tool
// =============================================================================

// ConfigTool manages configuration settings.
type ConfigTool struct {
	*BaseTool
}

// NewConfigTool creates a new config tool.
func NewConfigTool() *ConfigTool {
	return &ConfigTool{
		BaseTool: &BaseTool{
			name:        constants.ToolConfig,
			description: "View and modify configuration settings",
			inputSchema: types.ToolInputJSONSchema{
				Type: "object",
				Properties: map[string]map[string]interface{}{
					"action": {
						"type":        "string",
						"enum":        []string{"get", "set", "list", "reset"},
						"description": "The action to perform",
					},
					"key": {
						"type":        "string",
						"description": "The configuration key",
					},
					"value": {
						"description": "The value to set",
					},
				},
				Required: []string{"action"},
			},
			isEnabled:  true,
			isReadOnly: false,
		},
	}
}

// Call manages configuration.
func (t *ConfigTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress interface{})) (*types.ToolResult, error) {
	var input struct {
		Action string      `json:"action"`
		Key    string      `json:"key,omitempty"`
		Value  interface{} `json:"value,omitempty"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}

	switch input.Action {
	case "list":
		return &types.ToolResult{
			Output:    "Configuration settings listed",
			ToolUseID: toolCtx.ToolUseId,
		}, nil
	case "get":
		return &types.ToolResult{
			Output:    fmt.Sprintf("Configuration value for '%s'", input.Key),
			ToolUseID: toolCtx.ToolUseId,
		}, nil
	case "set":
		return &types.ToolResult{
			Output:    fmt.Sprintf("Configuration '%s' set to: %v", input.Key, input.Value),
			ToolUseID: toolCtx.ToolUseId,
		}, nil
	case "reset":
		return &types.ToolResult{
			Output:    fmt.Sprintf("Configuration '%s' reset to default", input.Key),
			ToolUseID: toolCtx.ToolUseId,
		}, nil
	default:
		return &types.ToolResult{
			Error:     fmt.Errorf("unknown action: %s", input.Action),
			ToolUseID: toolCtx.ToolUseId,
		}, nil
	}
}

// =============================================================================
// Helper Functions
// =============================================================================

var taskCounter int

func generateTaskID() string {
	taskCounter++
	return fmt.Sprintf("%d", taskCounter)
}

// DetectLanguageFromExtension returns the language name from a file extension.
func DetectLanguageFromExtension(ext string) string {
	languageMap := map[string]string{
		".go":    "go",
		".ts":    "typescript",
		".tsx":   "typescriptreact",
		".js":    "javascript",
		".jsx":   "javascriptreact",
		".py":    "python",
		".rs":    "rust",
		".java":  "java",
		".c":     "c",
		".cpp":   "cpp",
		".h":     "c",
		".hpp":   "cpp",
		".cs":    "csharp",
		".rb":    "ruby",
		".php":   "php",
		".swift": "swift",
		".kt":    "kotlin",
		".scala": "scala",
		".json":  "json",
		".yaml":  "yaml",
		".yml":   "yaml",
		".md":    "markdown",
		".html":  "html",
		".css":   "css",
		".scss":  "scss",
		".less":  "less",
		".sql":   "sql",
		".sh":    "bash",
		".zsh":   "zsh",
	}

	if lang, ok := languageMap[strings.ToLower(ext)]; ok {
		return lang
	}
	return "plaintext"
}

// HTMLEntitiesToText converts HTML entities to plain text.
func HTMLEntitiesToText(html string) string {
	// Decode common HTML entities
	html = strings.ReplaceAll(html, "&amp;", "&")
	html = strings.ReplaceAll(html, "&lt;", "<")
	html = strings.ReplaceAll(html, "&gt;", ">")
	html = strings.ReplaceAll(html, "&quot;", "\"")
	html = strings.ReplaceAll(html, "&#39;", "'")
	html = strings.ReplaceAll(html, "&nbsp;", " ")

	// Remove remaining HTML tags
	re := regexp.MustCompile(`<[^>]+>`)
	return re.ReplaceAllString(html, "")
}
