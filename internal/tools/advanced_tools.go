package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"autopentest-go/internal/constants"
	"autopentest-go/internal/services"
	"autopentest-go/internal/storage"
	"autopentest-go/internal/types"
)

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
				Properties: map[string]map[string]any{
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
func (t *SkillTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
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
			Output:    formatSkillInstructions(skill, string(content), cwd),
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

func formatSkillInstructions(skill SkillDefinition, content, cwd string) string {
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
	b.WriteString(resolveSkillInstructionPaths(skill, content, cwd))
	return b.String()
}

func resolveSkillInstructionPaths(skill SkillDefinition, content, cwd string) string {
	layout := storage.Current()
	skillDir := filepath.Dir(skill.Path)
	repositoryDir := filepath.Join(layout.ToolRepositoriesDir, skill.Name)

	replacements := []string{
		constants.LegacySkillToolRepositoryPath + skill.Name, repositoryDir,
		constants.LegacyWindowsSkillToolRepositoryPath + skill.Name, repositoryDir,
		constants.LegacyProjectToolRepositoryPath + skill.Name, repositoryDir,
		constants.LegacyWindowsProjectToolRepositoryPath + skill.Name, repositoryDir,
		constants.ToolRepositoryDirectoryPlaceholder, repositoryDir,
		constants.AutoPentestHomePlaceholder, layout.Home,
		constants.SkillDirectoryPlaceholder, skillDir,
	}
	if strings.TrimSpace(cwd) != "" {
		legacyRepository := filepath.Join(cwd, ".agents", "tool-repos", skill.Name)
		replacements = append(replacements,
			legacyRepository, repositoryDir,
			filepath.ToSlash(legacyRepository), filepath.ToSlash(repositoryDir),
		)
	}
	return strings.NewReplacer(replacements...).Replace(content)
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
				Properties: map[string]map[string]any{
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
						"type":        "integer",
						"minimum":     1,
						"description": "The line number for position-based operations (1-based, as shown in editors)",
					},
					"character": {
						"type":        "integer",
						"minimum":     1,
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
func (t *LSPTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		Operation          string       `json:"operation"`
		FilePath           string       `json:"file_path"`
		Line               *toolInteger `json:"line,omitempty"`
		Character          *toolInteger `json:"character,omitempty"`
		IncludeDeclaration bool         `json:"include_declaration,omitempty"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}

	toolUseID := lspToolUseID(toolCtx)
	lineInput := toolIntegerPointer(input.Line)
	characterInput := toolIntegerPointer(input.Character)
	if err := validateProvidedLSPPosition(lineInput, characterInput); err != nil {
		return &types.ToolResult{Error: err, ToolUseID: toolUseID}, nil
	}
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
		line, character, err := lspPosition(lineInput, characterInput)
		if err != nil {
			return &types.ToolResult{Error: err, ToolUseID: toolUseID}, nil
		}
		locations, err := manager.GetDefinition(timeoutCtx, uri, line, character)
		if err != nil {
			return &types.ToolResult{Error: err, ToolUseID: toolUseID}, nil
		}
		return &types.ToolResult{Output: formatLSPLocations("Definitions", locations), ToolUseID: toolUseID}, nil
	case "references":
		line, character, err := lspPosition(lineInput, characterInput)
		if err != nil {
			return &types.ToolResult{Error: err, ToolUseID: toolUseID}, nil
		}
		locations, err := manager.GetReferences(timeoutCtx, uri, line, character, input.IncludeDeclaration)
		if err != nil {
			return &types.ToolResult{Error: err, ToolUseID: toolUseID}, nil
		}
		return &types.ToolResult{Output: formatLSPLocations("References", locations), ToolUseID: toolUseID}, nil
	case "hover":
		line, character, err := lspPosition(lineInput, characterInput)
		if err != nil {
			return &types.ToolResult{Error: err, ToolUseID: toolUseID}, nil
		}
		hover, err := manager.GetHover(timeoutCtx, uri, line, character)
		if err != nil {
			return &types.ToolResult{Error: err, ToolUseID: toolUseID}, nil
		}
		return &types.ToolResult{Output: formatLSPHover(hover), ToolUseID: toolUseID}, nil
	case "completion":
		line, character, err := lspPosition(lineInput, characterInput)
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

func validateProvidedLSPPosition(line, character *int) error {
	if (line != nil && *line < 1) || (character != nil && *character < 1) {
		return fmt.Errorf("line and character must be 1-based positive integers when provided")
	}
	return nil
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
		fmt.Fprintf(&b, "- %s:%d:%d", path, location.Range.Start.Line+1, location.Range.Start.Character+1)
		if location.Range.End.Line != location.Range.Start.Line || location.Range.End.Character != location.Range.Start.Character {
			fmt.Fprintf(&b, "-%d:%d", location.Range.End.Line+1, location.Range.End.Character+1)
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

func stringifyLSPMarkup(value any) string {
	switch v := value.(type) {
	case string:
		return v
	case []any:
		parts := make([]string, 0, len(v))
		for _, item := range v {
			if text := stringifyLSPMarkup(item); strings.TrimSpace(text) != "" {
				parts = append(parts, strings.TrimSpace(text))
			}
		}
		return strings.Join(parts, "\n\n")
	case map[string]any:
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
		fmt.Fprintf(&b, "\n... %d more", len(list.Items)-limit)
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
	fmt.Fprintf(b, " (%d:%d)", position.Line+1, position.Character+1)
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
		fmt.Fprintf(&b, "\n- %s:%d:%d [%d] %s", lspURIToPath(diagnostic.URI), diagnostic.Line+1, diagnostic.Column+1, diagnostic.Severity, diagnostic.Message)
	}
	return b.String()
}
