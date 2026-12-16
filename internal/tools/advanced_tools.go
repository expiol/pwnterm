package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"autopentest-go/internal/constants"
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
	Embedded    bool   `json:"embedded,omitempty"`
	// Content holds embedded built-in skill text (file-backed skills are read
	// lazily from disk).
	Content string `json:"-"`
}

// NewSkillTool creates a new skill tool.
func NewSkillTool() *SkillTool {
	return &SkillTool{
		BaseTool: &BaseTool{
			name:        constants.ToolSkill,
			description: "Load AutoPentest Go skill instructions (SKILL.md) with progressive disclosure: first load the short SKILL.md for a named skill, then load only the referenced files you need with the file parameter.",
			inputSchema: types.ToolInputJSONSchema{
				Type: "object",
				Properties: map[string]map[string]any{
					"skill_name": {
						"type":        "string",
						"description": "The name from a discovered SKILL.md frontmatter block.",
					},
					"file": {
						"type":        "string",
						"description": "Optional path within the skill directory, e.g. references/checklist.md. Omit to load SKILL.md.",
					},
				},
				Required: []string{"skill_name"},
			},
			isEnabled:         true,
			isReadOnly:        true,
			isConcurrencySafe: true,
		},
	}
}

// Description returns the Agent Skills available from the active working directory.
func (t *SkillTool) Description(ctx context.Context, input json.RawMessage, options types.ToolOptions) (string, error) {
	skills, loadErrs := LoadSkillDefinitions(options.Cwd)

	var b strings.Builder
	b.WriteString("Load AutoPentest Go skill instructions by name. A skill is a directory containing SKILL.md frontmatter with name and description. Loading returns SKILL.md plus a list of bundled files; load referenced files on demand with the file parameter. Follow the returned instructions and use ordinary tools for any work.")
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
		File      string `json:"file"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}
	input.SkillName = strings.TrimSpace(input.SkillName)
	input.File = strings.TrimSpace(input.File)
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
		if input.File != "" {
			return readSkillFile(skill, input.File, cwd, toolCtx)
		}
		content := skill.Content
		if content == "" {
			data, err := os.ReadFile(skill.Path)
			if err != nil {
				return &types.ToolResult{
					Error:     fmt.Errorf("failed to read skill %q: %w", skill.Name, err),
					ToolUseID: skillToolUseID(toolCtx),
				}, nil
			}
			content = string(data)
		}
		return &types.ToolResult{
			Output:    formatSkillInstructions(skill, content, cwd),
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
	resources := listSkillResources(skill)
	if len(resources) > 0 {
		b.WriteString("\n\n## Bundled files (load on demand)\n\n")
		for _, rel := range resources {
			fmt.Fprintf(&b, "- %s\n", rel)
		}
		b.WriteString("\nUse Skill with {\"skill_name\": \"" + skill.Name + "\", \"file\": \"<path>\"} to load one of these files.\n")
	}
	return b.String()
}

// listSkillResources lists bundled files inside a file-backed skill directory
// without reading their contents. Embedded built-ins have no filesystem dir.
func listSkillResources(skill SkillDefinition) []string {
	if skill.Embedded || skill.Path == "" || strings.HasPrefix(skill.Path, "embedded://") {
		return nil
	}
	root := filepath.Dir(skill.Path)
	var resources []string
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != root && strings.Count(strings.TrimPrefix(path, root), string(filepath.Separator)) > 6 {
				return filepath.SkipDir
			}
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil || rel == "SKILL.md" {
			return nil
		}
		if len(resources) < 60 {
			resources = append(resources, filepath.ToSlash(rel))
		}
		return nil
	})
	sort.Strings(resources)
	return resources
}

// readSkillFile loads one file inside a skill directory with traversal and size
// protections. This backs progressive disclosure of references/scripts.
func readSkillFile(skill SkillDefinition, relPath, cwd string, toolCtx *types.ToolContext) (*types.ToolResult, error) {
	if skill.Embedded {
		return &types.ToolResult{
			Error:     fmt.Errorf("built-in skill %q has no bundled files", skill.Name),
			ToolUseID: skillToolUseID(toolCtx),
		}, nil
	}
	clean := filepath.Clean(strings.TrimSpace(relPath))
	if clean == "." || clean == ".." || filepath.IsAbs(clean) || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return &types.ToolResult{
			Error:     fmt.Errorf("file must be a relative path inside skill %q", skill.Name),
			ToolUseID: skillToolUseID(toolCtx),
		}, nil
	}
	root := filepath.Dir(skill.Path)
	full := filepath.Join(root, clean)
	rel, err := filepath.Rel(root, full)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return &types.ToolResult{
			Error:     fmt.Errorf("file escapes skill directory %q", skill.Name),
			ToolUseID: skillToolUseID(toolCtx),
		}, nil
	}
	info, err := os.Stat(full)
	if err != nil {
		return &types.ToolResult{
			Error:     fmt.Errorf("skill file %q not found: %w", relPath, err),
			ToolUseID: skillToolUseID(toolCtx),
		}, nil
	}
	if info.IsDir() {
		return &types.ToolResult{
			Error:     fmt.Errorf("skill file %q is a directory", relPath),
			ToolUseID: skillToolUseID(toolCtx),
		}, nil
	}
	if info.Size() > 256*1024 {
		return &types.ToolResult{
			Error:     fmt.Errorf("skill file %q is too large (%d bytes, max 262144)", relPath, info.Size()),
			ToolUseID: skillToolUseID(toolCtx),
		}, nil
	}
	data, err := os.ReadFile(full)
	if err != nil {
		return &types.ToolResult{
			Error:     fmt.Errorf("failed to read skill file %q: %w", relPath, err),
			ToolUseID: skillToolUseID(toolCtx),
		}, nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Skill: %s\nFile: %s\n\n", skill.Name, filepath.ToSlash(rel))
	b.WriteString(resolveSkillInstructionPaths(skill, string(data), cwd))
	return &types.ToolResult{Output: b.String(), ToolUseID: skillToolUseID(toolCtx)}, nil
}

func resolveSkillInstructionPaths(skill SkillDefinition, content, cwd string) string {
	layout := storage.Current()
	skillDir := filepath.Dir(skill.Path)
	if skill.Embedded || strings.HasPrefix(skill.Path, "embedded://") {
		skillDir = filepath.Join(layout.SkillsDir, skill.Name)
	}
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
