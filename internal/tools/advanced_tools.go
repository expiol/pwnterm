package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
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
