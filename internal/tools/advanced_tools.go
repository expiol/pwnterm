package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/plugin"
	"github.com/expiol/pwnterm/internal/storage"
	"github.com/expiol/pwnterm/internal/types"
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
	// Triggers are optional, case-insensitive keywords/phrases from a skill's
	// frontmatter. The harness auto-loads the highest-priority matching
	// SKILL.md and leaves deeper references to explicit progressive loads.
	Triggers    []string `json:"triggers,omitempty"`
	Priority    int      `json:"priority,omitempty"`
	Path        string   `json:"path,omitempty"`
	Source      string   `json:"source,omitempty"`
	Embedded    bool     `json:"embedded,omitempty"`
	EmbeddedDir string   `json:"-"`
	// Content holds embedded built-in skill text (file-backed skills are read
	// lazily from disk).
	Content string `json:"-"`
	// AllowedFiles is the closed whitelist of package-relative sidecar files
	// for plugin-backed playbooks (`plugin:<id>`). When non-nil, only these
	// manifest.files entries may be listed or read through the Skill tool;
	// pwnterm-plugin.json is never exposed. nil leaves the legacy behavior for
	// built-in and operator-installed skills (walk the skill directory).
	AllowedFiles []string `json:"-"`
}

// NewSkillTool creates a new skill tool.
func NewSkillTool() *SkillTool {
	return &SkillTool{
		BaseTool: &BaseTool{
			name:        constants.ToolSkill,
			description: "Load PwnTerm skill instructions (SKILL.md) with progressive disclosure: first load the short SKILL.md for a named skill, then load only the referenced files you need with the file parameter. A trigger-matched top-level SKILL.md may already be auto-loaded into the system prompt; use this tool for explicit loads and bundled reference files.",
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
	b.WriteString("Load PwnTerm skill instructions by name. A skill is a directory containing SKILL.md frontmatter with name and description. Loading returns SKILL.md plus a list of bundled files; load referenced files on demand with the file parameter. Follow the returned instructions and use ordinary tools for any work.")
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
	if pluginSkills := pluginSkillsForContext(ctx); len(pluginSkills) > 0 {
		b.WriteString("\n Authorized plugin playbooks for the active task (explicit load only via `plugin:<id>`; never auto-injected):")
		for _, skill := range pluginSkills {
			b.WriteString("\n- ")
			b.WriteString(skill.Name)
			if skill.Description != "" {
				b.WriteString(": ")
				b.WriteString(skill.Description)
			}
		}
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

	// Plugin playbooks live in the `plugin:<id>` namespace and are served only
	// when the plugin is installed, enabled and authorized for the active task.
	// They never fall back to built-in/global skills, never shadow built-ins and
	// are never auto-loaded.
	if IsPluginSkillName(input.SkillName) {
		targetSkill, found := resolvePluginSkill(ctx, input.SkillName)
		if !found {
			return &types.ToolResult{
				Error:     fmt.Errorf("plugin playbook %q is not available: it is not installed/enabled, or the active task is not authorized for it (operator: `pwnterm plugin task allow <plugin-id> <task>`); plugin playbooks are loadable only from the task allowlist", input.SkillName),
				ToolUseID: skillToolUseID(toolCtx),
			}, nil
		}
		return serveSkillResult(targetSkill, input.File, toolCtx)
	}

	cwd := ""
	if toolCtx != nil {
		cwd = toolCtx.Options.Cwd
	}
	skills, loadErrs := LoadSkillDefinitions(cwd)
	targetSkill, found := resolveSkillByName(skills, input.SkillName)
	if found {
		return serveSkillResult(targetSkill, input.File, toolCtx)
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

// serveSkillResult loads either SKILL.md or one bundled reference file for an
// already-resolved skill (built-in, global or authorized plugin playbook).
func serveSkillResult(targetSkill SkillDefinition, file string, toolCtx *types.ToolContext) (*types.ToolResult, error) {
	if file != "" {
		return readSkillFile(targetSkill, file, toolCtx)
	}
	content := targetSkill.Content
	if content == "" {
		data, err := os.ReadFile(targetSkill.Path)
		if err != nil {
			return &types.ToolResult{
				Error:     fmt.Errorf("failed to read skill %q: %w", targetSkill.Name, err),
				ToolUseID: skillToolUseID(toolCtx),
			}, nil
		}
		content = string(data)
	}
	return &types.ToolResult{
		Output:    formatSkillInstructions(targetSkill, content),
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
	b.WriteString(resolveSkillInstructionPaths(skill, content))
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

func resolveSkillByName(skills []SkillDefinition, rawName string) (SkillDefinition, bool) {
	normalized := strings.ToLower(strings.TrimSpace(rawName))
	for _, s := range skills {
		if strings.ToLower(s.Name) == normalized {
			return s, true
		}
	}
	// Legacy alias: pwnterm-config -> pwnterm-settings when not overridden on disk.
	if normalized == "pwnterm-config" {
		for _, s := range skills {
			if s.Name == "pwnterm-settings" {
				return s, true
			}
		}
	}
	return SkillDefinition{}, false
}

// listSkillResources lists bundled files inside a skill directory (both
// embedded built-in skills and file-backed skills) without reading contents.
func listSkillResources(skill SkillDefinition) []string {
	if skill.Embedded {
		dir := strings.TrimSpace(skill.EmbeddedDir)
		if dir == "" {
			dir = "builtin/" + skill.Name
		}
		var resources []string
		_ = fs.WalkDir(embeddedSkillsFS, dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			rel := strings.TrimPrefix(p, dir+"/")
			if rel == "" || rel == "SKILL.md" {
				return nil
			}
			if len(resources) < 60 {
				resources = append(resources, rel)
			}
			return nil
		})
		sort.Strings(resources)
		return resources
	}
	if skill.Path == "" || strings.HasPrefix(skill.Path, "embedded://") {
		return nil
	}
	root := filepath.Dir(skill.Path)
	// Plugin playbooks (`plugin:<id>`): sidecar reads are strictly limited to
	// files declared in the package manifest. The manifest itself, and any
	// undeclared file that happens to live in the package directory, are never
	// listed or readable.
	if allowed, isPlugin := skillAllowedFileSet(skill); isPlugin {
		resources := make([]string, 0, len(allowed))
		for rel := range allowed {
			rel = filepath.ToSlash(rel)
			if rel == "" || rel == "SKILL.md" || rel == plugin.ManifestFileName {
				continue
			}
			if strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, "../") || strings.Contains(rel, "/../") {
				continue
			}
			if len(resources) < 60 {
				resources = append(resources, rel)
			}
		}
		sort.Strings(resources)
		return resources
	}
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

// readSkillFile loads one file inside a skill directory (embedded built-in or
// file-backed) with traversal and size protections for progressive disclosure.
func readSkillFile(skill SkillDefinition, relPath string, toolCtx *types.ToolContext) (*types.ToolResult, error) {
	if skill.Embedded {
		rawSlash := filepath.ToSlash(strings.TrimSpace(relPath))
		if rawSlash == "" || strings.HasPrefix(rawSlash, "/") {
			return &types.ToolResult{
				Error:     fmt.Errorf("file must be a relative path inside skill %q", skill.Name),
				ToolUseID: skillToolUseID(toolCtx),
			}, nil
		}
		cleanRel := path.Clean(rawSlash)
		if cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, "../") || !fs.ValidPath(cleanRel) {
			return &types.ToolResult{
				Error:     fmt.Errorf("file escapes skill directory %q", skill.Name),
				ToolUseID: skillToolUseID(toolCtx),
			}, nil
		}
		dir := strings.TrimSpace(skill.EmbeddedDir)
		if dir == "" {
			dir = "builtin/" + skill.Name
		}
		fullEmbedPath := dir + "/" + cleanRel
		data, err := embeddedSkillsFS.ReadFile(fullEmbedPath)
		if err != nil {
			return &types.ToolResult{
				Error:     fmt.Errorf("skill file %q not found in built-in skill %q", relPath, skill.Name),
				ToolUseID: skillToolUseID(toolCtx),
			}, nil
		}
		var b strings.Builder
		fmt.Fprintf(&b, "Skill: %s\nFile: %s\n\n", skill.Name, cleanRel)
		b.WriteString(resolveSkillInstructionPaths(skill, string(data)))
		return &types.ToolResult{Output: b.String(), ToolUseID: skillToolUseID(toolCtx)}, nil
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
	if allowed, isPlugin := skillAllowedFileSet(skill); isPlugin {
		relSlash := filepath.ToSlash(rel)
		if relSlash == plugin.ManifestFileName || !allowed[relSlash] {
			return &types.ToolResult{
				Error:     fmt.Errorf("skill file %q is not declared in the plugin manifest files whitelist for %q", relPath, skill.Name),
				ToolUseID: skillToolUseID(toolCtx),
			}, nil
		}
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
	b.WriteString(resolveSkillInstructionPaths(skill, string(data)))
	return &types.ToolResult{Output: b.String(), ToolUseID: skillToolUseID(toolCtx)}, nil
}

// skillAllowedFileSet returns the closed sidecar whitelist for a plugin-backed
// skill. isPlugin=true means callers MUST enforce the whitelist (never fall
// back to walking the package directory). It derives the whitelist from
// manifest.files when AllowedFiles was not pre-populated; if the manifest is
// missing or unreadable it fails closed with an empty set. Non-plugin skills
// return isPlugin=false and keep the legacy skill-directory behavior.
func skillAllowedFileSet(skill SkillDefinition) (allowed map[string]bool, isPlugin bool) {
	if skill.AllowedFiles != nil {
		set := make(map[string]bool, len(skill.AllowedFiles))
		for _, rel := range skill.AllowedFiles {
			rel = filepath.ToSlash(strings.TrimSpace(rel))
			if rel != "" {
				set[rel] = true
			}
		}
		return set, true
	}
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(skill.Source)), "plugin:") {
		return nil, false
	}
	set := map[string]bool{}
	if strings.TrimSpace(skill.Path) == "" {
		return set, true
	}
	data, err := os.ReadFile(filepath.Join(filepath.Dir(skill.Path), plugin.ManifestFileName))
	if err != nil {
		return set, true
	}
	m, err := plugin.ParseManifest(data)
	if err != nil {
		return set, true
	}
	for rel := range m.Files {
		set[filepath.ToSlash(rel)] = true
	}
	return set, true
}

func resolveSkillInstructionPaths(skill SkillDefinition, content string) string {
	layout := storage.Current()
	skillDir := filepath.Dir(skill.Path)
	if skill.Embedded || strings.HasPrefix(skill.Path, "embedded://") {
		skillDir = filepath.Join(layout.SkillsDir, skill.Name)
	}
	repositoryDir := filepath.Join(layout.ToolRepositoriesDir, skill.Name)

	replacements := []string{
		constants.ToolRepositoryDirectoryPlaceholder, repositoryDir,
		constants.PwnTermHomePlaceholder, layout.Home,
		constants.SkillDirectoryPlaceholder, skillDir,
	}
	return strings.NewReplacer(replacements...).Replace(content)
}

func skillToolUseID(toolCtx *types.ToolContext) string {
	if toolCtx == nil {
		return ""
	}
	return toolCtx.ToolUseId
}
