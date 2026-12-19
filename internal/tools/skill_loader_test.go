package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/types"
)

func TestParseSkillDefinitionRequiresFrontmatter(t *testing.T) {
	_, err := parseSkillDefinition("SKILL.md", []byte("# Missing frontmatter\n"))
	if err == nil {
		t.Fatal("parseSkillDefinition() nil error, want missing frontmatter error")
	}
}

func TestParseSkillDefinitionReadsNameAndDescription(t *testing.T) {
	skill, err := parseSkillDefinition("SKILL.md", []byte(`---
name: pwnterm-security-tools
description: "Run security tools"
---

# Instructions
`))
	if err != nil {
		t.Fatalf("parseSkillDefinition() error = %v", err)
	}
	if skill.Name != "pwnterm-security-tools" {
		t.Fatalf("Name = %q, want pwnterm-security-tools", skill.Name)
	}
	if skill.Description != "Run security tools" {
		t.Fatalf("Description = %q, want Run security tools", skill.Description)
	}
}

func TestParseSkillDefinitionRejectsInvalidName(t *testing.T) {
	_, err := parseSkillDefinition("SKILL.md", []byte(`---
name: "bad name"
description: Bad name
---
`))
	if err == nil {
		t.Fatal("parseSkillDefinition() nil error, want invalid name error")
	}
}

func TestLoadSkillDefinitionsDiscoversGlobalSkillFromNestedCwd(t *testing.T) {
	home := t.TempDir()
	t.Setenv("PWNTERM_HOME", home)
	writeTestSkill(t, home, "pwnterm-security-tools", "Use security tools")

	nested := filepath.Join(t.TempDir(), "cmd", "desktop")
	if err := os.MkdirAll(nested, 0755); err != nil {
		t.Fatalf("mkdir nested: %v", err)
	}

	skills, errs := LoadSkillDefinitions(nested)
	if len(errs) > 0 {
		t.Fatalf("LoadSkillDefinitions() errors = %v", errs)
	}
	skill, ok := findSkillForTest(skills, "pwnterm-security-tools")
	if !ok {
		t.Fatalf("skills = %#v, want pwnterm-security-tools", skills)
	}
	if skill.Source != "global" {
		t.Fatalf("source = %q, want global", skill.Source)
	}
}

func TestSkillToolDescriptionListsDiscoveredSkills(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("PWNTERM_HOME", tmp)
	writeTestSkill(t, tmp, "pwnterm-security-tools", "Use security tools")

	description, err := NewSkillTool().Description(context.Background(), nil, types.ToolOptions{Cwd: tmp})
	if err != nil {
		t.Fatalf("Description() error = %v", err)
	}
	if !strings.Contains(description, "pwnterm-security-tools: Use security tools") {
		t.Fatalf("description = %q, want discovered skill", description)
	}
}

func TestSkillToolCallReturnsSkillMarkdown(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("PWNTERM_HOME", tmp)
	writeTestSkill(t, tmp, "pwnterm-security-tools", "Use security tools")

	args := mustSkillJSON(t, map[string]any{
		"skill_name": "pwnterm-security-tools",
	})
	result, err := NewSkillTool().Call(context.Background(), args, &types.ToolContext{
		ToolUseId: "tool-1",
		Options:   types.ToolOptions{Cwd: tmp},
	}, nil, nil, nil)
	if err != nil {
		t.Fatalf("Call() error = %v", err)
	}
	if result == nil || result.Error != nil {
		t.Fatalf("result = %#v, want success", result)
	}
	output, ok := result.Output.(string)
	if !ok {
		t.Fatalf("output type = %T, want string", result.Output)
	}
	if !strings.Contains(output, "Skill: pwnterm-security-tools") ||
		!strings.Contains(output, "# pwnterm-security-tools") {
		t.Fatalf("output = %q, want skill metadata and markdown", output)
	}
}

func TestSkillToolCallResolvesRuntimePaths(t *testing.T) {
	home := t.TempDir()
	cwd := filepath.Join(t.TempDir(), "project")
	t.Setenv("PWNTERM_HOME", home)

	name := "pwnterm-builtin-httpx"
	skillDir := filepath.Join(home, "skills", name)
	if err := os.MkdirAll(skillDir, 0o755); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}
	content := `---
name: ` + name + `
description: Probe HTTP services
---

Skill directory: {{SKILL_DIR}}
Repository placeholder: {{TOOL_REPOSITORY_DIR}}
Home placeholder: {{PWNTERM_HOME}}
`
	if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte(content), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	result, err := NewSkillTool().Call(
		context.Background(),
		mustSkillJSON(t, map[string]any{"skill_name": name}),
		&types.ToolContext{
			ToolUseId: "tool-paths",
			Options:   types.ToolOptions{Cwd: cwd},
		},
		nil,
		nil,
		nil,
	)
	if err != nil {
		t.Fatalf("Call() error = %v", err)
	}
	if result == nil || result.Error != nil {
		t.Fatalf("result = %#v, want success", result)
	}
	output, ok := result.Output.(string)
	if !ok {
		t.Fatalf("output type = %T, want string", result.Output)
	}

	repositoryDir := filepath.Join(home, "tool-repos", name)
	if strings.Contains(output, "{{SKILL_DIR}}") ||
		strings.Contains(output, "{{TOOL_REPOSITORY_DIR}}") ||
		strings.Contains(output, "{{PWNTERM_HOME}}") {
		t.Fatalf("output retained unresolved placeholders:\n%s", output)
	}
	if !strings.Contains(output, "Skill directory: "+skillDir) {
		t.Fatalf("output = %q, want resolved skill directory %q", output, skillDir)
	}
	if !strings.Contains(output, "Repository placeholder: "+repositoryDir) {
		t.Fatalf("output = %q, want resolved repositoryDir %q", output, repositoryDir)
	}
	if !strings.Contains(output, "Home placeholder: "+home) {
		t.Fatalf("output = %q, want resolved home %q", output, home)
	}
}

func TestRegistryDoesNotExposeSecurityToolsAsTopLevelTools(t *testing.T) {
	registry := NewToolRegistry()
	if _, ok := registry.Get("Skill"); !ok {
		t.Fatal("Skill tool missing")
	}
	if _, ok := registry.Get("Security_nuclei"); ok {
		t.Fatal("Security_nuclei should not be registered as a top-level tool")
	}
}

func writeTestSkill(t *testing.T, home, name, description string) {
	t.Helper()
	skillDir := filepath.Join(home, "skills", name)
	if err := os.MkdirAll(skillDir, 0755); err != nil {
		t.Fatalf("mkdir skill dir: %v", err)
	}
	content := `---
name: ` + name + `
description: ` + description + `
---

# ` + name + `

Follow these instructions.
`
	if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte(content), 0644); err != nil {
		t.Fatalf("write skill: %v", err)
	}
}

func mustSkillJSON(t *testing.T, value any) json.RawMessage {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal json: %v", err)
	}
	return data
}

func findSkillForTest(skills []SkillDefinition, name string) (SkillDefinition, bool) {
	for _, skill := range skills {
		if skill.Name == name {
			return skill, true
		}
	}
	return SkillDefinition{}, false
}

func TestLoadSkillDefinitionsIncludesBuiltinSettingsSkill(t *testing.T) {
	t.Setenv("PWNTERM_HOME", t.TempDir())
	skills, errs := LoadSkillDefinitions(t.TempDir())
	if len(errs) > 0 {
		t.Fatalf("errors = %v", errs)
	}
	settingsSkill, ok := findSkillForTest(skills, "pwnterm-settings")
	if !ok {
		t.Fatal("built-in pwnterm-settings skill not loaded")
	}
	if settingsSkill.Source != "builtin" || !settingsSkill.Embedded {
		t.Fatalf("settings skill metadata = %+v", settingsSkill)
	}
	if !strings.Contains(settingsSkill.Content, "references/remote-and-hub.md") {
		t.Fatal("settings skill missing progressive reference map")
	}
	if _, ok := findSkillForTest(skills, "skill-creator"); !ok {
		t.Fatal("built-in skill-creator skill not loaded")
	}
}

// v3.3 plugin core: a same-named directory under ~/.pwnterm/skills must never
// override, replace or neutralise a built-in skill.
func TestInstalledSkillCannotOverrideBuiltinSkill(t *testing.T) {
	home := t.TempDir()
	t.Setenv("PWNTERM_HOME", home)
	writeTestSkill(t, home, "pwnterm-settings", "Custom local override")
	writeTestSkill(t, home, "bughunt-bola", "Custom local bughunt override")
	skills, errs := LoadSkillDefinitions(t.TempDir())
	if len(errs) == 0 {
		t.Fatal("expected override attempts to be reported as errors")
	}
	skill, ok := findSkillForTest(skills, "pwnterm-settings")
	if !ok {
		t.Fatal("pwnterm-settings missing")
	}
	if skill.Source != "builtin" || skill.Description == "Custom local override" {
		t.Fatalf("disk skill overrode a built-in: %+v", skill)
	}
	bola, ok := findSkillForTest(skills, "bughunt-bola")
	if !ok || bola.Source != "builtin" {
		t.Fatalf("bughunt-bola built-in was overridden: %+v", bola)
	}
}

func TestSkillToolProgressiveLoadingListsAndReadsReferencedFile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("PWNTERM_HOME", home)
	skillDir := filepath.Join(home, "skills", "probe-skill")
	if err := os.MkdirAll(filepath.Join(skillDir, "references"), 0o755); err != nil {
		t.Fatal(err)
	}
	skillContent := `---
name: probe-skill
description: Progressive test skill
---

# Probe
See references/checklist.md.
`
	if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte(skillContent), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillDir, "references", "checklist.md"), []byte("CHECKLIST-BODY"), 0o644); err != nil {
		t.Fatal(err)
	}
	tool := NewSkillTool()
	desc, err := tool.Description(context.Background(), nil, types.ToolOptions{Cwd: home})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(desc, "probe-skill: Progressive test skill") {
		t.Fatalf("description missing metadata entry: %s", desc)
	}
	if strings.Contains(desc, "CHECKLIST-BODY") {
		t.Fatal("description eagerly embedded referenced file content")
	}

	ctx := &types.ToolContext{ToolUseId: "t1", Options: types.ToolOptions{Cwd: home}}
	result, err := tool.Call(context.Background(), mustSkillJSON(t, map[string]any{"skill_name": "probe-skill"}), ctx, nil, nil, nil)
	if err != nil || result.Error != nil {
		t.Fatalf("Call(SKILL.md) = %v / %#v", err, result)
	}
	body, _ := result.Output.(string)
	if !strings.Contains(body, "references/checklist.md") || strings.Contains(body, "CHECKLIST-BODY") {
		t.Fatalf("progressive listing wrong: %q", body)
	}

	result, err = tool.Call(context.Background(), mustSkillJSON(t, map[string]any{"skill_name": "probe-skill", "file": "references/checklist.md"}), ctx, nil, nil, nil)
	if err != nil || result.Error != nil {
		t.Fatalf("Call(file) = %v / %#v", err, result)
	}
	refBody, _ := result.Output.(string)
	if !strings.Contains(refBody, "CHECKLIST-BODY") {
		t.Fatalf("referenced file not loaded: %q", refBody)
	}

	// Path traversal must be rejected.
	result, _ = tool.Call(context.Background(), mustSkillJSON(t, map[string]any{"skill_name": "probe-skill", "file": "../secret"}), ctx, nil, nil, nil)
	if result == nil || result.Error == nil {
		t.Fatal("expected traversal error")
	}
}

func TestBuiltinSettingsSkillProgressiveReferencesAndLegacyAlias(t *testing.T) {
	t.Setenv("PWNTERM_HOME", t.TempDir())
	ctx := &types.ToolContext{ToolUseId: "cfg", Options: types.ToolOptions{Cwd: t.TempDir()}}
	tool := NewSkillTool()

	// Stage 1: Description exposes only name + one-line description, never SKILL.md body or references.
	desc, err := tool.Description(context.Background(), nil, types.ToolOptions{Cwd: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(desc, "pwnterm-settings:") || strings.Contains(desc, "cloud_ssh_host") {
		t.Fatalf("SkillTool.Description broke progressive disclosure: %q", desc)
	}

	// Stage 2: Calling pwnterm-Settings (case-insensitive) or legacy pwnterm-config loads SKILL.md + file list only.
	for _, queryName := range []string{"pwnterm-settings", "pwnterm-Settings", "pwnterm-config"} {
		result, cerr := tool.Call(context.Background(), mustSkillJSON(t, map[string]any{"skill_name": queryName}), ctx, nil, nil, nil)
		if cerr != nil || result == nil || result.Error != nil {
			t.Fatalf("Call(%s) = %v / %#v", queryName, cerr, result)
		}
		body, _ := result.Output.(string)
		for _, want := range []string{
			"references/remote-and-hub.md",
			"references/proxy-and-runtime.md",
			"references/kanban-and-reports.md",
		} {
			if !strings.Contains(body, want) {
				t.Fatalf("Call(%s) missing bundled file %q: %q", queryName, want, body)
			}
		}
		if strings.Contains(body, "pwnterm-hub.service") {
			t.Fatalf("Call(%s) eagerly dumped reference body into SKILL.md response", queryName)
		}
	}

	// Stage 3: Loading a specific reference file returns its full guidance on demand.
	refRes, err := tool.Call(context.Background(), mustSkillJSON(t, map[string]any{
		"skill_name": "pwnterm-settings",
		"file":       "references/remote-and-hub.md",
	}), ctx, nil, nil, nil)
	if err != nil || refRes == nil || refRes.Error != nil {
		t.Fatalf("Call(references/remote-and-hub.md) = %v / %#v", err, refRes)
	}
	refText, _ := refRes.Output.(string)
	if !strings.Contains(refText, "cloud_ssh_host") || !strings.Contains(refText, "pwn_rt_") {
		t.Fatalf("remote-and-hub reference missing expected guidance: %q", refText)
	}

	// Traversal on embedded skills must also be rejected.
	badRes, _ := tool.Call(context.Background(), mustSkillJSON(t, map[string]any{
		"skill_name": "pwnterm-settings",
		"file":       "../skill-creator/SKILL.md",
	}), ctx, nil, nil, nil)
	if badRes == nil || badRes.Error == nil {
		t.Fatal("expected traversal rejection on embedded skill")
	}
}
