package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"claude-code-go/internal/types"
)

func TestParseSkillDefinitionRequiresFrontmatter(t *testing.T) {
	_, err := parseSkillDefinition("SKILL.md", []byte("# Missing frontmatter\n"))
	if err == nil {
		t.Fatal("parseSkillDefinition() nil error, want missing frontmatter error")
	}
}

func TestParseSkillDefinitionReadsNameAndDescription(t *testing.T) {
	skill, err := parseSkillDefinition("SKILL.md", []byte(`---
name: autopentest-security-tools
description: "Run authorized security tools"
---

# Instructions
`))
	if err != nil {
		t.Fatalf("parseSkillDefinition() error = %v", err)
	}
	if skill.Name != "autopentest-security-tools" {
		t.Fatalf("Name = %q, want autopentest-security-tools", skill.Name)
	}
	if skill.Description != "Run authorized security tools" {
		t.Fatalf("Description = %q, want Run authorized security tools", skill.Description)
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

func TestLoadSkillDefinitionsDiscoversRepoSkillFromNestedCwd(t *testing.T) {
	tmp := t.TempDir()
	if err := os.Mkdir(filepath.Join(tmp, ".git"), 0755); err != nil {
		t.Fatalf("mkdir .git: %v", err)
	}
	writeTestSkill(t, tmp, "autopentest-security-tools", "Use security tools")

	nested := filepath.Join(tmp, "cmd", "desktop")
	if err := os.MkdirAll(nested, 0755); err != nil {
		t.Fatalf("mkdir nested: %v", err)
	}

	skills, errs := LoadSkillDefinitions(nested)
	if len(errs) > 0 {
		t.Fatalf("LoadSkillDefinitions() errors = %v", errs)
	}
	skill, ok := findSkillForTest(skills, "autopentest-security-tools")
	if !ok {
		t.Fatalf("skills = %#v, want autopentest-security-tools", skills)
	}
	if skill.Source != "repo" {
		t.Fatalf("source = %q, want repo", skill.Source)
	}
}

func TestSkillToolDescriptionListsDiscoveredSkills(t *testing.T) {
	tmp := t.TempDir()
	if err := os.Mkdir(filepath.Join(tmp, ".git"), 0755); err != nil {
		t.Fatalf("mkdir .git: %v", err)
	}
	writeTestSkill(t, tmp, "autopentest-security-tools", "Use security tools")

	description, err := NewSkillTool().Description(context.Background(), nil, types.ToolOptions{Cwd: tmp})
	if err != nil {
		t.Fatalf("Description() error = %v", err)
	}
	if !strings.Contains(description, "autopentest-security-tools: Use security tools") {
		t.Fatalf("description = %q, want discovered skill", description)
	}
}

func TestSkillToolCallReturnsSkillMarkdown(t *testing.T) {
	tmp := t.TempDir()
	if err := os.Mkdir(filepath.Join(tmp, ".git"), 0755); err != nil {
		t.Fatalf("mkdir .git: %v", err)
	}
	writeTestSkill(t, tmp, "autopentest-security-tools", "Use security tools")

	args := mustSkillJSON(t, map[string]interface{}{
		"skill_name": "autopentest-security-tools",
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
	if !strings.Contains(output, "Skill: autopentest-security-tools") ||
		!strings.Contains(output, "# autopentest-security-tools") {
		t.Fatalf("output = %q, want skill metadata and markdown", output)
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

func writeTestSkill(t *testing.T, repoRoot, name, description string) {
	t.Helper()
	skillDir := filepath.Join(repoRoot, ".agents", "skills", name)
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

func mustSkillJSON(t *testing.T, value interface{}) json.RawMessage {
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
