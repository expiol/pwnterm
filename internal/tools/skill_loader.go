package tools

import (
	"embed"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/expiol/pwnterm/internal/storage"
)

//go:embed builtin
var embeddedSkillsFS embed.FS

var skillNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

type skillSearchRoot struct {
	path     string
	source   string
	embedded bool
}

// LoadSkillDefinitions discovers PwnTerm Skills from the unified global
// skills directory. cwd is retained for interface compatibility but no longer
// controls where skills are stored or discovered.
func LoadSkillDefinitions(cwd string) ([]SkillDefinition, []error) {
	roots := skillSearchRoots(cwd)
	skills := make([]SkillDefinition, 0)
	errs := make([]error, 0)
	seenPaths := make(map[string]struct{})

	for _, root := range roots {
		if root.embedded {
			rootSkills, rootErrs := loadEmbeddedSkills()
			skills = append(skills, rootSkills...)
			errs = append(errs, rootErrs...)
			continue
		}
		cleanRoot := filepath.Clean(root.path)
		if _, ok := seenPaths[cleanRoot]; ok {
			continue
		}
		seenPaths[cleanRoot] = struct{}{}
		rootSkills, rootErrs := loadSkillsFromRoot(root)
		skills = append(skills, rootSkills...)
		errs = append(errs, rootErrs...)
	}

	// v3.3 plugin core: built-in skills are authoritative and can never be
	// overridden, replaced or neutralised by a same-named directory under
	// ~/.pwnterm/skills. Operator-installed skills may only add new names.
	// Plugin playbooks never flow through this loader at all: they are surfaced
	// explicitly as `plugin:<id>` by the task-authorized plugin skill provider.
	byName := make(map[string]SkillDefinition, len(skills))
	builtinNames := make(map[string]bool)
	for _, skill := range skills {
		if skill.Source == "builtin" {
			builtinNames[skill.Name] = true
			byName[skill.Name] = skill
		}
	}
	for _, skill := range skills {
		if skill.Source == "builtin" {
			continue
		}
		if builtinNames[skill.Name] {
			errs = append(errs, fmt.Errorf("skill %q from %s ignored: built-in skills cannot be overridden on disk", skill.Name, skill.Source))
			continue
		}
		byName[skill.Name] = skill
	}
	names := make([]string, 0, len(byName))
	for name := range byName {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]SkillDefinition, 0, len(names))
	for _, name := range names {
		out = append(out, byName[name])
	}
	return out, errs
}

func loadEmbeddedSkills() ([]SkillDefinition, []error) {
	entries, err := embeddedSkillsFS.ReadDir("builtin")
	if err != nil {
		return nil, []error{fmt.Errorf("read embedded skills: %w", err)}
	}
	skills := make([]SkillDefinition, 0, len(entries))
	errs := make([]error, 0)
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		path := "builtin/" + entry.Name() + "/SKILL.md"
		data, err := embeddedSkillsFS.ReadFile(path)
		if err != nil {
			errs = append(errs, fmt.Errorf("read embedded skill %s: %w", path, err))
			continue
		}
		skill, err := parseSkillDefinition(path, data)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		skill.Path = "embedded://" + entry.Name() + "/SKILL.md"
		skill.EmbeddedDir = "builtin/" + entry.Name()
		skill.Source = "builtin"
		skill.Embedded = true
		skill.Content = string(data)
		skills = append(skills, skill)
	}
	return skills, errs
}

func skillSearchRoots(cwd string) []skillSearchRoot {
	_ = cwd
	return []skillSearchRoot{
		{source: "builtin", embedded: true},
		{path: storage.Current().SkillsDir, source: "global"},
	}
}

func loadSkillsFromRoot(root skillSearchRoot) ([]SkillDefinition, []error) {
	entries, err := os.ReadDir(root.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, []error{fmt.Errorf("read skill root %s: %w", root.path, err)}
	}

	skills := make([]SkillDefinition, 0, len(entries))
	errs := make([]error, 0)
	for _, entry := range entries {
		skillDir := filepath.Join(root.path, entry.Name())
		info, err := os.Stat(skillDir)
		if err != nil {
			errs = append(errs, fmt.Errorf("stat skill directory %s: %w", skillDir, err))
			continue
		}
		if !info.IsDir() {
			continue
		}

		skillPath := filepath.Join(skillDir, "SKILL.md")
		data, err := os.ReadFile(skillPath)
		if err != nil {
			if !os.IsNotExist(err) {
				errs = append(errs, fmt.Errorf("read skill %s: %w", skillPath, err))
			}
			continue
		}

		skill, err := parseSkillDefinition(skillPath, data)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		skill.Path = skillPath
		skill.Source = root.source
		skills = append(skills, skill)
	}
	return skills, errs
}

func parseSkillDefinition(path string, data []byte) (SkillDefinition, error) {
	content := strings.ReplaceAll(string(data), "\r\n", "\n")
	lines := strings.Split(content, "\n")
	if len(lines) < 3 || strings.TrimSpace(lines[0]) != "---" {
		return SkillDefinition{}, fmt.Errorf("skill %s missing frontmatter", path)
	}

	closeLine := -1
	for i := 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "---" {
			closeLine = i
			break
		}
	}
	if closeLine == -1 {
		return SkillDefinition{}, fmt.Errorf("skill %s has unterminated frontmatter", path)
	}

	fields := make(map[string]string)
	for _, line := range lines[1:closeLine] {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		key, value, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		fields[strings.TrimSpace(key)] = trimSkillScalar(value)
	}

	name := fields["name"]
	description := fields["description"]
	if name == "" {
		return SkillDefinition{}, fmt.Errorf("skill %s missing required frontmatter field name", path)
	}
	if !skillNamePattern.MatchString(name) {
		return SkillDefinition{}, fmt.Errorf("skill %s has invalid name %q", path, name)
	}
	if description == "" {
		return SkillDefinition{}, fmt.Errorf("skill %s missing required frontmatter field description", path)
	}
	priority := 0
	if raw := strings.TrimSpace(fields["priority"]); raw != "" {
		priority, _ = strconv.Atoi(raw)
	}

	return SkillDefinition{
		Name:        name,
		Description: description,
		Triggers:    parseSkillTriggers(fields["triggers"]),
		Priority:    priority,
	}, nil
}

// parseSkillTriggers accepts a comma-separated list (optionally wrapped in
// square brackets) from SKILL.md frontmatter.
func parseSkillTriggers(value string) []string {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	value = strings.TrimPrefix(value, "[")
	value = strings.TrimSuffix(value, "]")
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	seen := make(map[string]bool)
	for _, part := range parts {
		trigger := strings.ToLower(trimSkillScalar(part))
		if trigger == "" || seen[trigger] {
			continue
		}
		seen[trigger] = true
		out = append(out, trigger)
	}
	return out
}

func trimSkillScalar(value string) string {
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
