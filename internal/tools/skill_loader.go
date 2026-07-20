package tools

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"autopentest-go/internal/storage"
)

var skillNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

type skillSearchRoot struct {
	path   string
	source string
}

// LoadSkillDefinitions discovers AutoPentest Go Skills from the unified global
// skills directory. cwd is retained for interface compatibility but no longer
// controls where skills are stored or discovered.
func LoadSkillDefinitions(cwd string) ([]SkillDefinition, []error) {
	roots := skillSearchRoots(cwd)
	skills := make([]SkillDefinition, 0)
	errs := make([]error, 0)
	seenPaths := make(map[string]struct{})

	for _, root := range roots {
		cleanRoot := filepath.Clean(root.path)
		if _, ok := seenPaths[cleanRoot]; ok {
			continue
		}
		seenPaths[cleanRoot] = struct{}{}

		rootSkills, rootErrs := loadSkillsFromRoot(root)
		skills = append(skills, rootSkills...)
		errs = append(errs, rootErrs...)
	}

	sort.SliceStable(skills, func(i, j int) bool {
		return skills[i].Name < skills[j].Name
	})
	return skills, errs
}

func skillSearchRoots(cwd string) []skillSearchRoot {
	_ = cwd
	return []skillSearchRoot{{
		path:   storage.Current().SkillsDir,
		source: "global",
	}}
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

	return SkillDefinition{
		Name:        name,
		Description: description,
	}, nil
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
