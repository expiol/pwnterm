package desktop

import (
	"crypto/sha1"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// This file holds the filesystem layout for repository-backed skills. Skills,
// disabled skills, and repository checkouts live below the unified global
// AutoPentest Go home instead of inside the active cwd.

func (a *Service) syncToolRepositorySkills(home string, repositories []ToolRepository) []ToolRepository {
	updated := make([]ToolRepository, 0, len(repositories))
	for _, repo := range repositories {
		repo = normalizeToolRepository(repo, home)
		if repo.Enabled {
			if toolRepositorySkillExists(home, repo) {
				repo.Installed = true
				if repo.LastUpdated == 0 {
					repo.LastUpdated = time.Now().UnixMilli()
				}
			} else {
				repo.Installed = false
			}
		} else {
			repo.Installed = toolRepositoryCachedSkillExists(home, repo)
			repo.Error = ""
		}
		updated = append(updated, repo)
	}
	return updated
}

func (a *Service) removeToolRepositorySkill(home string, repo ToolRepository) error {
	skillDir := toolRepositorySkillDir(home, repo)
	if !pathInsideDir(skillDir, toolRepositorySkillRoot(home)) {
		return fmt.Errorf("tool skill path must stay inside the global skills directory")
	}
	return os.RemoveAll(skillDir)
}

func (a *Service) removeIncompleteToolRepositorySkill(home string, repo ToolRepository) error {
	repo = normalizeToolRepository(repo, home)
	skillDir := toolRepositorySkillDir(home, repo)
	if !pathInsideDir(skillDir, toolRepositorySkillRoot(home)) {
		return fmt.Errorf("tool skill path must stay inside the global skills directory")
	}
	if _, err := os.Stat(skillDir); os.IsNotExist(err) {
		return nil
	}
	if toolRepositorySkillExists(home, repo) {
		return nil
	}
	return os.RemoveAll(skillDir)
}

func (a *Service) disableToolRepositorySkill(home string, repo ToolRepository) error {
	repo = normalizeToolRepository(repo, home)
	source := toolRepositorySkillDir(home, repo)
	if !pathInsideDir(source, toolRepositorySkillRoot(home)) {
		return fmt.Errorf("tool skill path must stay inside the global skills directory")
	}
	if !toolRepositorySkillExists(home, repo) {
		return nil
	}
	target := toolRepositoryDisabledSkillDir(home, repo)
	if !pathInsideDir(target, toolRepositoryDisabledSkillRoot(home)) {
		return fmt.Errorf("disabled tool skill path must stay inside the global disabled-skills directory")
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

func (a *Service) enableCachedToolRepositorySkill(home string, repo ToolRepository) error {
	repo = normalizeToolRepository(repo, home)
	if toolRepositorySkillExists(home, repo) {
		return nil
	}
	source := toolRepositoryDisabledSkillDir(home, repo)
	if !pathInsideDir(source, toolRepositoryDisabledSkillRoot(home)) {
		return fmt.Errorf("disabled tool skill path must stay inside the global disabled-skills directory")
	}
	if !toolRepositorySkillFileExists(source, repo) {
		return nil
	}
	target := toolRepositorySkillDir(home, repo)
	if !pathInsideDir(target, toolRepositorySkillRoot(home)) {
		return fmt.Errorf("tool skill path must stay inside the global skills directory")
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

func (a *Service) removeToolRepositorySource(home string, repo ToolRepository) error {
	sourceDir := toolRepositorySourceDir(home, repo)
	if !pathInsideDir(sourceDir, toolRepositorySourceRoot(home)) {
		return fmt.Errorf("tool repository cache path must stay inside the global tool-repos directory")
	}
	return os.RemoveAll(sourceDir)
}

func toolRepositorySkillRoot(home string) string {
	return filepath.Join(strings.TrimSpace(home), "skills")
}

func toolRepositoryDisabledSkillRoot(home string) string {
	return filepath.Join(strings.TrimSpace(home), "disabled-skills")
}

func toolRepositorySourceRoot(home string) string {
	return filepath.Join(strings.TrimSpace(home), "tool-repos")
}

func toolRepositorySkillDir(home string, repo ToolRepository) string {
	return filepath.Join(toolRepositorySkillRoot(home), toolRepositorySkillName(repo))
}

func toolRepositoryDisabledSkillDir(home string, repo ToolRepository) string {
	return filepath.Join(toolRepositoryDisabledSkillRoot(home), toolRepositorySkillName(repo))
}

func toolRepositorySourceDir(home string, repo ToolRepository) string {
	return filepath.Join(toolRepositorySourceRoot(home), toolRepositorySkillName(repo))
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

func normalizeToolRepository(repo ToolRepository, home string) ToolRepository {
	repo.Repository = strings.TrimSpace(repo.Repository)
	repo.Name = strings.TrimSpace(repo.Name)
	if repo.Name == "" {
		repo.Name = repoNameFromURL(repo.Repository)
	}
	if repo.ID == "" {
		repo.ID = stableRepoID(repo.Name, repo.Repository)
	}
	repo.LocalPath = toolRepositorySkillDir(home, repo)
	repo.RepositoryPath = toolRepositorySourceDir(home, repo)
	return repo
}

func validateToolRepositoryPaths(home string, repo ToolRepository) error {
	repo = normalizeToolRepository(repo, home)
	if !pathInsideDir(repo.LocalPath, toolRepositorySkillRoot(home)) {
		return fmt.Errorf("tool skill path must stay inside the global skills directory")
	}
	if !pathInsideDir(repo.RepositoryPath, toolRepositorySourceRoot(home)) {
		return fmt.Errorf("tool repository cache path must stay inside the global tool-repos directory")
	}
	return nil
}

func toolRepositorySkillExists(home string, repo ToolRepository) bool {
	repo = normalizeToolRepository(repo, home)
	if err := validateToolRepositoryPaths(home, repo); err != nil {
		return false
	}
	return toolRepositorySkillFileExists(repo.LocalPath, repo)
}

func toolRepositoryCachedSkillExists(home string, repo ToolRepository) bool {
	repo = normalizeToolRepository(repo, home)
	if toolRepositorySkillExists(home, repo) {
		return true
	}
	disabledDir := toolRepositoryDisabledSkillDir(home, repo)
	if !pathInsideDir(disabledDir, toolRepositoryDisabledSkillRoot(home)) {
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
