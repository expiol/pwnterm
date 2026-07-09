package desktop

import (
	"crypto/sha1"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

// This file holds the tool-repository catalog: the built-in repository list, the
// merge/normalize/upsert helpers that reconcile user overrides with defaults,
// and the identity helpers (repo ID, command name, URL parsing, allow-list).

func normalizeToolRepositories(repositories []ToolRepository, cwd string) []ToolRepository {
	withDefaults := defaultToolRepositories(cwd)
	withDefaults = mergeToolRepositories(withDefaults, repositories)
	normalized := make([]ToolRepository, 0, len(withDefaults))
	seen := make(map[string]bool)
	for _, repo := range withDefaults {
		repo.Repository = strings.TrimSpace(repo.Repository)
		if repo.Repository == "" {
			continue
		}
		repo = normalizeToolRepository(repo, cwd)
		if seen[repo.ID] {
			continue
		}
		seen[repo.ID] = true
		normalized = append(normalized, repo)
	}
	sort.SliceStable(normalized, func(i, j int) bool {
		return strings.ToLower(normalized[i].Name) < strings.ToLower(normalized[j].Name)
	})
	return normalized
}

func defaultToolRepositories(cwd string) []ToolRepository {
	tools := []ToolRepository{
		{
			ID:          "builtin-nuclei",
			Name:        "Nuclei",
			Repository:  "https://github.com/projectdiscovery/nuclei.git",
			Category:    "Vulnerability scanning",
			Description: "Template-based vulnerability scanner for modern attack surface validation.",
			BuiltIn:     true,
		},
		{
			ID:          "builtin-httpx",
			Name:        "HTTPX",
			Repository:  "https://github.com/projectdiscovery/httpx.git",
			Category:    "HTTP probing",
			Description: "Fast HTTP toolkit for probing live hosts and collecting web metadata.",
			BuiltIn:     true,
		},
		{
			ID:          "builtin-subfinder",
			Name:        "Subfinder",
			Repository:  "https://github.com/projectdiscovery/subfinder.git",
			Category:    "Reconnaissance",
			Description: "Passive subdomain discovery tool for authorized reconnaissance.",
			BuiltIn:     true,
		},
		{
			ID:          "builtin-naabu",
			Name:        "Naabu",
			Repository:  "https://github.com/projectdiscovery/naabu.git",
			Category:    "Port scanning",
			Description: "Fast port scanner focused on reliable host and service discovery.",
			BuiltIn:     true,
		},
		{
			ID:          "builtin-katana",
			Name:        "Katana",
			Repository:  "https://github.com/projectdiscovery/katana.git",
			Category:    "Crawling",
			Description: "Next-generation crawling and spidering framework for web attack surface mapping.",
			BuiltIn:     true,
		},
		{
			ID:          "builtin-amass",
			Name:        "OWASP Amass",
			Repository:  "https://github.com/owasp-amass/amass.git",
			Category:    "Attack surface",
			Description: "In-depth DNS enumeration and external attack surface mapping.",
			BuiltIn:     true,
		},
		{
			ID:          "builtin-ffuf",
			Name:        "ffuf",
			Repository:  "https://github.com/ffuf/ffuf.git",
			Category:    "Fuzzing",
			Description: "Fast web fuzzer for content discovery and parameter testing.",
			BuiltIn:     true,
		},
		{
			ID:          "builtin-gowitness",
			Name:        "gowitness",
			Repository:  "https://github.com/sensepost/gowitness.git",
			Category:    "Screenshots",
			Description: "Website screenshot and reporting utility for web reconnaissance.",
			BuiltIn:     true,
		},
	}
	for i := range tools {
		tools[i] = normalizeToolRepository(tools[i], cwd)
	}
	return tools
}

func mergeToolRepositories(base, overrides []ToolRepository) []ToolRepository {
	merged := append([]ToolRepository(nil), base...)
	indexByKey := make(map[string]int)
	for i, repo := range merged {
		indexByKey[repo.ID] = i
		indexByKey[repo.Repository] = i
	}
	for _, repo := range overrides {
		key := repo.ID
		if key == "" {
			key = repo.Repository
		}
		if i, ok := indexByKey[key]; ok {
			if merged[i].Name == "" {
				merged[i].Name = repo.Name
			}
			if repo.Name != "" {
				merged[i].Name = repo.Name
			}
			if repo.LocalPath != "" {
				merged[i].LocalPath = repo.LocalPath
			}
			if repo.RepositoryPath != "" {
				merged[i].RepositoryPath = repo.RepositoryPath
			}
			if repo.IconPath != "" {
				merged[i].IconPath = repo.IconPath
			}
			if repo.IconData != "" {
				merged[i].IconData = repo.IconData
			}
			if repo.Category != "" {
				merged[i].Category = repo.Category
			}
			if repo.Description != "" {
				merged[i].Description = repo.Description
			}
			merged[i].Enabled = repo.Enabled
			merged[i].Installed = repo.Installed
			merged[i].LastUpdated = repo.LastUpdated
			merged[i].Error = repo.Error
			continue
		}
		merged = append(merged, repo)
		indexByKey[repo.ID] = len(merged) - 1
		indexByKey[repo.Repository] = len(merged) - 1
	}
	return merged
}

func mergeToolRepositoryMetadata(current, updated ToolRepository) ToolRepository {
	if updated.Name != "" {
		current.Name = updated.Name
	}
	if updated.Repository != "" {
		current.Repository = updated.Repository
	}
	if updated.LocalPath != "" {
		current.LocalPath = updated.LocalPath
	}
	if updated.RepositoryPath != "" {
		current.RepositoryPath = updated.RepositoryPath
	}
	if updated.IconPath != "" {
		current.IconPath = updated.IconPath
	}
	if updated.IconData != "" {
		current.IconData = updated.IconData
	}
	if updated.Category != "" {
		current.Category = updated.Category
	}
	if updated.Description != "" {
		current.Description = updated.Description
	}
	return current
}

func upsertToolRepository(repositories []ToolRepository, repo ToolRepository) []ToolRepository {
	for i := range repositories {
		if repositories[i].ID == repo.ID || repositories[i].Repository == repo.Repository {
			repositories[i] = repo
			return repositories
		}
	}
	return append(repositories, repo)
}

func toolRepositoryCommandName(repo ToolRepository) string {
	switch strings.TrimSpace(repo.ID) {
	case "builtin-nuclei":
		return "nuclei"
	case "builtin-httpx":
		return "httpx"
	case "builtin-subfinder":
		return "subfinder"
	case "builtin-naabu":
		return "naabu"
	case "builtin-katana":
		return "katana"
	case "builtin-amass":
		return "amass"
	case "builtin-ffuf":
		return "ffuf"
	case "builtin-gowitness":
		return "gowitness"
	}
	name := strings.ToLower(strings.TrimSpace(repo.Name))
	name = strings.TrimPrefix(name, "owasp ")
	name = strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '-'
	}, name)
	name = strings.Trim(name, "-_")
	if name == "" {
		name = strings.ToLower(repoNameFromURL(repo.Repository))
		name = strings.Map(func(r rune) rune {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
				return r
			}
			return '-'
		}, name)
		name = strings.Trim(name, "-_")
	}
	return name
}

func isAllowedToolRepository(repository string) bool {
	repository = strings.TrimSpace(repository)
	if repository == "" || strings.Contains(repository, "\x00") {
		return false
	}
	lower := strings.ToLower(repository)
	if strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "http://") ||
		strings.HasPrefix(lower, "ssh://") ||
		strings.HasPrefix(lower, "git://") ||
		strings.HasPrefix(lower, "git@") {
		return true
	}
	if strings.HasPrefix(repository, "/") || strings.HasPrefix(repository, "./") || strings.HasPrefix(repository, "../") {
		return true
	}
	return false
}

func repoNameFromURL(repository string) string {
	repository = strings.TrimSuffix(strings.TrimSpace(repository), "/")
	if repository == "" {
		return "security-tool"
	}
	base := filepath.Base(repository)
	base = strings.TrimSuffix(base, ".git")
	base = strings.TrimSpace(base)
	if base == "." || base == "/" || base == "" {
		return "security-tool"
	}
	return base
}

func stableRepoID(name, repository string) string {
	raw := strings.ToLower(strings.TrimSpace(name)) + "\x00" + strings.TrimSpace(repository)
	sum := sha1.Sum([]byte(raw))
	slug := strings.ToLower(repoNameFromURL(name))
	slug = strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '-'
	}, slug)
	slug = strings.Trim(slug, "-")
	if slug == "" {
		slug = "tool"
	}
	return fmt.Sprintf("%s-%x", slug, sum[:4])
}
