package memory

import (
	"autopentest-go/internal/storage"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const defaultRuleBudgetTokens = 2000

type filesystemRuleStore struct {
	counter TokenCounter
	homeDir string
}

func newFilesystemRuleStore(counter TokenCounter) *filesystemRuleStore {
	if counter == nil {
		counter = roughTokenCounter{}
	}
	return &filesystemRuleStore{counter: counter, homeDir: storage.Current().Home}
}

func (s *filesystemRuleStore) LoadRules(_ context.Context, req RuleLoadRequest) (RuleBundle, error) {
	if s == nil {
		return RuleBundle{}, nil
	}
	budget := req.TokenBudget
	if budget <= 0 {
		budget = defaultRuleBudgetTokens
	}
	includeHome := req.IncludeHome || (!req.IncludeHome && !req.IncludeRepo && len(req.ExplicitPath) == 0)
	includeRepo := req.IncludeRepo || (!req.IncludeHome && !req.IncludeRepo && len(req.ExplicitPath) == 0)
	var paths []rulePath
	if includeHome {
		paths = append(paths, rulePath{path: filepath.Join(s.homeDir, "rules", "global.md"), source: RuleSourceGlobal})
	}
	if inline := strings.TrimSpace(req.InlineRules); inline != "" {
		paths = append(paths, rulePath{
			path:    "settings:memory.humanRules",
			source:  RuleSourceSettings,
			content: inline,
		})
	}
	if includeRepo {
		paths = append(paths, discoverProjectRules(s.homeDir, req.Cwd)...)
	}
	for _, path := range req.ExplicitPath {
		paths = append(paths, rulePath{path: path, source: RuleSourcePath})
	}
	return s.loadPathBundle(paths, budget), nil
}

type rulePath struct {
	path    string
	source  string
	content string
}

func discoverProjectRules(homeDir, cwd string) []rulePath {
	clean := strings.TrimSpace(cwd)
	if clean == "" {
		clean, _ = os.Getwd()
	}
	clean, _ = filepath.Abs(clean)
	repoRoot := findRepoRoot(clean)
	if repoRoot == "" {
		repoRoot = clean
	}
	var paths []rulePath
	projectRulesDir := storage.New(homeDir).Project(repoRoot).RulesDir
	if files, err := filepath.Glob(filepath.Join(projectRulesDir, "*.md")); err == nil {
		sort.Strings(files)
		for _, file := range files {
			paths = append(paths, rulePath{path: file, source: RuleSourceProject})
		}
	}
	segments := pathChain(repoRoot, clean)
	for _, dir := range segments {
		paths = append(paths, rulePath{path: filepath.Join(dir, "AGENTS.md"), source: RuleSourceProject})
	}
	return paths
}

func (s *filesystemRuleStore) loadPathBundle(paths []rulePath, budget int) RuleBundle {
	seen := make(map[string]bool)
	var out RuleBundle
	var builder strings.Builder
	for _, item := range paths {
		if item.path == "" {
			continue
		}
		if item.content == "" {
			abs, err := filepath.Abs(item.path)
			if err == nil {
				item.path = abs
			}
		}
		if seen[item.path] {
			continue
		}
		seen[item.path] = true
		content := strings.TrimSpace(item.content)
		if content == "" {
			data, err := os.ReadFile(item.path)
			if err != nil {
				if !errors.Is(err, os.ErrNotExist) {
					out.Degraded = true
					out.Reason = appendReason(out.Reason, fmt.Sprintf("read %s: %v", item.path, err))
				}
				continue
			}
			content = strings.TrimSpace(string(data))
		}
		if content == "" {
			continue
		}
		header := fmt.Sprintf("\n<rule source=%q path=%q>\n", item.source, item.path)
		footer := "\n</rule>\n"
		remaining := budget - out.TokenEstimate - s.counter.CountText(header+footer)
		if remaining <= 0 {
			out.Degraded = true
			out.Reason = appendReason(out.Reason, "human rules truncated by token budget")
			break
		}
		truncated := false
		text := content
		tokens := s.counter.CountText(text)
		if tokens > remaining {
			text = truncateTextByTokens(text, remaining)
			tokens = s.counter.CountText(text)
			truncated = true
			out.Degraded = true
			out.Reason = appendReason(out.Reason, "human rules truncated by token budget")
		}
		builder.WriteString(header)
		builder.WriteString(text)
		builder.WriteString(footer)
		out.TokenEstimate += s.counter.CountText(header+footer) + tokens
		out.Files = append(out.Files, RuleFile{
			Path:          item.path,
			Source:        item.source,
			Content:       text,
			TokenEstimate: tokens,
			Truncated:     truncated,
		})
		if out.TokenEstimate >= budget {
			break
		}
	}
	if len(out.Files) > 0 {
		out.Text = strings.TrimSpace("<human_rules>\n" + strings.TrimSpace(builder.String()) + "\n</human_rules>")
		out.TokenEstimate = s.counter.CountText(out.Text)
	}
	return out
}

func findRepoRoot(cwd string) string {
	dir := cwd
	for {
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

func pathChain(root, cwd string) []string {
	root, _ = filepath.Abs(root)
	cwd, _ = filepath.Abs(cwd)
	var chain []string
	dir := root
	chain = append(chain, dir)
	rel, err := filepath.Rel(root, cwd)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return chain
	}
	for _, part := range strings.Split(rel, string(os.PathSeparator)) {
		if part == "" || part == "." {
			continue
		}
		dir = filepath.Join(dir, part)
		chain = append(chain, dir)
	}
	return chain
}

func truncateTextByTokens(text string, budget int) string {
	if budget <= 0 {
		return ""
	}
	words := strings.Fields(text)
	if len(words) <= budget {
		return text
	}
	return strings.Join(words[:budget], " ") + "\n[truncated]"
}
