// Package catalog embeds the red-team tool adapter catalog and manages which
// adapter packs are installed into the global skills directory.
package catalog

import (
	"embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/expiol/pwnterm/internal/storage"
)

//go:embed catalog.json
var embeddedFS embed.FS

// InstallMethod describes one supported way to install the underlying binary.
type InstallMethod struct {
	Manager string `json:"manager"` // brew | apt | go | pipx | cargo | url
	Command string `json:"command"`
}

// UsageExample is a safe, copy-pasteable invocation pattern.
type UsageExample struct {
	Title   string `json:"title"`
	Command string `json:"command"`
}

// Pack is one embedded tool adapter: metadata, install recipes and operating
// guidance for the agent.
type Pack struct {
	Name          string          `json:"name"`
	Category      string          `json:"category"`
	Summary       string          `json:"summary"`
	Homepage      string          `json:"homepage,omitempty"`
	Tags          []string        `json:"tags,omitempty"`
	Risk          string          `json:"risk"` // low | medium | high
	RequiresScope bool            `json:"requires_scope"`
	Install       []InstallMethod `json:"install,omitempty"`
	Verify        string          `json:"verify,omitempty"`
	Usage         []UsageExample  `json:"usage,omitempty"`
	Adapter       string          `json:"adapter"`
}

// Catalog is the merged view of embedded and user-provided packs.
type Catalog struct {
	Version int    `json:"version"`
	Packs   []Pack `json:"packs"`
}

// Load reads the embedded catalog and merges custom packs from
// <home>/tools/catalog.d/*.json (later definitions override earlier ones).
func Load() (*Catalog, error) {
	raw, err := embeddedFS.ReadFile("catalog.json")
	if err != nil {
		return nil, fmt.Errorf("read embedded catalog: %w", err)
	}
	var cat Catalog
	if err := json.Unmarshal(raw, &cat); err != nil {
		return nil, fmt.Errorf("parse embedded catalog: %w", err)
	}
	byName := make(map[string]Pack, len(cat.Packs))
	for _, p := range cat.Packs {
		p.Name = strings.ToLower(strings.TrimSpace(p.Name))
		byName[p.Name] = p
	}
	customDir := filepath.Join(storage.Current().ToolsDir, "catalog.d")
	if entries, err := os.ReadDir(customDir); err == nil {
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
				continue
			}
			data, err := os.ReadFile(filepath.Join(customDir, entry.Name()))
			if err != nil {
				continue
			}
			var custom Catalog
			if err := json.Unmarshal(data, &custom); err != nil {
				continue
			}
			for _, p := range custom.Packs {
				name := strings.ToLower(strings.TrimSpace(p.Name))
				if name == "" {
					continue
				}
				p.Name = name
				byName[name] = p
			}
		}
	}
	cat.Packs = cat.Packs[:0]
	for _, p := range byName {
		cat.Packs = append(cat.Packs, p)
	}
	sort.Slice(cat.Packs, func(i, j int) bool {
		if cat.Packs[i].Category != cat.Packs[j].Category {
			return cat.Packs[i].Category < cat.Packs[j].Category
		}
		return cat.Packs[i].Name < cat.Packs[j].Name
	})
	return &cat, nil
}

// Categories returns the distinct categories in display order.
func (c *Catalog) Categories() []string {
	return []string{"recon", "web", "vuln", "creds", "ad", "cloud", "exploit", "utility"}
}

// Find returns a pack by name (case-insensitive).
func (c *Catalog) Find(name string) (Pack, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	for _, p := range c.Packs {
		if p.Name == name {
			return p, true
		}
	}
	return Pack{}, false
}

// Search matches name, category, tags, summary and adapter text.
func (c *Catalog) Search(query string) []Pack {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return append([]Pack(nil), c.Packs...)
	}
	terms := strings.Fields(q)
	var out []Pack
	for _, p := range c.Packs {
		haystack := strings.ToLower(strings.Join([]string{
			p.Name, p.Category, p.Summary, strings.Join(p.Tags, " "), p.Adapter,
		}, " "))
		matched := true
		for _, term := range terms {
			if !strings.Contains(haystack, term) {
				matched = false
				break
			}
		}
		if matched {
			out = append(out, p)
		}
	}
	return out
}

// CatalogSummary renders a compact listing for prompts and tool descriptions.
func (c *Catalog) CatalogSummary() string {
	var b strings.Builder
	for _, cat := range c.Categories() {
		var names []string
		for _, p := range c.Packs {
			if p.Category == cat {
				names = append(names, p.Name)
			}
		}
		if len(names) > 0 {
			fmt.Fprintf(&b, "- %s: %s\n", cat, strings.Join(names, ", "))
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

// SkillMarkdown renders a pack as an agent SKILL.md document.
func (p Pack) SkillMarkdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "---\nname: %s\ndescription: %s\n---\n\n", p.Name, p.Summary)
	fmt.Fprintf(&b, "# %s adapter\n\n", p.Name)
	fmt.Fprintf(&b, "- Category: %s\n- Risk: %s\n- Requires authorized scope: %v\n", p.Category, p.Risk, p.RequiresScope)
	if p.Homepage != "" {
		fmt.Fprintf(&b, "- Homepage: %s\n", p.Homepage)
	}
	fmt.Fprintf(&b, "- Verify installation: `%s`\n\n", p.Verify)
	b.WriteString("## Operating guidance\n\n")
	b.WriteString(p.Adapter)
	b.WriteString("\n\n")
	if len(p.Usage) > 0 {
		b.WriteString("## Usage patterns\n\n")
		for _, u := range p.Usage {
			fmt.Fprintf(&b, "- %s:\n  ```sh\n  %s\n  ```\n", u.Title, u.Command)
		}
		b.WriteString("\n")
	}
	if len(p.Install) > 0 {
		b.WriteString("## Installation recipes\n\n")
		for _, m := range p.Install {
			fmt.Fprintf(&b, "- %s: `%s`\n", m.Manager, m.Command)
		}
		b.WriteString("\n")
	}
	b.WriteString("## Evidence discipline\n\n")
	b.WriteString("- Confirm the binary with `command -v` and the verify command before trusting cached paths.\n")
	b.WriteString("- Keep command output bounded; save raw output to the workspace or a scratch file when it matters as evidence.\n")
	b.WriteString("- Record reproducible findings with target, request/command, response/output and remediation.\n")
	return b.String()
}
