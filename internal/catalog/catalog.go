// Package catalog embeds the red-team tool adapter catalog and manages which
// adapter packs are installed into the global skills directory.
package catalog

import (
	"embed"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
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

// Catalog is the embedded tool adapter catalog.
type Catalog struct {
	Version int    `json:"version"`
	Packs   []Pack `json:"packs"`
}

// Load reads only the embedded catalog.
//
// v3.3 plugin core: the legacy <home>/tools/catalog.d/*.json auto-merge was
// removed. Those files were unverified, unversioned and could inject arbitrary
// adapter guidance / install recipes into model-visible packs without any
// operator approval or hash pin. Unreviewed custom adapters must now be
// installed as signed/hashed plugin packages (`pwnterm plugin install`).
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

// BinaryCandidates returns the ordered list of executable names on PATH that
// prove this catalog pack's underlying CLI binary is available on the host.
func (p Pack) BinaryCandidates() []string {
	seen := make(map[string]bool, 6)
	var out []string
	add := func(raw string) {
		cand := strings.TrimSpace(raw)
		if cand == "" || seen[cand] {
			return
		}
		seen[cand] = true
		out = append(out, cand)
	}

	normName := strings.ToLower(strings.TrimSpace(p.Name))
	switch normName {
	case "netexec":
		add("nxc")
		add("netexec")
	case "impacket":
		add("impacket-smbexec")
		add("impacket-secretsdump")
		add("secretsdump.py")
		add("smbexec.py")
	case "metasploit":
		add("msfconsole")
	case "jwt_tool":
		add("jwt_tool")
		add("jwt_tool.py")
	case "testssl":
		add("testssl")
		add("testssl.sh")
	case "enum4linux-ng":
		add("enum4linux-ng")
		add("enum4linux-ng.py")
	case "scoutsuite":
		add("scout")
		add("scoutsuite")
	}

	if fields := strings.Fields(p.Verify); len(fields) > 0 {
		first := fields[0]
		if first == "sudo" && len(fields) > 1 {
			first = fields[1]
		}
		switch first {
		case "python", "python3", "sh", "bash", "env":
			// Interpreter wrapper (e.g. `python3 -m jwt_tool -h`); do not treat python3 as the pack binary.
		default:
			add(first)
		}
	}
	if normName != "impacket" && normName != "metasploit" {
		add(normName)
	}
	return out
}

// LookPathWithSupplemental resolves an executable across PATH plus the same
// supplemental user/package-manager bin directories used by Bash's managed
// CommandEnvironment ($GOBIN, $GOPATH/bin, ~/go/bin, ~/.local/bin, ~/.cargo/bin,
// and standard Homebrew / /usr/local bin dirs unless PWNTERM_STRICT_PATH=1).
func LookPathWithSupplemental(file string) (string, error) {
	file = strings.TrimSpace(file)
	if file == "" {
		return "", exec.ErrNotFound
	}
	if resolved, err := exec.LookPath(file); err == nil && strings.TrimSpace(resolved) != "" {
		return resolved, nil
	}
	if os.Getenv("PWNTERM_STRICT_PATH") == "1" {
		return "", exec.ErrNotFound
	}
	for _, dir := range supplementalToolBinDirs() {
		if resolved, ok := lookExecutableInDir(dir, file); ok {
			return resolved, nil
		}
	}
	return "", exec.ErrNotFound
}

func supplementalToolBinDirs() []string {
	var dirs []string
	seen := make(map[string]bool, 12)
	add := func(dir string) {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			return
		}
		clean := filepath.Clean(dir)
		if seen[clean] {
			return
		}
		seen[clean] = true
		dirs = append(dirs, clean)
	}
	add(os.Getenv("GOBIN"))
	for _, gp := range filepath.SplitList(os.Getenv("GOPATH")) {
		if strings.TrimSpace(gp) != "" {
			add(filepath.Join(gp, "bin"))
		}
	}
	home := strings.TrimSpace(os.Getenv("HOME"))
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	if home != "" {
		add(filepath.Join(home, "go", "bin"))
		add(filepath.Join(home, ".local", "bin"))
		add(filepath.Join(home, ".cargo", "bin"))
	}
	if runtime.GOOS == "darwin" {
		add("/opt/homebrew/bin")
		add("/opt/homebrew/sbin")
		add("/usr/local/bin")
		add("/usr/local/sbin")
	} else if runtime.GOOS != "windows" {
		add("/usr/local/bin")
		add("/usr/local/sbin")
	}
	return dirs
}

func lookExecutableInDir(dir, file string) (string, bool) {
	candidates := []string{filepath.Join(dir, file)}
	if runtime.GOOS == "windows" {
		for _, ext := range []string{".exe", ".cmd", ".bat"} {
			candidates = append(candidates, filepath.Join(dir, file+ext))
		}
	}
	for _, cand := range candidates {
		info, err := os.Stat(cand)
		if err != nil || info.IsDir() {
			continue
		}
		if runtime.GOOS == "windows" || info.Mode()&0o111 != 0 {
			return cand, true
		}
	}
	return "", false
}

// DetectBinary checks whether any executable candidate for p is currently on
// PATH or in PwnTerm's managed supplemental tool bin directories.
func (p Pack) DetectBinary() (binaryName, binaryPath string, found bool) {
	return p.DetectBinaryWith(LookPathWithSupplemental)
}

// DetectBinaryWith checks binary availability using a caller-supplied LookPath
// function (used for deterministic testing without mutating process PATH).
func (p Pack) DetectBinaryWith(lookPath func(string) (string, error)) (binaryName, binaryPath string, found bool) {
	if lookPath == nil {
		lookPath = LookPathWithSupplemental
	}
	for _, cand := range p.BinaryCandidates() {
		if resolved, err := lookPath(cand); err == nil && strings.TrimSpace(resolved) != "" {
			return cand, resolved, true
		}
	}
	return "", "", false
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

// CatalogSummaryWithHostStatus renders the compact category listing annotated
// with `*` on packs whose binary is currently available on PATH, so the agent
// knows upfront which external CLIs are ready vs installable via tool_install.
func (c *Catalog) CatalogSummaryWithHostStatus() string {
	return c.CatalogSummaryWithLookPath(LookPathWithSupplemental)
}

// CatalogSummaryWithLookPath renders CatalogSummaryWithHostStatus using lookPath.
func (c *Catalog) CatalogSummaryWithLookPath(lookPath func(string) (string, error)) string {
	if c == nil || len(c.Packs) == 0 {
		return ""
	}
	var b strings.Builder
	for _, cat := range c.Categories() {
		var names []string
		for _, p := range c.Packs {
			if p.Category != cat {
				continue
			}
			label := p.Name
			if _, _, ok := p.DetectBinaryWith(lookPath); ok {
				label += "*"
			}
			names = append(names, label)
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
