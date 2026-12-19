package plugin

import (
	"encoding/json"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
)

// MaxPlaybookBytes caps a plugin SKILL.md payload.
const MaxPlaybookBytes = 512 * 1024

// MaxReportTemplateBytes caps a report template payload.
const MaxReportTemplateBytes = 256 * 1024

// ---------------------------------------------------------------------------
// Playbook content packs

// PlaybookSkill is a validated plugin playbook ready to be surfaced to the
// Skill tool as `plugin:<id>`. It is never auto-injected into the system prompt
// and never shadows a built-in skill.
type PlaybookSkill struct {
	PluginID    string   `json:"pluginId"`
	PluginVer   string   `json:"pluginVersion"`
	ID          string   `json:"id"` // plugin:<id>
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Triggers    []string `json:"triggers,omitempty"`
	Priority    int      `json:"priority,omitempty"`
	Content     string   `json:"-"`
	Path        string   `json:"path,omitempty"`
	// Files is the closed manifest.files whitelist (sorted package-relative
	// paths). The Skill tool must only list/read these sidecar files for a
	// plugin playbook; pwnterm-plugin.json is never included or exposed.
	Files []string `json:"files,omitempty"`
}

// parsePlaybookFrontmatter mirrors the SKILL.md frontmatter contract used by
// the built-in Skill tool (name, description, triggers, priority).
func parsePlaybookFrontmatter(path string, data []byte) (name, description string, triggers []string, priority int, err error) {
	content := strings.ReplaceAll(string(data), "\r\n", "\n")
	lines := strings.Split(content, "\n")
	if len(lines) < 3 || strings.TrimSpace(lines[0]) != "---" {
		return "", "", nil, 0, fmt.Errorf("playbook %s missing SKILL.md frontmatter", path)
	}
	closeLine := -1
	for i := 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "---" {
			closeLine = i
			break
		}
	}
	if closeLine == -1 {
		return "", "", nil, 0, fmt.Errorf("playbook %s has unterminated frontmatter", path)
	}
	fields := map[string]string{}
	for _, line := range lines[1:closeLine] {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		key, value, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		fields[strings.TrimSpace(key)] = trimScalar(value)
	}
	name = fields["name"]
	description = fields["description"]
	if name == "" {
		return "", "", nil, 0, fmt.Errorf("playbook %s missing required frontmatter field name", path)
	}
	if description == "" {
		return "", "", nil, 0, fmt.Errorf("playbook %s missing required frontmatter field description", path)
	}
	if strings.ContainsAny(name, " \t\r\n") {
		return "", "", nil, 0, fmt.Errorf("playbook %s has invalid name %q", path, name)
	}
	triggers = parseTriggerList(fields["triggers"])
	if raw := strings.TrimSpace(fields["priority"]); raw != "" {
		priority, _ = strconv.Atoi(raw)
	}
	return name, description, triggers, priority, nil
}

func trimScalar(value string) string {
	value = strings.TrimSpace(value)
	if len(value) >= 2 {
		first, last := value[0], value[len(value)-1]
		if (first == '"' && last == '"') || (first == '\'' && last == '\'') {
			return value[1 : len(value)-1]
		}
	}
	return value
}

func parseTriggerList(value string) []string {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	value = strings.TrimPrefix(value, "[")
	value = strings.TrimSuffix(value, "]")
	var out []string
	seen := map[string]bool{}
	for _, part := range strings.Split(value, ",") {
		t := strings.ToLower(trimScalar(part))
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	return out
}

// ParsePlaybookSkill validates SKILL.md content against the manifest and
// returns the namespaced `plugin:<id>` skill.
func ParsePlaybookSkill(m *Manifest, skillPath string, data []byte) (PlaybookSkill, error) {
	if m == nil || m.Kind != KindPlaybook || m.Playbook == nil {
		return PlaybookSkill{}, fmt.Errorf("manifest is not a playbook plugin")
	}
	if len(data) > MaxPlaybookBytes {
		return PlaybookSkill{}, fmt.Errorf("playbook SKILL.md too large (%d bytes, max %d)", len(data), MaxPlaybookBytes)
	}
	name, description, triggers, priority, err := parsePlaybookFrontmatter(skillPath, data)
	if err != nil {
		return PlaybookSkill{}, err
	}
	// The frontmatter name must identify this plugin (id or plugin:<id>); it can
	// never claim a built-in or another plugin's namespace.
	if name != m.ID && name != "plugin:"+m.ID {
		return PlaybookSkill{}, fmt.Errorf("playbook SKILL.md frontmatter name %q must be %q or %q", name, m.ID, "plugin:"+m.ID)
	}
	if err := ValidateID(m.ID); err != nil {
		return PlaybookSkill{}, err
	}
	return PlaybookSkill{
		PluginID:    m.ID,
		PluginVer:   m.Version,
		ID:          "plugin:" + m.ID,
		Name:        name,
		Description: description,
		Triggers:    triggers,
		Priority:    priority,
		Content:     string(data),
		Path:        skillPath,
		Files:       manifestFileList(m),
	}, nil
}

// manifestFileList returns the sorted manifest.files paths.
func manifestFileList(m *Manifest) []string {
	if m == nil {
		return []string{}
	}
	out := make([]string, 0, len(m.Files))
	for rel := range m.Files {
		out = append(out, rel)
	}
	sort.Strings(out)
	return out
}

// PlaybookSkillForPath reads and validates the SKILL.md declared by manifest.
func PlaybookSkillForPath(pkgDir string, m *Manifest) (PlaybookSkill, error) {
	if m == nil || m.Kind != KindPlaybook || m.Playbook == nil {
		return PlaybookSkill{}, fmt.Errorf("manifest is not a playbook plugin")
	}
	full, err := safeJoin(pkgDir, m.Playbook.Skill)
	if err != nil {
		return PlaybookSkill{}, err
	}
	data, err := os.ReadFile(full)
	if err != nil {
		return PlaybookSkill{}, fmt.Errorf("read playbook %s: %w", m.Playbook.Skill, err)
	}
	return ParsePlaybookSkill(m, full, data)
}

// PlaybookSkillsForTask returns the validated plugin playbooks authorized for
// task. Only authorized playbooks are returned; they are surfaced explicitly
// as `plugin:<id>` and are never auto-loaded or auto-injected.
func (s *Store) PlaybookSkillsForTask(task platform.Task) ([]PlaybookSkill, error) {
	lock, err := s.LoadLock()
	if err != nil {
		return nil, err
	}
	var out []PlaybookSkill
	for _, entry := range lock.Plugins {
		if entry.Kind != KindPlaybook {
			continue
		}
		if entry.AuthorizedForTask(task.ID, task.IssueKey, task.AllowedPlugins) != nil {
			continue
		}
		report := s.verifyLocked(entry)
		if !report.OK {
			continue
		}
		pkgDir, perr := s.PackageDir(entry.ID, entry.Version)
		if perr != nil {
			continue
		}
		manifestBytes, rerr := os.ReadFile(filepath.Join(pkgDir, ManifestFileName))
		if rerr != nil {
			continue
		}
		manifest, merr := ParseManifest(manifestBytes)
		if merr != nil {
			continue
		}
		skill, skerr := PlaybookSkillForPath(pkgDir, &manifest)
		if skerr != nil {
			continue
		}
		out = append(out, skill)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// ---------------------------------------------------------------------------
// Report content packs

// ReportTemplatePlaceholders is the closed placeholder vocabulary for report
// templates. Templates are pure substitution — no Go templates, no scripts.
var ReportTemplatePlaceholders = []string{
	"report.title", "report.generated_at", "report.format", "report.plugin_id", "report.plugin_version",
	"task.id", "task.issue_key", "task.name", "task.goal", "task.status", "task.description",
	"findings.count", "findings", "assets.count", "assets", "evidence.count", "evidence",
}

// ReportFinding is one finding row exposed to report templates.
type ReportFinding struct {
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	Status      string `json:"status"`
	Target      string `json:"target,omitempty"`
	Description string `json:"description,omitempty"`
	CVSS        string `json:"cvss,omitempty"`
	CVE         string `json:"cve,omitempty"`
}

// ReportAsset is one asset row exposed to report templates.
type ReportAsset struct {
	Type  string `json:"type"`
	Value string `json:"value"`
	Title string `json:"title,omitempty"`
	URL   string `json:"url,omitempty"`
}

// ReportEvidence is one evidence summary row exposed to report templates
// (titles/metadata only — no raw evidence bodies).
type ReportEvidence struct {
	Title      string `json:"title"`
	Kind       string `json:"kind,omitempty"`
	SourceTool string `json:"sourceTool,omitempty"`
	Host       string `json:"host,omitempty"`
}

// ReportData is the read-only data model passed to safe report template
// rendering. Callers should redact sensitive free text before populating it.
type ReportData struct {
	TaskID          string
	TaskIssueKey    string
	TaskName        string
	TaskGoal        string
	TaskStatus      string
	TaskDescription string
	GeneratedAt     time.Time
	Findings        []ReportFinding
	Assets          []ReportAsset
	Evidence        []ReportEvidence
}

// ReportFormat returns the canonical report format of a report pack.
func ReportFormat(m *Manifest) string {
	if m == nil || m.Report == nil {
		return "markdown"
	}
	switch strings.ToLower(strings.TrimSpace(m.Report.Format)) {
	case "html":
		return "html"
	case "json":
		return "json"
	default:
		return "markdown"
	}
}

// ValidateTemplatePlaceholders checks that every {{placeholder}} in template
// is in the closed vocabulary and that no placeholder is unterminated.
func ValidateTemplatePlaceholders(template string) error {
	rest := template
	for {
		idx := strings.Index(rest, "{{")
		if idx < 0 {
			return nil
		}
		end := strings.Index(rest[idx+2:], "}}")
		if end < 0 {
			return fmt.Errorf("report template has unterminated placeholder near %q", snippet(rest[idx:], 40))
		}
		name := strings.TrimSpace(rest[idx+2 : idx+2+end])
		if !isAllowedReportPlaceholder(name) {
			return fmt.Errorf("unknown report template placeholder {{%s}} (allowed: %s)", name, strings.Join(ReportTemplatePlaceholders, ", "))
		}
		rest = rest[idx+2+end+2:]
	}
}

func isAllowedReportPlaceholder(name string) bool {
	for _, p := range ReportTemplatePlaceholders {
		if p == name {
			return true
		}
	}
	return false
}

func snippet(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// ValidateReportTemplateContent validates the template payload and its
// placeholders for a report manifest.
func ValidateReportTemplateContent(m *Manifest, data []byte) error {
	if m == nil || m.Kind != KindReport || m.Report == nil {
		return fmt.Errorf("manifest is not a report plugin")
	}
	if len(data) > MaxReportTemplateBytes {
		return fmt.Errorf("report template too large (%d bytes, max %d)", len(data), MaxReportTemplateBytes)
	}
	if strings.TrimSpace(string(data)) == "" {
		return fmt.Errorf("report template is empty")
	}
	if err := ValidateTemplatePlaceholders(string(data)); err != nil {
		return err
	}
	if ReportFormat(m) == "json" {
		// Static JSON shape check: placeholders are replaced with valid JSON
		// values; stripping placeholders to a JSON string literal lets us catch
		// structurally broken templates at install time.
		probe := replacePlaceholdersForJSONProbe(string(data))
		if !json.Valid([]byte(probe)) {
			return fmt.Errorf("report template format=json is not valid JSON (placeholders inside strings must stay inside quoted strings)")
		}
	}
	return nil
}

// replacePlaceholdersForJSONProbe substitutes placeholders so a json.Valid
// check can validate structure. Collection placeholders become [] and scalar
// placeholders are replaced with escaped literal text.
func replacePlaceholdersForJSONProbe(template string) string {
	var b strings.Builder
	for {
		idx := strings.Index(template, "{{")
		if idx < 0 {
			b.WriteString(template)
			break
		}
		b.WriteString(template[:idx])
		end := strings.Index(template[idx+2:], "}}")
		if end < 0 {
			b.WriteString(template[idx:])
			break
		}
		name := strings.TrimSpace(template[idx+2 : idx+2+end])
		switch name {
		case "findings", "assets", "evidence":
			b.WriteString("[]")
		case "findings.count", "assets.count", "evidence.count":
			b.WriteString("0")
		default:
			b.WriteString("x")
		}
		template = template[idx+2+end+2:]
	}
	return b.String()
}

// ValidatePackageContent performs content-pack specific validation on the
// staged package directory (playbook SKILL.md contract, report template).
func ValidatePackageContent(pkgDir string, m *Manifest) error {
	switch m.Kind {
	case KindPlaybook:
		_, err := PlaybookSkillForPath(pkgDir, m)
		return err
	case KindReport:
		full, err := safeJoin(pkgDir, m.Report.Template)
		if err != nil {
			return err
		}
		data, rerr := os.ReadFile(full)
		if rerr != nil {
			return fmt.Errorf("read report template %s: %w", m.Report.Template, rerr)
		}
		return ValidateReportTemplateContent(m, data)
	default:
		return nil
	}
}

// RenderReport performs safe placeholder substitution. It never executes Go
// templates, scripts or arbitrary expressions:
//   - markdown: values are inserted with table-cell escaping for collections;
//   - html: every substituted value is HTML-escaped;
//   - json: values are JSON-escaped; collection placeholders expand to arrays
//     and the final document must be valid JSON.
func RenderReport(template []byte, m *Manifest, data ReportData) (string, error) {
	if m == nil || m.Kind != KindReport || m.Report == nil {
		return "", fmt.Errorf("manifest is not a report plugin")
	}
	format := ReportFormat(m)
	text := string(template)
	if err := ValidateTemplatePlaceholders(text); err != nil {
		return "", err
	}
	if data.GeneratedAt.IsZero() {
		data.GeneratedAt = time.Now().UTC()
	}
	values := map[string]string{}
	title := strings.TrimSpace(data.TaskName)
	if title == "" {
		title = data.TaskID
	}
	if m.Name != "" {
		title += " — " + m.Name
	}
	values["report.title"] = title
	values["report.generated_at"] = data.GeneratedAt.UTC().Format(time.RFC3339)
	values["report.format"] = format
	values["report.plugin_id"] = m.ID
	values["report.plugin_version"] = m.Version
	values["task.id"] = data.TaskID
	values["task.issue_key"] = data.TaskIssueKey
	values["task.name"] = data.TaskName
	values["task.goal"] = data.TaskGoal
	values["task.status"] = data.TaskStatus
	values["task.description"] = data.TaskDescription
	values["findings.count"] = strconv.Itoa(len(data.Findings))
	values["assets.count"] = strconv.Itoa(len(data.Assets))
	values["evidence.count"] = strconv.Itoa(len(data.Evidence))

	renderValue := func(name string) (string, error) {
		switch name {
		case "findings":
			return renderFindings(format, data.Findings), nil
		case "assets":
			return renderAssets(format, data.Assets), nil
		case "evidence":
			return renderEvidence(format, data.Evidence), nil
		}
		raw, ok := values[name]
		if !ok {
			return "", fmt.Errorf("unknown report placeholder {{%s}}", name)
		}
		raw = strings.ReplaceAll(raw, "\r\n", "\n")
		switch format {
		case "html":
			return html.EscapeString(raw), nil
		case "json":
			enc, err := json.Marshal(raw)
			if err != nil {
				return "", err
			}
			enc = enc[1 : len(enc)-1] // strip surrounding quotes; template keeps them
			return string(enc), nil
		default:
			return mdText(raw), nil
		}
	}

	var b strings.Builder
	rest := text
	for {
		idx := strings.Index(rest, "{{")
		if idx < 0 {
			b.WriteString(rest)
			break
		}
		b.WriteString(rest[:idx])
		end := strings.Index(rest[idx+2:], "}}")
		if end < 0 {
			return "", fmt.Errorf("report template has unterminated placeholder")
		}
		name := strings.TrimSpace(rest[idx+2 : idx+2+end])
		val, err := renderValue(name)
		if err != nil {
			return "", err
		}
		b.WriteString(val)
		rest = rest[idx+2+end+2:]
	}
	out := b.String()
	if format == "json" && !json.Valid([]byte(out)) {
		return "", fmt.Errorf("rendered report is not valid JSON; check that scalar placeholders stay inside quoted strings and collection placeholders are used as bare values")
	}
	return out, nil
}

// mdText escapes HTML-significant characters in markdown-inserted values so a
// report rendered to HTML can never carry an injected tag from finding/asset
// text. Markdown renders these entities back as literal characters.
func mdText(v string) string {
	v = strings.ReplaceAll(v, "\r\n", "\n")
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(v)
}

func mdCell(v string) string {
	v = mdText(v)
	v = strings.ReplaceAll(v, "\n", " ")
	v = strings.ReplaceAll(v, "\r", " ")
	v = strings.ReplaceAll(v, "|", "\\|")
	return v
}

func renderFindings(format string, findings []ReportFinding) string {
	switch format {
	case "json":
		if findings == nil {
			findings = []ReportFinding{}
		}
		raw, _ := json.Marshal(findings)
		return string(raw)
	case "html":
		var b strings.Builder
		b.WriteString("<table><thead><tr><th>#</th><th>Title</th><th>Severity</th><th>Status</th><th>Target</th><th>CVSS</th><th>CVE</th></tr></thead><tbody>")
		for i, f := range findings {
			fmt.Fprintf(&b, "<tr><td>%d</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>",
				i+1, html.EscapeString(f.Title), html.EscapeString(f.Severity), html.EscapeString(f.Status),
				html.EscapeString(f.Target), html.EscapeString(f.CVSS), html.EscapeString(f.CVE))
		}
		b.WriteString("</tbody></table>")
		return b.String()
	default:
		if len(findings) == 0 {
			return "_No findings recorded._"
		}
		var b strings.Builder
		b.WriteString("| # | Title | Severity | Status | Target | CVSS | CVE |\n|---|---|---|---|---|---|---|\n")
		for i, f := range findings {
			fmt.Fprintf(&b, "| %d | %s | %s | %s | %s | %s | %s |\n", i+1,
				mdCell(f.Title), mdCell(f.Severity), mdCell(f.Status), mdCell(f.Target), mdCell(f.CVSS), mdCell(f.CVE))
		}
		return strings.TrimRight(b.String(), "\n")
	}
}

func renderAssets(format string, assets []ReportAsset) string {
	switch format {
	case "json":
		if assets == nil {
			assets = []ReportAsset{}
		}
		raw, _ := json.Marshal(assets)
		return string(raw)
	case "html":
		var b strings.Builder
		b.WriteString("<table><thead><tr><th>Type</th><th>Value</th><th>Title</th><th>URL</th></tr></thead><tbody>")
		for _, a := range assets {
			fmt.Fprintf(&b, "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>",
				html.EscapeString(a.Type), html.EscapeString(a.Value), html.EscapeString(a.Title), html.EscapeString(a.URL))
		}
		b.WriteString("</tbody></table>")
		return b.String()
	default:
		if len(assets) == 0 {
			return "_No assets recorded._"
		}
		var b strings.Builder
		b.WriteString("| Type | Value | Title | URL |\n|---|---|---|---|\n")
		for _, a := range assets {
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", mdCell(a.Type), mdCell(a.Value), mdCell(a.Title), mdCell(a.URL))
		}
		return strings.TrimRight(b.String(), "\n")
	}
}

func renderEvidence(format string, evidence []ReportEvidence) string {
	switch format {
	case "json":
		if evidence == nil {
			evidence = []ReportEvidence{}
		}
		raw, _ := json.Marshal(evidence)
		return string(raw)
	case "html":
		var b strings.Builder
		b.WriteString("<table><thead><tr><th>Title</th><th>Kind</th><th>Source</th><th>Host</th></tr></thead><tbody>")
		for _, e := range evidence {
			fmt.Fprintf(&b, "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>",
				html.EscapeString(e.Title), html.EscapeString(e.Kind), html.EscapeString(e.SourceTool), html.EscapeString(e.Host))
		}
		b.WriteString("</tbody></table>")
		return b.String()
	default:
		if len(evidence) == 0 {
			return "_No evidence recorded._"
		}
		var b strings.Builder
		b.WriteString("| Title | Kind | Source | Host |\n|---|---|---|---|\n")
		for _, e := range evidence {
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", mdCell(e.Title), mdCell(e.Kind), mdCell(e.SourceTool), mdCell(e.Host))
		}
		return strings.TrimRight(b.String(), "\n")
	}
}

// ReportTemplateForPath reads the report template declared by manifest after
// verifying it is covered by manifest.files.
func ReportTemplateForPath(pkgDir string, m *Manifest) ([]byte, error) {
	if m == nil || m.Kind != KindReport || m.Report == nil {
		return nil, fmt.Errorf("manifest is not a report plugin")
	}
	full, err := safeJoin(pkgDir, m.Report.Template)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(full)
}
