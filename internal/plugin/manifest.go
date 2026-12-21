package plugin

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/expiol/pwnterm/internal/constants"
)

// ManifestFileName is the single entry document of a PwnTerm plugin package.
const ManifestFileName = "pwnterm-plugin.json"

// ManifestSchemaVersion is the only manifest schema version accepted by v3.4.
const ManifestSchemaVersion = 1

// Kind is the declared plugin category. Each kind has a strict, mutually
// exclusive set of payload fields (see Manifest.Validate).
type Kind string

const (
	// KindPlaybook is a read-only skill/playbook content pack (SKILL.md).
	KindPlaybook Kind = "playbook"
	// KindReport is a read-only, non-executing report template content pack.
	KindReport Kind = "report"
	// KindStdioMCP is a stdio MCP adapter. v3.4 supports the first-party
	// builtin self-subcommand entrypoint and entrypoint.type=binary, which is
	// only ever launched inside the OS sandbox (Seatbelt / bubblewrap).
	KindStdioMCP Kind = "stdio-mcp"
	// KindHTTPMCP is a remote HTTP MCP adapter (https or loopback http only).
	KindHTTPMCP Kind = "http-mcp"
	// KindC2Adapter is a narrow C2 adapter (pwnterm-c2/1) exposing fixed c2_* tools.
	KindC2Adapter Kind = "c2-adapter"
)

// ExecutableKinds lists the kinds that require a verified package signature at
// install time. Content packs (playbook/report) are accepted unsigned with a
// mandatory SHA-256 pin.
func ExecutableKinds() []Kind {
	return []Kind{KindStdioMCP, KindHTTPMCP, KindC2Adapter}
}

// IsExecutableKind reports whether kind is one of the executable plugin kinds.
func IsExecutableKind(kind Kind) bool {
	for _, k := range ExecutableKinds() {
		if k == kind {
			return true
		}
	}
	return false
}

// EntrypointType is the declared launch mechanism of a plugin.
type EntrypointType string

const (
	// EntrypointBuiltin launches the PwnTerm binary itself with the
	// BuiltinAdapterCommand subcommand. No third-party executable ships in the
	// package.
	EntrypointBuiltin EntrypointType = "builtin"
	// EntrypointBinary launches a binary shipped inside the package. It must
	// be signed by a trusted key (compiled-in official OR operator --pubkey)
	// and is only ever launched inside the OS sandbox; if no sandbox backend
	// is usable the launch fails closed.
	EntrypointBinary EntrypointType = "binary"
	// EntrypointHTTP talks to a remote MCP endpoint (https or loopback http).
	EntrypointHTTP EntrypointType = "http"
)

// Compiled-in limits for package/manifest size and extraction safety.
const (
	MaxManifestBytes  = 256 * 1024
	MaxFileBytes      = 8 * 1024 * 1024
	MaxPackageBytes   = 32 * 1024 * 1024
	MaxPackageFiles   = 256
	MaxManifestFiles  = 256
	MaxZipCompression = 200
)

// ReservedIDPrefixes are namespaces owned by PwnTerm/built-in playbooks; plugin
// ids may never use them (prevents shadowing built-in skills and plugin: ids).
var ReservedIDPrefixes = []string{"bughunt-", "pwnterm-"}

// pluginIDPattern: lowercase kebab, no underscores (avoids mcp__<id>__<tool>
// ambiguity), 2-48 chars.
var pluginIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,47}$`)

var semverPattern = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)

// partialSemverPattern accepts comparator shorthand used in compat ranges such
// as "<4" or ">=3.3" (missing minor/patch default to 0).
var partialSemverPattern = regexp.MustCompile(`^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)

var sha256HexPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

var envVarPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// toolNamePattern matches tool names exposed by MCP/C2 adapters. Underscores
// are rejected so the `mcp__<plugin-id>__<tool>` namespace stays unambiguous.
var toolNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// Compat declares the PwnTerm version range a plugin supports.
type Compat struct {
	PwnTerm string `json:"pwnterm"`
}

// Entrypoint declares how an executable plugin is launched. There is no
// arbitrary `command`/`args` field in schema 1: builtin adapters always run
// `pwnterm __plugin-adapter <id>`; binary adapters point at a package file.
type Entrypoint struct {
	Type EntrypointType `json:"type"`
	// Path is the package-relative path of the executable for type=binary.
	Path string `json:"path,omitempty"`
	// URL is the remote MCP endpoint for kind=http-mcp / type=http.
	URL string `json:"url,omitempty"`
}

// PlaybookSpec declares the SKILL.md file of a playbook content pack.
type PlaybookSpec struct {
	Skill string `json:"skill"`
}

// ReportSpec declares the template file of a report content pack.
type ReportSpec struct {
	Template string `json:"template"`
	// Format is markdown (default), html or json. Templates are pure
	// placeholder substitution; Go templates / scripts are never executed.
	Format string `json:"format,omitempty"`
}

// Permissions are an install-time review declaration, never a runtime grant.
type Permissions struct {
	// Spawn must be true for stdio-mcp and c2-adapter entrypoints.
	Spawn bool `json:"spawn,omitempty"`
	// Network lists allowed host:port endpoints (http-mcp requires the URL host
	// to be listed here).
	Network []string `json:"network,omitempty"`
	// Secrets lists env:VAR / keychain:NAME references (values are never
	// stored in the manifest or lockfile).
	Secrets []string `json:"secrets,omitempty"`
	// PluginData requests a private per-plugin data directory.
	PluginData bool `json:"pluginData,omitempty"`
}

// ToolSpec is one MCP tool a plugin declares. Plugin tools are read-only:
// any readOnly:false or non-"read" risk is rejected at install time.
type ToolSpec struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	ReadOnly    bool     `json:"readOnly"`
	Risk        string   `json:"risk,omitempty"`
	ScopeArgs   []string `json:"scopeArgs,omitempty"`
	Approval    string   `json:"approval,omitempty"`
}

// C2Spec declares a narrow C2 adapter (pwnterm-c2/1).
type C2Spec struct {
	// Provider is caldera, sliver or mock.
	Provider string `json:"provider"`
	// Operations is a non-empty subset of C2AllowedOperations.
	Operations []string `json:"operations"`
}

// C2AllowedOperations is the fixed pwnterm-c2/1 method set. Adapters can never
// declare arbitrary RPC passthrough.
var C2AllowedOperations = []string{
	"list_sessions",
	"list_listeners",
	"list_operations",
	"task_execute",
	"task_output",
	"task_stop",
}

// C2ProviderNames is the fixed provider set accepted in schema 1.
var C2ProviderNames = []string{"caldera", "sliver", "mock"}

// CapabilityNames is the fixed capability vocabulary.
var CapabilityNames = []string{"playbook", "report", "tools", "c2", "import", "verifier"}

// Manifest is the strict pwnterm-plugin.json document. Unknown fields are
// rejected by ParseManifest (DisallowUnknownFields + duplicate-key detection).
type Manifest struct {
	SchemaVersion int               `json:"schemaVersion"`
	ID            string            `json:"id"`
	Version       string            `json:"version"`
	Name          string            `json:"name"`
	Description   string            `json:"description,omitempty"`
	License       string            `json:"license,omitempty"`
	Source        string            `json:"source,omitempty"`
	Homepage      string            `json:"homepage,omitempty"`
	Kind          Kind              `json:"kind"`
	RiskLevel     string            `json:"riskLevel,omitempty"`
	Compat        Compat            `json:"compat"`
	Capabilities  []string          `json:"capabilities,omitempty"`
	Entrypoint    *Entrypoint       `json:"entrypoint,omitempty"`
	Playbook      *PlaybookSpec     `json:"playbook,omitempty"`
	Report        *ReportSpec       `json:"report,omitempty"`
	Permissions   *Permissions      `json:"permissions,omitempty"`
	Tools         []ToolSpec        `json:"tools,omitempty"`
	C2            *C2Spec           `json:"c2,omitempty"`
	Files         map[string]string `json:"files"`
}

// ParseManifest strictly decodes and structurally validates a manifest. It
// does not touch the filesystem and does not evaluate the compat range.
func ParseManifest(data []byte) (Manifest, error) {
	if len(data) == 0 {
		return Manifest{}, fmt.Errorf("empty plugin manifest")
	}
	if len(data) > MaxManifestBytes {
		return Manifest{}, fmt.Errorf("plugin manifest too large (%d bytes, max %d)", len(data), MaxManifestBytes)
	}
	if err := checkJSONNoDuplicateKeys(data); err != nil {
		return Manifest{}, fmt.Errorf("invalid plugin manifest JSON: %w", err)
	}
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("parse plugin manifest: %w", err)
	}
	// Reject trailing data after the manifest object.
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return Manifest{}, fmt.Errorf("plugin manifest has trailing data")
	}
	if err := m.Validate(); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// ValidateID checks the plugin id grammar and reserved namespaces.
func ValidateID(id string) error {
	if !pluginIDPattern.MatchString(id) {
		return fmt.Errorf("invalid plugin id %q: expected lowercase kebab-case (2-48 chars, [a-z0-9-], no underscores)", id)
	}
	for _, prefix := range ReservedIDPrefixes {
		if strings.HasPrefix(id, prefix) {
			return fmt.Errorf("invalid plugin id %q: prefix %q is reserved", id, prefix)
		}
	}
	return nil
}

// ValidateRelativePath validates a package-relative POSIX path used in
// manifest.files or kind-specific file references. It rejects traversal,
// absolute paths, backslashes, NUL and non-canonical forms.
func ValidateRelativePath(p string) error {
	if p == "" {
		return fmt.Errorf("empty package path")
	}
	if len(p) > 200 {
		return fmt.Errorf("package path too long (%d chars)", len(p))
	}
	if strings.ContainsAny(p, "\\\x00") {
		return fmt.Errorf("invalid package path %q: backslash/NUL not allowed", p)
	}
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "./") || strings.HasSuffix(p, "/") || strings.Contains(p, "//") {
		return fmt.Errorf("invalid package path %q: must be a clean relative path", p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("invalid package path %q: traversal or empty segment", p)
		}
	}
	return nil
}

// ValidateSHA256 checks a lowercase hex SHA-256 digest.
func ValidateSHA256(hexDigest string) error {
	if !sha256HexPattern.MatchString(hexDigest) {
		return fmt.Errorf("invalid SHA-256 digest %q: expected 64 lowercase hex chars", hexDigest)
	}
	return nil
}

// Validate checks all structural manifest rules and the kind-specific mutual
// exclusions. It is called by ParseManifest and again after disk reloads.
func (m *Manifest) Validate() error {
	if m.SchemaVersion != ManifestSchemaVersion {
		return fmt.Errorf("unsupported plugin manifest schemaVersion %d (supported: %d)", m.SchemaVersion, ManifestSchemaVersion)
	}
	if err := ValidateID(m.ID); err != nil {
		return err
	}
	if _, err := parseSemver(m.Version); err != nil {
		return fmt.Errorf("invalid plugin version %q: %w", m.Version, err)
	}
	if strings.TrimSpace(m.Name) == "" {
		return fmt.Errorf("plugin name is required")
	}
	if len(m.Name) > 120 {
		return fmt.Errorf("plugin name too long (%d chars, max 120)", len(m.Name))
	}
	if hasControlChars(m.Name) || hasControlChars(m.Description) {
		return fmt.Errorf("plugin name/description must not contain control characters")
	}
	if len(m.Description) > 2000 {
		return fmt.Errorf("plugin description too long (%d chars, max 2000)", len(m.Description))
	}
	if strings.TrimSpace(m.Compat.PwnTerm) == "" {
		return fmt.Errorf("compat.pwnterm is required")
	}
	if _, err := ParseCompatConstraint(m.Compat.PwnTerm); err != nil {
		return fmt.Errorf("invalid compat.pwnterm: %w", err)
	}
	if m.RiskLevel == "" {
		m.RiskLevel = "low"
	}
	switch m.RiskLevel {
	case "low", "medium", "high", "critical":
	default:
		return fmt.Errorf("invalid riskLevel %q (low|medium|high|critical)", m.RiskLevel)
	}
	if err := validateCapabilities(m); err != nil {
		return err
	}
	if err := validateFiles(m); err != nil {
		return err
	}
	switch m.Kind {
	case KindPlaybook:
		return m.validatePlaybook()
	case KindReport:
		return m.validateReport()
	case KindStdioMCP:
		return m.validateStdioMCP()
	case KindHTTPMCP:
		return m.validateHTTPMCP()
	case KindC2Adapter:
		return m.validateC2Adapter()
	default:
		return fmt.Errorf("unsupported plugin kind %q (playbook|report|stdio-mcp|http-mcp|c2-adapter)", m.Kind)
	}
}

func validateCapabilities(m *Manifest) error {
	allowed := make(map[string]bool, len(CapabilityNames))
	for _, c := range CapabilityNames {
		allowed[c] = true
	}
	seen := map[string]bool{}
	for _, c := range m.Capabilities {
		if !allowed[c] {
			return fmt.Errorf("unknown capability %q", c)
		}
		if seen[c] {
			return fmt.Errorf("duplicate capability %q", c)
		}
		seen[c] = true
	}
	if len(m.Capabilities) == 0 {
		return nil
	}
	required := map[Kind]string{
		KindPlaybook: "playbook", KindReport: "report", KindStdioMCP: "tools",
		KindHTTPMCP: "tools", KindC2Adapter: "c2",
	}[m.Kind]
	if required != "" && !seen[required] {
		return fmt.Errorf("kind %q requires capability %q", m.Kind, required)
	}
	return nil
}

func validateFiles(m *Manifest) error {
	// files must be declared. `{}` is valid only for executable kinds whose
	// entrypoint ships no payload file (builtin self-subcommand / remote HTTP
	// MCP); playbook/report/binary kinds fail later because their referenced
	// file is not declared.
	if m.Files == nil {
		return fmt.Errorf("files map is required and must declare every payload file with its sha256 (use {} when the package has no payload files)")
	}
	if len(m.Files) > MaxManifestFiles {
		return fmt.Errorf("too many declared files (%d, max %d)", len(m.Files), MaxManifestFiles)
	}
	paths := make([]string, 0, len(m.Files))
	for p, digest := range m.Files {
		if err := ValidateRelativePath(p); err != nil {
			return fmt.Errorf("files: %w", err)
		}
		if p == ManifestFileName {
			return fmt.Errorf("files must not include %s (manifestSha256 is recorded separately)", ManifestFileName)
		}
		if err := ValidateSHA256(digest); err != nil {
			return fmt.Errorf("files[%q]: %w", p, err)
		}
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for i := 1; i < len(paths); i++ {
		if paths[i] == paths[i-1] {
			return fmt.Errorf("duplicate file entry %q", paths[i])
		}
	}
	return nil
}

// declaredFileFor validates a kind-specific file reference and ensures it is
// covered by files.
func (m *Manifest) declaredFileFor(label, p string) error {
	if p == "" {
		return fmt.Errorf("%s is required", label)
	}
	if err := ValidateRelativePath(p); err != nil {
		return fmt.Errorf("%s: %w", label, err)
	}
	if _, ok := m.Files[p]; !ok {
		return fmt.Errorf("%s %q is not declared in files", label, p)
	}
	return nil
}

func (m *Manifest) validateContentOnly() error {
	if m.Entrypoint != nil {
		return fmt.Errorf("kind %q must not declare an entrypoint", m.Kind)
	}
	if m.C2 != nil {
		return fmt.Errorf("kind %q must not declare c2", m.Kind)
	}
	if len(m.Tools) > 0 {
		return fmt.Errorf("kind %q must not declare tools", m.Kind)
	}
	if m.Permissions != nil {
		if m.Permissions.Spawn || len(m.Permissions.Network) > 0 || len(m.Permissions.Secrets) > 0 || m.Permissions.PluginData {
			return fmt.Errorf("kind %q is a content pack and must not request spawn/network/secrets/pluginData permissions", m.Kind)
		}
	}
	return nil
}

func (m *Manifest) validatePlaybook() error {
	if err := m.validateContentOnly(); err != nil {
		return err
	}
	if m.Playbook == nil {
		return fmt.Errorf("kind playbook requires playbook.skill")
	}
	if m.Report != nil {
		return fmt.Errorf("kind playbook must not declare report")
	}
	return m.declaredFileFor("playbook.skill", m.Playbook.Skill)
}

func (m *Manifest) validateReport() error {
	if err := m.validateContentOnly(); err != nil {
		return err
	}
	if m.Report == nil {
		return fmt.Errorf("kind report requires report.template")
	}
	if m.Playbook != nil {
		return fmt.Errorf("kind report must not declare playbook")
	}
	switch strings.ToLower(strings.TrimSpace(m.Report.Format)) {
	case "", "markdown", "md", "html", "json":
	default:
		return fmt.Errorf("invalid report.format %q (markdown|html|json)", m.Report.Format)
	}
	return m.declaredFileFor("report.template", m.Report.Template)
}

func (m *Manifest) validateExecutableCommon() error {
	if m.Entrypoint == nil {
		return fmt.Errorf("kind %q requires an entrypoint", m.Kind)
	}
	if m.Playbook != nil || m.Report != nil {
		return fmt.Errorf("kind %q must not declare playbook/report payloads", m.Kind)
	}
	if m.Permissions == nil {
		return fmt.Errorf("kind %q requires a permissions block", m.Kind)
	}
	for _, ref := range m.Permissions.Secrets {
		if err := ValidateSecretRef(ref); err != nil {
			return err
		}
	}
	for _, ep := range m.Permissions.Network {
		if _, _, err := parseHostPort(ep); err != nil {
			return fmt.Errorf("permissions.network %q: %w", ep, err)
		}
	}
	return nil
}

func (m *Manifest) validateTools() error {
	if len(m.Tools) == 0 {
		return fmt.Errorf("kind %q must declare at least one read-only tool", m.Kind)
	}
	if len(m.Tools) > 64 {
		return fmt.Errorf("too many tools declared (%d, max 64)", len(m.Tools))
	}
	seen := map[string]bool{}
	for i := range m.Tools {
		t := &m.Tools[i]
		if !toolNamePattern.MatchString(t.Name) {
			return fmt.Errorf("tools[%d] has invalid name %q (lowercase [a-z0-9-], max 64 chars)", i, t.Name)
		}
		if seen[t.Name] {
			return fmt.Errorf("duplicate tool name %q", t.Name)
		}
		seen[t.Name] = true
		if t.Risk == "" {
			t.Risk = "read"
		}
		if !t.ReadOnly || t.Risk != "read" {
			return fmt.Errorf("tools[%q]: only read-only MCP tools are supported (readOnly=true, risk=read); got readOnly=%v risk=%q", t.Name, t.ReadOnly, t.Risk)
		}
		switch t.Approval {
		case "", "task":
		default:
			return fmt.Errorf("tools[%q]: approval %q is not supported for read-only plugin tools (expected task)", t.Name, t.Approval)
		}
		for _, arg := range t.ScopeArgs {
			if strings.TrimSpace(arg) == "" || hasControlChars(arg) {
				return fmt.Errorf("tools[%q]: invalid scopeArgs entry %q", t.Name, arg)
			}
		}
		if len(t.Description) > 500 || hasControlChars(t.Description) {
			return fmt.Errorf("tools[%q]: description too long or contains control characters", t.Name)
		}
	}
	return nil
}

func (m *Manifest) validateBuiltinOrBinaryEntrypoint() error {
	ep := m.Entrypoint
	switch ep.Type {
	case EntrypointBuiltin:
		if ep.Path != "" || ep.URL != "" {
			return fmt.Errorf("entrypoint type builtin must not set path/url")
		}
		if !m.Permissions.Spawn {
			return fmt.Errorf("entrypoint type builtin requires permissions.spawn=true")
		}
	case EntrypointBinary:
		if ep.URL != "" {
			return fmt.Errorf("entrypoint type binary must not set url")
		}
		if err := m.declaredFileFor("entrypoint.path", ep.Path); err != nil {
			return err
		}
		if !m.Permissions.Spawn {
			return fmt.Errorf("entrypoint type binary requires permissions.spawn=true")
		}
	default:
		return fmt.Errorf("entrypoint type %q is not allowed for kind %q (builtin|binary)", ep.Type, m.Kind)
	}
	return nil
}

func (m *Manifest) validateStdioMCP() error {
	if err := m.validateExecutableCommon(); err != nil {
		return err
	}
	if m.C2 != nil {
		return fmt.Errorf("kind stdio-mcp must not declare c2")
	}
	if err := m.validateBuiltinOrBinaryEntrypoint(); err != nil {
		return err
	}
	return m.validateTools()
}

func (m *Manifest) validateHTTPMCP() error {
	if err := m.validateExecutableCommon(); err != nil {
		return err
	}
	if err := ValidateSecretSupport(m); err != nil {
		return err
	}
	if m.C2 != nil {
		return fmt.Errorf("kind http-mcp must not declare c2")
	}
	if m.Entrypoint.Type != EntrypointHTTP {
		return fmt.Errorf("kind http-mcp requires entrypoint.type=http")
	}
	if m.Entrypoint.Path != "" {
		return fmt.Errorf("entrypoint type http must not set path")
	}
	if m.Permissions.Spawn || m.Permissions.PluginData {
		return fmt.Errorf("kind http-mcp must not request spawn/pluginData (no local process)")
	}
	if len(m.Permissions.Network) == 0 {
		return fmt.Errorf("kind http-mcp requires permissions.network allowlist entries")
	}
	hostPort, err := ValidateHTTPMCPURL(m.Entrypoint.URL)
	if err != nil {
		return err
	}
	if !networkAllows(m.Permissions.Network, hostPort) {
		return fmt.Errorf("entrypoint.url host %q is not listed in permissions.network %v", hostPort, m.Permissions.Network)
	}
	return m.validateTools()
}

func (m *Manifest) validateC2Adapter() error {
	if err := m.validateExecutableCommon(); err != nil {
		return err
	}
	if len(m.Tools) > 0 {
		return fmt.Errorf("kind c2-adapter must not declare tools; the broker exposes the fixed c2_* surface from c2.operations")
	}
	if err := m.validateBuiltinOrBinaryEntrypoint(); err != nil {
		return err
	}
	if m.C2 == nil {
		return fmt.Errorf("kind c2-adapter requires a c2 block")
	}
	switch m.C2.Provider {
	case "caldera", "sliver", "mock":
	default:
		return fmt.Errorf("invalid c2.provider %q (caldera|sliver|mock)", m.C2.Provider)
	}
	if len(m.C2.Operations) == 0 {
		return fmt.Errorf("c2.operations must declare at least one operation")
	}
	allowed := map[string]bool{}
	for _, op := range C2AllowedOperations {
		allowed[op] = true
	}
	seen := map[string]bool{}
	for _, op := range m.C2.Operations {
		if !allowed[op] {
			return fmt.Errorf("unknown c2 operation %q (allowed: %s)", op, strings.Join(C2AllowedOperations, ", "))
		}
		if seen[op] {
			return fmt.Errorf("duplicate c2 operation %q", op)
		}
		seen[op] = true
	}
	return nil
}

// ValidateSecretRef validates an env:/keychain: secret reference. Values are
// never accepted — only references.
func ValidateSecretRef(ref string) error {
	switch {
	case strings.HasPrefix(ref, "env:"):
		name := strings.TrimPrefix(ref, "env:")
		if !envVarPattern.MatchString(name) {
			return fmt.Errorf("invalid secret ref %q: env: must name a valid environment variable", ref)
		}
		return nil
	case strings.HasPrefix(ref, "keychain:"):
		name := strings.TrimSpace(strings.TrimPrefix(ref, "keychain:"))
		if name == "" || hasControlChars(name) {
			return fmt.Errorf("invalid secret ref %q", ref)
		}
		return nil
	default:
		return fmt.Errorf("invalid secret ref %q: expected env:VAR or keychain:NAME (inline values are forbidden)", ref)
	}
}

// ValidateSecretSupport rejects permissions.secrets for plugin kinds that
// cannot consume them. Remote HTTP MCP has no env/header injection yet: a
// declared env: ref would be accepted and stored (or listed by doctor) but
// never delivered to the server, which is a false promise. Reject it in
// manifest validation until HTTP header mapping exists. Stdio MCP and C2
// adapters inject declared env: refs at adapter launch.
func ValidateSecretSupport(m *Manifest) error {
	if m == nil || m.Permissions == nil || len(m.Permissions.Secrets) == 0 {
		return nil
	}
	if m.Kind == KindHTTPMCP {
		return fmt.Errorf("kind http-mcp does not support permissions.secrets: HTTP MCP has no env/header injection yet, so declared secret refs %v would never reach the server; remove them and configure authentication on the remote server (or use stdio-mcp)", m.Permissions.Secrets)
	}
	return nil
}

// ValidateHTTPMCPURL enforces the remote MCP transport policy: HTTPS, or
// plain HTTP only for loopback hosts. It returns the canonical host:port.
func ValidateHTTPMCPURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("entrypoint.url is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid entrypoint.url: %w", err)
	}
	if u.User != nil {
		return "", fmt.Errorf("entrypoint.url must not embed credentials")
	}
	if u.Hostname() == "" {
		return "", fmt.Errorf("entrypoint.url must include a host")
	}
	if u.Fragment != "" {
		return "", fmt.Errorf("entrypoint.url must not include a fragment")
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
		if port == "" {
			port = "443"
		}
	case "http":
		if !isLoopbackHost(host) {
			return "", fmt.Errorf("entrypoint.url: plain http is only allowed for loopback hosts (use https)")
		}
		if port == "" {
			port = "80"
		}
	default:
		return "", fmt.Errorf("entrypoint.url: unsupported scheme %q (https or loopback http only)", u.Scheme)
	}
	if isMetadataHost(host) || host == "0.0.0.0" || host == "::" {
		return "", fmt.Errorf("entrypoint.url: host %q is not allowed", host)
	}
	// Rebuild the canonical host:port; IPv6 literals keep brackets.
	return net.JoinHostPort(host, port), nil
}

func isLoopbackHost(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func isMetadataHost(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	switch host {
	case "metadata.google.internal", "metadata", "metadata.goog", "instance-data":
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
			ip.Equal(net.ParseIP("169.254.169.254")) || ip.Equal(net.ParseIP("100.100.100.200"))
	}
	return false
}

func parseHostPort(entry string) (string, string, error) {
	entry = strings.TrimSpace(entry)
	if entry == "" {
		return "", "", fmt.Errorf("empty host:port")
	}
	host, port, err := net.SplitHostPort(entry)
	if err != nil {
		return "", "", fmt.Errorf("expected host:port: %w", err)
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return "", "", fmt.Errorf("empty host")
	}
	if isMetadataHost(host) || host == "0.0.0.0" || host == "::" {
		return "", "", fmt.Errorf("host %q is not allowed", host)
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return "", "", fmt.Errorf("invalid port %q", port)
	}
	return net.JoinHostPort(host, strconv.Itoa(p)), "", nil
}

func networkAllows(network []string, canonicalHostPort string) bool {
	want := strings.ToLower(canonicalHostPort)
	for _, entry := range network {
		if hostPort, _, err := parseHostPort(entry); err == nil && strings.ToLower(hostPort) == want {
			return true
		}
	}
	return false
}

// NetworkAllowlist canonicalizes permissions.network entries.
func NetworkAllowlist(network []string) []string {
	out := make([]string, 0, len(network))
	for _, entry := range network {
		if hostPort, _, err := parseHostPort(entry); err == nil {
			out = append(out, hostPort)
		} else {
			out = append(out, strings.TrimSpace(entry))
		}
	}
	sort.Strings(out)
	return out
}

// SecretNames returns the environment variable names referenced by env: refs.
func (m *Manifest) SecretEnvNames() []string {
	if m == nil || m.Permissions == nil {
		return nil
	}
	var out []string
	for _, ref := range m.Permissions.Secrets {
		if strings.HasPrefix(ref, "env:") {
			out = append(out, strings.TrimPrefix(ref, "env:"))
		}
	}
	sort.Strings(out)
	return out
}

// CheckCompat evaluates compat.pwnterm against the running PwnTerm version.
func (m *Manifest) CheckCompat(currentVersion string) error {
	constraint, err := ParseCompatConstraint(m.Compat.PwnTerm)
	if err != nil {
		return err
	}
	cur, err := parseSemver(currentVersion)
	if err != nil {
		return fmt.Errorf("cannot evaluate plugin compat: running PwnTerm version %q is not semver: %w", currentVersion, err)
	}
	if !constraint.Matches(cur) {
		return fmt.Errorf("plugin %s requires PwnTerm %s (running %s)", m.ID, m.Compat.PwnTerm, currentVersion)
	}
	return nil
}

// CurrentPwnTermVersion returns the version used for compat checks.
func CurrentPwnTermVersion() string { return constants.Version }

// ---------------------------------------------------------------------------
// semver + compat constraints

type semver struct {
	major, minor, patch int
	pre                 string
	raw                 string
}

func (v semver) compare(o semver) int {
	for _, pair := range [][2]int{{v.major, o.major}, {v.minor, o.minor}, {v.patch, o.patch}} {
		if pair[0] < pair[1] {
			return -1
		}
		if pair[0] > pair[1] {
			return 1
		}
	}
	switch {
	case v.pre == o.pre:
		return 0
	case v.pre == "":
		return 1
	case o.pre == "":
		return -1
	case v.pre < o.pre:
		return -1
	default:
		return 1
	}
}

func parseSemver(raw string) (semver, error) {
	raw = strings.TrimSpace(raw)
	m := semverPattern.FindStringSubmatch(raw)
	if m == nil {
		return semver{}, fmt.Errorf("%q is not semver (expected MAJOR.MINOR.PATCH)", raw)
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	patch, _ := strconv.Atoi(m[3])
	v := semver{major: major, minor: minor, patch: patch, raw: raw}
	if idx := strings.IndexAny(raw, "-+"); idx >= 0 && raw[idx] == '-' {
		pre := raw[idx+1:]
		if plus := strings.IndexByte(pre, '+'); plus >= 0 {
			pre = pre[:plus]
		}
		v.pre = pre
	}
	return v, nil
}

type compatConstraint struct {
	terms []compatTerm
	raw   string
}

type compatTerm struct {
	op  string
	ver semver
}

// ParseCompatConstraint parses a whitespace/comma separated semver range such
// as ">=3.3.0 <4". Supported operators: >=, >, <=, <, =, == and bare versions.
func ParseCompatConstraint(expr string) (compatConstraint, error) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return compatConstraint{}, fmt.Errorf("empty compat constraint")
	}
	normalized := strings.ReplaceAll(expr, ",", " ")
	fields := strings.Fields(normalized)
	if len(fields) == 0 {
		return compatConstraint{}, fmt.Errorf("empty compat constraint")
	}
	var terms []compatTerm
	for i := 0; i < len(fields); i++ {
		field := fields[i]
		op := "="
		verStr := field
		for _, cand := range []string{">=", "<=", "==", ">", "<", "="} {
			if strings.HasPrefix(field, cand) {
				op = cand
				verStr = strings.TrimSpace(strings.TrimPrefix(field, cand))
				break
			}
		}
		if verStr == "" && i+1 < len(fields) {
			// allow ">= 3.3.0 < 4"
			i++
			verStr = fields[i]
		}
		v, err := parseConstraintVersion(verStr)
		if err != nil {
			return compatConstraint{}, fmt.Errorf("invalid version in compat constraint %q: %w", expr, err)
		}
		terms = append(terms, compatTerm{op: op, ver: v})
	}
	return compatConstraint{terms: terms, raw: expr}, nil
}

func parseConstraintVersion(raw string) (semver, error) {
	raw = strings.TrimSpace(raw)
	m := partialSemverPattern.FindStringSubmatch(raw)
	if m == nil {
		return semver{}, fmt.Errorf("%q is not a version or version range term", raw)
	}
	major, _ := strconv.Atoi(m[1])
	minor := 0
	patch := 0
	if m[2] != "" {
		minor, _ = strconv.Atoi(m[2])
	}
	if m[3] != "" {
		patch, _ = strconv.Atoi(m[3])
	}
	return semver{major: major, minor: minor, patch: patch, raw: raw}, nil
}

func (c compatConstraint) Matches(v semver) bool {
	for _, t := range c.terms {
		cmp := v.compare(t.ver)
		switch t.op {
		case ">=":
			if cmp < 0 {
				return false
			}
		case ">":
			if cmp <= 0 {
				return false
			}
		case "<=":
			if cmp > 0 {
				return false
			}
		case "<":
			if cmp >= 0 {
				return false
			}
		case "=", "==":
			if cmp != 0 {
				return false
			}
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// JSON strictness helpers

// checkJSONNoDuplicateKeys rejects duplicate object keys at any nesting level.
// encoding/json otherwise silently keeps the last value, which would let a
// manifest declare two conflicting files entries/fields.
func checkJSONNoDuplicateKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var walk func() error
	walk = func() error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return err
				}
				key, ok := keyTok.(string)
				if !ok {
					return fmt.Errorf("object key is not a string")
				}
				if seen[key] {
					return fmt.Errorf("duplicate key %q", key)
				}
				seen[key] = true
				if err := walk(); err != nil {
					return err
				}
			}
			if _, err := dec.Token(); err != nil {
				return err
			}
		case '[':
			for dec.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			if _, err := dec.Token(); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		if err == nil {
			return fmt.Errorf("trailing JSON value")
		}
		return err
	}
	return nil
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 && r != '\n' && r != '\t' && r != '\r' {
			return true
		}
		if r == 0x7f {
			return true
		}
	}
	return false
}

// NormalizePluginID canonicalizes a plugin id for lookups (lowercase, trimmed).
func NormalizePluginID(id string) string {
	return strings.ToLower(strings.TrimSpace(id))
}

// NormalizeIDList trims, deduplicates and sorts plugin ids.
func NormalizeIDList(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		id := NormalizePluginID(raw)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// NormalizeTaskRefList trims, splits comma-separated entries, deduplicates
// (case-insensitively) and sorts task refs (PWN-1 / tsk_…).
func NormalizeTaskRefList(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		for _, part := range strings.Split(raw, ",") {
			ref := strings.TrimSpace(part)
			if ref == "" {
				continue
			}
			key := strings.ToLower(ref)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, ref)
		}
	}
	sort.Strings(out)
	return out
}
