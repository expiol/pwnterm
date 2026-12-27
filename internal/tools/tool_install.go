package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/expiol/pwnterm/internal/catalog"
	"github.com/expiol/pwnterm/internal/types"
)

// ToolInstallName is the deferred, main-agent-only tool that proposes
// installing one embedded red-team catalog tool (adapter SKILL.md and, when
// needed, its whitelisted OS package-manager recipe) after a live interactive
// operator [y/N] approval.
const ToolInstallName = "tool_install"

var validCatalogPackNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// CatalogToolInstallRequest is the strict input contract for tool_install.
// Arbitrary commands, URLs, paths, flags or unknown fields are rejected before
// any operator prompt or host mutation.
type CatalogToolInstallRequest struct {
	Name          string `json:"name"`
	InstallBinary *bool  `json:"install_binary,omitempty"`
	Manager       string `json:"manager,omitempty"`
}

// CatalogToolInstallResult reports the outcome of an operator-approved
// tool_install (or an already-satisfied read-only check).
type CatalogToolInstallResult struct {
	Name             string
	Category         string
	Risk             string
	AlreadySatisfied bool
	SkillPath        string
	SkillInstalled   bool
	Manager          string
	RanCommand       string
	CommandOutput    string
	BinaryOnPath     bool
	BinaryName       string
	BinaryPath       string
	VerifyHint       string
}

// CatalogToolInstaller is the host-injected provider behind tool_install.
// The CLI App implements it and enforces a one-shot live interactive operator
// approval ticket issued in toolInstallPrecheck before any write or exec.
type CatalogToolInstaller interface {
	InstallCatalogTool(ctx context.Context, req CatalogToolInstallRequest) (CatalogToolInstallResult, error)
}

// DecodeToolInstallRequest strictly decodes and validates raw JSON arguments
// for tool_install, rejecting unknown fields, trailing tokens, path-like names
// and unsupported package managers.
func DecodeToolInstallRequest(raw json.RawMessage) (CatalogToolInstallRequest, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return CatalogToolInstallRequest{}, fmt.Errorf("tool_install requires a JSON object with \"name\"")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var req CatalogToolInstallRequest
	if err := dec.Decode(&req); err != nil {
		return CatalogToolInstallRequest{}, fmt.Errorf("invalid tool_install input: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return CatalogToolInstallRequest{}, fmt.Errorf("invalid tool_install input: unexpected trailing JSON data")
	}
	req.Name = strings.ToLower(strings.TrimSpace(req.Name))
	if req.Name == "" {
		return CatalogToolInstallRequest{}, fmt.Errorf("tool_install requires \"name\" (an embedded catalog tool name such as \"ffuf\", \"nuclei\", \"nmap\" or \"sqlmap\")")
	}
	if !validCatalogPackNameRE.MatchString(req.Name) {
		return CatalogToolInstallRequest{}, fmt.Errorf("invalid tool_install name %q: only embedded catalog pack names are accepted (no paths, flags, URLs or shell arguments)", req.Name)
	}
	req.Manager = strings.ToLower(strings.TrimSpace(req.Manager))
	if req.Manager != "" {
		if !catalog.IsAgentAllowedManager(req.Manager) {
			return CatalogToolInstallRequest{}, fmt.Errorf("invalid tool_install manager %q: allowed values are brew, apt, go, pipx, cargo", req.Manager)
		}
		if req.InstallBinary != nil && !*req.InstallBinary {
			return CatalogToolInstallRequest{}, fmt.Errorf("invalid tool_install input: \"manager\" cannot be set when install_binary is false")
		}
	}
	return req, nil
}

// FormatToolInstallResult formats a CatalogToolInstallResult for the model.
func FormatToolInstallResult(res CatalogToolInstallResult) string {
	var b strings.Builder
	if res.AlreadySatisfied {
		fmt.Fprintf(&b, "tool_install: %s is already installed and ready (no changes needed).\n", res.Name)
	} else {
		fmt.Fprintf(&b, "tool_install applied after live operator approval: %s [%s | risk=%s]\n", res.Name, res.Category, res.Risk)
	}
	if res.SkillInstalled {
		fmt.Fprintf(&b, "- Adapter skill: installed (load via Skill(skill_name=%q))\n", res.Name)
	}
	if res.RanCommand != "" {
		fmt.Fprintf(&b, "- Package install (%s): `%s` (succeeded)\n", res.Manager, res.RanCommand)
	} else if !res.AlreadySatisfied {
		b.WriteString("- Package install: skipped (adapter SKILL.md only; binary already present or install_binary=false)\n")
	}
	if res.BinaryOnPath {
		fmt.Fprintf(&b, "- Binary on PATH: %s -> %s\n", res.BinaryName, res.BinaryPath)
	} else {
		fmt.Fprintf(&b, "- Binary on PATH: not detected yet (verify with `%s` or check GOPATH/pipx PATH)\n", res.VerifyHint)
	}
	fmt.Fprintf(&b, "Next step: load its operating guidance via Skill(skill_name=%q) before unfamiliar flags, then invoke `%s` within authorized scope.", res.Name, firstNonEmptyInstallToken(res.BinaryName, res.Name))
	return b.String()
}

func firstNonEmptyInstallToken(values ...string) string {
	for _, v := range values {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

// NewToolInstallTool creates the deferred, operator-approval-gated tool_install
// tool for embedded red-team catalog adapters and binaries.
func NewToolInstallTool(installer CatalogToolInstaller) types.Tool {
	base := NewBaseTool(ToolInstallName, toolInstallToolDescription)
	base.inputSchema = convertSchema(toolInstallToolSchema())
	base.isReadOnly = false
	base.isConcurrencySafe = false
	base.isDestructive = false
	return &catalogInstallTool{
		BaseTool:  base,
		installer: installer,
	}
}

type catalogInstallTool struct {
	*BaseTool
	installer CatalogToolInstaller
}

func (t *catalogInstallTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	req, err := DecodeToolInstallRequest(args)
	if err != nil {
		return nil, err
	}
	if t.installer == nil {
		return nil, fmt.Errorf("tool_install is unavailable: the catalog installer is not configured in this session")
	}
	res, err := t.installer.InstallCatalogTool(ctx, req)
	if err != nil {
		return nil, err
	}
	return &types.ToolResult{
		Output:    FormatToolInstallResult(res),
		ToolUseID: toolUseIDFromContext(toolCtx),
	}, nil
}

const toolInstallToolDescription = `Propose installing one embedded red-team catalog tool (its PwnTerm SKILL.md adapter manual and, when missing on PATH, the underlying CLI binary via an embedded brew/apt/go/pipx/cargo recipe) after live interactive operator [y/N] approval. Use ONLY when an engagement step genuinely benefits from a catalog CLI tool (such as ffuf, nuclei, httpx, subfinder, nmap, sqlmap, katana, dalfox, feroxbuster, interactsh-client) that is not yet marked with * on PATH in # Tool adapters, or whose SKILL.md adapter is not yet installed. Prefer built-in PwnTerm primitives (http_request, raw_http_request, http_race_probe, request_mutator, ws_probe, traffic_replay_matrix, js_recon, code_route_recon, oast_allocate) before proposing external packages. Every call shows the live operator an approval card with the exact embedded install command and target skill path, and runs ONLY if the operator types y (--yes / AutoApprove / bypassPermissions cannot bypass it; denied in non-interactive/print/JSON/daemon runs, subagents, plan mode, and --readonly). Arbitrary package names, shell flags, URLs or unknown fields are rejected.`

func toolInstallToolSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"name": map[string]any{
				"type":        "string",
				"description": "Embedded tool_catalog pack name (e.g. ffuf, nuclei, httpx, subfinder, naabu, nmap, sqlmap, katana, dalfox, gobuster, feroxbuster, trivy). Arbitrary packages/commands are rejected.",
			},
			"install_binary": map[string]any{
				"type":        "boolean",
				"description": "Optional. When omitted, installs the OS binary automatically if missing on PATH and installs only SKILL.md if the binary is already on PATH. Set false to install only the SKILL.md adapter manual without running a package manager.",
			},
			"manager": map[string]any{
				"type":        "string",
				"enum":        []string{"brew", "apt", "go", "pipx", "cargo"},
				"description": "Optional package manager override when a pack offers multiple recipes (e.g. brew vs go). Omit to auto-select the first compatible manager available on this host.",
			},
		},
		"required": []string{"name"},
	}
}
