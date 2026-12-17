// Package plugin implements the v4 Domain Pack architecture: domain-triggered
// tactical playbooks, tool risk policies, MCP server bindings, and deterministic
// output distillers that automatically ingest raw tool output into the World Graph.
package plugin

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/expiol/pwnterm/internal/platform"
)

// TriggerRule specifies when a DomainPack's playbook and tools should activate.
type TriggerRule struct {
	Always       bool     `json:"always,omitempty"`
	Domains      []string `json:"domains,omitempty"`      // web | sast | infra | reverse | cloud
	AssetTypes   []string `json:"assetTypes,omitempty"`   // url | endpoint | service | domain | ip
	TechKeywords []string `json:"techKeywords,omitempty"` // graphql, jwt, spring, k8s, apk, elf...
}

// ToolPolicy attaches risk grading and deterministic distillation rules to a tool.
type ToolPolicy struct {
	ToolName      string   `json:"toolName"`
	RiskLevel     string   `json:"riskLevel"`               // L0 | L1 | L2 | L3
	ScopeArgNames []string `json:"scopeArgNames,omitempty"` // JSON argument fields carrying target hosts/URLs
	Distiller     string   `json:"distiller,omitempty"`     // httpx | subfinder | naabu | nuclei | generic
}

// DomainPack is a self-contained security capability bundle.
type DomainPack struct {
	Name         string            `json:"name"`
	Domain       string            `json:"domain"`
	Summary      string            `json:"summary"`
	Triggers     TriggerRule       `json:"triggers"`
	Playbook     string            `json:"playbook"`
	ToolPolicies []ToolPolicy      `json:"toolPolicies,omitempty"`
	MCPCommand   string            `json:"mcpCommand,omitempty"`
	MCPArgs      []string          `json:"mcpArgs,omitempty"`
	MCPEnv       map[string]string `json:"mcpEnv,omitempty"`
}

// Registry holds built-in and user-installed Domain Packs.
type Registry struct {
	packs      []DomainPack
	toolPolicy map[string]ToolPolicy
}

// NewRegistry loads the built-in Domain Packs and merges any custom JSON packs
// found in customDir (e.g. ~/.pwnterm/plugins/*.json).
func NewRegistry(customDir string) *Registry {
	byName := make(map[string]DomainPack)
	for _, p := range builtinDomainPacks() {
		byName[p.Name] = p
	}
	if strings.TrimSpace(customDir) != "" {
		if entries, err := os.ReadDir(customDir); err == nil {
			for _, entry := range entries {
				if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
					continue
				}
				raw, err := os.ReadFile(filepath.Join(customDir, entry.Name()))
				if err != nil {
					continue
				}
				var custom DomainPack
				if err := json.Unmarshal(raw, &custom); err == nil && strings.TrimSpace(custom.Name) != "" {
					byName[strings.ToLower(strings.TrimSpace(custom.Name))] = custom
				}
			}
		}
	}
	packs := make([]DomainPack, 0, len(byName))
	policies := make(map[string]ToolPolicy)
	for _, p := range byName {
		packs = append(packs, p)
		for _, tp := range p.ToolPolicies {
			if tp.ToolName != "" {
				policies[tp.ToolName] = tp
			}
		}
	}
	sort.Slice(packs, func(i, j int) bool {
		return packs[i].Name < packs[j].Name
	})
	return &Registry{packs: packs, toolPolicy: policies}
}

// Packs returns all registered domain packs.
func (r *Registry) Packs() []DomainPack {
	if r == nil {
		return nil
	}
	return append([]DomainPack(nil), r.packs...)
}

// PolicyForTool looks up the configured ToolPolicy (risk level + distiller) for a tool.
func (r *Registry) PolicyForTool(toolName string) (ToolPolicy, bool) {
	if r == nil {
		return ToolPolicy{}, false
	}
	tp, ok := r.toolPolicy[toolName]
	return tp, ok
}

// SelectActivePacks returns only the Domain Packs triggered by the active domain
// or observed assets on the Live Situation Board, keeping prompts focused and compact.
func (r *Registry) SelectActivePacks(activeDomain string, board platform.SituationBoard) []DomainPack {
	if r == nil {
		return nil
	}
	activeDomain = strings.ToLower(strings.TrimSpace(activeDomain))
	observedAssetTypes := map[string]bool{}
	var techBlob strings.Builder
	for _, a := range board.UntestedTop {
		observedAssetTypes[strings.ToLower(a.Type)] = true
		techBlob.WriteString(" " + strings.ToLower(a.Title) + " " + strings.ToLower(strings.Join(a.Tech, " ")))
	}
	techText := techBlob.String()

	var matched []DomainPack
	for _, pack := range r.packs {
		if pack.Matches(activeDomain, observedAssetTypes, techText) {
			matched = append(matched, pack)
		}
	}
	return matched
}

// Matches evaluates whether a DomainPack should mount for the current context.
func (p DomainPack) Matches(activeDomain string, assetTypes map[string]bool, techText string) bool {
	if p.Triggers.Always {
		return true
	}
	if activeDomain != "" && strings.EqualFold(p.Domain, activeDomain) {
		return true
	}
	for _, d := range p.Triggers.Domains {
		if activeDomain != "" && strings.EqualFold(d, activeDomain) {
			return true
		}
	}
	for _, at := range p.Triggers.AssetTypes {
		if assetTypes[strings.ToLower(at)] {
			return true
		}
	}
	for _, kw := range p.Triggers.TechKeywords {
		if kw != "" && strings.Contains(techText, strings.ToLower(kw)) {
			return true
		}
	}
	return false
}

func builtinDomainPacks() []DomainPack {
	return []DomainPack{
		{
			Name:    "web-api-workbench",
			Domain:  "web",
			Summary: "HTTP traffic search, multi-identity authorization replay/diff, and business-logic verification",
			Triggers: TriggerRule{
				Domains:    []string{"web"},
				AssetTypes: []string{"url", "endpoint", "app"},
			},
			Playbook: `## Web & API Assessment Playbook
- Map authentication states first: register available roles via upsert_identity (e.g. admin, user_a, unauth) and verify baseline responses.
- Prefer traffic_search + traffic_replay_matrix over ad-hoc curl loops to systematically compare status codes, content lengths, and JSON structure across identities for IDOR / broken object-level authorization.
- Check state transitions, tenant isolation parameters, and content-type parser differences with minimal, non-destructive requests.
- Respect WAF circuit-breaker signals: if rate-limited or blocked, pivot to logic/authz surfaces instead of brute-forcing.`,
			ToolPolicies: []ToolPolicy{
				{ToolName: "http_request", RiskLevel: platform.RiskL1LowActive, ScopeArgNames: []string{"url"}},
				{ToolName: "traffic_search", RiskLevel: platform.RiskL0Passive},
				{ToolName: "traffic_replay_matrix", RiskLevel: platform.RiskL1LowActive, ScopeArgNames: []string{"url"}},
			},
		},
		{
			Name:    "sast-dast-bridge",
			Domain:  "sast",
			Summary: "Source-to-sink route & trust-boundary auditing directly linked to dynamic verification hypotheses",
			Triggers: TriggerRule{
				Domains: []string{"sast", "audit"},
			},
			Playbook: `## White-Box × Dynamic Verification Playbook
- Enumerate entry routes, middleware chains, and authentication decorators first using Grep/Glob/Read or connected AST/Semgrep MCP servers.
- Trace untrusted input to sensitive sinks (SQL/ORM raw queries, SSRF HTTP clients, path joins, deserializers, tenant-scoped queries missing org filters).
- For every credible code path, call propose_hypothesis with source_loc ("file:line") and expected endpoint/parameters so a dynamic Web worker can verify reachability within authorized scope.`,
			ToolPolicies: []ToolPolicy{
				{ToolName: "Read", RiskLevel: platform.RiskL0Passive},
				{ToolName: "Grep", RiskLevel: platform.RiskL0Passive},
				{ToolName: "Glob", RiskLevel: platform.RiskL0Passive},
			},
		},
		{
			Name:    "infra-recon-session",
			Domain:  "infra",
			Summary: "Low-noise asset discovery with JSONL auto-distillation and persistent interactive sessions",
			Triggers: TriggerRule{
				Domains:    []string{"infra", "recon"},
				AssetTypes: []string{"domain", "ip", "service"},
			},
			Playbook: `## Infrastructure & Network Assessment Playbook
- Run discovery tools with structured flags (-silent -jsonl for subfinder/httpx/naabu/nuclei) so the harness distiller automatically ingests in-scope assets into the World Graph without flooding context.
- Use session_open / session_exec for stateful interactive protocols or persistent shells rather than repeating one-shot commands.
- Escalate intrusive service checks or state-changing actions as L3 hypotheses so operator approval gates apply cleanly.`,
			ToolPolicies: []ToolPolicy{
				{ToolName: "session_open", RiskLevel: platform.RiskL2Noisy},
				{ToolName: "session_exec", RiskLevel: platform.RiskL2Noisy},
				{ToolName: "Bash", RiskLevel: platform.RiskL2Noisy, Distiller: "auto"},
			},
		},
		{
			Name:    "reverse-binary-analysis",
			Domain:  "reverse",
			Summary: "Binary/mobile triage via headless Ghidra/radare2 MCPs, cold artifact slicing, and dynamic debugger sessions",
			Triggers: TriggerRule{
				Domains:      []string{"reverse"},
				TechKeywords: []string{"apk", "elf", "macho", "firmware", "jni", "frida"},
			},
			Playbook: `## Reverse Engineering & Mobile Security Playbook
- Start with static triage: inspect binary imports, exported symbols, manifest permissions, and hardcoded endpoints/keys; archive large decompiler dumps in artifacts and inspect targeted ranges via read_artifact_slice.
- Prefer connected MCP decompilers (mcp__ghidra__* / mcp__radare2__*) to query specific functions and cross-references on demand.
- For runtime verification or request-signing analysis, maintain a persistent debugger/instrumentation session via session_open and feed discovered API endpoints or signing insights back into World Graph hypotheses.`,
			ToolPolicies: []ToolPolicy{
				{ToolName: "read_artifact_slice", RiskLevel: platform.RiskL0Passive},
			},
		},
	}
}
