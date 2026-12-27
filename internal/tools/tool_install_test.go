package tools

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/types"
)

type fakeCatalogInstaller struct {
	lastReq CatalogToolInstallRequest
	res     CatalogToolInstallResult
	err     error
}

func (f *fakeCatalogInstaller) InstallCatalogTool(_ context.Context, req CatalogToolInstallRequest) (CatalogToolInstallResult, error) {
	f.lastReq = req
	return f.res, f.err
}

func TestDecodeToolInstallRequestStrictValidation(t *testing.T) {
	// Valid minimal request.
	req, err := DecodeToolInstallRequest(json.RawMessage(`{"name":"FFUF"}`))
	if err != nil || req.Name != "ffuf" || req.InstallBinary != nil || req.Manager != "" {
		t.Fatalf("DecodeToolInstallRequest valid = (%+v, %v)", req, err)
	}

	// Reject unknown fields, trailing JSON, shell metacharacters, url manager, and conflicting flags.
	badInputs := []string{
		`{}`,
		`{"name":"ffuf","command":"rm -rf /"}`,
		`{"name":"ffuf"}{"name":"nmap"}`,
		`{"name":"../ffuf"}`,
		`{"name":"ffuf;id"}`,
		`{"name":"https://evil.test/pkg"}`,
		`{"name":"ffuf","manager":"url"}`,
		`{"name":"ffuf","install_binary":false,"manager":"brew"}`,
	}
	for _, raw := range badInputs {
		if got, err := DecodeToolInstallRequest(json.RawMessage(raw)); err == nil {
			t.Errorf("DecodeToolInstallRequest(%s) unexpectedly succeeded: %+v", raw, got)
		}
	}
}

func TestToolInstallDeferredAndHiddenFromSubAgentAndReadOnly(t *testing.T) {
	fake := &fakeCatalogInstaller{
		res: CatalogToolInstallResult{
			Name:           "ffuf",
			Category:       "web",
			Risk:           "medium",
			SkillPath:      "/tmp/skills/ffuf/SKILL.md",
			SkillInstalled: true,
			Manager:        "brew",
			RanCommand:     "brew install ffuf",
			BinaryOnPath:   true,
			BinaryName:     "ffuf",
			BinaryPath:     "/opt/homebrew/bin/ffuf",
		},
	}

	reg := NewToolRegistry()
	RegisterHostTools(reg, HostTools{CatalogInstaller: fake})

	tl, ok := reg.Get(ToolInstallName)
	if !ok || tl == nil {
		t.Fatal("tool_install not registered by RegisterHostTools")
	}
	if tl.IsReadOnly(nil) || tl.IsConcurrencySafe(nil) {
		t.Fatal("tool_install must NOT be marked read-only or concurrency-safe")
	}

	// Must remain deferred in both default and recon resident sets.
	if ResidentToolNames()[ToolInstallName] {
		t.Fatal("tool_install leaked into defaultResidentTools")
	}
	if ResidentToolNamesForWorkflow("recon")[ToolInstallName] {
		t.Fatal("tool_install leaked into reconResidentTools")
	}

	// Must be excluded from SubAgentTools and --readonly.
	for _, subTool := range SubAgentTools(HostTools{CatalogInstaller: fake}) {
		if subTool.Name() == ToolInstallName {
			t.Fatal("SubAgentTools exposed operator-only tool_install")
		}
	}
	if !IsReadOnlyExcludedToolName(ToolInstallName) {
		t.Fatal("tool_install must be excluded under --readonly")
	}
	roFiltered := FilterReadOnlyAndDisallowed(reg.List(), true, nil)
	for _, item := range roFiltered {
		if item.Name() == ToolInstallName {
			t.Fatal("FilterReadOnlyAndDisallowed(readOnly=true) retained tool_install")
		}
	}

	// ToolSearch must surface both tool_install AND the new SecOps v1/v2 tools.
	all := reg.List()
	// Also register platform/secops stub tools via a lightweight loader check on real tool names.
	loader := NewToolLoader(nil, func() []types.Tool { return all })
	matches, _ := loader.SearchAndLoad("install missing binary ffuf", 5)
	foundInstall := false
	for _, m := range matches {
		if m.Name == ToolInstallName {
			foundInstall = true
		}
	}
	if !foundInstall {
		t.Fatalf("ToolSearch('install missing binary ffuf') did not surface tool_install: %+v", matches)
	}

	res, err := tl.Call(context.Background(), json.RawMessage(`{"name":"ffuf","manager":"brew"}`), &types.ToolContext{ToolUseId: "tu1"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("tool_install Call: %v", err)
	}
	out, _ := res.Output.(string)
	for _, want := range []string{"tool_install applied after live operator approval: ffuf", "brew install ffuf", "/opt/homebrew/bin/ffuf", `Skill(skill_name="ffuf")`} {
		if !strings.Contains(out, want) {
			t.Errorf("tool_install output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "/tmp/skills/ffuf/SKILL.md") {
		t.Errorf("tool_install model output leaked internal PWNTERM_HOME SkillPath:\n%s", out)
	}
}

func TestToolSearchAliasesCoverSecOpsV1AndV2Primitives(t *testing.T) {
	wantQueries := map[string]string{
		"http_race_probe":  "race condition single-packet concurrent",
		"raw_http_request": "raw http smuggling crlf",
		"request_mutator":  "hmac signature payload mutator",
		"oast_allocate":    "blind ssrf oast out-of-band callback",
		"ws_probe":         "websocket cswsh sse stream",
		"code_route_recon": "sast spring fastapi controller routes",
		"identity_session": "renew expired jwt session cookie",
		"id_flow_graph":    "cross-role uuid idor object dataflow",
		"vuln_intel":       "semver lockfile cve dependency",
	}
	stubs := make([]types.Tool, 0, len(wantQueries))
	for name := range wantQueries {
		stubs = append(stubs, stubLoaderTool(name, "specialized security tool"))
	}
	for wantTool, query := range wantQueries {
		loader := NewToolLoader(nil, func() []types.Tool { return stubs })
		results, _ := loader.SearchAndLoad(query, 3)
		hit := false
		for _, r := range results {
			if r.Name == wantTool {
				hit = true
				break
			}
		}
		if !hit {
			t.Errorf("ToolSearch(%q) did not surface %s; got %+v", query, wantTool, results)
		}
	}
}
