package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"autopentest-go/internal/catalog"
	"autopentest-go/internal/types"
)

const (
	toolListCatalog    = "list_tool_catalog"
	toolSearchCatalog  = "search_tool_catalog"
	toolInstallCatalog = "install_tool_pack"
	toolGetCatalog     = "get_tool_pack"
)

type catalogToolset struct {
	manager *catalog.Manager
}

func newCatalogBase(name, description string, schema map[string]any) *BaseTool {
	tool := NewBaseTool(name, description)
	tool.inputSchema = convertSchema(schema)
	tool.isReadOnly = true
	tool.isConcurrencySafe = name != toolInstallCatalog
	return tool
}

// NewCatalogTools exposes the embedded red-team tool catalog to the agent so it
// can recommend and install adapter packs during a conversation.
func NewCatalogTools(manager *catalog.Manager) []types.Tool {
	if manager == nil {
		return nil
	}
	set := &catalogToolset{manager: manager}
	return []types.Tool{
		&listCatalogTool{BaseTool: newCatalogBase(toolListCatalog,
			"List embedded red-team tool adapter packs by category. Each pack carries verified install recipes, usage patterns and operating guidance. Use it to discover which adapters fit the engagement before installing.",
			map[string]any{
				"type": "object",
				"properties": map[string]any{
					"category":       map[string]any{"type": "string", "description": "recon, web, vuln, creds, ad, cloud, exploit, utility"},
					"installed_only": map[string]any{"type": "boolean", "description": "only show already installed adapters"},
				},
			}), set: set},
		&searchCatalogTool{BaseTool: newCatalogBase(toolSearchCatalog,
			"Search the tool catalog by keyword, capability or tool name. Returns matching packs with category, risk, scope requirement, installed state and summary.",
			map[string]any{
				"type": "object",
				"properties": map[string]any{
					"query": map[string]any{"type": "string", "description": "keyword such as subdomain, xss, active directory, kubernetes"},
					"limit": map[string]any{"type": "integer", "description": "max results (default 10)"},
				},
				"required": []string{"query"},
			}), set: set},
		&getCatalogTool{BaseTool: newCatalogBase(toolGetCatalog,
			"Show one tool adapter pack in full: install recipes, verify command, usage patterns and operating guidance. Load this before running an unfamiliar tool.",
			map[string]any{
				"type":       "object",
				"properties": map[string]any{"name": map[string]any{"type": "string"}},
				"required":   []string{"name"},
			}), set: set},
		&installCatalogTool{BaseTool: newCatalogBase(toolInstallCatalog,
			"Install one or more tool adapter packs into the agent skill library so they appear in the Skill tool. By default this installs the adapter instructions only. Set run=true to also execute the catalog's package-manager install command (requires operator approval).",
			map[string]any{
				"type": "object",
				"properties": map[string]any{
					"names": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "catalog pack names"},
					"run":   map[string]any{"type": "boolean", "description": "also run the package-manager install recipe"},
				},
				"required": []string{"names"},
			}), set: set},
	}
}

type listCatalogTool struct {
	*BaseTool
	set *catalogToolset
}

func (t *listCatalogTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		Category      string `json:"category"`
		InstalledOnly bool   `json:"installed_only"`
	}
	_ = json.Unmarshal(args, &input)
	category := strings.ToLower(strings.TrimSpace(input.Category))
	var b strings.Builder
	count := 0
	for _, pack := range t.set.manager.Catalog().Packs {
		if category != "" && pack.Category != category {
			continue
		}
		installed := t.set.manager.Installed(pack.Name)
		if input.InstalledOnly && !installed {
			continue
		}
		count++
		state := "not-installed"
		if installed {
			state = "installed"
		}
		fmt.Fprintf(&b, "- %s [%s|risk=%s|scope=%v|%s]: %s\n", pack.Name, pack.Category, pack.Risk, pack.RequiresScope, state, pack.Summary)
	}
	if count == 0 {
		return &types.ToolResult{Output: "No catalog packs matched.", ToolUseID: toolUseIDFromContext(toolCtx)}, nil
	}
	return &types.ToolResult{Output: fmt.Sprintf("%d pack(s):\n%s", count, b.String()), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
}

type searchCatalogTool struct {
	*BaseTool
	set *catalogToolset
}

func (t *searchCatalogTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		Query string `json:"query"`
		Limit int    `json:"limit"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("invalid input: %w", err)
	}
	limit := input.Limit
	if limit <= 0 || limit > 25 {
		limit = 10
	}
	packs := t.set.manager.Catalog().Search(input.Query)
	if len(packs) == 0 {
		return &types.ToolResult{Output: fmt.Sprintf("No packs match %q.", input.Query), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d match(es) for %q:\n", len(packs), input.Query)
	for i, pack := range packs {
		if i >= limit {
			break
		}
		state := "not-installed"
		if t.set.manager.Installed(pack.Name) {
			state = "installed"
		}
		fmt.Fprintf(&b, "- %s [%s|risk=%s|scope=%v|%s]: %s\n", pack.Name, pack.Category, pack.Risk, pack.RequiresScope, state, pack.Summary)
	}
	b.WriteString("Use get_tool_pack for details and install_tool_pack to install an adapter.")
	return &types.ToolResult{Output: b.String(), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
}

type getCatalogTool struct {
	*BaseTool
	set *catalogToolset
}

func (t *getCatalogTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("invalid input: %w", err)
	}
	pack, ok := t.set.manager.Catalog().Find(input.Name)
	if !ok {
		return &types.ToolResult{Output: fmt.Sprintf("Pack %q not found.", input.Name), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
	}
	return &types.ToolResult{Output: pack.SkillMarkdown(), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
}

type installCatalogTool struct {
	*BaseTool
	set *catalogToolset
}

func (t *installCatalogTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		Names []string `json:"names"`
		Run   bool     `json:"run"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("invalid input: %w", err)
	}
	if len(input.Names) == 0 {
		return nil, fmt.Errorf("names is required")
	}
	var b strings.Builder
	failures := 0
	for _, name := range input.Names {
		result, err := t.set.manager.Install(name, catalog.InstallOptions{Run: input.Run})
		if err != nil {
			failures++
			fmt.Fprintf(&b, "- %s: FAILED %v\n", name, err)
			continue
		}
		fmt.Fprintf(&b, "- %s: adapter skill installed at %s", result.Name, result.SkillPath)
		if result.RanCommand != "" {
			fmt.Fprintf(&b, " (ran: %s)", result.RanCommand)
		}
		b.WriteString("\n")
	}
	output := b.String()
	if failures > 0 {
		return &types.ToolResult{Output: output, Error: fmt.Errorf("%d install(s) failed", failures), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
	}
	return &types.ToolResult{Output: output, ToolUseID: toolUseIDFromContext(toolCtx)}, nil
}
