package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/expiol/pwnterm/internal/catalog"
	"github.com/expiol/pwnterm/internal/types"
)

const toolCatalogName = "tool_catalog"

type toolCatalogInput struct {
	Action        string   `json:"action"`
	Category      string   `json:"category"`
	InstalledOnly bool     `json:"installed_only"`
	Query         string   `json:"query"`
	Limit         int      `json:"limit"`
	Name          string   `json:"name"`
	Names         []string `json:"names"`
	Run           bool     `json:"run"`
}

// NewCatalogTools exposes the embedded red-team tool catalog as a single
// action-multiplexed tool (list | search | show | install), keeping the model's
// tool schema surface compact.
func NewCatalogTools(manager *catalog.Manager) []types.Tool {
	if manager == nil {
		return nil
	}
	base := NewBaseTool(
		toolCatalogName,
		"Browse, search, inspect or install embedded red-team tool adapter packs (40 tools across recon, web, vuln, creds, ad, cloud, exploit, utility). "+
			"Set action='list' (optional category/installed_only), 'search' (with query), 'show' (with name), or 'install' (with names or name; set run=true only when operator-approved package-manager installation is needed).",
	)
	base.inputSchema = convertSchema(map[string]any{
		"type": "object",
		"properties": map[string]any{
			"action": map[string]any{
				"type":        "string",
				"enum":        []string{"list", "search", "show", "install", "uninstall"},
				"description": "Operation to perform on the embedded red-team adapter catalog",
			},
			"category":       map[string]any{"type": "string", "description": "For list: recon, web, vuln, creds, ad, cloud, exploit, utility"},
			"installed_only": map[string]any{"type": "boolean", "description": "For list: only return installed adapters"},
			"query":          map[string]any{"type": "string", "description": "For search: keyword, capability or tool name"},
			"limit":          map[string]any{"type": "integer", "description": "For search: max results (default 10)"},
			"name":           map[string]any{"type": "string", "description": "For show (or single-pack install): pack name such as nuclei, httpx, ffuf"},
			"names":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "For install: one or more pack names"},
			"run":            map[string]any{"type": "boolean", "description": "For install: also execute the package-manager install recipe (requires approval)"},
		},
		"required": []string{"action"},
	})
	base.isReadOnly = true
	base.isConcurrencySafe = true
	return []types.Tool{&unifiedCatalogTool{BaseTool: base, manager: manager}}
}

type unifiedCatalogTool struct {
	*BaseTool
	manager *catalog.Manager
}

func (t *unifiedCatalogTool) IsReadOnly(input json.RawMessage) bool {
	var in toolCatalogInput
	if len(input) > 0 && json.Unmarshal(input, &in) == nil {
		act := strings.ToLower(strings.TrimSpace(in.Action))
		return act != "install" && act != "uninstall" && act != "remove"
	}
	return true
}

func (t *unifiedCatalogTool) IsConcurrencySafe(input json.RawMessage) bool {
	return t.IsReadOnly(input)
}

func (t *unifiedCatalogTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var in toolCatalogInput
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, fmt.Errorf("invalid input: %w", err)
	}
	action := strings.ToLower(strings.TrimSpace(in.Action))
	switch action {
	case "list", "":
		return t.callList(in, toolCtx)
	case "search":
		return t.callSearch(in, toolCtx)
	case "show", "get":
		return t.callShow(in, toolCtx)
	case "install":
		return t.callInstall(in, toolCtx)
	case "uninstall", "remove":
		return t.callUninstall(in, toolCtx)
	default:
		return nil, fmt.Errorf("unknown action %q; expected list, search, show, install or uninstall", in.Action)
	}
}

func (t *unifiedCatalogTool) callList(in toolCatalogInput, toolCtx *types.ToolContext) (*types.ToolResult, error) {
	category := strings.ToLower(strings.TrimSpace(in.Category))
	var b strings.Builder
	count := 0
	for _, pack := range t.manager.Catalog().Packs {
		if category != "" && pack.Category != category {
			continue
		}
		installed := t.manager.Installed(pack.Name)
		if in.InstalledOnly && !installed {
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

func (t *unifiedCatalogTool) callSearch(in toolCatalogInput, toolCtx *types.ToolContext) (*types.ToolResult, error) {
	q := strings.TrimSpace(in.Query)
	if q == "" {
		return nil, fmt.Errorf("query is required for action='search'")
	}
	limit := in.Limit
	if limit <= 0 || limit > 25 {
		limit = 10
	}
	packs := t.manager.Catalog().Search(q)
	if len(packs) == 0 {
		return &types.ToolResult{Output: fmt.Sprintf("No packs match %q.", q), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d match(es) for %q:\n", len(packs), q)
	for i, pack := range packs {
		if i >= limit {
			break
		}
		state := "not-installed"
		if t.manager.Installed(pack.Name) {
			state = "installed"
		}
		fmt.Fprintf(&b, "- %s [%s|risk=%s|scope=%v|%s]: %s\n", pack.Name, pack.Category, pack.Risk, pack.RequiresScope, state, pack.Summary)
	}
	b.WriteString("Call tool_catalog with action='show' for full details or action='install' to install an adapter skill.")
	return &types.ToolResult{Output: b.String(), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
}

func (t *unifiedCatalogTool) callShow(in toolCatalogInput, toolCtx *types.ToolContext) (*types.ToolResult, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" && len(in.Names) > 0 {
		name = strings.TrimSpace(in.Names[0])
	}
	if name == "" {
		return nil, fmt.Errorf("name is required for action='show'")
	}
	pack, ok := t.manager.Catalog().Find(name)
	if !ok {
		return &types.ToolResult{Output: fmt.Sprintf("Pack %q not found.", name), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
	}
	return &types.ToolResult{Output: pack.SkillMarkdown(), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
}

func (t *unifiedCatalogTool) callInstall(in toolCatalogInput, toolCtx *types.ToolContext) (*types.ToolResult, error) {
	names := append([]string(nil), in.Names...)
	if strings.TrimSpace(in.Name) != "" {
		names = append(names, strings.TrimSpace(in.Name))
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("names (or name) is required for action='install'")
	}
	var b strings.Builder
	failures := 0
	for _, name := range names {
		result, err := t.manager.Install(name, catalog.InstallOptions{Run: in.Run})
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

func (t *unifiedCatalogTool) callUninstall(in toolCatalogInput, toolCtx *types.ToolContext) (*types.ToolResult, error) {
	names := append([]string(nil), in.Names...)
	if strings.TrimSpace(in.Name) != "" {
		names = append(names, strings.TrimSpace(in.Name))
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("names (or name) is required for action='uninstall'")
	}
	var b strings.Builder
	failures := 0
	for _, name := range names {
		if err := t.manager.Uninstall(name); err != nil {
			failures++
			fmt.Fprintf(&b, "- %s: FAILED %v\n", name, err)
			continue
		}
		fmt.Fprintf(&b, "- %s: uninstalled\n", name)
	}
	if failures > 0 {
		return &types.ToolResult{Output: b.String(), Error: fmt.Errorf("%d uninstall(s) failed", failures), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
	}
	return &types.ToolResult{Output: strings.TrimRight(b.String(), "\n"), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
}
