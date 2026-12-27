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
	Action        string `json:"action"`
	Category      string `json:"category"`
	InstalledOnly bool   `json:"installed_only"`
	Query         string `json:"query"`
	Limit         int    `json:"limit"`
	Name          string `json:"name"`
}

// NewCatalogTools exposes the embedded red-team tool catalog as a single
// read-only, action-multiplexed tool (list | search | show).
//
// v3.3 plugin core: the model-side install/uninstall actions were removed.
// Installing a tool adapter skill writes to the operator's home directory and
// MUST go through the operator CLI (`pwnterm tools install ...`), never through
// a model tool call. This surface is read-only.
func NewCatalogTools(manager *catalog.Manager) []types.Tool {
	if manager == nil {
		return nil
	}
	base := NewBaseTool(
		toolCatalogName,
		"Browse, search and inspect the embedded red-team tool adapter catalog (40 tools across recon, web, vuln, creds, ad, cloud, exploit, utility). "+
			"Read-only: action='list' (optional category/installed_only), 'search' (with query), or 'show' (with name). "+
			"tool_catalog itself never mutates the host; to propose installing a missing catalog tool + SKILL.md in an interactive session, load tool_install via ToolSearch (requires live operator [y/N] approval).",
	)
	base.inputSchema = convertSchema(map[string]any{
		"type": "object",
		"properties": map[string]any{
			"action": map[string]any{
				"type":        "string",
				"enum":        []string{"list", "search", "show"},
				"description": "Read-only operation on the embedded red-team adapter catalog",
			},
			"category":       map[string]any{"type": "string", "description": "For list: recon, web, vuln, creds, ad, cloud, exploit, utility"},
			"installed_only": map[string]any{"type": "boolean", "description": "For list: only return installed adapters"},
			"query":          map[string]any{"type": "string", "description": "For search: keyword, capability or tool name"},
			"limit":          map[string]any{"type": "integer", "description": "For search: max results (default 10)"},
			"name":           map[string]any{"type": "string", "description": "For show: pack name such as nuclei, httpx, ffuf"},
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

// IsReadOnly is true for every supported action; install/uninstall were
// removed so the tool cannot mutate the operator's home directory.
func (t *unifiedCatalogTool) IsReadOnly(input json.RawMessage) bool { return true }

func (t *unifiedCatalogTool) IsConcurrencySafe(input json.RawMessage) bool { return true }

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
	case "install", "uninstall", "remove":
		return nil, fmt.Errorf("action %q was removed: tool_catalog is read-only; ask the operator to run `pwnterm tools install|uninstall` (the model cannot install adapter skills or host packages)", in.Action)
	default:
		return nil, fmt.Errorf("unknown action %q; expected list, search or show (tool_catalog is read-only)", in.Action)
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
		binState := "bin=missing"
		if binName, _, ok := pack.DetectBinary(); ok {
			binState = "bin=PATH(" + binName + ")"
		}
		fmt.Fprintf(&b, "- %s [%s|risk=%s|scope=%v|%s|%s]: %s\n", pack.Name, pack.Category, pack.Risk, pack.RequiresScope, state, binState, pack.Summary)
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
		binState := "bin=missing"
		if binName, _, ok := pack.DetectBinary(); ok {
			binState = "bin=PATH(" + binName + ")"
		}
		fmt.Fprintf(&b, "- %s [%s|risk=%s|scope=%v|%s|%s]: %s\n", pack.Name, pack.Category, pack.Risk, pack.RequiresScope, state, binState, pack.Summary)
	}
	b.WriteString("Call tool_catalog with action='show' for full details. tool_catalog is read-only; in an interactive session, load tool_install via ToolSearch to propose a live-operator-approved install (or ask the operator to run `pwnterm tools install <name>`).")
	return &types.ToolResult{Output: b.String(), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
}

func (t *unifiedCatalogTool) callShow(in toolCatalogInput, toolCtx *types.ToolContext) (*types.ToolResult, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return nil, fmt.Errorf("name is required for action='show'")
	}
	pack, ok := t.manager.Catalog().Find(name)
	if !ok {
		return &types.ToolResult{Output: fmt.Sprintf("Pack %q not found.", name), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
	}
	return &types.ToolResult{Output: pack.SkillMarkdown(), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
}
