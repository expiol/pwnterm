package tools

import (
	"testing"

	"github.com/expiol/pwnterm/internal/services/mcp"
	"github.com/expiol/pwnterm/internal/types"
)

func TestSubAgentToolsInheritsMCPTools(t *testing.T) {
	source := &fakeMCPToolSource{
		tools: []mcp.SerializedTool{{Name: "mcp__srv__scan", Description: "scan a target"}},
	}
	host := HostTools{
		MCPTools: func() []types.Tool { return NewMCPTools(source) },
	}
	got := SubAgentTools(host)
	for _, tool := range got {
		if tool.Name() == "mcp__srv__scan" {
			return
		}
	}
	t.Fatal("sub-agent tool set did not inherit connected MCP tools")
}

func TestSubAgentToolsExcludesMainSessionManagement(t *testing.T) {
	got := SubAgentTools(HostTools{})
	for _, tool := range got {
		switch tool.Name() {
		case "configure_runtime", "configure_engagement", "AskUserQuestion", "EnterPlanMode", "ExitPlanMode", "Agent":
			t.Fatalf("sub-agent tool set should not expose %s", tool.Name())
		}
	}
}
