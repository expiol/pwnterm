package tools

import (
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/plugin/c2broker"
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

func countC2Tools(list []types.Tool) int {
	n := 0
	for _, tool := range list {
		if strings.HasPrefix(tool.Name(), "c2_") {
			n++
		}
	}
	return n
}

// TestSubAgentToolsC2VisibilityIsPerRunAndFailClosed proves the fixed c2_*
// broker tools are hidden from sub-agents unless the caller explicitly marks
// the RUN task as C2-authorized (HostTools.C2Visible). There is no
// process-global visibility switch, so one run's authorization cannot leak
// into another.
func TestSubAgentToolsC2VisibilityIsPerRunAndFailClosed(t *testing.T) {
	broker := c2broker.New(c2broker.Options{})

	// Default (nil C2 / C2Visible false): hidden, fail closed.
	if got := countC2Tools(SubAgentTools(HostTools{})); got != 0 {
		t.Fatalf("SubAgentTools without a C2 broker exposed %d c2_* tools", got)
	}
	if got := countC2Tools(SubAgentTools(HostTools{C2: broker})); got != 0 {
		t.Fatalf("SubAgentTools with C2Visible=false exposed %d c2_* tools", got)
	}

	// Authorized run task: all six fixed tools are available.
	got := SubAgentTools(HostTools{C2: broker, C2Visible: true})
	if n := countC2Tools(got); n != 6 {
		t.Fatalf("SubAgentTools with C2Visible=true exposed %d c2_* tools, want 6", n)
	}
	// A subsequent default run is unaffected (no global state).
	if n := countC2Tools(SubAgentTools(HostTools{C2: broker})); n != 0 {
		t.Fatalf("C2 visibility leaked into a later run: %d c2_* tools", n)
	}
}

// TestFilterToolsForSessionC2IsExplicit proves the session filter hides c2_*
// unless the caller passes an explicit per-scope visibility flag, and shows
// them when it does (attack/recon workflows with an authorized task).
func TestFilterToolsForSessionC2IsExplicit(t *testing.T) {
	broker := c2broker.New(c2broker.Options{})
	all := NewC2Tools(broker)
	if len(all) != 6 {
		t.Fatalf("NewC2Tools returned %d tools, want 6", len(all))
	}
	if n := countC2Tools(FilterToolsForSession(all, "attack", true)); n != 0 {
		t.Fatalf("FilterToolsForSession exposed %d c2_* tools without explicit authorization", n)
	}
	if n := countC2Tools(FilterToolsForSessionWithC2(all, "attack", true, false)); n != 0 {
		t.Fatalf("FilterToolsForSessionWithC2(false) exposed %d c2_* tools", n)
	}
	if n := countC2Tools(FilterToolsForSessionWithC2(all, "attack", true, true)); n != 6 {
		t.Fatalf("FilterToolsForSessionWithC2(true) exposed %d c2_* tools, want 6", n)
	}
}
