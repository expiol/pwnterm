package tools

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/types"
)

type loaderStubTool struct {
	*BaseTool
}

func (t *loaderStubTool) Call(context.Context, json.RawMessage, *types.ToolContext, types.CanUseToolFunc, *types.Message, func(any)) (*types.ToolResult, error) {
	return &types.ToolResult{Output: "ok"}, nil
}

func stubLoaderTool(name, description string) types.Tool {
	return &loaderStubTool{BaseTool: &BaseTool{name: name, description: description, isEnabled: true, isReadOnly: true}}
}

func namesOf(tools []types.Tool) []string {
	out := make([]string, 0, len(tools))
	for _, tool := range tools {
		out = append(out, tool.Name())
	}
	sort.Strings(out)
	return out
}

func hasName(names []string, want string) bool {
	for _, name := range names {
		if name == want {
			return true
		}
	}
	return false
}

func TestToolLoaderKeepsResidentSetSmallAndLoadsOnDemand(t *testing.T) {
	all := []types.Tool{
		stubLoaderTool("Bash", "run commands"),
		stubLoaderTool("Read", "read files"),
		stubLoaderTool("Write", "write files"),
		stubLoaderTool("Edit", "edit files"),
		stubLoaderTool("Glob", "glob files"),
		stubLoaderTool("Grep", "search files"),
		stubLoaderTool("WebFetch", "fetch web"),
		stubLoaderTool("TodoWrite", "track todos"),
		stubLoaderTool("Skill", "load skills"),
		stubLoaderTool("Agent", "delegate"),
		stubLoaderTool("AskUserQuestion", "ask user"),
		stubLoaderTool("configure_engagement", "bind engagement"),
		stubLoaderTool("configure_runtime", "configure runtime"),
		stubLoaderTool("MultiEdit", "batch edit"),
		stubLoaderTool("TaskGet", "background task"),
		stubLoaderTool("TaskList", "list background tasks"),
		stubLoaderTool("TaskKill", "kill background task"),
		stubLoaderTool("EnterPlanMode", "enter plan"),
		stubLoaderTool("ExitPlanMode", "exit plan"),
		stubLoaderTool("tool_catalog", "adapter catalog"),
		stubLoaderTool("traffic_replay_matrix", "BOLA IDOR replay matrix"),
		stubLoaderTool("session_open", "persistent shell session"),
		stubLoaderTool("http_request", "scoped http request"),
	}
	loader := NewToolLoader(nil, func() []types.Tool { return all })
	visible := namesOf(loader.Visible())
	if len(visible) != 14 {
		t.Fatalf("visible tools = %v (len %d), want 13 resident + ToolSearch", visible, len(visible))
	}
	for _, name := range []string{"Bash", "Read", "Write", "Edit", "Glob", "Grep", "WebFetch", "TodoWrite", "Skill", "Agent", "AskUserQuestion", "configure_engagement", "configure_runtime", ToolSearchName} {
		if !hasName(visible, name) {
			t.Fatalf("visible tools missing %s: %v", name, visible)
		}
	}
	for _, name := range []string{"MultiEdit", "TaskGet", "TaskList", "TaskKill", "EnterPlanMode", "ExitPlanMode", "tool_catalog", "traffic_replay_matrix", "session_open", "http_request"} {
		if hasName(visible, name) {
			t.Fatalf("deferred tool %s leaked into resident set: %v", name, visible)
		}
	}

	results, deferred := loader.SearchAndLoad("BOLA replay", 5)
	if len(results) == 0 || results[0].Name != "traffic_replay_matrix" {
		t.Fatalf("BOLA search results = %+v, deferred=%v", results, deferred)
	}
	visible = namesOf(loader.Visible())
	if !hasName(visible, "traffic_replay_matrix") {
		t.Fatalf("loaded tool missing from visible set: %v", visible)
	}
	if hasName(visible, "session_open") {
		t.Fatalf("unrelated deferred tool was loaded: %v", visible)
	}
	// Already-loaded matches should be reported as loaded without duplicating
	// them in the visible set.
	again, _ := loader.SearchAndLoad("BOLA replay", 5)
	if len(again) != 1 || !again[0].Loaded {
		t.Fatalf("repeat search results = %+v, want already-loaded traffic_replay_matrix", again)
	}
	count := 0
	for _, name := range namesOf(loader.Visible()) {
		if name == "traffic_replay_matrix" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("visible ToolSearch/loaded duplicate count = %d", count)
	}
}

func TestToolSearchToolLoadsForNextTurn(t *testing.T) {
	all := []types.Tool{
		stubLoaderTool("Bash", "run commands"),
		stubLoaderTool("session_open", "persistent interactive shell session"),
		stubLoaderTool("session_exec", "execute in a persistent shell session"),
		stubLoaderTool("report_finding", "report a verified security finding"),
	}
	loader := NewToolLoader(nil, func() []types.Tool { return all })
	tool := loader.SearchTool()
	if tool.Name() != ToolSearchName {
		t.Fatalf("search tool name = %q", tool.Name())
	}
	res, err := tool.Call(context.Background(), json.RawMessage(`{"query":"persistent shell"}`), &types.ToolContext{ToolUseId: "tu_1"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("ToolSearch call: %v", err)
	}
	out, _ := res.Output.(string)
	out = strings.TrimSpace(out)
	if !strings.Contains(out, "session_open") || !strings.Contains(out, "Loaded") {
		t.Fatalf("ToolSearch output = %q", out)
	}
	visible := namesOf(loader.Visible())
	if !hasName(visible, "session_open") {
		t.Fatalf("session_open not visible after ToolSearch: %v", visible)
	}
	if !hasName(visible, ToolSearchName) {
		t.Fatalf("ToolSearch should remain visible: %v", visible)
	}

	res, err = tool.Call(context.Background(), json.RawMessage(`{"query":"no-such-capability-xyz"}`), &types.ToolContext{ToolUseId: "tu_2"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("ToolSearch miss call: %v", err)
	}
	missOut, _ := res.Output.(string)
	if !strings.Contains(missOut, "No deferred tools matched") || !strings.Contains(missOut, "report_finding") {
		t.Fatalf("ToolSearch miss output should list deferred tools: %q", missOut)
	}
}

func TestResidentToolNamesExcludePlanAndWorkbenchTools(t *testing.T) {
	resident := ResidentToolNames()
	for _, name := range []string{"Bash", "Read", "Write", "Edit", "Glob", "Grep", "WebFetch", "TodoWrite", "Skill", "Agent", "AskUserQuestion", "configure_engagement", "configure_runtime"} {
		if !resident[name] {
			t.Fatalf("resident set missing %s", name)
		}
	}
	for _, name := range []string{"MultiEdit", "TaskGet", "TaskList", "TaskKill", "EnterPlanMode", "ExitPlanMode", "tool_catalog", "traffic_replay_matrix", "session_open", "http_request"} {
		if resident[name] {
			t.Fatalf("resident set should not contain %s", name)
		}
	}
}

func TestRegistryListIsSortedForStablePromptPrefix(t *testing.T) {
	first := namesOf(NewToolRegistry().List())
	if !sort.StringsAreSorted(first) {
		t.Fatalf("registry.List() is not sorted: %v", first)
	}
	for i := 0; i < 20; i++ {
		next := namesOf(NewToolRegistry().List())
		if strings.Join(next, ",") != strings.Join(first, ",") {
			t.Fatalf("registry.List() order changed between calls:\n%v\n%v", first, next)
		}
	}
	enabled := namesOf(NewToolRegistry().ListEnabled())
	if !sort.StringsAreSorted(enabled) {
		t.Fatalf("registry.ListEnabled() is not sorted: %v", enabled)
	}
}
