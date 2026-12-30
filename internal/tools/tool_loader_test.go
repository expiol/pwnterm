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

func TestToolSearchReportsStrongLoadedMatches(t *testing.T) {
	all := []types.Tool{
		stubLoaderTool("Bash", "run local commands"),
		stubLoaderTool("traffic_search", "Search recorded HTTP traffic; pass traffic_id to read one exchange's request/response headers and bodies in detail"),
		stubLoaderTool("read_artifact_slice", "Read a cold-stored raw tool output artifact slice by artifact id"),
		stubLoaderTool("session_read", "Read output from a persistent PTY session"),
	}
	loader := NewToolLoader(map[string]bool{"Bash": true}, func() []types.Tool { return all })
	if results, _ := loader.SearchAndLoad("traffic_search", 1); len(results) != 1 || results[0].Name != "traffic_search" {
		t.Fatalf("preload traffic_search = %+v", results)
	}
	// A vague capability query still loads some weak deferred matches, but must
	// also surface the already-loaded strong match so the agent can use it.
	args, _ := json.Marshal(map[string]any{"query": "traffic detail body recorded request response read artifact slice"})
	res, err := loader.SearchTool().Call(context.Background(), args, &types.ToolContext{ToolUseId: "search_loaded"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("ToolSearch call: %v", err)
	}
	out := res.Output.(string)
	for _, want := range []string{"Already loaded (strong matches", "traffic_search", "traffic_id"} {
		if !strings.Contains(out, want) {
			t.Fatalf("ToolSearch output missing already-loaded strong match %q:\n%s", want, out)
		}
	}
	// When the only strong match is already loaded, do not answer with a
	// misleading "no deferred tools matched" plus an unrelated deferred list.
	loader2 := NewToolLoader(map[string]bool{"Bash": true}, func() []types.Tool { return all })
	loader2.SearchAndLoad("traffic_search", 1)
	args2, _ := json.Marshal(map[string]any{"query": "traffic detail body"})
	res2, err := loader2.SearchTool().Call(context.Background(), args2, &types.ToolContext{ToolUseId: "search_loaded_2"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("ToolSearch call 2: %v", err)
	}
	out2 := res2.Output.(string)
	if strings.Contains(out2, "No deferred tools matched") {
		t.Fatalf("loaded strong match should suppress no-match output:\n%s", out2)
	}
}

func TestToolLoaderTurnOneInvariantAndV2Aliases(t *testing.T) {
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
		stubLoaderTool("session_send", "send input to a session"),
		stubLoaderTool("session_read", "read session output"),
		stubLoaderTool("session_resize", "resize a session"),
		stubLoaderTool("session_attach_info", "session attach metadata"),
		stubLoaderTool("listener_open", "open a listener"),
		stubLoaderTool("listener_list", "list listeners"),
		stubLoaderTool("listener_close", "close a listener"),
		stubLoaderTool("propose_roe", "propose rules of engagement"),
		stubLoaderTool("manage_criteria", "manage objective criteria"),
		stubLoaderTool("record_evidence", "record evidence"),
		stubLoaderTool("sync_recon", "ingest recon output"),
		stubLoaderTool("record_graph_edge", "record attack graph edge"),
		stubLoaderTool("attack_paths", "query attack paths"),
		stubLoaderTool("memory_note", "save memory notes"),
	}
	loader := NewToolLoader(nil, func() []types.Tool { return all })
	if got := len(loader.Visible()); got != 14 {
		t.Fatalf("initial Visible() len = %d, want 14 (13 resident + ToolSearch)", got)
	}

	cases := []struct {
		query string
		want  []string
	}{
		{query: "pty interactive session", want: []string{"session_send"}},
		{query: "reverse shell listener", want: []string{"listener_open"}},
		{query: "objective criteria evidence", want: []string{"manage_criteria", "record_evidence"}},
		{query: "attack path graph", want: []string{"attack_paths"}},
		{query: "ingest nmap httpx recon", want: []string{"sync_recon"}},
	}
	for _, tc := range cases {
		results, _ := loader.SearchAndLoad(tc.query, 5)
		got := map[string]bool{}
		for _, r := range results {
			got[r.Name] = true
		}
		for _, want := range tc.want {
			if !got[want] {
				t.Fatalf("query %q results = %+v, want %s loaded", tc.query, results, want)
			}
		}
		visible := namesOf(loader.Visible())
		for _, want := range tc.want {
			if !hasName(visible, want) {
				t.Fatalf("query %q did not make %s visible: %v", tc.query, want, visible)
			}
		}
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

func TestResidentToolNamesForReconIsCompact(t *testing.T) {
	recon := ResidentToolNamesForWorkflow("recon")
	for _, name := range []string{"Bash", "Read", "Write", "WebFetch", "configure_engagement"} {
		if !recon[name] {
			t.Fatalf("recon resident set missing %s", name)
		}
	}
	for _, name := range []string{"configure_runtime", "TodoWrite", "Edit", "Glob", "Grep", "Skill", "Agent", "AskUserQuestion"} {
		if recon[name] {
			t.Fatalf("recon resident set should defer %s", name)
		}
	}
	if attack := ResidentToolNamesForWorkflow("attack"); !attack["configure_runtime"] || !attack["TodoWrite"] {
		t.Fatal("attack workflow should keep the full default core set")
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
