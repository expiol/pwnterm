package cli

import (
	"sort"
	"testing"

	"github.com/expiol/pwnterm/internal/tools"
)

func TestVisibleSessionToolsUsesProgressiveLoading(t *testing.T) {
	t.Setenv("PWNTERM_NO_NATIVE_CLIPBOARD", "1")
	t.Setenv("PWNTERM_NO_BROWSER", "1")
	app := newSlashTestApp(t)

	visibleNames := func() []string {
		out := make([]string, 0)
		for _, tl := range app.visibleSessionTools() {
			out = append(out, tl.Name())
		}
		sort.Strings(out)
		return out
	}
	has := func(names []string, want string) bool {
		for _, n := range names {
			if n == want {
				return true
			}
		}
		return false
	}

	unboundVisible := visibleNames()
	if len(unboundVisible) != 14 {
		t.Fatalf("unbound resident tools = %d (%v), want 14 (13 core + ToolSearch)", len(unboundVisible), unboundVisible)
	}
	if !has(unboundVisible, tools.ToolSearchName) || !has(unboundVisible, "Bash") || !has(unboundVisible, "Read") {
		t.Fatalf("unbound resident set missing core tools: %v", unboundVisible)
	}
	for _, deferred := range []string{"MultiEdit", "TaskGet", "TaskList", "TaskKill", "EnterPlanMode", "ExitPlanMode", "tool_catalog"} {
		if has(unboundVisible, deferred) {
			t.Fatalf("deferred tool %s was resident before loading: %v", deferred, unboundVisible)
		}
	}

	if _, err := app.ConfigureEngagement(app.ctx, tools.EngagementConfigRequest{
		Goal:         "test progressive loading",
		IncludeScope: []string{"api.example.test"},
	}, nil); err != nil {
		t.Fatalf("ConfigureEngagement: %v", err)
	}
	if got := len(app.activeSessionTools()); got != 59 {
		t.Fatalf("available bound tools = %d, want 59 (includes run_oracle and search_worker_traces)", got)
	}
	boundVisible := visibleNames()
	if len(boundVisible) != 14 {
		t.Fatalf("bound resident tools = %d (%v), want 14; specialized tools should be deferred", len(boundVisible), boundVisible)
	}
	if has(boundVisible, "http_request") || has(boundVisible, "traffic_replay_matrix") || has(boundVisible, "session_open") {
		t.Fatalf("specialized tools leaked into resident set: %v", boundVisible)
	}

	results, _ := app.toolLoader.SearchAndLoad("BOLA replay", 5)
	if len(results) == 0 {
		t.Fatal("ToolSearch found no BOLA replay tools")
	}
	loadedVisible := visibleNames()
	if !has(loadedVisible, "traffic_replay_matrix") {
		t.Fatalf("traffic_replay_matrix not resident after ToolSearch: %v", loadedVisible)
	}
	// Loading a tool must not drop the core set or ToolSearch.
	if !has(loadedVisible, "Bash") || !has(loadedVisible, tools.ToolSearchName) {
		t.Fatalf("core set/ToolSearch dropped after loading: %v", loadedVisible)
	}
}
