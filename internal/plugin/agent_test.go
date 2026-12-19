package plugin

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
)

func agentTestSliverConfig(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "operator.cfg")
	raw := `{"operator":"op","lhost":"127.0.0.1","lport":31337,"token":"cfg-token-secret","ca_certificate":"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----","private_key":"-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----","certificate":"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatalf("write sliver cfg: %v", err)
	}
	return path
}

func agentPluginByID(t *testing.T, res AgentSearchResult, id string) AgentPluginInfo {
	t.Helper()
	for _, p := range res.Plugins {
		if p.ID == id {
			return p
		}
	}
	t.Fatalf("plugin %s missing from search result %+v", id, res.Plugins)
	return AgentPluginInfo{}
}

func agentPluginIDs(res AgentSearchResult) []string {
	out := make([]string, 0, len(res.Plugins))
	for _, p := range res.Plugins {
		out = append(out, p.ID)
	}
	return out
}

func TestAgentSearchCatalogFilteringAndHidesTestOnly(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)

	all, err := SearchAgentCatalog(AgentSearchOptions{Store: store})
	if err != nil {
		t.Fatalf("SearchAgentCatalog: %v", err)
	}
	wantAll := []string{"c2-caldera", "c2-sliver", "mcp-cve-kb", "playbook-authz-review", "report-executive-brief"}
	if got := strings.Join(agentPluginIDs(all), ","); got != strings.Join(wantAll, ",") {
		t.Fatalf("all catalog ids = %s, want %s", got, strings.Join(wantAll, ","))
	}
	if all.Total != 5 || all.Count != 5 || all.Truncated || all.TaskBound {
		t.Fatalf("empty-query result metadata = total:%d count:%d truncated:%v taskBound:%v", all.Total, all.Count, all.Truncated, all.TaskBound)
	}
	if strings.Contains(strings.Join(agentPluginIDs(all), ","), "c2-mock") {
		t.Fatal("c2-mock leaked into the agent catalog listing")
	}
	if out := FormatAgentSearchResult(all); strings.Contains(out, "c2-mock") {
		t.Fatalf("c2-mock mentioned in formatted plugin_search output:\n%s", out)
	}

	cases := []struct {
		query string
		want  []string
	}{
		{"caldera", []string{"c2-caldera"}},
		{"c2", []string{"c2-caldera", "c2-sliver"}},
		{"sliver", []string{"c2-sliver"}},
		{"cve", []string{"mcp-cve-kb"}},
		{"mcp", []string{"mcp-cve-kb"}},
		{"playbook", []string{"playbook-authz-review"}},
		{"授权", []string{"playbook-authz-review"}},
		{"report", []string{"report-executive-brief"}},
		{"c2-mock", nil},
		{"mock", nil},
		{"no-such-capability", nil},
	}
	for _, tc := range cases {
		res, serr := SearchAgentCatalog(AgentSearchOptions{Store: store, Query: tc.query})
		if serr != nil {
			t.Fatalf("SearchAgentCatalog(%q): %v", tc.query, serr)
		}
		got := agentPluginIDs(res)
		if strings.Join(got, ",") != strings.Join(tc.want, ",") {
			t.Errorf("query %q -> %v, want %v", tc.query, got, tc.want)
		}
		for _, id := range got {
			if id == "c2-mock" {
				t.Errorf("query %q returned test-only c2-mock", tc.query)
			}
		}
		if len(tc.want) == 0 {
			out := FormatAgentSearchResult(res)
			if !strings.Contains(out, "no bundled first-party catalog plugins matched") {
				t.Errorf("empty query result text = %q", out)
			}
		}
	}

	// max_results truncates with an explicit total/truncated marker.
	limited, err := SearchAgentCatalog(AgentSearchOptions{Store: store, MaxResults: 2})
	if err != nil {
		t.Fatal(err)
	}
	if limited.Count != 2 || limited.Total != 5 || !limited.Truncated {
		t.Fatalf("max_results=2 metadata = %+v", limited)
	}
	if out := FormatAgentSearchResult(limited); !strings.Contains(out, "Truncated: 3 matching plugin(s) not shown") {
		t.Errorf("truncated output missing explicit marker:\n%s", out)
	}

	// Entry fields: id/kind/name/description/requirements/capabilities/action.
	caldera := agentPluginByID(t, all, "c2-caldera")
	if caldera.Kind != KindC2Adapter || caldera.Name == "" || caldera.Description == "" {
		t.Fatalf("c2-caldera entry = %+v", caldera)
	}
	if len(caldera.Requirements) == 0 || !strings.Contains(strings.Join(caldera.Requirements, " "), "Caldera") {
		t.Fatalf("c2-caldera requirements = %v", caldera.Requirements)
	}
	if caldera.Action != CatalogActionSetup || !caldera.CanInstall || !caldera.Bundled {
		t.Fatalf("c2-caldera install fields = %+v", caldera)
	}
	if !strings.Contains(caldera.InstallCommand, "plugin setup c2-caldera --url") || !strings.Contains(caldera.InstallHint, "plugin_install") {
		t.Fatalf("c2-caldera commands = %q / %q", caldera.InstallCommand, caldera.InstallHint)
	}
	if caldera.Installed || caldera.Enabled || caldera.TaskAuthorized || !strings.Contains(caldera.TaskAuthorization, "no task bound") {
		t.Fatalf("c2-caldera no-task state = %+v", caldera)
	}
	cve := agentPluginByID(t, all, "mcp-cve-kb")
	if len(cve.Capabilities) == 0 || !strings.Contains(cve.InstallHint, `"id":"mcp-cve-kb"`) {
		t.Fatalf("mcp-cve-kb entry = %+v", cve)
	}
	playbook := agentPluginByID(t, all, "playbook-authz-review")
	if playbook.Kind != KindPlaybook || len(playbook.Capabilities) == 0 {
		t.Fatalf("playbook entry = %+v", playbook)
	}
}

func TestAgentSearchCatalogReflectsInstalledEnabledTaskAuth(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	ps, taskA := newPlatformTask(t, home, "agent search task A")
	taskB, err := ps.CreateTask(testCtx(), platform.CreateTaskInput{Goal: "agent search task B", Scope: []string{"example.test"}})
	if err != nil {
		t.Fatalf("CreateTask B: %v", err)
	}
	ctx := testCtx()
	if _, err := EnsureAdd(ctx, AddOptions{Store: store, Platform: ps, ID: "mcp-cve-kb", TaskRef: taskA.IssueKey}); err != nil {
		t.Fatalf("EnsureAdd mcp-cve-kb: %v", err)
	}

	// Task A (authorized) — the caller loads the task fresh, as the App does.
	refreshA, aerr := ps.GetTask(ctx, taskA.ID)
	if aerr != nil {
		t.Fatal(aerr)
	}
	resA, err := SearchAgentCatalog(AgentSearchOptions{Store: store, Task: &refreshA})
	if err != nil {
		t.Fatal(err)
	}
	if !resA.TaskBound || resA.TaskID != taskA.ID || resA.TaskRef == "" {
		t.Fatalf("task-bound metadata = %+v", resA)
	}
	mcpA := agentPluginByID(t, resA, "mcp-cve-kb")
	if !mcpA.Installed || !mcpA.Enabled || !mcpA.TaskAuthorized || !strings.Contains(mcpA.TaskAuthorization, "authorized for task") {
		t.Fatalf("task A mcp state = %+v", mcpA)
	}
	calderaA := agentPluginByID(t, resA, "c2-caldera")
	if calderaA.TaskAuthorized || !strings.Contains(calderaA.TaskAuthorization, "not installed") {
		t.Fatalf("task A c2-caldera state = %+v", calderaA)
	}

	// Task B: same plugin installed+enabled but NOT authorized for B.
	refreshB, _ := ps.GetTask(ctx, taskB.ID)
	resB, err := SearchAgentCatalog(AgentSearchOptions{Store: store, Task: &refreshB})
	if err != nil {
		t.Fatal(err)
	}
	mcpB := agentPluginByID(t, resB, "mcp-cve-kb")
	if !mcpB.Installed || !mcpB.Enabled || mcpB.TaskAuthorized {
		t.Fatalf("task B mcp state = %+v", mcpB)
	}
	if !strings.Contains(mcpB.TaskAuthorization, "not authorized") {
		t.Fatalf("task B auth reason = %q", mcpB.TaskAuthorization)
	}

	// Disabled plugin is not authorized even for task A.
	if _, err := store.SetEnabled("mcp-cve-kb", false); err != nil {
		t.Fatal(err)
	}
	resDisabled, err := SearchAgentCatalog(AgentSearchOptions{Store: store, Task: &refreshA})
	if err != nil {
		t.Fatal(err)
	}
	mcpD := agentPluginByID(t, resDisabled, "mcp-cve-kb")
	if !mcpD.Installed || mcpD.Enabled || mcpD.TaskAuthorized || !strings.Contains(mcpD.TaskAuthorization, "disabled") {
		t.Fatalf("disabled mcp state = %+v", mcpD)
	}
	if _, err := store.SetEnabled("mcp-cve-kb", true); err != nil {
		t.Fatal(err)
	}

	// No task: catalog + explicit "no task bound" authorization unavailable.
	resNoTask, err := SearchAgentCatalog(AgentSearchOptions{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	if resNoTask.TaskBound || !strings.Contains(resNoTask.TaskAuthNote, "no task bound") {
		t.Fatalf("no-task metadata = %+v", resNoTask)
	}
	noTask := agentPluginByID(t, resNoTask, "mcp-cve-kb")
	if noTask.TaskAuthorized || !strings.Contains(noTask.TaskAuthorization, "no task bound") || !noTask.Installed {
		t.Fatalf("no-task mcp state = %+v", noTask)
	}

	// Task-context resolution error fails closed (no fallback to another task).
	resErr, err := SearchAgentCatalog(AgentSearchOptions{Store: store, TaskAuthError: "run task tsk_missing is not available"})
	if err != nil {
		t.Fatal(err)
	}
	if resErr.TaskBound || !strings.Contains(resErr.TaskAuthNote, "fail closed") {
		t.Fatalf("task-error metadata = %+v", resErr)
	}
	if p := agentPluginByID(t, resErr, "mcp-cve-kb"); p.TaskAuthorized || !strings.Contains(p.TaskAuthorization, "unavailable") {
		t.Fatalf("task-error mcp state = %+v", p)
	}
	out := FormatAgentSearchResult(resA)
	for _, want := range []string{"Task context:", "task authorization: authorized for task", "installed; enabled", "secrets/env (names + state only, never values)"} {
		if !strings.Contains(out, want) {
			t.Errorf("search output missing %q:\n%s", want, out)
		}
	}
}

func TestAgentSearchCatalogSecretsNamesAndStatesOnly(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	const envSecret = "ENV-SECRET-VALUE-9f3a-DO-NOT-LEAK"
	const storedSecret = "STORED-SECRET-VALUE-7c1b-DO-NOT-LEAK"

	envLookup := func(name string) (string, bool) {
		if name == "CALDERA_API_KEY" {
			return envSecret, true
		}
		return "", false
	}
	res, err := SearchAgentCatalog(AgentSearchOptions{Store: store, Query: "caldera", Env: envLookup})
	if err != nil {
		t.Fatal(err)
	}
	caldera := agentPluginByID(t, res, "c2-caldera")
	states := map[string]string{}
	for _, s := range caldera.Secrets {
		states[s.Name] = s.State
	}
	if states["CALDERA_API_KEY"] != "set (env)" {
		t.Fatalf("CALDERA_API_KEY state = %q, want set (env)", states["CALDERA_API_KEY"])
	}
	if states["CALDERA_URL"] != "not set" {
		t.Fatalf("CALDERA_URL state = %q, want not set", states["CALDERA_URL"])
	}
	out := FormatAgentSearchResult(res)
	data, _ := json.Marshal(res)
	for _, leaked := range []string{envSecret, storedSecret} {
		if strings.Contains(out, leaked) || strings.Contains(string(data), leaked) {
			t.Fatalf("secret value %q leaked in search output/JSON", leaked)
		}
	}
	if !strings.Contains(out, "CALDERA_API_KEY: set (env)") {
		t.Errorf("search text missing secret state:\n%s", out)
	}

	// Stored secret is reported as set (stored, hidden) and never echoed.
	if _, err := SetPluginEnvValues(home, "c2-caldera", map[string]string{"CALDERA_API_KEY": storedSecret}); err != nil {
		t.Fatalf("SetPluginEnvValues: %v", err)
	}
	resStored, err := SearchAgentCatalog(AgentSearchOptions{Store: store, Query: "caldera"})
	if err != nil {
		t.Fatal(err)
	}
	calderaStored := agentPluginByID(t, resStored, "c2-caldera")
	states = map[string]string{}
	for _, s := range calderaStored.Secrets {
		states[s.Name] = s.State
	}
	if states["CALDERA_API_KEY"] != "set (stored, hidden)" {
		t.Fatalf("stored CALDERA_API_KEY state = %q", states["CALDERA_API_KEY"])
	}
	outStored := FormatAgentSearchResult(resStored)
	dataStored, _ := json.Marshal(resStored)
	if strings.Contains(outStored, storedSecret) || strings.Contains(string(dataStored), storedSecret) {
		t.Fatal("stored secret value leaked in search output/JSON")
	}
	if !strings.Contains(outStored, "CALDERA_API_KEY: set (stored, hidden)") {
		t.Errorf("search text missing stored state:\n%s", outStored)
	}

	// Secret store errors are reported as states unknown, never values.
	envFile, _ := PluginEnvFile(home, "c2-caldera")
	if err := os.Chmod(envFile, 0o644); err != nil {
		t.Fatal(err)
	}
	resBad, err := SearchAgentCatalog(AgentSearchOptions{Store: store, Query: "caldera"})
	if err != nil {
		t.Fatal(err)
	}
	badCaldera := agentPluginByID(t, resBad, "c2-caldera")
	if badCaldera.SecretsError == "" {
		t.Fatal("insecure secret store not surfaced in search result")
	}
	for _, s := range badCaldera.Secrets {
		if strings.Contains(s.State, "set (") {
			t.Fatalf("insecure store reported state %q for %s", s.State, s.Name)
		}
	}
	if strings.Contains(FormatAgentSearchResult(resBad), storedSecret) {
		t.Fatal("stored secret leaked when store was unreadable")
	}
}

func TestAgentSearchCatalogInstalledNonBundledAndIncludeInstalled(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	ps, task := newPlatformTask(t, home, "agent search installed custom")
	ctx := testCtx()

	dir, digest, _ := stagePackage(t, playbookManifest("custom-playbook"), playbookFiles("custom-playbook"))
	if _, err := store.Install(ctx, InstallOptions{Source: dir, SHA256: digest}); err != nil {
		t.Fatalf("install custom playbook: %v", err)
	}
	if _, err := store.SetEnabled("custom-playbook", true); err != nil {
		t.Fatal(err)
	}
	if _, err := GrantPluginForTask(ctx, ps, store, "custom-playbook", task.IssueKey); err != nil {
		t.Fatalf("grant custom: %v", err)
	}
	refreshTask, _ := ps.GetTask(ctx, task.ID)

	res, err := SearchAgentCatalog(AgentSearchOptions{Store: store, Task: &refreshTask})
	if err != nil {
		t.Fatal(err)
	}
	custom := agentPluginByID(t, res, "custom-playbook")
	if custom.Bundled || custom.CanInstall || !custom.Installed || !custom.Enabled || !custom.TaskAuthorized {
		t.Fatalf("custom installed entry = %+v", custom)
	}
	if custom.Source == "" || !strings.Contains(custom.InstallHint, "cannot install") || !strings.Contains(custom.Action, "installed") {
		t.Fatalf("custom entry hints = %+v", custom)
	}
	if !strings.Contains(FormatAgentSearchResult(res), "custom-playbook") {
		t.Fatal("installed non-bundled plugin not shown in search text")
	}

	noInstalled := false
	resNoInstalled, err := SearchAgentCatalog(AgentSearchOptions{Store: store, Task: &refreshTask, IncludeInstalled: &noInstalled})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range resNoInstalled.Plugins {
		if p.ID == "custom-playbook" {
			t.Fatal("include_installed=false still returned the installed non-bundled plugin")
		}
	}
	if resNoInstalled.IncludeInstalled {
		t.Fatal("include_installed=false not reflected in result")
	}
}

func TestResolveAgentInstallPlanValidation(t *testing.T) {
	sliverCfg := agentTestSliverConfig(t)
	badCfg := filepath.Join(t.TempDir(), "bad.cfg")
	if err := os.WriteFile(badCfg, []byte(`{"operator":"op"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	wantSliverCfg, werr := ResolveSliverConfigPathIn("", sliverCfg, true)
	if werr != nil {
		t.Fatalf("resolve sliver cfg: %v", werr)
	}
	good := []AgentInstallRequest{
		{ID: "mcp-cve-kb"},
		{ID: "playbook-authz-review"},
		{ID: "report-executive-brief"},
		{ID: " C2-Caldera ", URL: "https://caldera.example:8443"},
		{ID: "c2-caldera", URL: "http://127.0.0.1:8888"},
		{ID: "c2-sliver", Config: sliverCfg, BridgeURL: "https://bridge.example:8443"},
	}
	for _, req := range good {
		plan, err := ResolveAgentInstallPlan(req)
		if err != nil {
			t.Errorf("ResolveAgentInstallPlan(%+v) unexpected error: %v", req, err)
			continue
		}
		if plan.Catalog.ID == "" || plan.BundleSHA256 == "" || plan.Manifest.ID != plan.Catalog.ID {
			t.Errorf("plan for %+v incomplete: %+v", req, plan)
		}
		if plan.Catalog.ID == "c2-caldera" && (plan.Endpoint == nil || plan.Endpoint.HostPort == "") {
			t.Errorf("caldera plan missing endpoint: %+v", plan)
		}
		if plan.Catalog.ID == "c2-sliver" && (plan.Endpoint == nil || plan.ConfigPath != wantSliverCfg) {
			t.Errorf("sliver plan missing endpoint/canonical config: got %q want %q", plan.ConfigPath, wantSliverCfg)
		}
	}

	bad := []struct {
		name string
		req  AgentInstallRequest
		want string
	}{
		{"empty id", AgentInstallRequest{}, "requires id"},
		{"unknown id", AgentInstallRequest{ID: "does-not-exist"}, "only installs bundled first-party catalog plugins"},
		{"test-only c2-mock", AgentInstallRequest{ID: "c2-mock"}, "only installs bundled first-party catalog plugins"},
		{"non-bundled installed id", AgentInstallRequest{ID: "custom-playbook"}, "only installs bundled first-party catalog plugins"},
		{"arbitrary path id", AgentInstallRequest{ID: "../../tmp/evil"}, "invalid plugin_install id"},
		{"caldera missing url", AgentInstallRequest{ID: "c2-caldera"}, "requires url"},
		{"caldera config field", AgentInstallRequest{ID: "c2-caldera", URL: "https://caldera.example:8443", Config: sliverCfg}, "url only"},
		{"caldera bridge field", AgentInstallRequest{ID: "c2-caldera", URL: "https://caldera.example:8443", BridgeURL: "https://bridge.example:8443"}, "url only"},
		{"caldera plain http remote", AgentInstallRequest{ID: "c2-caldera", URL: "http://caldera.example:8443"}, "https is required"},
		{"caldera url creds", AgentInstallRequest{ID: "c2-caldera", URL: "https://user:pw@caldera.example:8443"}, "must not embed credentials"},
		{"caldera url query", AgentInstallRequest{ID: "c2-caldera", URL: "https://caldera.example:8443/?token=secret"}, "must not contain a query string"},
		{"caldera url path", AgentInstallRequest{ID: "c2-caldera", URL: "https://caldera.example:8443/api/v2"}, "must not contain a path"},
		{"add with url", AgentInstallRequest{ID: "mcp-cve-kb", URL: "https://example.test:8443"}, "takes no url/config/bridge_url"},
		{"add with config", AgentInstallRequest{ID: "playbook-authz-review", Config: sliverCfg}, "takes no url/config/bridge_url"},
		{"sliver with url", AgentInstallRequest{ID: "c2-sliver", URL: "https://bridge.example:8443"}, "url is for c2-caldera"},
		{"sliver missing config", AgentInstallRequest{ID: "c2-sliver", BridgeURL: "https://bridge.example:8443"}, "requires config"},
		{"sliver missing bridge", AgentInstallRequest{ID: "c2-sliver", Config: sliverCfg}, "requires bridge_url"},
		{"sliver missing cfg file", AgentInstallRequest{ID: "c2-sliver", Config: filepath.Join(t.TempDir(), "missing.cfg"), BridgeURL: "https://bridge.example:8443"}, "not a readable file"},
		{"sliver invalid cfg content", AgentInstallRequest{ID: "c2-sliver", Config: badCfg, BridgeURL: "https://bridge.example:8443"}, "not a valid Sliver operator config"},
		{"sliver bad bridge url", AgentInstallRequest{ID: "c2-sliver", Config: sliverCfg, BridgeURL: "http://bridge.example:8443"}, "https is required"},
	}
	for _, tc := range bad {
		_, err := ResolveAgentInstallPlan(tc.req)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want substring %q", tc.name, err, tc.want)
		}
	}
	// The hidden-adapters error must be the same generic unknown-id error and
	// never reveal c2-mock / test-only / --test-only.
	_, mockErr := ResolveAgentInstallPlan(AgentInstallRequest{ID: "c2-mock"})
	_, unknownErr := ResolveAgentInstallPlan(AgentInstallRequest{ID: "does-not-exist"})
	if mockErr == nil || unknownErr == nil || mockErr.Error() != unknownErr.Error() {
		t.Fatalf("c2-mock error must equal the generic unknown-id error:\nmock:    %v\nunknown: %v", mockErr, unknownErr)
	}
	for _, forbidden := range []string{"c2-mock", "test-only", "--test-only", "reference adapter", "internal"} {
		if strings.Contains(strings.ToLower(mockErr.Error()), forbidden) {
			t.Errorf("c2-mock plugin_install error leaks %q: %v", forbidden, mockErr)
		}
	}

	// Validation errors never echo URL credentials or the Sliver config path/content.
	_, err := ResolveAgentInstallPlan(AgentInstallRequest{ID: "c2-caldera", URL: "https://user:pw@caldera.example:8443"})
	if err == nil || strings.Contains(err.Error(), "user:pw") {
		t.Errorf("credential echoed in error: %v", err)
	}
	_, err = ResolveAgentInstallPlan(AgentInstallRequest{ID: "c2-sliver", Config: sliverCfg, BridgeURL: "http://bridge.example:8443"})
	if err == nil || strings.Contains(err.Error(), sliverCfg) || strings.Contains(err.Error(), wantSliverCfg) {
		t.Errorf("sliver config path echoed in bridge URL error: %v", err)
	}
}

func TestAgentInstallRequestDecodeRejectsSecretFields(t *testing.T) {
	const secret = "sk-should-never-be-accepted-123"
	for _, raw := range []string{
		`{"id":"mcp-cve-kb","api_key":"` + secret + `"}`,
		`{"id":"c2-caldera","url":"https://caldera.example:8443","token":"` + secret + `"}`,
		`{"id":"mcp-cve-kb","bundle":"/tmp/evil.zip"}`,
		`{"id":"mcp-cve-kb","secret":"` + secret + `"}`,
	} {
		_, err := DecodeAgentInstallRequest(json.RawMessage(raw))
		if err == nil {
			t.Errorf("request with secret/unknown field was accepted: %s", raw)
			continue
		}
		if !strings.Contains(err.Error(), "unknown field") || !strings.Contains(err.Error(), "NEVER pass secrets") {
			t.Errorf("error for %s = %v", raw, err)
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("error echoed the secret value: %v", err)
		}
	}
	if _, err := DecodeAgentInstallRequest(json.RawMessage(`{}`)); err == nil || !strings.Contains(err.Error(), "requires id") {
		t.Errorf("empty args error = %v", err)
	}
	if _, err := DecodeAgentInstallRequest(json.RawMessage(`{"id":"mcp-cve-kb","max_results":"x"}`)); err == nil {
		t.Error("wrong field type accepted")
	}
	// Search decode also rejects unknown fields / trailing data.
	if _, err := DecodeAgentSearchRequest(json.RawMessage(`{"query":"cve","bogus":1}`)); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Errorf("search unknown field error = %v", err)
	}
	if _, err := DecodeAgentSearchRequest(json.RawMessage(`{"query":"cve"}{"query":"x"}`)); err == nil {
		t.Error("trailing JSON accepted by DecodeAgentSearchRequest")
	}
}

func TestAgentInstallApprovalDetailNoSecrets(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	ps, task := newPlatformTask(t, home, "approval detail")
	ctx := testCtx()
	_ = store

	calderaPlan, err := ResolveAgentInstallPlan(AgentInstallRequest{ID: "c2-caldera", URL: "https://caldera.example:8443"})
	if err != nil {
		t.Fatal(err)
	}
	states, _ := PluginSecretStates(home, "c2-caldera", calderaPlan.Manifest.SecretEnvNames(), func(string) (string, bool) { return "", false })
	detail := FormatAgentInstallApproval(AgentInstallApproval{
		Plan:         calderaPlan,
		Task:         &task,
		CurrentState: "not installed",
		SecretStates: states,
	})
	for _, want := range []string{
		"plugin: c2-caldera v1.0.0 (c2-adapter)", "Caldera REST v2 Reference Adapter",
		"source: bundled first-party", "bundle sha256: " + calderaPlan.BundleSHA256,
		"permissions: spawn=true; network=[127.0.0.1:8888] -> rewritten to caldera.example:8443",
		"secrets/env refs=env:CALDERA_API_KEY, env:CALDERA_URL",
		"task: " + task.IssueKey + " (" + task.ID + ")",
		"action: install bundled package + enable + allow task",
		"url: https://caldera.example:8443",
		"current state: not installed",
		"CALDERA_API_KEY=not set", "CALDERA_URL=not set",
		"after approval: missing secrets are NOT prompted for or stored by this tool",
		"/plugin secret set <id> <VAR>",
		"guard:", "--yes/AutoApprove/bypassPermissions cannot bypass",
	} {
		if !strings.Contains(detail, want) {
			t.Errorf("caldera approval detail missing %q:\n%s", want, detail)
		}
	}
	if strings.Contains(detail, "CALDERA_API_KEY=set") {
		t.Errorf("unexpected secret state in detail:\n%s", detail)
	}
	flat := strings.NewReplacer(" ", "", "\n", "").Replace(detail)
	for _, want := range []string{"--yes/AutoApprove/bypassPermissionscannotbypass", "liveinteractiveoperatorapproval"} {
		if !strings.Contains(flat, want) {
			t.Errorf("approval detail missing guard phrase %q:\n%s", want, detail)
		}
	}

	// Add-able plugin: no url/config/bridge_url; no secrets.
	cvePlan, err := ResolveAgentInstallPlan(AgentInstallRequest{ID: "mcp-cve-kb"})
	if err != nil {
		t.Fatal(err)
	}
	cveDetail := FormatAgentInstallApproval(AgentInstallApproval{Plan: cvePlan, Task: &task})
	for _, want := range []string{"parameters: none required", "secrets/env refs=none", "secrets/env state: none declared", "permissions: spawn=true; network=none"} {
		if !strings.Contains(cveDetail, want) {
			t.Errorf("mcp-cve-kb approval detail missing %q:\n%s", want, cveDetail)
		}
	}

	// Sliver: config path is shown (contents never), bridge URL redacted by core canonicalization.
	cfg := agentTestSliverConfig(t)
	sliverPlan, err := ResolveAgentInstallPlan(AgentInstallRequest{ID: "c2-sliver", Config: cfg, BridgeURL: "https://bridge.example:9443"})
	if err != nil {
		t.Fatal(err)
	}
	sliverStates, _ := PluginSecretStates(home, "c2-sliver", sliverPlan.Manifest.SecretEnvNames(), func(string) (string, bool) { return "", false })
	sliverDetail := FormatAgentInstallApproval(AgentInstallApproval{Plan: sliverPlan, Task: &task, SecretStates: sliverStates})
	for _, want := range []string{
		"config: " + sliverPlan.ConfigPath + " (validated Sliver operator .cfg JSON; contents are not shown or copied)",
		"bridge_url: https://bridge.example:9443",
		"network=[127.0.0.1:8080] -> rewritten to bridge.example:9443",
		"SLIVER_BRIDGE_TOKEN=not set",
	} {
		if !strings.Contains(sliverDetail, want) {
			t.Errorf("sliver approval detail missing %q:\n%s", want, sliverDetail)
		}
	}
	rawCfg, _ := os.ReadFile(cfg)
	if strings.Contains(sliverDetail, "cfg-token-secret") || strings.Contains(sliverDetail, "PRIVATE KEY") {
		t.Fatal("sliver config contents leaked into approval detail")
	}
	_ = rawCfg
	_ = ps
	_ = ctx
}

func TestAgentRequiredSecretsAndResultFormat(t *testing.T) {
	if got := AgentRequiredSecretNames("c2-caldera"); strings.Join(got, ",") != "CALDERA_API_KEY" {
		t.Fatalf("caldera required secrets = %v", got)
	}
	if got := AgentRequiredSecretNames("c2-sliver"); strings.Join(got, ",") != "SLIVER_CONFIG,SLIVER_BRIDGE_URL" {
		t.Fatalf("sliver required secrets = %v", got)
	}
	if got := AgentRequiredSecretNames("mcp-cve-kb"); len(got) != 0 {
		t.Fatalf("mcp required secrets = %v", got)
	}
	states := []PluginSecretStatus{
		{Name: "CALDERA_API_KEY", State: string(SecretStateMissing)},
		{Name: "CALDERA_URL", State: string(SecretStateStored)},
	}
	if got := MissingAgentSecrets("c2-caldera", states); strings.Join(got, ",") != "CALDERA_API_KEY" {
		t.Fatalf("missing caldera secrets = %v", got)
	}
	sliverStates := []PluginSecretStatus{
		{Name: "SLIVER_BRIDGE_TOKEN", State: string(SecretStateMissing)},
		{Name: "SLIVER_BRIDGE_URL", State: string(SecretStateStored)},
		{Name: "SLIVER_CONFIG", State: string(SecretStateStored)},
	}
	if got := MissingAgentSecrets("c2-sliver", sliverStates); len(got) != 0 {
		t.Fatalf("optional sliver token was treated as required: %v", got)
	}

	out := FormatAgentInstallResult(AgentInstallResult{
		ID: "c2-caldera", Version: "1.0.0", Kind: KindC2Adapter,
		InstalledNow: true, EnabledNow: true, TaskGranted: true,
		TaskRef: "PWN-1", TaskID: "tsk_1", TaskIssueKey: "PWN-1",
		Endpoint: "caldera.example:8443", EndpointURL: "https://caldera.example:8443",
		ToolNames:      []string{"c2_list_sessions", "c2_task_execute"},
		SecretStates:   states,
		MissingSecrets: []string{"CALDERA_API_KEY"},
	})
	for _, want := range []string{
		"plugin_install applied after live operator approval: c2-caldera v1.0.0",
		"install: installed now", "enable: enabled now", "task: PWN-1 (tsk_1) — AUTHORIZED",
		"MISSING REQUIRED SECRETS: CALDERA_API_KEY",
		"/plugin secret set c2-caldera CALDERA_API_KEY",
		"pwnterm plugin secret set c2-caldera CALDERA_API_KEY",
		"never paste secret values into chat",
		"available tools: c2_list_sessions, c2_task_execute",
		"ToolSearch",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("install result missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "set (stored, hidden)") && strings.Contains(out, "SECRET-VALUE") {
		t.Fatal("unexpected secret value in result")
	}
	// All required set → no missing-secret operator block.
	okRes := FormatAgentInstallResult(AgentInstallResult{
		ID: "mcp-cve-kb", Version: "1.0.0", Kind: KindStdioMCP,
		InstalledNow: true, EnabledNow: true, TaskGranted: true,
		TaskID: "tsk_1", SecretStates: nil,
		ToolNames: []string{"mcp__mcp-cve-kb__lookup-cve"},
	})
	if strings.Contains(okRes, "MISSING REQUIRED SECRETS") || !strings.Contains(okRes, "agent next:") {
		t.Errorf("successful mcp install result = %s", okRes)
	}
}
