package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/expiol/pwnterm/internal/types"
)

// ToolSearchName is the always-resident meta-tool used to load specialized
// tool schemas on demand. Keeping most tools behind ToolSearch reduces the
// per-request prompt/schema footprint (the same approach Claude Code uses for
// deferred tools and MCP tools).
const ToolSearchName = "ToolSearch"

// playbookToolSearchHint keeps the trigger-only skill playbooks discoverable
// when the Skill tool is deferred (the recon workflow keeps Skill out of
// reconResidentTools: five tools plus ToolSearch). ToolSearchTool.Description
// appends this compact hint only when Skill is not resident, so the default
// workflow (where Skill is resident and its description already lists the
// playbooks) pays zero extra prompt bytes. The hint is the trigger-miss path in
// recon: load Skill through ToolSearch, then call it with one of the playbook
// names from its listing. Its byte cost is part of the untriggered prompt
// budget asserted in bughunt_playbooks_test.go.
const playbookToolSearchHint = ` For PwnTerm skill playbooks (bug-hunt: BOLA/IDOR, auth-boundary, open redirect/URL reflection, SSRF, SQLi, XSS, upload/path, JWT, GraphQL, race, backup, LLM/prompt injection, AD Kerberos/ADCS, Linux privesc, Cloud/K8s IAM), search "skill" to load the Skill tool, then call it with the skill name.`

const descToolSearch = `Load specialized deferred tools on demand before calling them (loaded schemas stay active for this session). Covers HTTP & protocol probes (http_request, raw_http_request, http_race_probe, request_mutator incl. built-in waf_bypass transforms, ws_probe, oast_allocate, oast_poll), authz/session/graph (upsert_identity, identity_session, traffic_search with traffic_id detail, traffic_replay_matrix, id_flow_graph, run_oracle, attack_paths, propose_hypothesis, update_hypothesis, list_hypotheses), recon/audit/intel (js_recon, openapi_diff, code_route_recon, vuln_intel, ad_triage, cloud_audit, bin_triage, sync_recon), findings/evidence/sessions (report_finding, merge_findings, record_evidence, record_fact, record_retest, list_findings, read_artifact_slice, session_open, session_send, manage_criteria, memory_note, record_graph_edge, TaskGet, TaskList, TaskKill, EnterPlanMode), plus tool_catalog, tool_install, plugin_install and MCP tools.`

var defaultResidentTools = map[string]bool{
	"Bash":                 true,
	"Read":                 true,
	"Write":                true,
	"Edit":                 true,
	"Glob":                 true,
	"Grep":                 true,
	"WebFetch":             true,
	"TodoWrite":            true,
	"Skill":                true,
	"Agent":                true,
	"AskUserQuestion":      true,
	"configure_engagement": true,
	"configure_runtime":    true,
	// v3.5.1 agent plugin discovery: plugin_search is always visible so the
	// model knows to search the plugin catalog when a capability is missing.
	// plugin_install is NOT resident (it stays a ToolSearch-loadable deferred
	// tool): it still requires the live interactive operator approval precheck
	// on every call, and plugin_search tells the model to load it with
	// ToolSearch when a matching plugin is worth proposing.
	"plugin_search": true,
}

// ResidentToolNames returns a copy of the always-resident tool set used by the
// progressive loader. The set intentionally stays small; everything else is
// discoverable through ToolSearch.
func ResidentToolNames() map[string]bool {
	out := make(map[string]bool, len(defaultResidentTools))
	for name := range defaultResidentTools {
		out[name] = true
	}
	return out
}

// reconResidentTools keeps the recon/audit benchmark loop lean: only the tools
// it needs before ToolSearch are resident, while workbench tools remain
// discoverable through ToolSearch. configure_runtime and TodoWrite are large
// schemas (together ~7.5KB) and were not used by recon runs.
var reconResidentTools = map[string]bool{
	"Bash":                 true,
	"Read":                 true,
	"Write":                true,
	"WebFetch":             true,
	"configure_engagement": true,
	// v3.5.1 agent plugin discovery stays resident in recon too: capability
	// gaps (C2/CVE/playbook/report) are discovered here. plugin_install is
	// ToolSearch-loadable (deferred) to keep the recon schema footprint small.
	"plugin_search": true,
}

// ResidentToolNamesForWorkflow selects the initial resident set for a workflow.
// Empty/unknown workflows keep the full default core set. ToolSearch is always
// added by ToolLoader.Visible regardless of this map.
func ResidentToolNamesForWorkflow(workflow string) map[string]bool {
	if strings.EqualFold(strings.TrimSpace(workflow), "recon") {
		out := make(map[string]bool, len(reconResidentTools))
		for name := range reconResidentTools {
			out[name] = true
		}
		return out
	}
	return ResidentToolNames()
}

// SetResidentTools replaces the always-resident set for an existing loader.
// Previously ToolSearch-loaded tools remain callable for the session.
func (l *ToolLoader) SetResidentTools(always map[string]bool) {
	if l == nil {
		return
	}
	if len(always) == 0 {
		always = ResidentToolNames()
	}
	copied := make(map[string]bool, len(always))
	for name := range always {
		copied[name] = true
	}
	l.mu.Lock()
	l.always = copied
	l.mu.Unlock()
}

// isResident reports whether a tool name is in the loader's always-resident
// set. The ToolSearch description uses it so playbook discovery guidance is
// only added when Skill is deferred (recon).
func (l *ToolLoader) isResident(name string) bool {
	if l == nil {
		return false
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.always[name]
}

// ToolSearchResult describes a tool matched by ToolSearch.
type ToolSearchResult struct {
	Name        string
	Description string
	Loaded      bool
}

// ToolLoader owns the resident/deferred tool surface for one CLI session or
// sub-agent run. Resident tools plus tools previously loaded through ToolSearch
// are sent to the model; all other available tools stay out of the live schema
// list until requested.
type ToolLoader struct {
	mu        sync.RWMutex
	always    map[string]bool
	loaded    map[string]bool
	available func() []types.Tool
	search    *ToolSearchTool
}

// NewToolLoader builds a loader over the currently allowed tool universe. The
// available callback should return the full filtered tool set for the active
// session; it may change over time as an engagement task is bound/unbound or
// MCP servers connect.
func NewToolLoader(always map[string]bool, available func() []types.Tool) *ToolLoader {
	if len(always) == 0 {
		always = ResidentToolNames()
	}
	copied := make(map[string]bool, len(always))
	for name := range always {
		copied[name] = true
	}
	l := &ToolLoader{
		always:    copied,
		loaded:    make(map[string]bool),
		available: available,
	}
	l.search = NewToolSearchTool(l)
	return l
}

// SearchTool returns the always-resident ToolSearch meta-tool.
func (l *ToolLoader) SearchTool() types.Tool {
	return l.search
}

func (l *ToolLoader) availableTools() []types.Tool {
	if l == nil || l.available == nil {
		return nil
	}
	return l.available()
}

// Visible returns the tools to send to the model: resident tools, tools loaded
// through ToolSearch, and the ToolSearch meta-tool itself.
func (l *ToolLoader) Visible() []types.Tool {
	if l == nil {
		return nil
	}
	all := l.availableTools()
	l.mu.RLock()
	always := l.always
	loaded := l.loaded
	l.mu.RUnlock()

	out := make([]types.Tool, 0, len(all)+1)
	hasSearch := false
	for _, tool := range all {
		if tool == nil || !tool.IsEnabled() {
			continue
		}
		name := tool.Name()
		if name == ToolSearchName {
			hasSearch = true
			out = append(out, tool)
			continue
		}
		if always[name] || loaded[name] {
			out = append(out, tool)
		}
	}
	if !hasSearch {
		out = append(out, l.search)
	}
	return out
}

// LoadedNames returns a sorted snapshot of tools loaded through ToolSearch.
func (l *ToolLoader) LoadedNames() []string {
	if l == nil {
		return nil
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := make([]string, 0, len(l.loaded))
	for name := range l.loaded {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// RestoreLoaded restores tools previously loaded through ToolSearch. It only
// marks names that are currently available (and not already resident) and
// returns the names that could not be restored. Callers should surface missing
// names in a resumed event rather than silently pretending the schema is intact.
func (l *ToolLoader) RestoreLoaded(names []string) []string {
	if l == nil || len(names) == 0 {
		return nil
	}
	available := map[string]bool{}
	for _, tool := range l.availableTools() {
		if tool != nil && tool.IsEnabled() {
			available[tool.Name()] = true
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	var missing []string
	for _, raw := range names {
		name := strings.TrimSpace(raw)
		if name == "" || l.always[name] {
			continue
		}
		if available[name] {
			l.loaded[name] = true
			continue
		}
		missing = append(missing, name)
	}
	return missing
}

// ResetLoaded clears all tools loaded through ToolSearch while keeping the
// resident set. Used when switching to a task-isolated context.
func (l *ToolLoader) ResetLoaded() {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.loaded = map[string]bool{}
	l.mu.Unlock()
}

// SearchAndLoad finds matching deferred tools and marks the best matches as
// loaded for subsequent turns. Already-loaded tools are only returned when no
// unloaded match exists, so a query does not consume its result budget on tools
// the model can already call.
func (l *ToolLoader) SearchAndLoad(query string, maxResults int) ([]ToolSearchResult, []string) {
	if l == nil {
		return nil, nil
	}
	query = strings.TrimSpace(query)
	if maxResults <= 0 {
		maxResults = 5
	}
	if maxResults > 8 {
		maxResults = 8
	}
	all := l.availableTools()
	l.mu.RLock()
	loaded := make(map[string]bool, len(l.loaded))
	for name := range l.loaded {
		loaded[name] = true
	}
	l.mu.RUnlock()

	candidates := make([]types.Tool, 0, len(all))
	deferredNames := make([]string, 0)
	for _, tool := range all {
		if tool == nil || !tool.IsEnabled() {
			continue
		}
		name := tool.Name()
		if name == ToolSearchName {
			continue
		}
		candidates = append(candidates, tool)
		if !loaded[name] && !l.always[name] {
			deferredNames = append(deferredNames, name)
		}
	}
	sort.Strings(deferredNames)

	if query == "*" {
		results := make([]ToolSearchResult, 0, maxResults)
		for _, tool := range candidates {
			if len(results) >= maxResults {
				break
			}
			name := tool.Name()
			if loaded[name] || l.always[name] {
				continue
			}
			results = append(results, ToolSearchResult{Name: name, Description: summarizeToolDescription(tool), Loaded: false})
		}
		l.markLoaded(results)
		return results, deferredNames
	}

	terms := searchTerms(query)
	if len(terms) == 0 {
		return nil, deferredNames
	}
	type scored struct {
		tool  types.Tool
		score int
	}
	unloaded := make([]scored, 0)
	loadedMatches := make([]scored, 0)
	for _, tool := range candidates {
		score := scoreTool(tool, query, terms)
		if score <= 0 {
			continue
		}
		name := tool.Name()
		item := scored{tool: tool, score: score}
		if loaded[name] {
			loadedMatches = append(loadedMatches, item)
		} else if !l.always[name] {
			unloaded = append(unloaded, item)
		}
	}
	sortScored := func(items []scored) {
		sort.SliceStable(items, func(i, j int) bool {
			if items[i].score != items[j].score {
				return items[i].score > items[j].score
			}
			return items[i].tool.Name() < items[j].tool.Name()
		})
	}
	sortScored(unloaded)
	sortScored(loadedMatches)

	// Prefer strong matches (name/alias-driven) and do not pad the result list
	// with weakly-related tools merely to reach max_results. This is the
	// difference between loading the 4 tools the model named and loading 8
	// tools because a few capability words also appear in unrelated schemas.
	// If nothing is strong, keep the legacy weak-match fallback for
	// natural-language queries such as "what did the workers do".
	strongThreshold := 40
	if len(terms) == 1 {
		strongThreshold = 18
	}
	strongUnloaded := make([]scored, 0, len(unloaded))
	weakUnloaded := make([]scored, 0, len(unloaded))
	for _, item := range unloaded {
		if item.score >= strongThreshold {
			strongUnloaded = append(strongUnloaded, item)
		} else {
			weakUnloaded = append(weakUnloaded, item)
		}
	}
	pool := strongUnloaded
	if len(pool) == 0 {
		pool = weakUnloaded
	}
	results := make([]ToolSearchResult, 0, maxResults)
	for _, item := range pool {
		if len(results) >= maxResults {
			break
		}
		results = append(results, ToolSearchResult{Name: item.tool.Name(), Description: summarizeToolDescription(item.tool)})
	}
	if len(results) == 0 {
		for _, item := range loadedMatches {
			if len(results) >= maxResults {
				break
			}
			results = append(results, ToolSearchResult{Name: item.tool.Name(), Description: summarizeToolDescription(item.tool), Loaded: true})
		}
	}
	l.markLoaded(results)
	return results, deferredNames
}

// SearchLoadedStrong reports already-loaded tools that strongly match a
// ToolSearch query. Without this, a vague capability query can load several
// weakly-related deferred tools while hiding the fact that an already-loaded
// tool (for example traffic_search with traffic_id detail) is the right one.
// It never changes the loaded set and is reported separately from new results.
func (l *ToolLoader) SearchLoadedStrong(query string, maxResults int) []ToolSearchResult {
	if l == nil {
		return nil
	}
	if maxResults <= 0 {
		maxResults = 3
	}
	if maxResults > 5 {
		maxResults = 5
	}
	terms := searchTerms(query)
	if len(terms) == 0 {
		return nil
	}
	all := l.availableTools()
	l.mu.RLock()
	loaded := make(map[string]bool, len(l.loaded))
	for name := range l.loaded {
		loaded[name] = true
	}
	l.mu.RUnlock()
	type scored struct {
		tool  types.Tool
		score int
	}
	matches := make([]scored, 0)
	for _, tool := range all {
		if tool == nil || !tool.IsEnabled() {
			continue
		}
		name := tool.Name()
		if name == ToolSearchName || !loaded[name] {
			continue
		}
		if score := scoreTool(tool, query, terms); score > 0 {
			matches = append(matches, scored{tool: tool, score: score})
		}
	}
	sort.SliceStable(matches, func(i, j int) bool {
		if matches[i].score != matches[j].score {
			return matches[i].score > matches[j].score
		}
		return matches[i].tool.Name() < matches[j].tool.Name()
	})
	if len(matches) > maxResults {
		matches = matches[:maxResults]
	}
	out := make([]ToolSearchResult, 0, len(matches))
	for _, item := range matches {
		out = append(out, ToolSearchResult{
			Name:        item.tool.Name(),
			Description: summarizeToolDescription(item.tool),
			Loaded:      true,
		})
	}
	return out
}

func (l *ToolLoader) markLoaded(results []ToolSearchResult) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, r := range results {
		if !r.Loaded {
			l.loaded[r.Name] = true
		}
	}
}

// toolSearchAliases adds natural-language capability words that may not appear
// verbatim in a tool's trimmed description. It only affects ToolSearch ranking.
var toolSearchAliases = map[string][]string{
	"http_request":          {"http", "https", "request", "curl", "fetch", "api", "endpoint", "web"},
	"raw_http_request":      {"raw http", "smuggling", "crlf", "chunked", "te.cl", "cl.te", "host header", "malformed", "wire", "http/1.1"},
	"http_race_probe":       {"race", "race condition", "toctou", "double spend", "concurrent", "parallel", "barrier", "single-packet", "http2", "h2", "coupon"},
	"request_mutator":       {"mutator", "mutate", "hmac", "signature", "sign", "tamper", "encode", "encrypt", "payload", "sandbox", "waf", "waf_bypass", "bypass"},
	"js_recon":              {"javascript", "js", "bundle", "webpack", "sourcemap", "frontend", "spa", "secret", "api route"},
	"openapi_diff":          {"openapi", "swagger", "spec", "shadow api", "undocumented", "endpoint diff", "schema"},
	"oast_allocate":         {"oast", "oob", "out-of-band", "blind", "ssrf", "xxe", "rce", "callback", "interactsh", "canary", "dns"},
	"oast_poll":             {"oast", "oob", "out-of-band", "blind", "callback", "poll", "interaction"},
	"browser":               {"browser", "chrome", "chromium", "headless", "navigate", "page", "screenshot", "click", "dom", "accessibility", "ui", "web app"},
	"browser_agent":         {"browser agent", "browser_agent", "web automation", "browse", "multi-step web", "ui flow", "browser task"},
	"traffic_search":        {"traffic", "proxy", "history", "captured", "requests", "http", "detail", "body", "response", "headers", "exchange", "recorded"},
	"traffic_replay_matrix": {"bola", "idor", "replay", "authz", "authorization", "access", "cross-tenant", "multi-role", "matrix"},
	"upsert_identity":       {"identity", "identities", "token", "session", "cookie", "bearer", "role", "credential", "auth"},
	"list_identities":       {"identity", "identities", "token", "role", "credential", "auth"},
	"report_finding":        {"finding", "findings", "vulnerability", "report", "issue", "evidence"},
	"merge_findings":        {"merge", "duplicate", "duplicates", "dedupe", "consolidate", "findings", "finding"},
	"list_findings":         {"finding", "findings", "vulnerability", "report", "issue"},
	"list_assets":           {"asset", "assets", "surface", "target", "host", "port", "url", "inventory"},
	"insert_assets":         {"asset", "assets", "surface", "target", "host", "port", "url", "inventory"},
	"list_untested_assets":  {"asset", "assets", "untested", "surface", "target", "coverage"},
	"propose_hypothesis":    {"hypothesis", "hypotheses", "theory", "lead", "test"},
	"update_hypothesis":     {"hypothesis", "hypotheses", "theory", "lead", "result"},
	"list_hypotheses":       {"hypothesis", "hypotheses", "theory", "lead"},
	"search_worker_traces":  {"worker", "workers", "worker trace", "worker traces", "trace", "traces", "tool call", "tool calls", "subagent", "subagents", "scheduler", "planner", "activity", "history", "what did", "audit trail"},
	"read_artifact_slice":   {"artifact", "evidence", "slice", "file", "output", "scanner", "cold"},
	"session_open":          {"session", "shell", "persistent", "interactive", "pty", "ssh"},
	"session_send":          {"session", "shell", "persistent", "interactive", "pty", "tmux", "send", "command", "exec", "stdin"},
	"session_read":          {"session", "shell", "persistent", "interactive", "pty", "tmux", "read", "output", "stdout"},
	"session_resize":        {"session", "pty", "tmux", "resize", "terminal", "rows", "cols"},
	"session_attach_info":   {"session", "tmux", "attach", "takeover", "operator", "tty"},
	"session_list":          {"session", "shell", "persistent", "interactive", "pty", "list"},
	"session_close":         {"session", "shell", "persistent", "interactive", "pty", "close", "stop"},
	"listener_open":         {"listener", "callback", "reverse", "shell", "bind", "port", "tcp", "catch"},
	"listener_list":         {"listener", "callback", "reverse", "list", "ports"},
	"listener_close":        {"listener", "callback", "reverse", "close", "stop"},
	"propose_roe":           {"roe", "rules", "engagement", "scope", "window", "authorization", "policy", "propose"},
	"manage_criteria":       {"criteria", "criterion", "objective", "goal", "gate", "verify", "checklist", "milestone"},
	"record_evidence":       {"evidence", "proof", "artifact", "traffic", "sha256", "bundle", "verify"},
	"run_oracle":            {"oracle", "oracles", "verify", "bola", "idor", "unauth", "bfla", "boolean-diff", "timing-diff", "oast-callback", "open-redirect", "open redirect", "redirect", "url reflection", "reflection", "location", "refresh_info", "deterministic"},
	"sync_recon":            {"recon", "httpx", "nuclei", "naabu", "subfinder", "nmap", "ingest", "import", "scanner", "assets", "openapi", "swagger", "endpoint", "graphql", "grpc", "proto", "introspection"},
	"ws_probe":              {"websocket", "ws", "wss", "sse", "event-stream", "cswsh", "realtime", "socket", "stream"},
	"code_route_recon":      {"sast", "whitebox", "source", "route", "routes", "controller", "middleware", "spring", "fastapi", "flask", "express", "nextjs", "gin", "laravel"},
	"identity_session":      {"login", "renew", "refresh", "jwt", "cookie", "browser", "canary", "session", "expired", "auth"},
	"id_flow_graph":         {"id", "uuid", "object", "bola", "idor", "dataflow", "cross-role", "tenant", "resource"},
	"vuln_intel":            {"cve", "semver", "advisory", "dependency", "lockfile", "package.json", "go.mod", "sca", "vulnerable"},
	"ad_triage":             {"ad", "active directory", "bloodhound", "certipy", "adcs", "esc1", "esc4", "esc6", "esc8", "kerberos", "kerberoast", "asrep", "delegation", "rbcd", "ldap"},
	"cloud_audit":           {"cloud", "aws", "iam", "passrole", "assumerole", "kubernetes", "k8s", "manifest", "rbac", "privileged", "terraform", "tfstate", "container"},
	"bin_triage":            {"binary", "elf", "pe", "macho", "checksec", "nx", "pie", "relro", "canary", "aslr", "entropy", "imports", "reverse", "pwn"},
	"record_graph_edge":     {"graph", "edge", "attack", "path", "pivot", "lateral", "credential", "node"},
	"attack_paths":          {"attack", "path", "paths", "chain", "graph", "pivot", "route", "hops"},
	"memory_note":           {"memory", "note", "notes", "remember", "decision", "constraint", "dead_end", "long_horizon", "cleanup", "footprint", "teardown"},
	"record_fact":           {"fact", "evidence", "note", "finding", "record"},
	"goal_met":              {"goal", "complete", "done", "finish", "objective"},
	"record_retest":         {"retest", "verify", "finding", "evidence"},
	"add_task_scope":        {"scope", "task", "target", "engagement", "authorization"},
	"tool_catalog":          {"catalog", "adapter", "tool", "capability", "nuclei", "ffuf", "nmap", "sqlmap", "httpx", "subfinder"},
	"tool_install":          {"install", "install tool", "brew", "apt", "pipx", "missing binary", "adapter install", "nuclei", "ffuf", "nmap", "sqlmap", "httpx", "subfinder", "katana", "dalfox"},
	"plugin_install":        {"plugin", "install plugin", "caldera", "sliver", "c2", "cve", "mcp", "playbook", "report"},
	"EnterPlanMode":         {"plan", "planning", "design", "approval", "mode"},
	"ExitPlanMode":          {"plan", "planning", "approval", "exit", "ready"},
	"TaskGet":               {"task", "background", "async", "result", "status", "output", "shell"},
	"TaskList":              {"task", "background", "async", "jobs", "list", "running"},
	"TaskKill":              {"task", "background", "async", "jobs", "kill", "stop", "cancel"},
	"MultiEdit":             {"edit", "multi", "batch", "replace"},
	"Skill":                 {"skill", "skills", "playbook", "playbooks", "bughunt", "bug hunt", "bola", "idor", "ssrf", "auth boundary", "backup exposure", "llm", "prompt injection", "jailbreak", "ai red team", "tool abuse", "chatbot"},
}

func searchTerms(query string) []string {
	query = strings.ToLower(strings.TrimSpace(query))
	var b strings.Builder
	for _, r := range query {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteByte(' ')
		}
	}
	raw := strings.Fields(b.String())
	stop := map[string]bool{
		"a": true, "an": true, "the": true, "to": true, "for": true, "and": true, "or": true, "of": true, "in": true, "on": true,
		"with": true, "tools": true, "tool": true, "me": true, "my": true, "i": true, "need": true, "use": true, "load": true,
		"get": true, "find": true, "run": true, "show": true, "please": true, "can": true, "you": true, "this": true,
		"that": true, "is": true, "are": true, "be": true, "do": true, "it": true, "some": true, "any": true,
	}
	out := make([]string, 0, len(raw))
	seen := make(map[string]bool)
	for _, t := range raw {
		if len(t) < 2 || stop[t] || seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	return out
}

func scoreTool(tool types.Tool, rawQuery string, terms []string) int {
	name := tool.Name()
	normName := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(name, "__", " "), "_", " "))
	desc, _ := tool.Description(context.Background(), nil, types.ToolOptions{})
	desc = strings.ToLower(desc)
	aliasText := strings.ToLower(strings.Join(toolSearchAliases[name], " "))
	query := strings.ToLower(strings.TrimSpace(rawQuery))
	score := 0
	if query != "" && normName == query {
		score += 1000
	}
	if len(terms) > 1 && strings.Contains(normName, strings.Join(terms, " ")) {
		score += 250
	}
	for _, term := range terms {
		if strings.Contains(normName, term) {
			score += 40
		}
		if strings.Contains(aliasText, term) {
			score += 18
		}
		if strings.Contains(desc, term) {
			score += 6
		}
	}
	return score
}

func summarizeToolDescription(tool types.Tool) string {
	desc, _ := tool.Description(context.Background(), nil, types.ToolOptions{})
	desc = strings.TrimSpace(desc)
	if desc == "" {
		return ""
	}
	desc = strings.Join(strings.Fields(desc), " ")
	const max = 230
	runes := []rune(desc)
	if len(runes) > max {
		desc = string(runes[:max-1]) + "…"
	}
	return desc
}

// ToolSearchTool is the resident meta-tool that finds and enables deferred
// tools for the next model turn.
type ToolSearchTool struct {
	*BaseTool
	loader *ToolLoader
}

func NewToolSearchTool(loader *ToolLoader) *ToolSearchTool {
	return &ToolSearchTool{
		BaseTool: &BaseTool{
			name:        ToolSearchName,
			description: descToolSearch,
			inputSchema: types.ToolInputJSONSchema{
				Type: "object",
				Properties: map[string]map[string]any{
					"query": {
						"type":        "string",
						"description": "Tool name or capability to search for (for example 'traffic_replay_matrix', 'BOLA replay', 'http request', 'persistent session', 'evidence', 'plan mode', 'MCP'). Use '*' to load the first deferred tools.",
					},
					"max_results": {
						"type":        "integer",
						"description": "Maximum number of tools to load (default 5, max 8).",
						"minimum":     1,
						"maximum":     8,
					},
				},
				Required: []string{"query"},
			},
			isEnabled:         true,
			isReadOnly:        true,
			isConcurrencySafe: true,
		},
		loader: loader,
	}
}

// Description returns the compact ToolSearch guidance. When Skill is not
// resident (recon), a one-sentence playbook pointer is appended so a trigger
// miss can still discover the trigger-only bug-hunt playbooks through ToolSearch
// -> Skill -> playbook name; when Skill is resident (default workflows) the
// base description is returned unchanged to keep the default prompt footprint
// under the existing compact gate.
func (t *ToolSearchTool) Description(ctx context.Context, input json.RawMessage, options types.ToolOptions) (string, error) {
	if t.loader != nil && !t.loader.isResident("Skill") {
		return descToolSearch + playbookToolSearchHint, nil
	}
	return descToolSearch, nil
}

func (t *ToolSearchTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	toolUseID := toolUseIDFromContext(toolCtx)
	var input struct {
		Query      string `json:"query"`
		MaxResults int    `json:"max_results"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}
	query := strings.TrimSpace(input.Query)
	if query == "" {
		return &types.ToolResult{Error: fmt.Errorf("query is required"), ToolUseID: toolUseID}, nil
	}
	if t.loader == nil {
		return &types.ToolResult{Error: fmt.Errorf("tool search is not configured"), ToolUseID: toolUseID}, nil
	}
	results, deferred := t.loader.SearchAndLoad(query, input.MaxResults)
	alreadyStrong := t.loader.SearchLoadedStrong(query, 3)
	if len(results) == 0 && len(alreadyStrong) == 0 {
		msg := "No deferred tools matched " + fmt.Sprintf("%q", query) + "."
		if len(deferred) > 0 {
			msg += "\nDeferred tools available: " + strings.Join(deferred, ", ")
			msg += "\nRetry with an exact tool name from that list."
		}
		return &types.ToolResult{Output: msg, ToolUseID: toolUseID}, nil
	}
	loadedNew := make([]string, 0, len(results))
	already := make([]string, 0, len(results))
	seen := map[string]bool{}
	inResults := map[string]bool{}
	var b strings.Builder
	for _, r := range results {
		inResults[r.Name] = true
		if r.Loaded {
			already = append(already, r.Name)
			seen[r.Name] = true
			continue
		}
		loadedNew = append(loadedNew, r.Name)
		seen[r.Name] = true
	}
	for _, r := range alreadyStrong {
		if !seen[r.Name] {
			already = append(already, r.Name)
			seen[r.Name] = true
		}
	}
	if len(loadedNew) > 0 {
		fmt.Fprintf(&b, "Loaded %d tool(s) for this session: %s.\nTheir full schemas are available starting on your next turn; call them directly then.\n", len(loadedNew), strings.Join(loadedNew, ", "))
	}
	if len(already) > 0 {
		fmt.Fprintf(&b, "Already loaded (strong matches, call directly without re-loading): %s.\n", strings.Join(already, ", "))
	}
	for _, r := range results {
		if r.Description == "" {
			continue
		}
		fmt.Fprintf(&b, "- %s: %s\n", r.Name, r.Description)
	}
	for _, r := range alreadyStrong {
		if inResults[r.Name] {
			continue
		}
		if r.Description == "" {
			continue
		}
		fmt.Fprintf(&b, "- %s (already loaded): %s\n", r.Name, r.Description)
	}
	return &types.ToolResult{Output: strings.TrimSpace(b.String()), ToolUseID: toolUseID}, nil
}
