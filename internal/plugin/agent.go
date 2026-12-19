package plugin

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/expiol/pwnterm/internal/platform"
)

// Agent-facing plugin discovery and operator-approved installation (v3.5.1).
//
// The model may only:
//   - SEARCH the bundled first-party catalog + installed plugins (read-only), and
//   - PROPOSE installing one bundled first-party plugin via plugin_install.
//
// Every install is a live interactive operator decision made in the CLI
// permission precheck (internal/cli/plugin_agent.go). This file contains the
// side-effect-free parts: request decoding/validation, search, the approval
// card detail and result formatting. It never reads or returns secret values:
// only manifest-declared env variable names and their set/missing state.

const (
	// AgentSearchToolName is the read-only agent tool that searches the plugin
	// catalog.
	AgentSearchToolName = "plugin_search"
	// AgentInstallToolName is the approval-gated agent tool that proposes
	// installing a bundled first-party plugin.
	AgentInstallToolName = "plugin_install"

	// AgentSearchDefaultMaxResults is used when max_results is omitted.
	AgentSearchDefaultMaxResults = 10
	// AgentSearchMaxResults bounds max_results.
	AgentSearchMaxResults = 50
)

// AgentSearchRequest is the decoded argument object for plugin_search.
type AgentSearchRequest struct {
	Query            string `json:"query,omitempty"`
	MaxResults       int    `json:"max_results,omitempty"`
	IncludeInstalled *bool  `json:"include_installed,omitempty"`
}

// AgentInstallRequest is the decoded argument object for plugin_install.
// It deliberately has NO secret/key/token field: the model never provides
// secret values. The operator sets them with /plugin secret set (or the CLI).
type AgentInstallRequest struct {
	ID        string `json:"id"`
	Task      string `json:"task,omitempty"`
	URL       string `json:"url,omitempty"`
	Config    string `json:"config,omitempty"`
	BridgeURL string `json:"bridge_url,omitempty"`
}

func decodeAgentJSON(raw json.RawMessage, what string, dst any) error {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		trimmed = "{}"
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		if strings.Contains(err.Error(), "unknown field") {
			return fmt.Errorf("invalid %s arguments: %w — accepts only the documented fields; NEVER pass secrets/API keys/tokens (the operator sets them with /plugin secret set <id> <VAR>)", what, err)
		}
		return fmt.Errorf("invalid %s arguments: %w", what, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err == nil {
		return fmt.Errorf("invalid %s arguments: trailing data after the JSON object", what)
	}
	return nil
}

// DecodeAgentSearchRequest strictly decodes plugin_search arguments.
func DecodeAgentSearchRequest(raw json.RawMessage) (AgentSearchRequest, error) {
	var req AgentSearchRequest
	if err := decodeAgentJSON(raw, AgentSearchToolName, &req); err != nil {
		return AgentSearchRequest{}, err
	}
	return req, nil
}

// DecodeAgentInstallRequest strictly decodes plugin_install arguments. Unknown
// fields (api_key, token, secret, bundle, path, ...) are rejected with a clear
// message before any validation, prompt or mutation.
func DecodeAgentInstallRequest(raw json.RawMessage) (AgentInstallRequest, error) {
	var req AgentInstallRequest
	if err := decodeAgentJSON(raw, AgentInstallToolName, &req); err != nil {
		return AgentInstallRequest{}, err
	}
	if strings.TrimSpace(req.ID) == "" {
		return AgentInstallRequest{}, fmt.Errorf("plugin_install requires id — a bundled first-party plugin id from plugin_search (e.g. mcp-cve-kb, c2-caldera)")
	}
	return req, nil
}

// AgentSecretState is one manifest-declared env variable name with its
// set/missing state. Values are never included.
type AgentSecretState struct {
	Name  string `json:"name"`
	State string `json:"state"`
}

// AgentPluginInfo is one plugin_search result entry.
type AgentPluginInfo struct {
	ID                string             `json:"id"`
	Name              string             `json:"name"`
	Version           string             `json:"version"`
	Kind              Kind               `json:"kind"`
	Description       string             `json:"description,omitempty"`
	Source            string             `json:"source"`
	Bundled           bool               `json:"bundled"`
	Action            string             `json:"action"`
	Capabilities      []string           `json:"capabilities,omitempty"`
	Requirements      []string           `json:"requirements,omitempty"`
	Installed         bool               `json:"installed"`
	Enabled           bool               `json:"enabled"`
	TaskAuthorized    bool               `json:"task_authorized"`
	TaskAuthorization string             `json:"task_authorization"`
	Secrets           []AgentSecretState `json:"secrets,omitempty"`
	SecretsError      string             `json:"secrets_error,omitempty"`
	CanInstall        bool               `json:"can_install"`
	InstallHint       string             `json:"install_hint,omitempty"`
	InstallCommand    string             `json:"install_command,omitempty"`
	InstallTUICommand string             `json:"install_tui_command,omitempty"`
	NextPrompt        string             `json:"next_prompt,omitempty"`

	// keywords are search-only terms (never emitted as JSON).
	keywords []string
}

// AgentSearchResult is the structured plugin_search result.
type AgentSearchResult struct {
	Query            string            `json:"query,omitempty"`
	Total            int               `json:"total"`
	Count            int               `json:"count"`
	MaxResults       int               `json:"max_results"`
	Truncated        bool              `json:"truncated"`
	IncludeInstalled bool              `json:"include_installed"`
	TaskBound        bool              `json:"task_bound"`
	TaskID           string            `json:"task_id,omitempty"`
	TaskRef          string            `json:"task_ref,omitempty"`
	TaskAuthNote     string            `json:"task_auth_note,omitempty"`
	Plugins          []AgentPluginInfo `json:"plugins"`
}

// AgentSearchOptions configures SearchAgentCatalog.
type AgentSearchOptions struct {
	Store            *Store
	Home             string
	Query            string
	MaxResults       int
	IncludeInstalled *bool
	// Task is the executing task (delegated run task first, else active task),
	// loaded fresh by the caller. nil means either no task is bound or the task
	// context could not be resolved (TaskAuthError).
	Task          *platform.Task
	TaskAuthError string
	// Env overrides os.LookupEnv for secret-presence checks (tests).
	Env func(string) (string, bool)
}

func agentTaskRef(task *platform.Task) string {
	if task == nil {
		return ""
	}
	if strings.TrimSpace(task.IssueKey) != "" {
		return task.IssueKey
	}
	return task.ID
}

func agentSecretStates(home, id string, names []string, lookup func(string) (string, bool)) ([]AgentSecretState, string) {
	if len(names) == 0 {
		return nil, ""
	}
	states, err := PluginSecretStates(home, id, names, lookup)
	if err != nil {
		out := make([]AgentSecretState, 0, len(names))
		for _, n := range names {
			out = append(out, AgentSecretState{Name: n, State: "unknown (secret store unreadable)"})
		}
		return out, "secret store unreadable: " + err.Error()
	}
	out := make([]AgentSecretState, 0, len(states))
	for _, s := range states {
		out = append(out, AgentSecretState{Name: s.Name, State: s.State})
	}
	return out, ""
}

// agentTaskAuthorization evaluates the four-layer authorization for id against
// task (fresh lockfile read). noTaskReason is used when task is nil.
func agentTaskAuthorization(store *Store, id string, installed, enabled bool, task *platform.Task, taskRef, noTaskReason string) (bool, string) {
	if task == nil {
		if strings.TrimSpace(noTaskReason) != "" {
			return false, "unavailable: " + noTaskReason
		}
		return false, "unavailable: no task bound"
	}
	if !installed {
		return false, "not authorized: plugin is not installed"
	}
	if !enabled {
		return false, "not authorized: plugin is installed but disabled"
	}
	if err := store.PluginAuthorizedForTask(id, *task); err != nil {
		return false, "not authorized: " + err.Error()
	}
	return true, "authorized for task " + taskRef
}

func agentInstallHint(id, action, taskRef string, taskBound bool) string {
	args := fmt.Sprintf(`{"id":%q`, id)
	switch action {
	case CatalogActionSetup:
		switch id {
		case C2CalderaID:
			args += `,"url":"<https://caldera-host:port>"`
		case C2SliverID:
			args += `,"config":"<path-to-sliver-operator.cfg>","bridge_url":"<https://bridge-host:port>"`
		}
	}
	if taskBound && taskRef != "" {
		args += fmt.Sprintf(`,"task":%q}`, taskRef)
	} else {
		args += `,"task":"<task-ref>"}`
	}
	hint := "PROPOSE with plugin_install " + args + " — every install prompts the live interactive operator; --yes/AutoApprove/bypassPermissions cannot bypass it; non-interactive runs and subagents are denied. If plugin_install is not in your tool list yet, load it first with ToolSearch (query \"plugin_install\")."
	if !taskBound {
		hint += " (no task bound: plugin_install needs a task — bind one with /task use <task-ref> or pass task=<task-ref>)"
	}
	return hint
}

func agentSearchHaystack(info AgentPluginInfo, keywords []string) string {
	parts := []string{
		info.ID, info.Name, info.Description, string(info.Kind), info.Action, info.Source,
		strings.Join(info.Capabilities, " "), strings.Join(info.Requirements, " "),
		info.InstallHint, info.InstallCommand, info.InstallTUICommand, info.NextPrompt,
	}
	parts = append(parts, keywords...)
	return strings.ToLower(strings.Join(parts, " "))
}

func agentSearchScore(haystack, id, name string, terms []string) int {
	if len(terms) == 0 {
		return 1
	}
	lowID := strings.ToLower(id)
	lowName := strings.ToLower(name)
	score := 0
	for _, term := range terms {
		if !strings.Contains(haystack, term) {
			return 0
		}
		switch {
		case lowID == term:
			score += 100
		case strings.Contains(lowID, term):
			score += 30
		}
		if strings.Contains(lowName, term) {
			score += 20
		}
		score += 5
	}
	return score
}

// SearchAgentCatalog searches the bundled first-party catalog (internal
// test-only adapters are never included) plus currently installed plugins. It
// is strictly read-only and never returns secret values.
func SearchAgentCatalog(opts AgentSearchOptions) (AgentSearchResult, error) {
	res := AgentSearchResult{
		Query:            strings.TrimSpace(opts.Query),
		IncludeInstalled: true,
	}
	if opts.IncludeInstalled != nil {
		res.IncludeInstalled = *opts.IncludeInstalled
	}
	if opts.Store == nil {
		return res, fmt.Errorf("plugin store is required")
	}
	maxResults := opts.MaxResults
	if maxResults <= 0 {
		maxResults = AgentSearchDefaultMaxResults
	}
	if maxResults > AgentSearchMaxResults {
		maxResults = AgentSearchMaxResults
	}
	res.MaxResults = maxResults

	noTaskReason := ""
	if opts.Task != nil {
		res.TaskBound = true
		res.TaskID = opts.Task.ID
		res.TaskRef = agentTaskRef(opts.Task)
		_ = opts.Task
	} else if strings.TrimSpace(opts.TaskAuthError) != "" {
		noTaskReason = "task context unavailable (fail closed, no fallback to another task): " + opts.TaskAuthError
		res.TaskAuthNote = noTaskReason
	} else {
		noTaskReason = "no task bound — task authorization unavailable; bind a task with /task use <task-ref>"
		res.TaskAuthNote = noTaskReason
	}
	if res.TaskBound {
		taskRef := res.TaskRef
		if taskRef == "" {
			taskRef = res.TaskID
		}
		res.TaskAuthNote = "task authorization evaluated fresh for task " + taskRef
	}
	taskRef := res.TaskRef
	if taskRef == "" {
		taskRef = res.TaskID
	}

	home := strings.TrimSpace(opts.Home)
	if home == "" {
		home = opts.Store.Layout().Home
	}
	lookup := opts.Env
	if lookup == nil {
		lookup = os.LookupEnv
	}

	installedEntries, lerr := opts.Store.List()
	if lerr != nil {
		return res, fmt.Errorf("list installed plugins: %w", lerr)
	}
	byID := make(map[string]LockEntry, len(installedEntries))
	for _, e := range installedEntries {
		byID[e.ID] = e
	}

	catalog, cerr := ListCatalog(false) // excludes internal test-only adapters
	if cerr != nil {
		return res, cerr
	}

	type scoredCandidate struct {
		info  AgentPluginInfo
		score int
	}
	var candidates []scoredCandidate

	addCandidate := func(info AgentPluginInfo, keywords []string) {
		terms := strings.Fields(strings.ToLower(strings.TrimSpace(res.Query)))
		score := agentSearchScore(agentSearchHaystack(info, keywords), info.ID, info.Name, terms)
		if score <= 0 {
			return
		}
		candidates = append(candidates, scoredCandidate{info: info, score: score})
	}

	for _, c := range catalog {
		entry, isInstalled := byID[c.ID]
		enabled := isInstalled && entry.Enabled
		info := AgentPluginInfo{
			ID:           c.ID,
			Name:         c.Name,
			Version:      c.Version,
			Kind:         c.Kind,
			Description:  c.Description,
			Source:       "bundled first-party (embedded in this pwnterm binary)",
			Bundled:      true,
			Action:       c.Action,
			Requirements: append([]string(nil), c.Requirements...),
			Installed:    isInstalled,
			Enabled:      enabled,
			CanInstall:   true,
			NextPrompt:   c.NextPrompt,
			keywords:     append([]string(nil), catalogMetaByID[c.ID].Keywords...),
		}
		if isInstalled {
			info.Version = entry.Version
		}
		// Capabilities and manifest-declared env names come from the embedded
		// first-party manifest (never from the network or repo).
		if m, _, merr := readEmbeddedBundledManifest(c.ID); merr == nil {
			info.Capabilities = append([]string(nil), m.Capabilities...)
			info.Secrets, info.SecretsError = agentSecretStates(home, c.ID, m.SecretEnvNames(), lookup)
		}
		info.InstallCommand = strings.ReplaceAll(c.Command, "<task-ref>", firstNonEmpty(taskRef, "<task-ref>"))
		info.InstallTUICommand = strings.ReplaceAll(c.TUICommand, "<task-ref>", firstNonEmpty(taskRef, "<task-ref>"))
		info.TaskAuthorized, info.TaskAuthorization = agentTaskAuthorization(opts.Store, c.ID, isInstalled, enabled, opts.Task, taskRef, noTaskReason)
		info.InstallHint = agentInstallHint(c.ID, c.Action, taskRef, res.TaskBound)
		addCandidate(info, info.keywords)
	}

	if res.IncludeInstalled {
		ids := make([]string, 0, len(installedEntries))
		for _, e := range installedEntries {
			if _, inCatalog := GetCatalogEntry(e.ID); !inCatalog {
				ids = append(ids, e.ID)
			}
		}
		sort.Strings(ids)
		for _, id := range ids {
			entry := byID[id]
			info := AgentPluginInfo{
				ID:          entry.ID,
				Name:        firstNonEmpty(entry.Name, entry.ID),
				Version:     entry.Version,
				Kind:        entry.Kind,
				Source:      "installed package (operator-managed; not bundled first-party)",
				Bundled:     false,
				Action:      "installed",
				Installed:   true,
				Enabled:     entry.Enabled,
				CanInstall:  false,
				NextPrompt:  NextPromptForManifest(nil, taskRef),
				InstallHint: "not a bundled first-party plugin — the agent cannot install, replace or upgrade it; the operator manages operator-signed bundles with /plugin use <bundle> --task <task-ref>",
			}
			m, merr := opts.Store.InstalledManifest(id)
			if merr != nil {
				info.Description = "installed package (manifest unavailable: " + merr.Error() + ")"
				info.Requirements = []string{"installed operator-managed package"}
			} else {
				info.Name = firstNonEmpty(m.Name, entry.Name, entry.ID)
				info.Kind = m.Kind
				info.Description = m.Description
				info.Capabilities = append([]string(nil), m.Capabilities...)
				info.Requirements = deriveCatalogRequirements(m)
				info.Secrets, info.SecretsError = agentSecretStates(home, id, m.SecretEnvNames(), lookup)
				info.NextPrompt = NextPromptForManifest(m, taskRef)
			}
			info.TaskAuthorized, info.TaskAuthorization = agentTaskAuthorization(opts.Store, id, true, entry.Enabled, opts.Task, taskRef, noTaskReason)
			addCandidate(info, nil)
		}
	}

	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].score != candidates[j].score {
			return candidates[i].score > candidates[j].score
		}
		return candidates[i].info.ID < candidates[j].info.ID
	})
	res.Total = len(candidates)
	if len(candidates) > maxResults {
		candidates = candidates[:maxResults]
		res.Truncated = true
	}
	res.Count = len(candidates)
	res.Plugins = make([]AgentPluginInfo, 0, len(candidates))
	for _, c := range candidates {
		res.Plugins = append(res.Plugins, c.info)
	}
	return res, nil
}

func compactAgentText(s string, max int) string {
	s = strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
	if max <= 0 || len(s) <= max {
		return s
	}
	// Trim at a rune boundary.
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return strings.TrimRight(string(r[:max-1]), " ") + "…"
}

// FormatAgentSearchResult renders a plugin_search result for the model. Secret
// values are never present: only variable names and their state.
func FormatAgentSearchResult(res AgentSearchResult) string {
	var b strings.Builder
	q := "all"
	if res.Query != "" {
		q = fmt.Sprintf("%q", res.Query)
	}
	if res.Total == 0 {
		fmt.Fprintf(&b, "plugin_search: no bundled first-party catalog plugins matched %s (max_results=%d, include_installed=%v).\n", q, res.MaxResults, res.IncludeInstalled)
		b.WriteString("Try a broader capability keyword (e.g. \"c2\", \"caldera\", \"sliver\", \"cve\", \"mcp\", \"playbook\", \"report\") or omit query to list all bundled first-party plugins. Only bundled first-party catalog plugins plus installed plugins are searchable; arbitrary bundles are never returned.\n")
		if res.TaskAuthNote != "" {
			fmt.Fprintf(&b, "Task context: %s\n", res.TaskAuthNote)
		}
		return strings.TrimRight(b.String(), "\n")
	}
	fmt.Fprintf(&b, "plugin_search: %d match(es) of %d (query=%s, max_results=%d, include_installed=%v)\n", res.Count, res.Total, q, res.MaxResults, res.IncludeInstalled)
	if res.Truncated {
		fmt.Fprintf(&b, "Truncated: %d matching plugin(s) not shown (raise max_results up to %d or narrow the query).\n", res.Total-res.Count, AgentSearchMaxResults)
	}
	if res.TaskAuthNote != "" {
		fmt.Fprintf(&b, "Task context: %s\n", res.TaskAuthNote)
	}
	if res.TaskBound {
		fmt.Fprintf(&b, "Task: %s (%s)\n", firstNonEmpty(res.TaskRef, res.TaskID), res.TaskID)
	}
	b.WriteString("Read-only search. The agent cannot install/enable/grant on its own: plugin_install only PROPOSES a bundled install and every call requires live interactive operator approval (--yes/AutoApprove/bypassPermissions cannot bypass; non-interactive runs and subagents are denied). plugin_install is a deferred tool: if it is not in your tool list, load it first with ToolSearch (query \"plugin_install\"), then call it. Secrets are shown as names/states only, never values; the operator sets them via /plugin secret set <id> <VAR>.\n")
	for i, p := range res.Plugins {
		fmt.Fprintf(&b, "\n%d. %s [%s] %s — v%s\n", i+1, p.ID, p.Kind, p.Name, p.Version)
		fmt.Fprintf(&b, "   source: %s\n", p.Source)
		state := "not installed"
		if p.Installed {
			if p.Enabled {
				state = "installed; enabled"
			} else {
				state = "installed; disabled"
			}
		}
		fmt.Fprintf(&b, "   state: %s\n", state)
		fmt.Fprintf(&b, "   task authorization: %s\n", p.TaskAuthorization)
		if p.Description != "" {
			fmt.Fprintf(&b, "   description: %s\n", compactAgentText(p.Description, 320))
		}
		if len(p.Capabilities) > 0 {
			fmt.Fprintf(&b, "   capabilities: %s\n", strings.Join(p.Capabilities, ", "))
		}
		if len(p.Requirements) > 0 {
			fmt.Fprintf(&b, "   requirements: %s\n", strings.Join(p.Requirements, "; "))
		}
		if len(p.Secrets) > 0 {
			parts := make([]string, 0, len(p.Secrets))
			for _, s := range p.Secrets {
				parts = append(parts, s.Name+": "+s.State)
			}
			fmt.Fprintf(&b, "   secrets/env (names + state only, never values): %s\n", strings.Join(parts, "; "))
		} else {
			b.WriteString("   secrets/env: none declared\n")
		}
		if p.SecretsError != "" {
			fmt.Fprintf(&b, "   secrets note: %s\n", p.SecretsError)
		}
		if p.InstallCommand != "" {
			fmt.Fprintf(&b, "   operator CLI: %s\n", p.InstallCommand)
		}
		if p.InstallTUICommand != "" {
			fmt.Fprintf(&b, "   operator TUI: %s\n", p.InstallTUICommand)
		}
		if p.InstallHint != "" {
			fmt.Fprintf(&b, "   install: %s\n", p.InstallHint)
		}
		if p.NextPrompt != "" {
			fmt.Fprintf(&b, "   next prompt: %s\n", p.NextPrompt)
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

// AgentInstallPlan is a validated, side-effect-free plugin_install proposal:
// a bundled first-party catalog id plus the exact parameters that would be
// used after the operator approves.
type AgentInstallPlan struct {
	Catalog      CatalogEntry
	Manifest     Manifest
	BundleSHA256 string
	// Endpoint is the validated Caldera URL (c2-caldera) or Sliver bridge URL
	// (c2-sliver); nil for add-able plugins.
	Endpoint *SetupEndpoint
	// ConfigPath is the validated Sliver operator .cfg path (c2-sliver only).
	ConfigPath string
}

// CanonicalParams returns the canonical install parameters that bind an
// approval ticket to the exact request the operator saw.
func (p AgentInstallPlan) CanonicalParams() string {
	endpoint := ""
	if p.Endpoint != nil {
		endpoint = p.Endpoint.URL
	}
	return strings.Join([]string{p.Catalog.ID, p.Catalog.Version, endpoint, p.ConfigPath}, "\x00")
}

// agentInstallNotBundledError is the ONE generic error for an id that is not a
// user-installable bundled first-party plugin (unknown ids and hidden
// internal/test-only adapters alike). It deliberately does not echo the
// requested id or describe hidden adapters/flags: the agent-facing surface must
// not hint at internal-only ids.
func agentInstallNotBundledError() error {
	return fmt.Errorf("plugin_install only installs bundled first-party catalog plugins from plugin_search; that id is not available to the agent. Arbitrary bundles, local directories, URLs and remote packages cannot be installed by the agent — the operator uses /plugin use <dir|zip|.pwnterm-plugin> --task <task-ref>")
}

// ResolveAgentInstallPlan validates a plugin_install request WITHOUT any side
// effect. It only accepts bundled first-party catalog plugins (never internal
// test-only adapters, never arbitrary bundles/directories/URLs) and validates
// the per-plugin parameters with the same core rules the setup wizard uses.
// Relative c2-sliver config paths resolve against the process cwd; callers
// with a session cwd should use ResolveAgentInstallPlanIn.
func ResolveAgentInstallPlan(req AgentInstallRequest) (AgentInstallPlan, error) {
	return ResolveAgentInstallPlanIn("", req)
}

// ResolveAgentInstallPlanIn is ResolveAgentInstallPlan with an explicit session
// cwd for relative c2-sliver config paths. The config path is made absolute
// ("~" expanded, cwd applied, symlinks resolved when the file exists) before
// validation, and the SAME resolved path is stored in the returned plan so the
// approval card, approval-ticket fingerprint and SetupC2Sliver all agree.
func ResolveAgentInstallPlanIn(cwd string, req AgentInstallRequest) (AgentInstallPlan, error) {
	var plan AgentInstallPlan
	id := NormalizePluginID(req.ID)
	if strings.TrimSpace(req.ID) == "" {
		return plan, fmt.Errorf("plugin_install requires id — a bundled first-party plugin id from plugin_search")
	}
	if err := ValidateID(id); err != nil {
		return plan, fmt.Errorf("invalid plugin_install id: %w", err)
	}
	entry, ok := GetCatalogEntry(id)
	if !ok {
		return plan, agentInstallNotBundledError()
	}
	if entry.TestOnly || entry.Action == CatalogActionTestOnly {
		// Same generic error as an unknown id: never reveal hidden adapters.
		return plan, agentInstallNotBundledError()
	}
	manifest, _, merr := readEmbeddedBundledManifest(id)
	if merr != nil {
		return plan, fmt.Errorf("bundled first-party plugin %s is unavailable in this binary: %w", id, merr)
	}
	digest, derr := EmbeddedPluginSHA256(id)
	if derr != nil {
		return plan, fmt.Errorf("hash bundled first-party plugin %s: %w", id, derr)
	}
	plan = AgentInstallPlan{Catalog: entry, Manifest: manifest, BundleSHA256: digest}

	urlStr := strings.TrimSpace(req.URL)
	configPath := strings.TrimSpace(req.Config)
	bridgeURL := strings.TrimSpace(req.BridgeURL)

	switch id {
	case C2CalderaID:
		if configPath != "" || bridgeURL != "" {
			return plan, fmt.Errorf("c2-caldera is configured with url only; config/bridge_url are for c2-sliver")
		}
		if urlStr == "" {
			return plan, fmt.Errorf("c2-caldera requires url (your Caldera server URL, e.g. https://caldera.example:8443; https is required for non-loopback hosts)")
		}
		ep, verr := ValidateSetupURL(urlStr)
		if verr != nil {
			return plan, fmt.Errorf("invalid Caldera URL: %w", verr)
		}
		plan.Endpoint = &ep
	case C2SliverID:
		if urlStr != "" {
			return plan, fmt.Errorf("c2-sliver is configured with config + bridge_url; url is for c2-caldera")
		}
		if configPath == "" {
			return plan, fmt.Errorf("c2-sliver requires config (path to the Sliver operator .cfg JSON)")
		}
		if bridgeURL == "" {
			return plan, fmt.Errorf("c2-sliver requires bridge_url (the operator-run HTTP/JSON bridge URL; https is required for non-loopback hosts)")
		}
		// Resolve the path FIRST (session cwd, "~", absolute, symlink
		// canonicalization) so validation, the approval card, the ticket
		// fingerprint and SetupC2Sliver's stored SLIVER_CONFIG all use the
		// exact same absolute path.
		absCfg, rerr := ResolveSliverConfigPathIn(cwd, configPath, true)
		if rerr != nil {
			return plan, rerr
		}
		if verr := ValidateSliverConfigFile(absCfg); verr != nil {
			return plan, verr
		}
		ep, verr := ValidateSetupURL(bridgeURL)
		if verr != nil {
			return plan, fmt.Errorf("invalid Sliver bridge URL: %w", verr)
		}
		plan.Endpoint = &ep
		plan.ConfigPath = absCfg
	default:
		if urlStr != "" || configPath != "" || bridgeURL != "" {
			return plan, fmt.Errorf("%s takes no url/config/bridge_url parameters (it needs no configuration)", id)
		}
	}
	return plan, nil
}

// PreflightAgentInstall runs a side-effect-free DRY RUN of the exact install
// the operator is about to approve, so conflicts that would fail AFTER the
// operator types y (an already-installed same-id package with different
// content, a plugin-side allowedTasks restriction blocking this task, a
// verification/provenance failure, ...) are surfaced as a denial BEFORE the
// approval card is shown. It never mutates the plugin store, lockfile, signing
// keys, env store or task. Only the core DryRun paths are used.
func PreflightAgentInstall(ctx context.Context, plan AgentInstallPlan, store *Store, ps *platform.Store, taskRef string) error {
	if store == nil {
		return fmt.Errorf("plugin store is required")
	}
	id := plan.Catalog.ID
	fail := func(err error) error {
		return fmt.Errorf("plugin_install preflight: %w", err)
	}
	switch plan.Catalog.Action {
	case CatalogActionAdd:
		res, err := EnsureAdd(ctx, AddOptions{
			Store:    store,
			Platform: ps,
			ID:       id,
			TaskRef:  taskRef,
			DryRun:   true,
		})
		if err != nil {
			return fail(err)
		}
		if res.AuthBlocked {
			return fail(fmt.Errorf("%s", firstNonEmpty(res.AuthBlockedReason, "plugin is not authorized for the task")))
		}
		return nil
	case CatalogActionSetup:
		opts := SetupC2Options{
			Store:    store,
			Platform: ps,
			TaskRef:  taskRef,
			DryRun:   true,
			// NoStore only affects the dry-run plan/warnings; nothing is written.
			NoStore: true,
		}
		var res SetupResult
		var err error
		if id == C2CalderaID {
			if plan.Endpoint == nil {
				return fmt.Errorf("plugin_install preflight: missing validated Caldera URL")
			}
			opts.URL = plan.Endpoint.URL
			res, err = SetupC2Caldera(ctx, opts)
		} else {
			if plan.Endpoint == nil {
				return fmt.Errorf("plugin_install preflight: missing validated Sliver bridge URL")
			}
			opts.ConfigPath = plan.ConfigPath
			opts.BridgeURL = plan.Endpoint.URL
			res, err = SetupC2Sliver(ctx, opts)
		}
		if err != nil {
			return fail(err)
		}
		if res.AuthBlocked {
			return fail(fmt.Errorf("%s", firstNonEmpty(res.AuthBlockedReason, "plugin is not authorized for the task")))
		}
		return nil
	default:
		return fmt.Errorf("plugin_install preflight: unsupported bundled catalog action %q for %s", plan.Catalog.Action, id)
	}
}

// AgentRequiredSecretNames lists the manifest-declared env variables that must
// be set for the installed adapter to be usable. SLIVER_BRIDGE_TOKEN is
// optional and intentionally not listed. Non-adapter kinds need no secrets.
func AgentRequiredSecretNames(id string) []string {
	switch NormalizePluginID(id) {
	case C2CalderaID:
		return []string{"CALDERA_API_KEY"}
	case C2SliverID:
		return []string{"SLIVER_CONFIG", "SLIVER_BRIDGE_URL"}
	default:
		return nil
	}
}

// MissingAgentSecrets returns the required env names whose state is "not set".
// states must come from PluginSecretStates (names/states only, never values).
func MissingAgentSecrets(id string, states []PluginSecretStatus) []string {
	byName := map[string]string{}
	for _, s := range states {
		byName[s.Name] = s.State
	}
	var missing []string
	for _, name := range AgentRequiredSecretNames(id) {
		if st, ok := byName[name]; !ok || st == string(SecretStateMissing) {
			missing = append(missing, name)
		}
	}
	return missing
}

// AgentInstallApproval carries the read-only state shown on the live operator
// approval card before any install mutation. SecretStates never contain values.
type AgentInstallApproval struct {
	Plan         AgentInstallPlan
	Task         *platform.Task
	CurrentState string
	SecretStates []PluginSecretStatus
	SecretsError string
	// TaintWarning is the cross-boundary taint / prompt-injection warning shown
	// when the session has ingested untrusted target data before this install
	// (mirrors the generic canUseTool taint guard, which the plugin_install
	// precheck short-circuits). It is a warning detail, never a secret.
	TaintWarning string
}

// FormatAgentInstallApproval renders the approval card detail: plugin
// id/version/kind, bundled first-party source + package sha256, permissions
// (spawn/network/secrets names), task, parameters (validated URLs/config path),
// the action (install + enable + task allow), expected secret env names with
// set/missing state, and the operator-only guard. It never includes secret
// values; URLs are canonical (no credentials/query/fragment/path).
func FormatAgentInstallApproval(appr AgentInstallApproval) string {
	var b strings.Builder
	plan := appr.Plan
	c := plan.Catalog
	fmt.Fprintf(&b, "plugin: %s v%s (%s) — %s\n", c.ID, c.Version, c.Kind, c.Name)
	b.WriteString("source: bundled first-party — embedded in this pwnterm binary; signed with a local operator key (official=false)\n")
	if plan.BundleSHA256 != "" {
		fmt.Fprintf(&b, "bundle sha256: %s\n", plan.BundleSHA256)
	}
	spawn := false
	var network, secretRefs []string
	if plan.Manifest.Permissions != nil {
		spawn = plan.Manifest.Permissions.Spawn
		network = append(network, plan.Manifest.Permissions.Network...)
		secretRefs = append(secretRefs, plan.Manifest.Permissions.Secrets...)
	}
	netPart := "none"
	if len(network) > 0 {
		netPart = "[" + strings.Join(network, ", ") + "]"
	}
	if plan.Endpoint != nil {
		netPart = fmt.Sprintf("%s -> rewritten to %s", netPart, plan.Endpoint.HostPort)
	}
	secretPart := "none"
	if len(secretRefs) > 0 {
		secretPart = strings.Join(secretRefs, ", ")
	}
	fmt.Fprintf(&b, "permissions: spawn=%v; network=%s; secrets/env refs=%s\n", spawn, netPart, secretPart)

	if appr.Task != nil {
		ref := agentTaskRef(appr.Task)
		fmt.Fprintf(&b, "task: %s (%s) — install + enable + allow this task (task.allowedPlugins)\n", ref, appr.Task.ID)
	} else {
		b.WriteString("task: (none resolved — the install requires a valid task)\n")
	}
	b.WriteString("action: install bundled package + enable + allow task (idempotent: a matching installed package is verified and reused; a different same-id package is never replaced)\n")
	switch {
	case plan.Endpoint != nil && plan.Catalog.ID == C2SliverID:
		fmt.Fprintf(&b, "config: %s (validated Sliver operator .cfg JSON; contents are not shown or copied)\n", plan.ConfigPath)
		fmt.Fprintf(&b, "bridge_url: %s (permissions.network rewritten to %s; no credentials/query/path)\n", plan.Endpoint.URL, plan.Endpoint.HostPort)
	case plan.Endpoint != nil:
		fmt.Fprintf(&b, "url: %s (permissions.network rewritten to %s; no credentials/query/path)\n", plan.Endpoint.URL, plan.Endpoint.HostPort)
	default:
		b.WriteString("parameters: none required (no url/config/bridge_url)\n")
	}
	if appr.CurrentState != "" {
		fmt.Fprintf(&b, "current state: %s\n", appr.CurrentState)
	}
	if w := strings.TrimSpace(appr.TaintWarning); w != "" {
		fmt.Fprintf(&b, "taint warning: %s\n", w)
	}
	if len(c.Requirements) > 0 {
		fmt.Fprintf(&b, "requirements: %s\n", strings.Join(c.Requirements, "; "))
	}
	if len(appr.SecretStates) > 0 {
		parts := make([]string, 0, len(appr.SecretStates))
		for _, s := range appr.SecretStates {
			parts = append(parts, s.Name+"="+s.State)
		}
		fmt.Fprintf(&b, "secrets/env state (names/state only; values never shown): %s\n", strings.Join(parts, "; "))
	} else if len(secretRefs) == 0 {
		b.WriteString("secrets/env state: none declared\n")
	}
	if appr.SecretsError != "" {
		fmt.Fprintf(&b, "secrets note: %s\n", appr.SecretsError)
	}
	b.WriteString("after approval: missing secrets are NOT prompted for or stored by this tool; the operator sets them with /plugin secret set <id> <VAR> (CLI: pwnterm plugin secret set <id> <VAR>) via a hidden prompt\n")
	b.WriteString("guard: the model never reads or provides secret values — do not paste secrets into chat; every install requires this live interactive operator approval; --yes/AutoApprove/bypassPermissions cannot bypass it and non-interactive/print/daemon/subagent runs are denied")
	return b.String()
}

// AgentInstallResult is the structured result of an approved plugin_install.
// It never contains secret values (only declared env names and states).
type AgentInstallResult struct {
	ID                string
	Version           string
	Kind              Kind
	Name              string
	Action            string
	InstalledNow      bool
	Reused            bool
	EnabledNow        bool
	AlreadyEnabled    bool
	TaskRef           string
	TaskID            string
	TaskIssueKey      string
	TaskGranted       bool
	AlreadyAuthorized bool
	Endpoint          string
	EndpointURL       string
	ConfigPath        string
	Surfaces          []string
	NextPrompt        string
	NextCommand       string
	ToolNames         []string
	SecretStates      []PluginSecretStatus
	MissingSecrets    []string
	Warnings          []string
	Note              string
}

// FormatAgentInstallResult renders the outcome of an operator-approved
// plugin_install: installed/enabled/task-authorized state, available tools and
// exact next steps (including operator-only secret commands when a required
// secret is still missing).
func FormatAgentInstallResult(res AgentInstallResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "✓ plugin_install applied after live operator approval: %s v%s (%s, bundled first-party)\n", res.ID, res.Version, res.Kind)
	switch {
	case res.InstalledNow:
		b.WriteString("  install: installed now (verified + signed with local operator key; official=false)\n")
	case res.Reused:
		b.WriteString("  install: already installed matching package — verified and reused (no reinstall/replace)\n")
	}
	switch {
	case res.EnabledNow:
		b.WriteString("  enable: enabled now\n")
	case res.AlreadyEnabled:
		b.WriteString("  enable: already enabled\n")
	}
	label := firstNonEmpty(res.TaskIssueKey, res.TaskID)
	switch {
	case res.TaskGranted:
		fmt.Fprintf(&b, "  task: %s (%s) — AUTHORIZED (allowedPlugins granted now)\n", label, res.TaskID)
	case res.AlreadyAuthorized:
		fmt.Fprintf(&b, "  task: %s (%s) — AUTHORIZED (already allowed; no changes)\n", label, res.TaskID)
	default:
		fmt.Fprintf(&b, "  task: %s (%s) — task authorization could not be confirmed; run /plugin doctor %s --task %s\n", label, res.TaskID, res.ID, label)
	}
	if res.Endpoint != "" {
		fmt.Fprintf(&b, "  endpoint: %s (permissions.network=%s)\n", res.Endpoint, res.Endpoint)
	}
	if res.ConfigPath != "" {
		fmt.Fprintf(&b, "  config: %s (validated Sliver operator .cfg; contents not shown)\n", res.ConfigPath)
	}
	if len(res.ToolNames) > 0 {
		fmt.Fprintf(&b, "  available tools: %s\n", strings.Join(res.ToolNames, ", "))
	}
	for _, s := range res.Surfaces {
		fmt.Fprintf(&b, "  available: %s\n", s)
	}
	if len(res.SecretStates) > 0 {
		parts := make([]string, 0, len(res.SecretStates))
		for _, s := range res.SecretStates {
			parts = append(parts, s.Name+": "+s.State)
		}
		fmt.Fprintf(&b, "  secrets/env (names + state only, never values): %s\n", strings.Join(parts, "; "))
	}
	if len(res.MissingSecrets) > 0 {
		fmt.Fprintf(&b, "  MISSING REQUIRED SECRETS: %s — the plugin is installed/enabled/task-authorized, but it cannot be used until the operator sets these.\n", strings.Join(res.MissingSecrets, ", "))
		b.WriteString("  OPERATOR ACTION REQUIRED (never paste secret values into chat; the model must not read or provide them):\n")
		for _, name := range res.MissingSecrets {
			fmt.Fprintf(&b, "    /plugin secret set %s %s   (TUI hidden prompt; CLI: pwnterm plugin secret set %s %s)\n", res.ID, name, res.ID, name)
		}
		b.WriteString("  Then the operator can re-check with `/plugin doctor <id> --task <task-ref>`; the stored value is used only by the manifest-declared adapter env and is never shown.\n")
	} else if len(res.SecretStates) > 0 {
		b.WriteString("  secrets/env: all required variables are set (values never shown)\n")
	}
	for _, w := range res.Warnings {
		fmt.Fprintf(&b, "  warning: %s\n", w)
	}
	if res.NextPrompt != "" {
		fmt.Fprintf(&b, "  next prompt: %s\n", res.NextPrompt)
	}
	if res.NextCommand != "" {
		fmt.Fprintf(&b, "  next command: %s\n", res.NextCommand)
	}
	if len(res.ToolNames) > 0 {
		fmt.Fprintf(&b, "  agent next: if the new tools are not in your tool list yet, call ToolSearch with query %q (or the tool name) to load them, then call them.\n", res.ID)
	}
	if res.Note != "" {
		fmt.Fprintf(&b, "  note: %s\n", res.Note)
	}
	return strings.TrimRight(b.String(), "\n")
}
