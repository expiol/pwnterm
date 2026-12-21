package plugin

import (
	"context"
	"fmt"
	"strings"

	"github.com/expiol/pwnterm/internal/platform"
)

// UseOptions configures `pwnterm plugin use <installed-id>`. A zero TaskRef
// means "verify + enable only, no task grant".
type UseOptions struct {
	Store    *Store
	Platform *platform.Store
	ID       string
	TaskRef  string
	DryRun   bool
}

// UseResult reports what `plugin use` did (or, for DryRun, would do) for an
// already-installed plugin.
type UseResult struct {
	Entry             LockEntry    `json:"entry"`
	Manifest          Manifest     `json:"-"`
	Verify            VerifyReport `json:"verify"`
	Catalog           CatalogEntry `json:"catalog,omitempty"`
	CatalogAvailable  bool         `json:"catalogAvailable,omitempty"`
	EnabledNow        bool         `json:"enabledNow,omitempty"`
	AlreadyEnabled    bool         `json:"alreadyEnabled,omitempty"`
	TaskRef           string       `json:"taskRef,omitempty"`
	TaskID            string       `json:"taskId,omitempty"`
	TaskIssueKey      string       `json:"taskIssueKey,omitempty"`
	TaskGranted       bool         `json:"taskGranted,omitempty"`
	AlreadyAuthorized bool         `json:"alreadyAuthorized,omitempty"`
	AuthBlocked       bool         `json:"authBlocked,omitempty"`
	AuthBlockedReason string       `json:"authBlockedReason,omitempty"`
	DryRun            bool         `json:"dryRun,omitempty"`
	Plan              []string     `json:"plan,omitempty"`
	Surfaces          []string     `json:"surfaces,omitempty"`
	NextPrompt        string       `json:"nextPrompt,omitempty"`
	NextCommand       string       `json:"nextCommand,omitempty"`
}

type installedUseOutcome struct {
	Entry             LockEntry
	Manifest          Manifest
	Verify            VerifyReport
	EnabledNow        bool
	AlreadyEnabled    bool
	TaskGranted       bool
	AlreadyAuthorized bool
	AuthBlocked       bool
	AuthBlockedReason string
	Plan              []string
}

func taskLabel(task *platform.Task) string {
	if task == nil {
		return ""
	}
	if strings.TrimSpace(task.IssueKey) != "" {
		return task.IssueKey
	}
	return task.ID
}

// taskRestrictionAllows reports whether the plugin-side allowedTasks
// restriction (if any) permits task.
func taskRestrictionAllows(entry LockEntry, task *platform.Task) bool {
	if !entry.TaskRestricted {
		return true
	}
	if task == nil {
		return false
	}
	return taskRefAllowed(entry.AllowedTasks, task.ID, task.IssueKey)
}

// applyInstalledUse is the shared verify -> enable -> task-grant sequence for
// an already-installed plugin. The caller MUST have validated task (when
// non-nil) via LookupTaskForPluginGrant BEFORE calling this: nothing here may
// mutate state for a task that does not exist. In DryRun mode no lockfile or
// package write happens (the package is only read/verified).
func applyInstalledUse(ctx context.Context, store *Store, ps *platform.Store, id string, task *platform.Task, taskRef string, dry bool) (installedUseOutcome, error) {
	var out installedUseOutcome
	entry, err := store.Get(id)
	if err != nil {
		return out, err
	}
	out.Entry = entry
	// Verify BEFORE reading/parsing the installed manifest: a tampered manifest
	// must produce the actionable remove/reinstall error, not a generic parse
	// failure.
	report, verr := store.Verify(entry.ID)
	out.Verify = report
	if verr != nil {
		return out, fmt.Errorf("%w: run `pwnterm plugin remove %s`, then re-run `%s` to reinstall the bundled package", verr, entry.ID, CatalogInstallHint(entry.ID))
	}
	pkgDir, perr := store.PackageDir(entry.ID, entry.Version)
	if perr != nil {
		return out, perr
	}
	_, manifest, merr := readAndValidateStagedManifest(pkgDir)
	if merr != nil {
		return out, fmt.Errorf("read installed manifest for %s: %w", entry.ID, merr)
	}
	out.Manifest = manifest
	out.AlreadyEnabled = entry.Enabled

	// A known plugin-side restriction that excludes the requested task is a
	// hard failure BEFORE any mutation (enabling/granting would not make the
	// plugin usable, so do not write anything in that case).
	if !dry && task != nil && !taskRestrictionAllows(entry, task) {
		out.AuthBlocked = true
		out.AuthBlockedReason = fmt.Sprintf("plugin %s plugin-side allowedTasks=%v does not permit task %s; run `pwnterm plugin task restrict %s --clear` (or `pwnterm plugin task restrict %s %s`) first", entry.ID, entry.AllowedTasks, taskLabel(task), entry.ID, entry.ID, taskRef)
		return out, fmt.Errorf("plugin %s is verified and enabled=%v, but task %s is blocked by the plugin-side allowedTasks=%v restriction: run `pwnterm plugin task restrict %s --clear` (or `pwnterm plugin task restrict %s %s`) first", entry.ID, entry.Enabled, taskLabel(task), entry.AllowedTasks, entry.ID, entry.ID, taskRef)
	}

	if dry {
		if !entry.Enabled {
			out.Plan = append(out.Plan, fmt.Sprintf("would enable plugin %s (verified, currently disabled)", entry.ID))
		}
		if task != nil {
			if !taskRestrictionAllows(entry, task) {
				out.AuthBlocked = true
				out.AuthBlockedReason = fmt.Sprintf("plugin %s plugin-side allowedTasks=%v does not permit task %s; run `pwnterm plugin task restrict %s --clear` (or `pwnterm plugin task restrict %s %s`) first", entry.ID, entry.AllowedTasks, taskLabel(task), entry.ID, entry.ID, taskRef)
				out.Plan = append(out.Plan, "✗ "+out.AuthBlockedReason)
			} else if entry.Enabled && entry.AuthorizedForTask(task.ID, task.IssueKey, task.AllowedPlugins) == nil {
				out.AlreadyAuthorized = true
				out.Plan = append(out.Plan, fmt.Sprintf("task %s is already authorized (task.allowedPlugins)", taskLabel(task)))
			} else {
				out.Plan = append(out.Plan, fmt.Sprintf("would allow plugin %s for task %s (task.allowedPlugins; plugin-side restriction unchanged)", entry.ID, taskLabel(task)))
			}
		}
		return out, nil
	}

	if !entry.Enabled {
		updated, eerr := store.SetEnabled(entry.ID, true)
		if eerr != nil {
			return out, eerr
		}
		entry = updated
		out.Entry = entry
		out.EnabledNow = true
		_ = store.AppendAudit("enable", entry, nil)
	}
	if task != nil {
		if entry.AuthorizedForTask(task.ID, task.IssueKey, task.AllowedPlugins) == nil {
			out.AlreadyAuthorized = true
		} else {
			if _, gerr := GrantPluginForTask(ctx, ps, store, entry.ID, taskRef); gerr != nil {
				return out, gerr
			}
			out.TaskGranted = true
			_ = store.AppendAudit("task_allow", entry, map[string]any{"taskRef": taskRef, "via": "plugin use"})
		}
		// Re-load the task: the copy loaded before the grant has a stale
		// AllowedPlugins list and would make the post-grant check fail.
		if fresh, ferr := ps.GetTask(ctx, taskRef); ferr == nil {
			task = &fresh
		}
		// GrantPluginForTask only adds the task-side allowlist entry; the
		// plugin-side allowedTasks restriction is owned exclusively by
		// `plugin task restrict` and is never widened implicitly here.
		if aerr := store.PluginAuthorizedForTask(entry.ID, *task); aerr != nil {
			out.AuthBlocked = true
			out.AuthBlockedReason = aerr.Error()
			return out, fmt.Errorf("plugin %s is enabled but still NOT authorized for task %s: %w — if the plugin-side allowedTasks restriction blocks it, run `pwnterm plugin task restrict %s --clear` (or `pwnterm plugin task restrict %s %s`)", entry.ID, taskLabel(task), aerr, entry.ID, entry.ID, taskRef)
		}
	}
	if updated, gerr := store.Get(entry.ID); gerr == nil {
		out.Entry = updated
	}
	return out, nil
}

// UseInstalled verifies, enables and optionally task-grants an already-installed
// plugin. It never reinstalls or replaces a package, and it validates the task
// reference before any mutation. Missing plugins get an actionable error with
// the bundled plugin add/setup command when one exists.
func UseInstalled(ctx context.Context, opts UseOptions) (UseResult, error) {
	var res UseResult
	if opts.Store == nil {
		return res, fmt.Errorf("plugin store is required")
	}
	id := NormalizePluginID(opts.ID)
	res.TaskRef = strings.TrimSpace(opts.TaskRef)
	res.DryRun = opts.DryRun

	// Task validation happens BEFORE any mutation (enable/grant).
	var task *platform.Task
	if res.TaskRef != "" {
		t, terr := LookupTaskForPluginGrant(ctx, opts.Platform, res.TaskRef)
		if terr != nil {
			return res, terr
		}
		task = &t
		res.TaskID = t.ID
		res.TaskIssueKey = t.IssueKey
	}

	entry, gerr := opts.Store.Get(id)
	if gerr != nil {
		if c, ok := GetCatalogEntry(id); ok && !c.TestOnly {
			res.Catalog, res.CatalogAvailable = c, true
			return res, fmt.Errorf("plugin %s is not installed — run `%s` (or install a package with `pwnterm plugin use <dir|zip|.pwnterm-plugin>`)", id, catalogInstallHintForTask(id, res.TaskRef))
		}
		return res, fmt.Errorf("plugin %s is not installed — install it first with `pwnterm plugin use <dir|zip|.pwnterm-plugin>%s` or `pwnterm plugin install <dir|zip|url> --sha256 <hex>%s`", id, taskHint(res.TaskRef), taskHint(res.TaskRef))
	}
	_ = entry

	out, err := applyInstalledUse(ctx, opts.Store, opts.Platform, id, task, res.TaskRef, res.DryRun)
	if err != nil {
		res.Entry = out.Entry
		res.Manifest = out.Manifest
		res.Verify = out.Verify
		res.AuthBlocked = out.AuthBlocked
		res.AuthBlockedReason = out.AuthBlockedReason
		res.Plan = out.Plan
		return res, err
	}
	res.Entry = out.Entry
	res.Manifest = out.Manifest
	res.Verify = out.Verify
	res.EnabledNow = out.EnabledNow
	res.AlreadyEnabled = out.AlreadyEnabled
	res.TaskGranted = out.TaskGranted
	res.AlreadyAuthorized = out.AlreadyAuthorized
	res.AuthBlocked = out.AuthBlocked
	res.AuthBlockedReason = out.AuthBlockedReason
	res.Plan = out.Plan
	res.Surfaces = AvailableSurfaces(&out.Manifest, res.TaskRef)
	res.NextPrompt = NextPromptForManifest(&out.Manifest, res.TaskRef)
	if task == nil {
		res.NextCommand = fmt.Sprintf("pwnterm plugin use %s --task <task-ref>", id)
	} else if res.DryRun {
		res.NextCommand = fmt.Sprintf("pwnterm plugin use %s --task %s", id, res.TaskRef)
	} else if out.Manifest.Kind == KindReport {
		res.NextCommand = fmt.Sprintf("pwnterm plugin render %s --task %s", id, res.TaskRef)
	}
	return res, nil
}

func taskHint(taskRef string) string {
	taskRef = strings.TrimSpace(taskRef)
	if taskRef == "" {
		return ""
	}
	return " --task " + taskRef
}

// catalogInstallHintForTask returns the bundled install/setup command for id,
// substituting the explicit task reference when one is known.
func catalogInstallHintForTask(id, taskRef string) string {
	h := CatalogInstallHint(id)
	if ref := strings.TrimSpace(taskRef); ref != "" {
		h = strings.ReplaceAll(h, "<task-ref>", ref)
	}
	return h
}

// InstalledManifest loads and validates the manifest of an installed plugin.
func (s *Store) InstalledManifest(id string) (*Manifest, error) {
	if s == nil {
		return nil, fmt.Errorf("plugin store is required")
	}
	entry, err := s.Get(id)
	if err != nil {
		return nil, err
	}
	pkgDir, perr := s.PackageDir(entry.ID, entry.Version)
	if perr != nil {
		return nil, perr
	}
	_, m, merr := readAndValidateStagedManifest(pkgDir)
	if merr != nil {
		return nil, merr
	}
	return &m, nil
}

// AgentToolNames returns the fully qualified agent-visible tool names the
// plugin exposes once enabled and task-authorized. C2 adapters use the fixed
// c2_* broker surface for their declared c2.operations; content packs expose
// no tools.
func (m *Manifest) AgentToolNames() []string {
	if m == nil {
		return nil
	}
	switch m.Kind {
	case KindStdioMCP, KindHTTPMCP:
		out := make([]string, 0, len(m.Tools))
		for _, t := range m.Tools {
			out = append(out, "mcp__"+m.ID+"__"+t.Name)
		}
		return out
	case KindC2Adapter:
		if m.C2 == nil {
			return nil
		}
		out := make([]string, 0, len(m.C2.Operations))
		for _, op := range m.C2.Operations {
			out = append(out, "c2_"+op)
		}
		return out
	default:
		return nil
	}
}

// AvailableSurfaces returns human-readable lines describing what becomes
// available once the plugin is enabled and authorized for a task. taskRef is
// substituted into render commands when non-empty.
func AvailableSurfaces(m *Manifest, taskRef string) []string {
	if m == nil {
		return nil
	}
	ref := strings.TrimSpace(taskRef)
	if ref == "" {
		ref = "<task-ref>"
	}
	switch m.Kind {
	case KindPlaybook:
		skill := ""
		if m.Playbook != nil {
			skill = m.Playbook.Skill
		}
		return []string{fmt.Sprintf("skill `plugin:%s` (playbook %s) — load it with the Skill tool", m.ID, skill)}
	case KindReport:
		tpl := ""
		if m.Report != nil {
			tpl = m.Report.Template
		}
		return []string{fmt.Sprintf("report template %s — operator runs `pwnterm plugin render %s --task %s`", tpl, m.ID, ref)}
	case KindStdioMCP, KindHTTPMCP:
		return []string{"MCP tools (read-only): " + strings.Join(m.AgentToolNames(), ", ")}
	case KindC2Adapter:
		lines := []string{"C2 broker tools: " + strings.Join(m.AgentToolNames(), ", ")}
		provider := ""
		if m.C2 != nil {
			provider = m.C2.Provider
		}
		lines = append(lines, fmt.Sprintf("provider %s — c2_task_execute / c2_task_stop require live interactive operator approval for every call", provider))
		return lines
	default:
		return nil
	}
}

// NextPromptLine formats a next-step suggestion for terminal output.
// Operator actions (report rendering) are labelled "Next:"; agent prompt
// suggestions are labelled "Next prompt:".
func NextPromptLine(prompt string) string {
	prompt = strings.TrimSpace(prompt)
	if prompt == "" {
		return ""
	}
	if strings.HasPrefix(prompt, "operator action:") {
		return "Next: " + prompt
	}
	return "Next prompt: " + prompt
}

// NextPromptForManifest returns a short "ask the agent to ..." suggestion for
// the plugin's primary capability. Bundled plugins get a curated prompt.
func NextPromptForManifest(m *Manifest, taskRef string) string {
	if m == nil {
		return ""
	}
	if meta, ok := catalogMetaByID[m.ID]; ok && meta.NextPrompt != "" {
		return strings.ReplaceAll(meta.NextPrompt, "<task-ref>", firstNonEmpty(taskRef, "<task-ref>"))
	}
	switch m.Kind {
	case KindPlaybook:
		return fmt.Sprintf("ask the agent to load the skill `plugin:%s`", m.ID)
	case KindReport:
		return fmt.Sprintf("operator action: run `pwnterm plugin render %s --task %s` (report packs are rendered by the operator CLI, not by the agent)", m.ID, firstNonEmpty(taskRef, "<task-ref>"))
	case KindStdioMCP, KindHTTPMCP:
		names := m.AgentToolNames()
		if len(names) > 0 {
			return fmt.Sprintf("ask the agent to call `%s`", names[0])
		}
		return "ask the agent to use the plugin's read-only MCP tools"
	case KindC2Adapter:
		return "ask the agent to run `c2_list_sessions` (execute/stop still require live per-call operator approval)"
	default:
		return ""
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
