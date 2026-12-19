package plugin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/sandbox"
	"github.com/expiol/pwnterm/internal/storage"
)

// Inspection is the concise operator-facing summary printed by
// `pwnterm plugin inspect <id>` and `/plugin inspect <id>`. It is deliberately
// NOT a raw manifest/lock dump (that is `plugin show`).
type Inspection struct {
	ID                 string        `json:"id"`
	Version            string        `json:"version"`
	Name               string        `json:"name"`
	Description        string        `json:"description,omitempty"`
	Kind               Kind          `json:"kind"`
	Enabled            bool          `json:"enabled"`
	SignatureStatus    string        `json:"signatureStatus"`
	SignatureAlgorithm string        `json:"signatureAlgorithm,omitempty"`
	SignerKeyID        string        `json:"signerKeyId,omitempty"`
	SignatureOfficial  bool          `json:"signatureOfficial"`
	Bundled            bool          `json:"bundled,omitempty"`
	Spawn              bool          `json:"spawn"`
	Network            []string      `json:"network,omitempty"`
	Secrets            []string      `json:"secrets,omitempty"`
	PluginData         bool          `json:"pluginData"`
	Tools              []InspectTool `json:"tools,omitempty"`
	C2                 *C2Spec       `json:"c2,omitempty"`
	Playbook           *PlaybookSpec `json:"playbook,omitempty"`
	Report             *ReportSpec   `json:"report,omitempty"`
	ReportFormat       string        `json:"reportFormat,omitempty"`
	SandboxRequired    bool          `json:"sandboxRequired"`
	SandboxAvailable   bool          `json:"sandboxAvailable"`
	SandboxBackend     string        `json:"sandboxBackend,omitempty"`
	VerifyOK           bool          `json:"verifyOk"`
	VerifyProblems     []string      `json:"verifyProblems,omitempty"`
	TaskRef            string        `json:"taskRef,omitempty"`
	TaskID             string        `json:"taskId,omitempty"`
	TaskIssueKey       string        `json:"taskIssueKey,omitempty"`
	TaskAuthState      string        `json:"taskAuthState"`
	TaskAuthError      string        `json:"taskAuthError,omitempty"`
	TaskAllowedPlugins []string      `json:"taskAllowedPlugins,omitempty"`
	TaskRestricted     bool          `json:"taskRestricted"`
	AllowedTasks       []string      `json:"allowedTasks,omitempty"`
	Surfaces           []string      `json:"surfaces,omitempty"`
	NextPrompt         string        `json:"nextPrompt,omitempty"`
	NextCommand        string        `json:"nextCommand,omitempty"`
}

// InspectTool is the inspect view of one declared tool.
type InspectTool struct {
	Name        string   `json:"name"`
	ReadOnly    bool     `json:"readOnly"`
	Risk        string   `json:"risk,omitempty"`
	ScopeArgs   []string `json:"scopeArgs,omitempty"`
	Description string   `json:"description,omitempty"`
}

// InspectInstalled builds the concise summary for an installed plugin. With a
// taskRef it reports the plugin's authorization state for that task.
func InspectInstalled(store *Store, ps *platform.Store, id, taskRef string) (Inspection, error) {
	var out Inspection
	if store == nil {
		return out, fmt.Errorf("plugin store is required")
	}
	id = NormalizePluginID(id)
	entry, err := store.Get(id)
	if err != nil {
		if c, ok := GetCatalogEntry(id); ok && !c.TestOnly {
			return out, fmt.Errorf("%w: %s — install it with `%s`, or inspect an installed plugin id", err, id, catalogInstallHintForTask(id, taskRef))
		}
		return out, err
	}
	out.ID = entry.ID
	out.Version = entry.Version
	out.Name = entry.Name
	out.Kind = entry.Kind
	out.Enabled = entry.Enabled
	out.SignatureStatus = string(entry.SignatureStatus)
	out.SignatureAlgorithm = entry.SignatureAlgorithm
	out.SignerKeyID = entry.SignerKeyID
	out.SignatureOfficial = entry.SignatureOfficial
	out.TaskRestricted = entry.TaskRestricted
	out.AllowedTasks = append([]string(nil), entry.AllowedTasks...)
	out.TaskRef = strings.TrimSpace(taskRef)
	_, out.Bundled = GetCatalogEntry(id)

	report, verr := store.Verify(entry.ID)
	out.VerifyOK = verr == nil && report.OK
	if !out.VerifyOK {
		out.VerifyProblems = append([]string(nil), report.Problems...)
		if len(out.VerifyProblems) == 0 && verr != nil {
			out.VerifyProblems = append(out.VerifyProblems, verr.Error())
		}
	}

	pkgDir, perr := store.PackageDir(entry.ID, entry.Version)
	if perr == nil {
		if _, m, merr := readAndValidateStagedManifest(pkgDir); merr == nil {
			out.Description = m.Description
			out.Tools = make([]InspectTool, 0, len(m.Tools))
			for _, t := range m.Tools {
				out.Tools = append(out.Tools, InspectTool{Name: t.Name, ReadOnly: t.ReadOnly, Risk: t.Risk, ScopeArgs: append([]string(nil), t.ScopeArgs...), Description: t.Description})
			}
			out.C2 = m.C2
			out.Playbook = m.Playbook
			out.Report = m.Report
			if m.Report != nil {
				out.ReportFormat = ReportFormat(&m)
			}
			if m.Permissions != nil {
				out.Spawn = m.Permissions.Spawn
				out.Network = append([]string(nil), m.Permissions.Network...)
				out.Secrets = append([]string(nil), m.Permissions.Secrets...)
				out.PluginData = m.Permissions.PluginData
			}
			sig := SignatureInfo{Status: entry.SignatureStatus, Algorithm: entry.SignatureAlgorithm, KeyID: entry.SignerKeyID, Official: entry.SignatureOfficial}
			if policy, lerr := ResolveLaunchPolicy(&m, sig); lerr == nil {
				out.SandboxRequired = policy.SandboxRequired
				if policy.SandboxRequired {
					if info, derr := sandbox.Detect(); derr == nil {
						out.SandboxAvailable = true
						out.SandboxBackend = string(info.Backend)
					}
				}
			}
			out.Surfaces = AvailableSurfaces(&m, out.TaskRef)
			out.NextPrompt = NextPromptForManifest(&m, out.TaskRef)
		}
	}

	if out.TaskRef != "" {
		task, terr := LookupTaskForPluginGrant(context.Background(), ps, out.TaskRef)
		if terr != nil {
			return out, terr
		}
		out.TaskID = task.ID
		out.TaskIssueKey = task.IssueKey
		out.TaskAllowedPlugins = NormalizeIDList(task.AllowedPlugins)
		if aerr := store.PluginAuthorizedForTask(entry.ID, task); aerr != nil {
			out.TaskAuthState = "not-authorized"
			out.TaskAuthError = aerr.Error()
			out.NextCommand = fmt.Sprintf("pwnterm plugin use %s --task %s", entry.ID, out.TaskRef)
		} else {
			out.TaskAuthState = "authorized"
		}
	} else {
		out.TaskAuthState = "not-checked"
		out.NextCommand = fmt.Sprintf("pwnterm plugin use %s --task <task-ref>", entry.ID)
	}
	if !out.VerifyOK {
		out.NextCommand = fmt.Sprintf("pwnterm plugin remove %s && %s", entry.ID, catalogInstallHintForTask(entry.ID, out.TaskRef))
	}
	return out, nil
}

// FormatInspection renders an Inspection as concise human-readable text.
func FormatInspection(i Inspection) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Plugin %s v%s — %s [%s]", i.ID, i.Version, i.Name, i.Kind)
	if i.Bundled {
		b.WriteString(" (bundled first-party)")
	}
	b.WriteString("\n")
	if i.Description != "" {
		fmt.Fprintf(&b, "  description: %s\n", i.Description)
	}
	fmt.Fprintf(&b, "  signature: %s", i.SignatureStatus)
	if i.SignatureAlgorithm != "" {
		fmt.Fprintf(&b, " (%s, key=%s, official=%v)", i.SignatureAlgorithm, i.SignerKeyID, i.SignatureOfficial)
	}
	b.WriteString("\n")
	if i.VerifyOK {
		b.WriteString("  verify: ok (hashes, files and recorded signature match the lockfile)\n")
	} else {
		fmt.Fprintf(&b, "  verify: FAILED: %s\n", strings.Join(i.VerifyProblems, "; "))
	}
	fmt.Fprintf(&b, "  enabled: %v\n", i.Enabled)
	fmt.Fprintf(&b, "  permissions: spawn=%v network=%v secrets=%v pluginData=%v\n", i.Spawn, i.Network, i.Secrets, i.PluginData)
	if i.SandboxRequired {
		fmt.Fprintf(&b, "  sandbox: required for binary entrypoint — available=%v backend=%s\n", i.SandboxAvailable, firstNonEmpty(i.SandboxBackend, "unavailable"))
	} else {
		b.WriteString("  sandbox: not required (no third-party binary entrypoint)\n")
	}
	if len(i.Tools) > 0 {
		b.WriteString("  tools:\n")
		for _, t := range i.Tools {
			fmt.Fprintf(&b, "    - %s readOnly=%v risk=%s", t.Name, t.ReadOnly, t.Risk)
			if len(t.ScopeArgs) > 0 {
				fmt.Fprintf(&b, " scopeArgs=%v", t.ScopeArgs)
			}
			b.WriteString("\n")
		}
	}
	if i.C2 != nil {
		fmt.Fprintf(&b, "  c2: provider=%s operations=%v\n", i.C2.Provider, i.C2.Operations)
	}
	if i.Playbook != nil {
		fmt.Fprintf(&b, "  playbook: skill=%s (loads only as plugin:%s when task-authorized)\n", i.Playbook.Skill, i.ID)
	}
	if i.Report != nil {
		fmt.Fprintf(&b, "  report: template=%s format=%s\n", i.Report.Template, i.ReportFormat)
	}
	if i.TaskRef == "" {
		b.WriteString("  task auth: not checked (pass --task <task-ref>; no task given)\n")
	} else if i.TaskAuthState == "authorized" {
		fmt.Fprintf(&b, "  task auth: AUTHORIZED for %s (%s); allowedPlugins=%v\n", firstNonEmpty(i.TaskIssueKey, i.TaskID), i.TaskID, i.TaskAllowedPlugins)
	} else {
		fmt.Fprintf(&b, "  task auth: NOT AUTHORIZED for %s (%s): %s\n", firstNonEmpty(i.TaskIssueKey, i.TaskID), i.TaskID, i.TaskAuthError)
	}
	if i.TaskRestricted {
		fmt.Fprintf(&b, "  plugin-side allowedTasks: %v (taskRestricted=true; empty means NO task)\n", i.AllowedTasks)
	} else {
		b.WriteString("  plugin-side allowedTasks: none (not restricted)\n")
	}
	if len(i.Surfaces) > 0 {
		b.WriteString("  what's available once authorized:\n")
		for _, s := range i.Surfaces {
			fmt.Fprintf(&b, "    - %s\n", s)
		}
	}
	if i.NextCommand != "" {
		fmt.Fprintf(&b, "  next: %s\n", i.NextCommand)
	}
	return strings.TrimRight(b.String(), "\n")
}

// Check is one doctor check line.
type Check struct {
	Name    string `json:"name"`
	OK      bool   `json:"ok"`
	Skipped bool   `json:"skipped,omitempty"`
	Detail  string `json:"detail"`
	Next    string `json:"next,omitempty"`
}

// DoctorOptions configures Doctor. Env / SandboxAvailable / SandboxDetect are
// injectable for tests and default to the real process environment/sandbox.
type DoctorOptions struct {
	Store    *Store
	Platform *platform.Store
	ID       string
	TaskRef  string
	Env      func(string) string
	// Home is the PwnTerm home holding the operator plugin-env secret store.
	// Empty resolves opts.Store.Layout().Home (or storage.Current()).
	Home string
	// SandboxAvailable defaults to sandbox.Available.
	SandboxAvailable func() error
	// SandboxDetect defaults to sandbox.Detect.
	SandboxDetect func() (sandbox.Info, error)
}

// DoctorReport is the machine-readable `plugin doctor [--json]` result.
type DoctorReport struct {
	ID        string `json:"id"`
	Name      string `json:"name,omitempty"`
	Version   string `json:"version,omitempty"`
	Kind      Kind   `json:"kind,omitempty"`
	Bundled   bool   `json:"bundled,omitempty"`
	Installed bool   `json:"installed"`
	Enabled   bool   `json:"enabled"`
	// Usable is true only when every check passes for the requested context:
	// with --task, the task is authorized; without --task, at least one task
	// authorizes the plugin (so `plugin doctor <id>` never reports USABLE for
	// a plugin no task can use).
	Usable bool `json:"usable"`
	// Ready is true only when Usable is true. Without --task it additionally
	// requires at least one authorizing task (AuthorizedTasks non-empty).
	Ready           bool     `json:"ready"`
	AuthorizedTasks []string `json:"authorizedTasks,omitempty"`
	TaskRef         string   `json:"taskRef,omitempty"`
	TaskID          string   `json:"taskId,omitempty"`
	TaskIssueKey    string   `json:"taskIssueKey,omitempty"`
	Checks          []Check  `json:"checks"`
	NextCommand     string   `json:"nextCommand,omitempty"`
	Summary         string   `json:"summary"`
}

// Doctor diagnoses why a plugin is or is not usable for a task and returns the
// exact next command. Usable is true only when every check passes: installed,
// verified, enabled, task-side allow + plugin-side restriction when --task is
// given, verified executable signature, usable OS sandbox for binary
// entrypoints, and (for the shipped C2 providers) the required environment and
// network configuration.
//
// Without --task the report is READY only when at least one task in the
// workspace actually authorizes the plugin (enabled + task.allowedPlugins +
// plugin-side restriction). A plugin that zero tasks authorize is NOT READY
// (Usable=false) with a `plugin use <id> --task <task-ref>` / task-create next
// step — never an unconditional USABLE.
func Doctor(ctx context.Context, opts DoctorOptions) (DoctorReport, error) {
	rep := DoctorReport{ID: NormalizePluginID(opts.ID), TaskRef: strings.TrimSpace(opts.TaskRef)}
	if err := ValidateID(rep.ID); err != nil {
		return rep, err
	}
	if opts.Store == nil {
		return rep, fmt.Errorf("plugin store is required")
	}
	env := opts.Env
	if env == nil {
		env = os.Getenv
	}
	sandboxAvail := opts.SandboxAvailable
	if sandboxAvail == nil {
		sandboxAvail = sandbox.Available
	}
	sandboxDetect := opts.SandboxDetect
	if sandboxDetect == nil {
		sandboxDetect = sandbox.Detect
	}
	add := func(name string, ok bool, skipped bool, detail, next string) {
		rep.Checks = append(rep.Checks, Check{Name: name, OK: ok || skipped, Skipped: skipped, Detail: detail, Next: next})
	}
	addSkip := func(name, detail, next string) { add(name, true, true, detail, next) }
	home := strings.TrimSpace(opts.Home)
	if home == "" {
		if opts.Store != nil {
			home = opts.Store.Layout().Home
		} else {
			home = storage.Current().Home
		}
	}
	envLookup := func(name string) (string, bool) {
		v := env(name)
		return v, v != ""
	}

	// Hidden test-only adapters are never advertised as bundled catalog entries
	// in doctor: for an uninstalled test-only id, use the generic unknown/
	// local-package guidance (no --test-only add hint).
	if c, bundledOK := GetCatalogEntry(rep.ID); bundledOK && !c.TestOnly {
		rep.Bundled = true
	}

	entry, gerr := opts.Store.Get(rep.ID)
	if gerr != nil {
		rep.Installed = false
		next := fmt.Sprintf("pwnterm plugin use <dir|zip|.pwnterm-plugin>%s", taskHint(rep.TaskRef))
		if rep.Bundled {
			next = catalogInstallHintForTask(rep.ID, rep.TaskRef)
			add("installed", false, false, fmt.Sprintf("plugin %s is not installed (bundled first-party plugin available — add/setup it with the command below)", rep.ID), next)
		} else {
			add("installed", false, false, fmt.Sprintf("plugin %s is not installed", rep.ID), next)
		}
		addSkip("verify", "not checked: plugin is not installed", "")
		addSkip("enabled", "not checked: plugin is not installed", "")
		addSkip("task-restriction", "not checked: plugin is not installed", "")
		if rep.TaskRef != "" {
			addSkip("task-authorization", "not checked: plugin is not installed", "")
		} else {
			addSkip("task-authorization", "not checked (no --task given; pass --task <task-ref> to check task authorization)", "")
		}
		addSkip("signature", "not checked: plugin is not installed", "")
		addSkip("sandbox", "not checked: plugin is not installed", "")
		addSkip("content", "not checked: plugin is not installed", "")
		rep.Usable = false
		rep.NextCommand = next
		rep.Summary = fmt.Sprintf("not usable: plugin %s is not installed", rep.ID)
		return rep, nil
	}

	rep.Installed = true
	rep.Enabled = entry.Enabled
	rep.Name = entry.Name
	rep.Version = entry.Version
	rep.Kind = entry.Kind

	// --- installed ---
	add("installed", true, false, fmt.Sprintf("plugin %s v%s (%s%s)", entry.ID, entry.Version, entry.Kind, bundledLabel(rep.ID)), "")

	// --- verify ---
	report, verr := opts.Store.Verify(entry.ID)
	verifyOK := verr == nil && report.OK
	if verifyOK {
		add("verify", true, false, fmt.Sprintf("ok: manifest/files/archive/signature match the lockfile (files=%d archiveOk=%v signatureOk=%v)", report.CheckedFiles, report.ArchiveOK, report.SignatureOK), "")
	} else {
		probs := report.Problems
		if len(probs) == 0 && verr != nil {
			probs = []string{verr.Error()}
		}
		next := fmt.Sprintf("pwnterm plugin remove %s && pwnterm plugin use <dir|zip|.pwnterm-plugin>%s", entry.ID, taskHint(rep.TaskRef))
		if rep.Bundled {
			next = fmt.Sprintf("pwnterm plugin remove %s && %s", entry.ID, catalogInstallHintForTask(entry.ID, rep.TaskRef))
		}
		add("verify", false, false, "FAILED: "+strings.Join(probs, "; "), next)
	}

	// --- enabled ---
	if entry.Enabled {
		add("enabled", true, false, "true", "")
	} else {
		add("enabled", false, false, "false (installed disabled; no task can load/launch it)", fmt.Sprintf("pwnterm plugin use %s%s", entry.ID, taskHint(rep.TaskRef)))
	}

	// Resolve the requested task once (shared by the task-restriction and
	// task-authorization checks below). Task lookup is read-only.
	var task *platform.Task
	var taskLookupErr error
	if rep.TaskRef != "" {
		t, terr := LookupTaskForPluginGrant(ctx, opts.Platform, rep.TaskRef)
		if terr != nil {
			taskLookupErr = terr
		} else {
			task = &t
			rep.TaskID = t.ID
			rep.TaskIssueKey = t.IssueKey
		}
	}

	// --- task restriction (plugin-side) ---
	if !entry.TaskRestricted {
		add("task-restriction", true, false, "none: any task that lists the plugin may use it", "")
	} else if len(entry.AllowedTasks) == 0 {
		add("task-restriction", false, false, "plugin-side allowedTasks is empty and taskRestricted=true: NO task may use this plugin", fmt.Sprintf("pwnterm plugin task restrict %s --clear", entry.ID))
	} else if rep.TaskRef == "" {
		add("task-restriction", true, false, fmt.Sprintf("restricted to tasks %v (pass --task <task-ref> to check a specific task)", entry.AllowedTasks), "")
	} else if taskLookupErr != nil {
		add("task-restriction", false, false, fmt.Sprintf("cannot evaluate plugin-side allowedTasks for task %q: %v", rep.TaskRef, taskLookupErr), "pwnterm task list (or `pwnterm task create --goal ...`)")
	} else if taskRefAllowed(entry.AllowedTasks, task.ID, task.IssueKey) {
		add("task-restriction", true, false, fmt.Sprintf("plugin-side allowedTasks %v permits task %s", entry.AllowedTasks, firstNonEmpty(task.IssueKey, task.ID)), "")
	} else {
		add("task-restriction", false, false, fmt.Sprintf("plugin-side allowedTasks %v does NOT permit task %s", entry.AllowedTasks, firstNonEmpty(task.IssueKey, task.ID)), fmt.Sprintf("pwnterm plugin task restrict %s --clear (or `pwnterm plugin task restrict %s %s`)", entry.ID, entry.ID, rep.TaskRef))
	}

	// --- task authorization (task.allowedPlugins / plugin-side restriction) ---
	if rep.TaskRef == "" {
		// Without --task, do not claim USABLE blindly: enumerate the tasks
		// that actually authorize this plugin. Zero authorizing tasks => NOT
		// READY with explicit `plugin use ... --task <ref>` guidance.
		refs, totalTasks, aerr := authorizingTaskRefs(ctx, opts.Platform, entry)
		switch {
		case aerr != nil:
			add("task-authorization", false, false, fmt.Sprintf("no task authorizes plugin %s yet — authorizing tasks could not be enumerated: %v", entry.ID, aerr), "pwnterm task create --goal ... (then pass --task <task-ref> or run `pwnterm plugin use "+entry.ID+" --task <task-ref>`)")
		case len(refs) == 0:
			next := fmt.Sprintf("pwnterm plugin use %s --task <task-ref>", entry.ID)
			if totalTasks == 0 {
				next = fmt.Sprintf("pwnterm task create --goal ... && pwnterm plugin use %s --task <task-ref>", entry.ID)
			}
			add("task-authorization", false, false, fmt.Sprintf("no task authorizes plugin %s yet (0 of %d task(s) list it in allowedPlugins and pass the plugin-side restriction); pass --task <task-ref> to check one specific task", entry.ID, totalTasks), next)
		default:
			rep.AuthorizedTasks = refs
			add("task-authorization", true, false, fmt.Sprintf("%d task(s) authorize plugin %s: %s (no specific --task given; pass --task <task-ref> to check one)", len(refs), entry.ID, strings.Join(refs, ", ")), "")
		}
	} else if taskLookupErr != nil {
		add("task-authorization", false, false, fmt.Sprintf("task %q not found: %v", rep.TaskRef, taskLookupErr), "pwnterm task list (or `pwnterm task create --goal ...`)")
	} else {
		if aerr := entry.AuthorizedForTask(task.ID, task.IssueKey, task.AllowedPlugins); aerr == nil {
			add("task-authorization", true, false, fmt.Sprintf("task %s (%s) may use this plugin (task.allowedPlugins includes %s)", firstNonEmpty(task.IssueKey, task.ID), task.ID, entry.ID), "")
		} else {
			next := fmt.Sprintf("pwnterm plugin use %s --task %s", entry.ID, rep.TaskRef)
			if errors.Is(aerr, ErrNotAuthorized) && entry.TaskRestricted && !taskRefAllowed(entry.AllowedTasks, task.ID, task.IssueKey) {
				next = fmt.Sprintf("pwnterm plugin task restrict %s --clear (or `pwnterm plugin task restrict %s %s`)", entry.ID, entry.ID, rep.TaskRef)
			}
			add("task-authorization", false, false, fmt.Sprintf("task %s is NOT authorized for plugin %s: %v", firstNonEmpty(task.IssueKey, task.ID), entry.ID, aerr), next)
		}
	}

	// Manifest-dependent checks.
	pkgDir, perr := opts.Store.PackageDir(entry.ID, entry.Version)
	var manifest *Manifest
	if perr == nil {
		if _, m, merr := readAndValidateStagedManifest(pkgDir); merr == nil {
			manifest = &m
		}
	}
	if manifest == nil {
		// ParseManifest rejects manifests that declare secrets on kinds with no
		// injection (http-mcp). For an already-installed legacy package still
		// surface that as a failing environment check so doctor never reports
		// a false green for stored/exported values that are never delivered.
		if perr == nil {
			if lenient, lerr := readInstalledManifestLenient(pkgDir); lerr == nil {
				if serr := ValidateSecretSupport(lenient); serr != nil {
					add("environment", false, false, "installed manifest is invalid: "+serr.Error()+" (stored/exported values are NOT used; values not shown)", fmt.Sprintf("pwnterm plugin remove %s && reinstall a manifest without permissions.secrets", entry.ID))
				}
			}
		}
		addSkip("signature", "not checked: installed manifest could not be read/parsed", "")
		addSkip("sandbox", "not checked: installed manifest could not be read/parsed", "")
		addSkip("content", "not checked: installed manifest could not be read/parsed", "")
	} else {
		// --- signature ---
		sigDetail := fmt.Sprintf("%s (%s, key=%s, official=%v)", entry.SignatureStatus, firstNonEmpty(entry.SignatureAlgorithm, "n/a"), firstNonEmpty(entry.SignerKeyID, "n/a"), entry.SignatureOfficial)
		if IsExecutableKind(manifest.Kind) {
			if entry.SignatureStatus == SignatureVerified {
				add("signature", true, false, sigDetail, "")
			} else {
				next := fmt.Sprintf("pwnterm plugin remove %s && pwnterm plugin use <dir|zip|.pwnterm-plugin>%s", entry.ID, taskHint(rep.TaskRef))
				if rep.Bundled {
					next = fmt.Sprintf("pwnterm plugin remove %s && %s", entry.ID, catalogInstallHintForTask(entry.ID, rep.TaskRef))
				}
				add("signature", false, false, "executable kind "+string(manifest.Kind)+" requires a verified signature: "+sigDetail, next)
			}
		} else {
			add("signature", true, false, "content pack: "+sigDetail+" (signature optional for content packs)", "")
		}

		// --- sandbox ---
		if manifest.Entrypoint != nil && manifest.Entrypoint.Type == EntrypointBinary {
			if serr := sandboxAvail(); serr != nil {
				add("sandbox", false, false, "required for binary entrypoint, but no usable OS sandbox backend: "+serr.Error(), "install a usable OS sandbox backend (macOS Seatbelt /usr/bin/sandbox-exec, or Linux bubblewrap `bwrap`); third-party binaries are never launched unsandboxed")
			} else {
				backend := ""
				if inf, derr := sandboxDetect(); derr == nil {
					backend = string(inf.Backend)
				}
				add("sandbox", true, false, "required for binary entrypoint and available: backend="+firstNonEmpty(backend, "unknown"), "")
			}
		} else {
			why := "content pack"
			if manifest.Entrypoint != nil {
				switch manifest.Entrypoint.Type {
				case EntrypointBuiltin:
					why = "entrypoint builtin — first-party self-subcommand, no third-party binary"
				case EntrypointHTTP:
					why = "entrypoint http — remote MCP endpoint, no local process"
				}
			}
			addSkip("sandbox", "not required ("+why+")", "")
		}

		// --- content pack / c2 / generic env checks ---
		if manifest.C2 != nil {
			addC2Checks(&rep, manifest, env, home, add)
		}
		if manifest.Kind == KindPlaybook || manifest.Kind == KindReport {
			if manifest.Kind == KindPlaybook {
				skill := ""
				if manifest.Playbook != nil {
					skill = manifest.Playbook.Skill
				}
				add("content", true, false, fmt.Sprintf("playbook content pack: %s loads as skill `plugin:%s` when task-authorized (no process/network)", skill, manifest.ID), "")
			} else {
				tpl := ""
				if manifest.Report != nil {
					tpl = manifest.Report.Template
				}
				add("content", true, false, fmt.Sprintf("report content pack: %s renders with `pwnterm plugin render %s --task %s` (no process/network)", tpl, manifest.ID, firstNonEmpty(rep.TaskRef, "<task-ref>")), "")
			}
		} else if manifest.Kind != KindC2Adapter {
			addSkip("content", "not a content pack ("+string(manifest.Kind)+")", "")
		}
		if manifest.C2 == nil && manifest.Permissions != nil && len(manifest.Permissions.Secrets) > 0 {
			if serr := ValidateSecretSupport(manifest); serr != nil {
				// A legacy installed manifest that declares secrets on a kind
				// with no injection (http-mcp) must never look green: the
				// values are stored/exported but never delivered.
				add("environment", false, false, serr.Error()+" (stored/exported values are NOT used; values not shown)", fmt.Sprintf("pwnterm plugin remove %s && reinstall a manifest without permissions.secrets", manifest.ID))
			} else {
				// Generic adapter: report env refs as set (env) / set (stored,
				// hidden) / not set. Values are never read into the report.
				var names []string
				for _, ref := range manifest.Permissions.Secrets {
					if strings.HasPrefix(ref, "env:") {
						names = append(names, strings.TrimPrefix(ref, "env:"))
					}
				}
				states, serr := PluginSecretStates(home, manifest.ID, names, envLookup)
				if serr != nil {
					add("environment", false, false, "operator plugin-env store is not readable: "+serr.Error()+" (values not shown; no secret values echoed)", fmt.Sprintf("fix the plugin env file permissions (chmod 600) or clear it: pwnterm plugin secret clear %s", manifest.ID))
				} else {
					var rows []string
					missing := 0
					for _, st := range states {
						rows = append(rows, st.Name+"="+st.State)
						if st.State == string(SecretStateMissing) {
							missing++
						}
					}
					for _, ref := range manifest.Permissions.Secrets {
						if strings.HasPrefix(ref, "keychain:") {
							rows = append(rows, ref+" (resolved at launch)")
						}
					}
					detail := "declared env refs: " + strings.Join(rows, "; ")
					if missing > 0 {
						addSkip("environment", detail+" — not-set vars are declared optional for this generic adapter; set them with `pwnterm plugin secret set "+manifest.ID+" <VAR>` or export them if the adapter requires them", "")
					} else {
						add("environment", true, false, detail, "")
					}
				}
			}
		}
	}

	// --- usability + next command ---
	rep.Usable = true
	for _, c := range rep.Checks {
		if !c.OK {
			rep.Usable = false
			if rep.NextCommand == "" && c.Next != "" {
				rep.NextCommand = c.Next
			}
		}
	}
	rep.Ready = rep.Usable
	if rep.TaskRef == "" && rep.Usable && len(rep.AuthorizedTasks) > 0 {
		rep.NextCommand = fmt.Sprintf("pwnterm plugin doctor %s --task %s", entry.ID, rep.AuthorizedTasks[0])
	}
	if rep.NextCommand == "" && rep.TaskRef == "" {
		rep.NextCommand = fmt.Sprintf("pwnterm plugin use %s --task <task-ref>", entry.ID)
	}
	if rep.NextCommand == "" && rep.Usable && rep.TaskRef != "" && manifest != nil && manifest.Kind == KindReport {
		rep.NextCommand = fmt.Sprintf("pwnterm plugin render %s --task %s", manifest.ID, rep.TaskRef)
	}
	failed := 0
	onlyTaskAuthFailed := true
	for _, c := range rep.Checks {
		if !c.OK {
			failed++
			if c.Name != "task-authorization" {
				onlyTaskAuthFailed = false
			}
		}
	}
	if rep.Usable {
		if rep.TaskRef != "" {
			rep.Summary = fmt.Sprintf("task %s may use it", firstNonEmpty(rep.TaskIssueKey, rep.TaskID))
		} else if len(rep.AuthorizedTasks) == 1 {
			rep.Summary = fmt.Sprintf("task %s authorizes it", rep.AuthorizedTasks[0])
		} else {
			rep.Summary = fmt.Sprintf("%d tasks authorize it: %s", len(rep.AuthorizedTasks), strings.Join(rep.AuthorizedTasks, ", "))
		}
	} else if rep.TaskRef == "" && rep.Installed && failed > 0 && onlyTaskAuthFailed {
		rep.Summary = "no task authorizes this plugin yet"
	} else {
		rep.Summary = fmt.Sprintf("%d check(s) failed", failed)
	}
	return rep, nil
}

// authorizingTaskRefs lists the tasks that currently authorize entry (enabled
// + task.allowedPlugins + plugin-side allowedTasks restriction). It also
// returns the total number of tasks in the workspace so callers can suggest
// `task create` vs `plugin use --task`.
func authorizingTaskRefs(ctx context.Context, ps *platform.Store, entry LockEntry) (refs []string, total int, err error) {
	if ps == nil {
		return nil, 0, fmt.Errorf("no workspace database")
	}
	tasks, lerr := ps.ListTasks(ctx, platform.TaskFilter{Limit: 500})
	if lerr != nil {
		return nil, 0, lerr
	}
	for _, t := range tasks {
		if entry.AuthorizedForTask(t.ID, t.IssueKey, t.AllowedPlugins) == nil {
			refs = append(refs, firstNonEmpty(t.IssueKey, t.ID))
		}
	}
	sort.Strings(refs)
	return refs, len(tasks), nil
}

// addC2Checks adds c2-config / c2-endpoint / c2-network (and the optional
// c2-token) checks for the shipped C2 providers. Env presence and endpoint
// values come from the process environment first, then the operator plugin-env
// secret store. Values are never echoed: only variable names and the
// "set (env)" / "set (stored, hidden)" / "not set" states appear.
func addC2Checks(rep *DoctorReport, m *Manifest, env func(string) string, home string, add func(name string, ok, skipped bool, detail, next string)) {
	if m.C2 == nil {
		return
	}
	c2 := m.C2
	network := []string(nil)
	if m.Permissions != nil {
		network = m.Permissions.Network
	}
	ref := firstNonEmpty(rep.TaskRef, "<task-ref>")
	envLookup := func(name string) (string, bool) {
		v := env(name)
		return v, v != ""
	}
	// resolve returns the effective value (env first, then stored), its state
	// and any store-read error (never values in the error).
	resolve := func(name string) (value string, state SecretState, err error) {
		val, src, rerr := ResolvePluginSecret(home, m.ID, name, envLookup)
		if rerr != nil {
			return "", SecretStateMissing, rerr
		}
		return val, secretStateOf(val, src), nil
	}
	storeErrNext := func(name string) string {
		return fmt.Sprintf("fix the operator plugin-env file (chmod 600) or clear it: pwnterm plugin secret clear %s %s", m.ID, name)
	}
	// Exactly one c2-network line per provider (no duplicates for mock).
	networkCheck := func(provider string, required bool, defaultEntry string) {
		switch {
		case len(network) > 0:
			add("c2-network", true, false, fmt.Sprintf("manifest permissions.network allowlist: %v (declared; not a live connectivity test)", network), "")
		case provider == "mock":
			add("c2-network", true, false, "no network required (provider mock)", "")
		case required:
			add("c2-network", false, false, fmt.Sprintf("provider %s requires at least one permissions.network allowlist entry", provider), fmt.Sprintf("use a manifest that declares permissions.network (e.g. %s) and retry; for the bundled adapter run `pwnterm plugin setup %s ...`", defaultEntry, m.ID))
		}
	}
	switch c2.Provider {
	case "mock":
		networkCheck("mock", false, "")
		add("c2-config", true, false, "no external configuration required (provider mock: deterministic in-memory)", "")
	case "caldera":
		networkCheck("caldera", true, "127.0.0.1:8888")
		_, keyState, kerr := resolve("CALDERA_API_KEY")
		switch {
		case kerr != nil:
			add("c2-config", false, false, "operator plugin-env store is not readable: "+kerr.Error()+" (values not shown)", storeErrNext("CALDERA_API_KEY"))
		case keyState == SecretStateMissing:
			add("c2-config", false, false, "CALDERA_API_KEY: not set (env or stored)", fmt.Sprintf("export CALDERA_API_KEY=<your Caldera API key> (not stored) or run `pwnterm plugin secret set %s CALDERA_API_KEY`; then retry `pwnterm plugin doctor %s --task %s`", m.ID, m.ID, ref))
		default:
			add("c2-config", true, false, "CALDERA_API_KEY: "+string(keyState)+" (value not shown)", "")
		}
		urlVal, urlState, uerr := resolve("CALDERA_URL")
		switch {
		case uerr != nil:
			add("c2-endpoint", false, false, "operator plugin-env store is not readable: "+uerr.Error()+" (values not shown)", storeErrNext("CALDERA_URL"))
		default:
			urlDetail, urlOK, urlNext := c2EndpointCheck("CALDERA_URL", urlVal, network, "caldera")
			urlDetail = "CALDERA_URL: " + string(urlState) + "; " + urlDetail
			add("c2-endpoint", urlOK, false, urlDetail, urlNext)
		}
	case "sliver":
		networkCheck("sliver", true, "127.0.0.1:8080")
		cfgVal, cfgState, cerr := resolve("SLIVER_CONFIG")
		switch {
		case cerr != nil:
			add("c2-config", false, false, "operator plugin-env store is not readable: "+cerr.Error()+" (values not shown)", storeErrNext("SLIVER_CONFIG"))
		case cfgState == SecretStateMissing:
			add("c2-config", false, false, "SLIVER_CONFIG: not set (env or stored; path to the Sliver operator .cfg JSON)", fmt.Sprintf("export SLIVER_CONFIG=/path/to/sliver.cfg (not stored) or run `pwnterm plugin secret set %s SLIVER_CONFIG`; then retry `pwnterm plugin doctor %s --task %s`", m.ID, m.ID, ref))
		default:
			raw, rerr := os.ReadFile(cfgVal)
			var verr error
			if rerr == nil {
				verr = validateSliverOperatorConfigLocal(raw)
			}
			switch {
			case rerr != nil:
				add("c2-config", false, false, "SLIVER_CONFIG: "+string(cfgState)+" but not a readable operator .cfg file (value not shown; inline JSON is not accepted here)", fmt.Sprintf("export SLIVER_CONFIG=/path/to/a/readable/sliver-operator.cfg JSON file or run `pwnterm plugin secret set %s SLIVER_CONFIG`; then retry `pwnterm plugin doctor %s --task %s`", m.ID, m.ID, ref))
			case verr != nil:
				add("c2-config", false, false, "SLIVER_CONFIG is not a valid Sliver operator config: "+verr.Error()+" (value and file content not shown)", fmt.Sprintf("point SLIVER_CONFIG at a valid Sliver operator .cfg JSON (lhost, lport, PEM certificates/private key); then retry `pwnterm plugin doctor %s --task %s`", m.ID, ref))
			default:
				add("c2-config", true, false, "SLIVER_CONFIG: "+string(cfgState)+"; valid Sliver operator config (JSON + PEM fields validated; value not shown)", "")
			}
		}
		urlVal, urlState, uerr := resolve("SLIVER_BRIDGE_URL")
		switch {
		case uerr != nil:
			add("c2-endpoint", false, false, "operator plugin-env store is not readable: "+uerr.Error()+" (values not shown)", storeErrNext("SLIVER_BRIDGE_URL"))
		default:
			urlDetail, urlOK, urlNext := c2EndpointCheck("SLIVER_BRIDGE_URL", urlVal, network, "sliver")
			urlDetail = "SLIVER_BRIDGE_URL: " + string(urlState) + "; " + urlDetail
			add("c2-endpoint", urlOK, false, urlDetail, urlNext)
		}
		// Optional bearer token: state only, never a failure when missing.
		_, tokState, terr := resolve("SLIVER_BRIDGE_TOKEN")
		switch {
		case terr != nil:
			add("c2-token", false, false, "SLIVER_BRIDGE_TOKEN: operator plugin-env store is not readable: "+terr.Error(), storeErrNext("SLIVER_BRIDGE_TOKEN"))
		case tokState == SecretStateMissing:
			add("c2-token", true, true, "SLIVER_BRIDGE_TOKEN: not set (optional bearer token)", "")
		default:
			add("c2-token", true, false, "SLIVER_BRIDGE_TOKEN: "+string(tokState)+" (value not shown)", "")
		}
	default:
		networkCheck(c2.Provider, false, "")
		add("c2-config", true, true, fmt.Sprintf("provider %q has no built-in readiness checks", c2.Provider), "")
	}
}

// c2EndpointCheck validates an optional endpoint override env var the same way
// the adapters do at runtime: http(s) only, https required for non-loopback,
// no embedded credentials/fragment, host:port allowed by permissions.network.
// It never echoes the raw env value (it may contain credentials or secrets).
func c2EndpointCheck(envName, raw string, network []string, provider string) (detail string, ok bool, next string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		if len(network) == 1 {
			return fmt.Sprintf("%s is not set; adapter defaults to the single network entry %s", envName, network[0]), true, ""
		}
		if len(network) == 0 {
			return fmt.Sprintf("%s is not set and permissions.network is empty (no default endpoint)", envName), false, fmt.Sprintf("declare permissions.network with one allowlisted host:port, or set %s to an allowlisted endpoint", envName)
		}
		return fmt.Sprintf("%s is not set and permissions.network has %d entries; cannot choose a default endpoint", envName, len(network)), false, fmt.Sprintf("set %s to one of the allowlisted endpoints %v", envName, network)
	}
	u, perr := url.Parse(raw)
	if perr != nil || u.Hostname() == "" {
		return fmt.Sprintf("%s is not a valid http(s) URL (value not shown)", envName), false, fmt.Sprintf("set %s to an https URL (loopback http allowed) whose host:port is in permissions.network %v", envName, network)
	}
	if u.User != nil {
		return fmt.Sprintf("%s must not embed credentials (value not shown); pass the credential via an env: secret declared in permissions.secrets", envName), false, fmt.Sprintf("remove the embedded credentials from %s", envName)
	}
	if u.Fragment != "" {
		return fmt.Sprintf("%s must not contain a URL fragment (value not shown)", envName), false, fmt.Sprintf("remove the URL fragment from %s", envName)
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	if host == "0.0.0.0" || host == "::" || isMetadataHost(host) {
		return fmt.Sprintf("%s points at a blocked unspecified/metadata host (value not shown)", envName), false, fmt.Sprintf("set %s to an allowlisted non-metadata endpoint %v", envName, network)
	}
	switch scheme {
	case "https":
	case "http":
		if !isLoopbackHost(host) {
			return fmt.Sprintf("%s uses plain http for a non-loopback endpoint; https is required (plain http is allowed only for loopback; value not shown)", envName), false, fmt.Sprintf("set %s to an https:// URL (or a loopback http:// endpoint) allowlisted in permissions.network %v", envName, network)
		}
	default:
		return fmt.Sprintf("%s must be an http(s) URL (value not shown)", envName), false, fmt.Sprintf("set %s to an https URL (loopback http allowed)", envName)
	}
	hostPort, herr := HostPortFromURL(raw)
	if herr != nil {
		return fmt.Sprintf("%s is not a valid http(s) URL (value not shown)", envName), false, fmt.Sprintf("set %s to an https URL (loopback http allowed) whose host:port is in permissions.network %v", envName, network)
	}
	if !networkAllows(network, hostPort) {
		return fmt.Sprintf("%s host %s is not in permissions.network %v", envName, hostPort, network), false, fmt.Sprintf("set %s to an allowlisted endpoint %v (or edit permissions.network and reinstall)", envName, network)
	}
	return fmt.Sprintf("%s is set to an allowlisted %s endpoint (%s)", envName, scheme, hostPort), true, ""
}

// validateSliverOperatorConfigLocal mirrors the c2-sliver adapter's structural
// operator-config validation (JSON + lhost/lport + PEM certificate/key
// material). It is kept local to avoid a plugin -> c2ref import cycle in
// tests; errors never contain field values or file content.
func validateSliverOperatorConfigLocal(raw []byte) error {
	const maxConfigBytes = 256 * 1024
	if len(raw) > maxConfigBytes {
		return fmt.Errorf("operator config exceeds %d bytes", maxConfigBytes)
	}
	var cfg struct {
		LHost         string `json:"lhost"`
		LPort         int    `json:"lport"`
		CACertificate string `json:"ca_certificate"`
		PrivateKey    string `json:"private_key"`
		Certificate   string `json:"certificate"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return fmt.Errorf("operator config is not valid JSON")
	}
	if strings.TrimSpace(cfg.LHost) == "" {
		return fmt.Errorf("operator config missing lhost")
	}
	if cfg.LPort < 1 || cfg.LPort > 65535 {
		return fmt.Errorf("operator config lport must be 1-65535")
	}
	if !strings.Contains(cfg.CACertificate, "BEGIN CERTIFICATE") ||
		!strings.Contains(cfg.Certificate, "BEGIN CERTIFICATE") ||
		!strings.Contains(cfg.PrivateKey, "PRIVATE KEY") {
		return fmt.Errorf("operator config is missing PEM certificate/key material")
	}
	return nil
}

// readInstalledManifestLenient decodes an installed manifest without running
// validation. Doctor uses it only to diagnose already-installed packages that
// the current validator rejects (e.g. a legacy http-mcp manifest declaring
// permissions.secrets): such a plugin must never appear green.
func readInstalledManifestLenient(staged string) (*Manifest, error) {
	raw, err := os.ReadFile(filepath.Join(staged, ManifestFileName))
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

func bundledLabel(id string) string {
	if c, ok := GetCatalogEntry(id); ok && !c.TestOnly {
		return ", bundled first-party"
	}
	return ""
}

// FormatDoctor renders a DoctorReport as human-readable ✓/✗/○ lines with the
// exact next command.
func FormatDoctor(rep DoctorReport) string {
	var b strings.Builder
	head := fmt.Sprintf("Plugin %s", rep.ID)
	if rep.Version != "" {
		head += " v" + rep.Version
	}
	if rep.Name != "" {
		head += " — " + rep.Name
	}
	if rep.Kind != "" {
		head += " [" + string(rep.Kind) + "]"
	}
	if rep.Bundled {
		head += " (bundled first-party)"
	}
	b.WriteString(head + "\n")
	for _, c := range rep.Checks {
		switch {
		case c.Skipped:
			fmt.Fprintf(&b, "  ○ %s: %s\n", c.Name, c.Detail)
		case c.OK:
			fmt.Fprintf(&b, "  ✓ %s: %s\n", c.Name, c.Detail)
		default:
			fmt.Fprintf(&b, "  ✗ %s: %s\n", c.Name, c.Detail)
			if c.Next != "" {
				fmt.Fprintf(&b, "      next: %s\n", c.Next)
			}
		}
	}
	if rep.TaskRef == "" {
		// No specific task requested: report readiness (at least one task must
		// authorize the plugin) instead of an unconditional USABLE.
		if rep.Ready {
			b.WriteString("Result: READY — " + rep.Summary + "\n")
		} else {
			b.WriteString("Result: NOT READY — " + rep.Summary + "\n")
		}
	} else if rep.Usable {
		b.WriteString("Result: USABLE — " + rep.Summary + "\n")
	} else {
		b.WriteString("Result: NOT USABLE — " + rep.Summary + "\n")
	}
	if rep.NextCommand != "" {
		fmt.Fprintf(&b, "Next: %s\n", rep.NextCommand)
	}
	return strings.TrimRight(b.String(), "\n")
}
