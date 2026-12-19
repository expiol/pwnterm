package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin"
)

const (
	pluginDemoUsage    = "/plugin demo <id> [--task <task-ref>] [--dry-run]"
	pluginUseUsage     = "/plugin use <id|.pwnterm-plugin> [--task <task-ref>] [--dry-run] [--pubkey <file>] [--sha256 <hex>]"
	pluginInspectUsage = "/plugin inspect <id> [--task <task-ref>]"
	pluginDoctorUsage  = "/plugin doctor <id> [--task <task-ref>]"
)

// tuiPluginArgs parses the arguments after a /plugin subcommand. Value flags
// accept `--flag value` and `--flag=value`; bool flags accept `--flag` or
// `--flag=true|false`. Unknown flags, missing values and duplicate value flags
// are hard errors: the slash command must never silently ignore extra args.
func tuiPluginArgs(args []string, valueFlags, boolFlags []string) (pos []string, values map[string]string, flags map[string]bool, err error) {
	values = map[string]string{}
	flags = map[string]bool{}
	wantValue := map[string]bool{}
	for _, f := range valueFlags {
		wantValue[f] = true
	}
	wantBool := map[string]bool{}
	for _, f := range boolFlags {
		wantBool[f] = true
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			name, inline, hasInline := arg, "", false
			if idx := strings.Index(arg, "="); idx >= 0 {
				name, inline, hasInline = arg[:idx], arg[idx+1:], true
			}
			switch {
			case wantBool[name]:
				if hasInline {
					switch strings.ToLower(inline) {
					case "true", "1", "yes":
						flags[name] = true
					case "false", "0", "no":
						flags[name] = false
					default:
						return nil, nil, nil, fmt.Errorf("flag %s is a boolean flag (use %s or %s=false), got %q", name, name, name, inline)
					}
				} else {
					flags[name] = true
				}
			case wantValue[name]:
				if _, dup := values[name]; dup {
					return nil, nil, nil, fmt.Errorf("flag %s given more than once", name)
				}
				if hasInline {
					if inline == "" {
						return nil, nil, nil, fmt.Errorf("flag %s requires a value", name)
					}
					values[name] = inline
					continue
				}
				if i+1 >= len(args) || strings.HasPrefix(args[i+1], "--") {
					return nil, nil, nil, fmt.Errorf("flag %s requires a value", name)
				}
				i++
				values[name] = args[i]
			default:
				return nil, nil, nil, fmt.Errorf("unknown flag %s", arg)
			}
			continue
		}
		pos = append(pos, arg)
	}
	return pos, values, flags, nil
}

func tuiUsageError(usage string, err error) string {
	if err == nil {
		return "usage: " + usage
	}
	return "✗ " + err.Error() + "\nusage: " + usage
}

// tuiTaskRef returns the task reference used for operator plugin grants: the
// PWN-N issue key when present, otherwise the canonical task id.
func tuiTaskRef(task *platform.Task) string {
	if task == nil {
		return ""
	}
	if strings.TrimSpace(task.IssueKey) != "" {
		return task.IssueKey
	}
	return task.ID
}

func (a *App) pluginPlatformStore() *platform.Store {
	if a == nil || a.platform == nil {
		return nil
	}
	return a.platform.Store()
}

// tuiBundleTrustOptions builds operator trust options for a bundle from the
// optional --pubkey / --sha256 slash flags.
func (a *App) tuiBundleTrustOptions(pubKeyPath, sha string) (plugin.BundleTrustOptions, error) {
	opts := plugin.BundleTrustOptions{Home: a.pluginStore.Layout().Home, ExpectedSHA256: strings.TrimSpace(sha)}
	if p := strings.TrimSpace(pubKeyPath); p != "" {
		key, err := plugin.LoadTrustedKeyFile(p)
		if err != nil {
			return opts, err
		}
		opts.PinPublicKey = &key
	}
	return opts, nil
}

// pluginExamplesText lists the embedded demo catalog with installed/enabled
// state and authorization for the active task (when one is bound).
func (a *App) pluginExamplesText() string {
	demos, err := plugin.ListDemos()
	if err != nil {
		return "✗ " + err.Error()
	}
	entries, err := a.pluginStore.List()
	if err != nil {
		return "✗ " + err.Error()
	}
	byID := map[string]plugin.LockEntry{}
	for _, e := range entries {
		byID[e.ID] = e
	}
	task, terr := a.currentTaskForPluginGate()
	if terr != nil {
		task = nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Embedded demos (%d) — shipped in this pwnterm binary; offline, no repo files needed:\n", len(demos))
	for _, d := range demos {
		state := "not installed"
		if e, ok := byID[d.ID]; ok {
			if e.Enabled {
				state = "installed, enabled"
			} else {
				state = "installed, disabled"
			}
			if task != nil {
				if a.pluginStore.PluginAuthorizedForTask(d.ID, *task) == nil {
					state += ", AUTHORIZED for active task"
				} else {
					state += ", not authorized for active task"
				}
			}
		}
		fmt.Fprintf(&b, "\n- %s [%s] %s\n", d.ID, d.Kind, d.Name)
		fmt.Fprintf(&b, "  description: %s\n", d.Description)
		fmt.Fprintf(&b, "  requirements: %s\n", strings.Join(d.Requirements, "; "))
		fmt.Fprintf(&b, "  state: %s\n", state)
		if task != nil {
			fmt.Fprintf(&b, "  try: /plugin demo %s   (one step: install + enable + allow active task %s)\n", d.ID, tuiTaskRef(task))
		} else {
			fmt.Fprintf(&b, "  try: /plugin demo %s   (no active task: installs+enables; bind one with /task use <task-ref> then /plugin use %s)\n", d.ID, d.ID)
		}
	}
	b.WriteString("\nNext: /plugin demo <id>  — install + enable + allow the active task in one step (offline, embedded catalog)\n")
	if task == nil {
		b.WriteString("No active task bound: /plugin demo installs+enables and prints the /task use + /plugin use next steps.\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

// pluginDemoSlash implements `/plugin demo <id> [--task <ref>] [--dry-run]`:
// one-step install (embedded catalog) + enable + allow the task. The task is
// the explicit --task when given, else the active task. With no task it
// installs+enables and tells the operator to bind a task and run /plugin use.
func (a *App) pluginDemoSlash(args []string) string {
	pos, values, flags, perr := tuiPluginArgs(args, []string{"--task"}, []string{"--dry-run"})
	if perr != nil {
		return tuiUsageError(pluginDemoUsage, perr)
	}
	if len(pos) != 1 {
		if len(pos) == 0 {
			return tuiUsageError(pluginDemoUsage, fmt.Errorf("missing demo id"))
		}
		return tuiUsageError(pluginDemoUsage, fmt.Errorf("unexpected argument(s): %s", strings.Join(pos[1:], " ")))
	}
	id := pos[0]
	dry := flags["--dry-run"]
	explicitTask := strings.TrimSpace(values["--task"])
	if v, ok := values["--task"]; ok && strings.TrimSpace(v) == "" {
		return tuiUsageError(pluginDemoUsage, fmt.Errorf("flag --task requires a task reference"))
	}
	taskRef := explicitTask
	if taskRef == "" {
		task, terr := a.currentTaskForPluginGate()
		if terr != nil {
			return "✗ " + terr.Error()
		}
		if task != nil {
			taskRef = tuiTaskRef(task)
		}
	}

	res, err := plugin.EnsureDemo(context.Background(), plugin.DemoOptions{
		Store:    a.pluginStore,
		Platform: a.pluginPlatformStore(),
		ID:       id,
		TaskRef:  taskRef,
		DryRun:   dry,
	})
	if err != nil {
		return "✗ " + err.Error()
	}
	if dry {
		return tuiDemoDryRunText(res)
	}
	a.resetPluginMCPCircuit(res.Demo.ID)
	a.reconcilePluginMCP()

	var b strings.Builder
	if res.InstalledNow {
		fmt.Fprintf(&b, "✓ demo %s v%s installed from the embedded catalog (offline; ephemeral local demo key, official=false)\n", res.Demo.ID, res.Demo.Version)
	} else {
		fmt.Fprintf(&b, "✓ demo %s v%s already installed — no reinstall (verified and reused)\n", res.Demo.ID, res.Demo.Version)
	}
	fmt.Fprintf(&b, "  signature: verified (ed25519, key=%s, official=false; local demo key recorded in the lockfile)\n", res.Entry.SignerKeyID)
	fmt.Fprintf(&b, "  verify: ok (files=%d archiveOk=%v signatureOk=%v)\n", res.Verify.CheckedFiles, res.Verify.ArchiveOK, res.Verify.SignatureOK)
	if res.EnabledNow {
		b.WriteString("  state: enabled now\n")
	} else {
		b.WriteString("  state: enabled (already enabled)\n")
	}
	if res.TaskRef == "" {
		b.WriteString("  task: not authorized — no active task bound and no --task given\n")
	} else {
		tl := res.TaskIssueKey
		if tl == "" {
			tl = res.TaskID
		}
		switch {
		case res.TaskGranted:
			fmt.Fprintf(&b, "  task: %s — AUTHORIZED (allowedPlugins granted now; plugin-side restriction unchanged and permits it)\n", tl)
		case res.AlreadyAuthorized:
			fmt.Fprintf(&b, "  task: %s — AUTHORIZED (already allowed; no changes)\n", tl)
		default:
			fmt.Fprintf(&b, "  task: %s — AUTHORIZED\n", tl)
		}
	}
	if len(res.Surfaces) > 0 {
		b.WriteString("What's now available:\n")
		for _, s := range res.Surfaces {
			fmt.Fprintf(&b, "  - %s\n", s)
		}
	}
	if res.NextPrompt != "" {
		fmt.Fprintf(&b, "Next: %s\n", res.NextPrompt)
	}
	if res.TaskRef == "" {
		fmt.Fprintf(&b, "Next: bind a task with `/task use <task-ref>` (or `/task create ...`), then `/plugin use %s` — or re-run `/plugin demo %s --task <task-ref>`.\n", res.Demo.ID, res.Demo.ID)
	}
	return strings.TrimRight(b.String(), "\n")
}

// tuiDemoDryRunText renders a dry-run demo plan (no mutations were performed).
func tuiDemoDryRunText(res plugin.DemoResult) string {
	var b strings.Builder
	b.WriteString("Dry run — no changes made.\n")
	for _, p := range res.Plan {
		fmt.Fprintf(&b, "  - %s\n", p)
	}
	if len(res.Surfaces) > 0 {
		b.WriteString("What would be available:\n")
		for _, s := range res.Surfaces {
			fmt.Fprintf(&b, "  - %s\n", s)
		}
	}
	if res.NextPrompt != "" {
		fmt.Fprintf(&b, "Next: %s\n", res.NextPrompt)
	}
	if res.NextCommand != "" {
		fmt.Fprintf(&b, "Next: %s\n", res.NextCommand)
	}
	return strings.TrimRight(b.String(), "\n")
}

// pluginUseSlash implements `/plugin use <id|.pwnterm-plugin> [--task <ref>]
// [--dry-run] [--pubkey <file>] [--sha256 <hex>]`:
//   - installed id: verify + enable + allow the task (no reinstall)
//   - .pwnterm-plugin bundle: verify the bundle + operator trust policy, install
//     it if needed, enable, allow the task
//
// The task is the explicit --task when given, else the active task; neither is
// a clear error (nothing is changed). Unknown ids point at /plugin examples.
func (a *App) pluginUseSlash(args []string) string {
	pos, values, flags, perr := tuiPluginArgs(args, []string{"--task", "--pubkey", "--sha256"}, []string{"--dry-run"})
	if perr != nil {
		return tuiUsageError(pluginUseUsage, perr)
	}
	if len(pos) != 1 {
		if len(pos) == 0 {
			return tuiUsageError(pluginUseUsage, fmt.Errorf("missing plugin id or bundle path"))
		}
		return tuiUsageError(pluginUseUsage, fmt.Errorf("unexpected argument(s): %s", strings.Join(pos[1:], " ")))
	}
	target := pos[0]
	dry := flags["--dry-run"]
	explicitTask := strings.TrimSpace(values["--task"])
	if v, ok := values["--task"]; ok && strings.TrimSpace(v) == "" {
		return tuiUsageError(pluginUseUsage, fmt.Errorf("flag --task requires a task reference"))
	}
	pubKeyPath := strings.TrimSpace(values["--pubkey"])
	sha := strings.TrimSpace(values["--sha256"])

	taskRef := explicitTask
	if taskRef == "" {
		task, terr := a.currentTaskForPluginGate()
		if terr != nil {
			return "✗ " + terr.Error()
		}
		if task != nil {
			taskRef = tuiTaskRef(task)
		}
	}
	if taskRef == "" {
		return fmt.Sprintf("✗ no active task bound: `/plugin use %s` enables the plugin and allows the ACTIVE task. Bind one first with `/task use <task-ref>` (or `/task create ...`), pass `--task <task-ref>`, then re-run `/plugin use %s`. Nothing was changed.", target, target)
	}

	if plugin.IsBundlePath(target) || strings.HasSuffix(strings.ToLower(target), plugin.BundleExtension) {
		return a.pluginUseBundleSlash(target, taskRef, dry, pubKeyPath, sha)
	}
	if pubKeyPath != "" || sha != "" {
		return tuiUsageError(pluginUseUsage, fmt.Errorf("--pubkey/--sha256 only apply to a .pwnterm-plugin bundle; an installed plugin id is verified against the lockfile"))
	}
	// A local dir/zip is not supported by the slash command: it needs
	// --sha256/--signature/--pubkey (operator CLI) or a bundle.
	if st, serr := os.Stat(target); serr == nil && (st.IsDir() || st.Mode().IsRegular()) {
		return fmt.Sprintf("✗ /plugin use accepts an installed plugin id or a .pwnterm-plugin bundle; local dir/zip packages are installed from the operator CLI:\n  pwnterm plugin use %s --sha256 <hex> --signature <sig> --pubkey <pub> --task %s\n(or `/plugin install <path> --sha256 <hex> ...`)", target, taskRef)
	}

	res, err := plugin.UseInstalled(context.Background(), plugin.UseOptions{
		Store:    a.pluginStore,
		Platform: a.pluginPlatformStore(),
		ID:       target,
		TaskRef:  taskRef,
		DryRun:   dry,
	})
	if err != nil {
		msg := "✗ " + err.Error()
		if strings.Contains(err.Error(), "not installed") {
			msg += "\nTry `/plugin examples` to see the six embedded demos (e.g. `/plugin demo c2-mock`), or install a package with `pwnterm plugin use <dir|zip|.pwnterm-plugin>`."
		}
		return msg
	}
	if dry {
		return tuiUseDryRunText(res, "")
	}
	a.resetPluginMCPCircuit(res.Entry.ID)
	a.reconcilePluginMCP()
	return tuiUseResultText(res, "")
}

// pluginUseBundleSlash handles `/plugin use <bundle> ...` in the TUI: verify
// bundle + trust policy (--pubkey pin or local operator key; unknown signer
// rejected for executable kinds), install if needed, then use the installed id.
func (a *App) pluginUseBundleSlash(path, taskRef string, dry bool, pubKeyPath, sha string) string {
	trustOpts, terr := a.tuiBundleTrustOptions(pubKeyPath, sha)
	if terr != nil {
		return "✗ " + terr.Error()
	}
	b, trust, err := plugin.OpenTrustedBundle(path, trustOpts)
	if err != nil {
		return "✗ " + err.Error()
	}
	defer b.Cleanup()
	id := b.Manifest.ID
	existing, gerr := a.pluginStore.Get(id)
	if gerr == nil {
		if !strings.EqualFold(existing.ArchiveSHA256, b.PackageSHA256) {
			return fmt.Sprintf("✗ plugin %s is already installed at version %s with different content (installed sha256 %s, bundle package sha256 %s); no in-place upgrade/replace — remove it first: pwnterm plugin remove %s", id, existing.Version, existing.ArchiveSHA256, b.PackageSHA256, id)
		}
		prefix := fmt.Sprintf("Bundle verified: plugin %s v%s matches the installed package (packageSha256 %s); no reinstall.\n  signer: ed25519 key=%s (bundle-provided key; official=false — %s)\n", id, b.Manifest.Version, b.PackageSHA256, b.PublicKey.KeyID, trust.Reason)
		res, uerr := plugin.UseInstalled(context.Background(), plugin.UseOptions{
			Store:    a.pluginStore,
			Platform: a.pluginPlatformStore(),
			ID:       id,
			TaskRef:  taskRef,
			DryRun:   dry,
		})
		if uerr != nil {
			return "✗ " + uerr.Error()
		}
		if dry {
			return tuiUseDryRunText(res, prefix)
		}
		a.resetPluginMCPCircuit(id)
		a.reconcilePluginMCP()
		return tuiUseResultText(res, prefix)
	}
	if !errors.Is(gerr, plugin.ErrNotInstalled) {
		return "✗ " + gerr.Error()
	}

	if dry {
		var bld strings.Builder
		bld.WriteString("Dry run — no changes made.\n")
		fmt.Fprintf(&bld, "Bundle verified: %s\n", b.Path)
		fmt.Fprintf(&bld, "  plugin: %s v%s [%s] — %s\n", id, b.Manifest.Version, b.Manifest.Kind, b.Manifest.Name)
		fmt.Fprintf(&bld, "  packageSha256: %s\n", b.PackageSHA256)
		fmt.Fprintf(&bld, "  signer: ed25519 key=%s (bundle-provided key; official=false)\n", b.PublicKey.KeyID)
		fmt.Fprintf(&bld, "  signer trust: %s\n", trust.Reason)
		bld.WriteString("  would install the verified package, then enable it\n")
		fmt.Fprintf(&bld, "  would allow plugin %s for task %s (task.allowedPlugins)\n", id, taskRef)
		if ss := plugin.AvailableSurfaces(&b.Manifest, taskRef); len(ss) > 0 {
			bld.WriteString("What would be available:\n")
			for _, s := range ss {
				fmt.Fprintf(&bld, "  - %s\n", s)
			}
		}
		if p := plugin.NextPromptForManifest(&b.Manifest, taskRef); p != "" {
			fmt.Fprintf(&bld, "Next: %s\n", p)
		}
		return strings.TrimRight(bld.String(), "\n")
	}

	ires, ierr := a.pluginStore.InstallBundle(context.Background(), path, trustOpts)
	if ierr != nil {
		return "✗ " + ierr.Error()
	}
	_ = a.pluginStore.AppendAudit("install", ires.Entry, map[string]any{"sourceType": "bundle", "signerKeyId": ires.Entry.SignerKeyID, "signerSource": "bundle-provided", "signerTrust": trust.Reason})
	prefix := fmt.Sprintf("✓ Installed plugin %s v%s (%s) from bundle %s\n  signature: verified (%s, key=%s, official=%v; bundle-provided key — never official)\n  signer fingerprint: %s\n  signer trust: %s\n  packageSha256: %s\n",
		ires.Entry.ID, ires.Entry.Version, ires.Entry.Kind, b.Path, ires.Entry.SignatureAlgorithm, ires.Entry.SignerKeyID, ires.Entry.SignatureOfficial, ires.Entry.SignerKeyID, trust.Reason, ires.Entry.ArchiveSHA256)
	res, uerr := plugin.UseInstalled(context.Background(), plugin.UseOptions{
		Store:    a.pluginStore,
		Platform: a.pluginPlatformStore(),
		ID:       id,
		TaskRef:  taskRef,
		DryRun:   false,
	})
	if uerr != nil {
		return "✗ " + uerr.Error()
	}
	a.resetPluginMCPCircuit(id)
	a.reconcilePluginMCP()
	return tuiUseResultText(res, prefix)
}

// tuiUseResultText renders a completed UseResult; prefix carries bundle
// install/verification lines (empty for an installed id).
func tuiUseResultText(res plugin.UseResult, prefix string) string {
	var b strings.Builder
	b.WriteString(prefix)
	state := "already enabled"
	if res.EnabledNow {
		state = "enabled now"
	}
	fmt.Fprintf(&b, "✓ plugin %s v%s [%s] verified — %s\n", res.Entry.ID, res.Entry.Version, res.Entry.Kind, state)
	fmt.Fprintf(&b, "  signature: %s", res.Entry.SignatureStatus)
	if res.Entry.SignatureAlgorithm != "" {
		fmt.Fprintf(&b, " (%s, key=%s, official=%v)", res.Entry.SignatureAlgorithm, res.Entry.SignerKeyID, res.Entry.SignatureOfficial)
	}
	b.WriteString("\n")
	tl := res.TaskIssueKey
	if tl == "" {
		tl = res.TaskID
	}
	switch {
	case res.TaskGranted:
		fmt.Fprintf(&b, "  task: %s — AUTHORIZED (allowedPlugins granted now; plugin-side restriction unchanged and permits it)\n", tl)
	case res.AlreadyAuthorized:
		fmt.Fprintf(&b, "  task: %s — AUTHORIZED (already allowed; no changes)\n", tl)
	default:
		fmt.Fprintf(&b, "  task: %s — AUTHORIZED\n", tl)
	}
	if res.AlreadyEnabled {
		b.WriteString("  enabled: was already enabled (no reinstall, no package changes)\n")
	}
	if len(res.Surfaces) > 0 {
		b.WriteString("What's now available:\n")
		for _, s := range res.Surfaces {
			fmt.Fprintf(&b, "  - %s\n", s)
		}
	}
	if res.NextPrompt != "" {
		fmt.Fprintf(&b, "Next: %s\n", res.NextPrompt)
	}
	if res.NextCommand != "" {
		fmt.Fprintf(&b, "Next: %s\n", res.NextCommand)
	}
	return strings.TrimRight(b.String(), "\n")
}

// tuiUseDryRunText renders a dry-run use plan (no mutations were performed).
func tuiUseDryRunText(res plugin.UseResult, prefix string) string {
	var b strings.Builder
	b.WriteString(prefix)
	b.WriteString("Dry run — no changes made.\n")
	for _, p := range res.Plan {
		fmt.Fprintf(&b, "  - %s\n", p)
	}
	if len(res.Surfaces) > 0 {
		b.WriteString("What would be available:\n")
		for _, s := range res.Surfaces {
			fmt.Fprintf(&b, "  - %s\n", s)
		}
	}
	if res.NextPrompt != "" {
		fmt.Fprintf(&b, "Next: %s\n", res.NextPrompt)
	}
	if res.NextCommand != "" {
		fmt.Fprintf(&b, "Next: %s\n", res.NextCommand)
	}
	return strings.TrimRight(b.String(), "\n")
}

// pluginInspectSlash implements `/plugin inspect <id> [--task <ref>]` with the
// explicit or active task's authorization state (concise; `show` remains full).
func (a *App) pluginInspectSlash(args []string) string {
	pos, values, _, perr := tuiPluginArgs(args, []string{"--task"}, nil)
	if perr != nil {
		return tuiUsageError(pluginInspectUsage, perr)
	}
	if len(pos) != 1 {
		if len(pos) == 0 {
			return tuiUsageError(pluginInspectUsage, fmt.Errorf("missing plugin id"))
		}
		return tuiUsageError(pluginInspectUsage, fmt.Errorf("unexpected argument(s): %s", strings.Join(pos[1:], " ")))
	}
	taskRef := strings.TrimSpace(values["--task"])
	if taskRef == "" {
		if task, terr := a.currentTaskForPluginGate(); terr == nil && task != nil {
			taskRef = tuiTaskRef(task)
		}
	}
	ins, err := plugin.InspectInstalled(a.pluginStore, a.pluginPlatformStore(), pos[0], taskRef)
	if err != nil {
		return "✗ " + err.Error()
	}
	return plugin.FormatInspection(ins)
}

// pluginDoctorSlash implements `/plugin doctor <id> [--task <ref>]` for the
// explicit or active task: ✓/✗ diagnostics plus the exact next command.
func (a *App) pluginDoctorSlash(args []string) string {
	pos, values, _, perr := tuiPluginArgs(args, []string{"--task"}, nil)
	if perr != nil {
		return tuiUsageError(pluginDoctorUsage, perr)
	}
	if len(pos) != 1 {
		if len(pos) == 0 {
			return tuiUsageError(pluginDoctorUsage, fmt.Errorf("missing plugin id"))
		}
		return tuiUsageError(pluginDoctorUsage, fmt.Errorf("unexpected argument(s): %s", strings.Join(pos[1:], " ")))
	}
	id := pos[0]
	taskRef := strings.TrimSpace(values["--task"])
	if taskRef == "" {
		task, terr := a.currentTaskForPluginGate()
		if terr != nil {
			return "✗ " + terr.Error()
		}
		if task != nil {
			taskRef = tuiTaskRef(task)
		}
	}
	rep, err := plugin.Doctor(context.Background(), plugin.DoctorOptions{
		Store:    a.pluginStore,
		Platform: a.pluginPlatformStore(),
		ID:       id,
		TaskRef:  taskRef,
	})
	if err != nil {
		return "✗ " + err.Error()
	}
	out := plugin.FormatDoctor(rep)
	if taskRef == "" {
		out += "\nNote: no task bound — readiness is checked against the tasks in the workspace. Bind one with `/task use <task-ref>`, pass `--task <task-ref>`, or run `/plugin use " + id + " --task <task-ref>`."
	} else if !rep.Usable {
		out += "\nIn this session: `/plugin use " + id + " --task " + taskRef + "` re-verifies + enables + allows the task; `/plugin examples` lists demos."
	}
	return out
}
