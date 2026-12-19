package cli

import (
	"context"
	"fmt"
	"strings"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin"
)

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

// pluginDemoSlash implements `/plugin demo <id>`: one-step install (embedded
// catalog) + enable + allow the active task. With no active task it installs
// and enables and tells the operator to bind a task and run `/plugin use <id>`.
func (a *App) pluginDemoSlash(id string) string {
	ctx := context.Background()
	task, terr := a.currentTaskForPluginGate()
	if terr != nil {
		return "✗ " + terr.Error()
	}
	taskRef := ""
	if task != nil {
		taskRef = tuiTaskRef(task)
	}
	res, err := plugin.EnsureDemo(ctx, plugin.DemoOptions{
		Store:    a.pluginStore,
		Platform: a.pluginPlatformStore(),
		ID:       id,
		TaskRef:  taskRef,
	})
	if err != nil {
		return "✗ " + err.Error()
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
	if task == nil {
		b.WriteString("  task: not authorized — no active task bound\n")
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
	if task == nil {
		fmt.Fprintf(&b, "Next: bind a task with `/task use <task-ref>` (or `/task create ...`), then `/plugin use %s` — nothing else is needed.\n", res.Demo.ID)
	}
	return strings.TrimRight(b.String(), "\n")
}

// pluginUseSlash implements `/plugin use <id>`: verify + enable + allow the
// ACTIVE task. Requires a bound task; unknown ids are pointed at the demo
// catalog. Never installs or replaces a package.
func (a *App) pluginUseSlash(id string) string {
	task, terr := a.currentTaskForPluginGate()
	if terr != nil {
		return "✗ " + terr.Error()
	}
	if task == nil {
		return fmt.Sprintf("✗ no active task bound: `/plugin use %s` enables the plugin and allows the ACTIVE task. Bind one first with `/task use <task-ref>` (or `/task create ...`), then re-run `/plugin use %s`. Nothing was changed.", id, id)
	}
	if a.platform == nil {
		return "✗ workspace database unavailable; task plugin grants require a workspace"
	}
	res, err := plugin.UseInstalled(context.Background(), plugin.UseOptions{
		Store:    a.pluginStore,
		Platform: a.platform.Store(),
		ID:       id,
		TaskRef:  tuiTaskRef(task),
	})
	if err != nil {
		msg := "✗ " + err.Error()
		if strings.Contains(err.Error(), "not installed") {
			msg += "\nTry `/plugin examples` to see the six embedded demos (e.g. `/plugin demo c2-mock`), or install a package with `pwnterm plugin use <dir|zip|.pwnterm-plugin>`."
		}
		return msg
	}
	a.resetPluginMCPCircuit(res.Entry.ID)
	a.reconcilePluginMCP()

	var b strings.Builder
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

// pluginInspectSlash implements `/plugin inspect <id>` with the active task's
// authorization state (concise; `show` remains the full dump).
func (a *App) pluginInspectSlash(id string) string {
	taskRef := ""
	if task, terr := a.currentTaskForPluginGate(); terr == nil && task != nil {
		taskRef = tuiTaskRef(task)
	}
	ins, err := plugin.InspectInstalled(a.pluginStore, a.pluginPlatformStore(), id, taskRef)
	if err != nil {
		return "✗ " + err.Error()
	}
	return plugin.FormatInspection(ins)
}

// pluginDoctorSlash implements `/plugin doctor <id>` for the active task: ✓/✗
// diagnostics plus the exact next command.
func (a *App) pluginDoctorSlash(id string) string {
	task, terr := a.currentTaskForPluginGate()
	if terr != nil {
		return "✗ " + terr.Error()
	}
	taskRef := ""
	if task != nil {
		taskRef = tuiTaskRef(task)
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
	if task == nil {
		out += "\nNote: no active task bound — task authorization was not checked. Bind one with `/task use <task-ref>` and re-run `/plugin doctor " + id + "`."
	} else if !rep.Usable {
		out += "\nIn this session: `/plugin use " + id + "` re-verifies + enables + allows the active task; `/plugin examples` lists demos."
	}
	return out
}
