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
	pluginCatalogUsage = "/plugin catalog"
	pluginAddUsage     = "/plugin add <bundled-id> [--task <task-ref>] [--dry-run] [--key <name|path>]"
	pluginSetupUsage   = "/plugin setup <c2-caldera --url <url> | c2-sliver --config <path> --bridge-url <url>> [--task <task-ref>] [--dry-run] [--key <name|path>] [--no-store] [--api-key-env <VAR>] [--bridge-token-env <VAR>]"
	pluginSecretUsage  = "/plugin secret set <id> <VAR> | clear <id> [VAR] | list <id>"
	pluginUseUsage     = "/plugin use <id|.pwnterm-plugin> [--task <task-ref>] [--dry-run] [--pubkey <file>] [--sha256 <hex>]"
	pluginInspectUsage = "/plugin inspect <id> [--task <task-ref>]"
	pluginDoctorUsage  = "/plugin doctor <id> [--task <task-ref>]"
)

// nextFlagValue returns the argument after args[i] (a value flag), if any.
// It uses range instead of indexing so the bounds are checked structurally.
func nextFlagValue(args []string, i int) (string, bool) {
	if i < 0 || i >= len(args) {
		return "", false
	}
	for _, v := range args[i+1:] {
		return v, true
	}
	return "", false
}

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
				next, ok := nextFlagValue(args, i)
				if !ok || strings.HasPrefix(next, "--") {
					return nil, nil, nil, fmt.Errorf("flag %s requires a value", name)
				}
				i++
				values[name] = next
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

// pluginCatalogText lists the bundled first-party plugin catalog with
// installed/enabled state and authorization for the active task (when bound).
func (a *App) pluginCatalogText(includeTest bool) string {
	catalog, err := plugin.ListCatalog(includeTest)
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
	fmt.Fprintf(&b, "Bundled first-party plugins (%d) — shipped in this pwnterm binary; no repo files or network needed.\n", len(catalog))
	b.WriteString("Core PwnTerm tools work without plugins. Plugins add optional real C2 adapters, read-only MCP tools, playbooks and report templates.\n")
	for _, c := range catalog {
		state := "not installed"
		if e, ok := byID[c.ID]; ok {
			if e.Enabled {
				state = "installed, enabled"
			} else {
				state = "installed, disabled"
			}
			if task != nil {
				if a.pluginStore.PluginAuthorizedForTask(c.ID, *task) == nil {
					state += ", AUTHORIZED for active task"
				} else {
					state += ", not authorized for active task"
				}
			}
		}
		if c.TestOnly {
			state += " (test-only internal adapter)"
		}
		fmt.Fprintf(&b, "\n- %s [%s] %s\n", c.ID, c.Kind, c.Name)
		fmt.Fprintf(&b, "  description: %s\n", c.Description)
		fmt.Fprintf(&b, "  requirements: %s\n", strings.Join(c.Requirements, "; "))
		fmt.Fprintf(&b, "  state: %s\n", state)
		cmd := c.TUICommand
		if cmd == "" {
			cmd = c.Command
		}
		fmt.Fprintf(&b, "  command: %s\n", cmd)
		if c.NextPrompt != "" {
			fmt.Fprintf(&b, "  next: %s\n", c.NextPrompt)
		}
	}
	b.WriteString("\nYour own plugin:\n")
	b.WriteString("  /plugin use <bundle.pwnterm-plugin|dir|zip> --task <task-ref>\n")
	b.WriteString("  pwnterm plugin keygen / sign / pack   (local operator key, detached signature, single-file bundle)\n")
	if includeTest {
		b.WriteString("\nTest-only internal adapters are listed above; they are not user plugins.\n")
	}
	b.WriteString("\nNext: /plugin setup c2-caldera --url <https-url> --task <task-ref>  or  /plugin add mcp-cve-kb --task <task-ref>\n")
	if task == nil {
		b.WriteString("No active task bound: /plugin add and /plugin setup install+enable only; bind one with /task use <task-ref> then /plugin use <id> (or pass --task <task-ref>).\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

// pluginAddSlash implements `/plugin add <bundled-id> [--task <ref>] [--dry-run]
// [--key <name|path>] [--test-only]`: install the bundled first-party package
// (if needed) signed with the local operator key, enable and allow the task.
// c2-caldera/c2-sliver are refused with a `/plugin setup ...` hint; c2-mock is
// test-only (hidden from the catalog) and requires --test-only.
func (a *App) pluginAddSlash(args []string) string {
	pos, values, flags, perr := tuiPluginArgs(args, []string{"--task", "--key"}, []string{"--dry-run", "--test-only"})
	if perr != nil {
		return tuiUsageError(pluginAddUsage, perr)
	}
	if len(pos) != 1 {
		if len(pos) == 0 {
			return tuiUsageError(pluginAddUsage, fmt.Errorf("missing bundled plugin id"))
		}
		return tuiUsageError(pluginAddUsage, fmt.Errorf("unexpected argument(s): %s", strings.Join(pos[1:], " ")))
	}
	id := pos[0]
	dry := flags["--dry-run"]
	explicitTask := strings.TrimSpace(values["--task"])
	if v, ok := values["--task"]; ok && strings.TrimSpace(v) == "" {
		return tuiUsageError(pluginAddUsage, fmt.Errorf("flag --task requires a task reference"))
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

	res, err := plugin.EnsureAdd(context.Background(), plugin.AddOptions{
		Store:    a.pluginStore,
		Platform: a.pluginPlatformStore(),
		ID:       id,
		TaskRef:  taskRef,
		DryRun:   dry,
		KeyRef:   strings.TrimSpace(values["--key"]),
		TestOnly: flags["--test-only"],
	})
	if err != nil {
		return "✗ " + err.Error()
	}
	if dry {
		return tuiAddDryRunText(res)
	}
	a.resetPluginMCPCircuit(res.Catalog.ID)
	a.reconcilePluginMCP()
	return tuiAddResultText(res)
}

func tuiAddDryRunText(res plugin.AddResult) string {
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

func tuiAddResultText(res plugin.AddResult) string {
	var b strings.Builder
	if res.InstalledNow {
		fmt.Fprintf(&b, "✓ Added bundled plugin %s v%s (%s) — signed with your local operator key (official=false)\n", res.Catalog.ID, res.Catalog.Version, res.Entry.Kind)
	} else {
		fmt.Fprintf(&b, "✓ Bundled plugin %s v%s already installed — no reinstall (verified and reused)\n", res.Catalog.ID, res.Catalog.Version)
	}
	if res.Catalog.TestOnly {
		b.WriteString("  note: test-only internal reference adapter (hidden from the default catalog; not a user plugin)\n")
	}
	if res.KeyPath != "" {
		created := ""
		if res.KeyCreated {
			created = " — created now"
		}
		fmt.Fprintf(&b, "  operator key: %s (ed25519 fingerprint %s, official=false%s)\n", res.KeyPath, res.KeyID, created)
	} else if res.KeyID != "" {
		fmt.Fprintf(&b, "  operator key: fingerprint %s (existing lockfile signer, official=false)\n", res.KeyID)
	}
	fmt.Fprintf(&b, "  signature: verified (ed25519, key=%s, official=false, local operator key)\n", res.Entry.SignerKeyID)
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
		fmt.Fprintf(&b, "Next: bind a task with `/task use <task-ref>` (or `/task create ...`), then `/plugin use %s` — or re-run `/plugin add %s --task <task-ref>`.\n", res.Catalog.ID, res.Catalog.ID)
	}
	return strings.TrimRight(b.String(), "\n")
}

// pluginSetupSlash implements `/plugin setup c2-caldera|c2-sliver ...` with the
// same configuration core as the CLI. Missing secrets are requested via the
// TUI hidden prompt (promptHook/promptSecret) when interactive; --api-key-env /
// --bridge-token-env read existing process env variables instead.
func (a *App) pluginSetupSlash(args []string) string {
	if len(args) == 0 {
		return "usage: " + pluginSetupUsage
	}
	target := strings.ToLower(strings.TrimSpace(args[0]))
	usage := pluginSetupUsage
	if target == plugin.C2SliverID {
		usage = "/plugin setup c2-sliver --config <sliver-operator.cfg> --bridge-url <https-url> [--task <task-ref>] [--dry-run] [--key <name|path>] [--no-store] [--bridge-token-env <VAR>]"
	} else if target == plugin.C2CalderaID {
		usage = "/plugin setup c2-caldera --url <https-url> [--task <task-ref>] [--dry-run] [--key <name|path>] [--no-store] [--api-key-env <VAR>]"
	}
	pos, values, flags, perr := tuiPluginArgs(args[1:],
		[]string{"--url", "--config", "--bridge-url", "--task", "--key", "--api-key-env", "--bridge-token-env"},
		[]string{"--dry-run", "--no-store"})
	if perr != nil {
		return tuiUsageError(usage, perr)
	}
	if len(pos) != 0 {
		return tuiUsageError(usage, fmt.Errorf("unexpected argument(s): %s", strings.Join(pos, " ")))
	}
	dry := flags["--dry-run"]
	noStore := flags["--no-store"]
	keyRef := strings.TrimSpace(values["--key"])
	explicitTask := strings.TrimSpace(values["--task"])
	if v, ok := values["--task"]; ok && strings.TrimSpace(v) == "" {
		return tuiUsageError(usage, fmt.Errorf("flag --task requires a task reference"))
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
	switch target {
	case plugin.C2CalderaID:
		if strings.TrimSpace(values["--config"]) != "" || strings.TrimSpace(values["--bridge-url"]) != "" || values["--bridge-token-env"] != "" {
			return "✗ --config/--bridge-url/--bridge-token-env are for `c2-sliver` only\nusage: " + usage
		}
		urlStr := strings.TrimSpace(values["--url"])
		if urlStr == "" {
			return "✗ /plugin setup c2-caldera requires --url <Caldera URL>\nusage: " + usage
		}
		if _, verr := plugin.ValidateSetupURL(urlStr); verr != nil {
			return "✗ invalid Caldera URL: " + verr.Error()
		}
		apiKey, keyErr := a.tuiResolveSetupSecret(values, "--api-key-env", "CALDERA_API_KEY", plugin.C2CalderaID, dry, noStore, "Caldera API key (input hidden; Enter to skip): ")
		if keyErr != "" {
			return "✗ " + keyErr
		}
		res, err := plugin.SetupC2Caldera(context.Background(), plugin.SetupC2Options{
			Store: a.pluginStore, Platform: a.pluginPlatformStore(),
			URL: urlStr, TaskRef: taskRef, DryRun: dry, KeyRef: keyRef,
			APIKey: apiKey, NoStore: noStore,
		})
		if err != nil {
			return "✗ " + err.Error()
		}
		return a.tuiSetupResultText(res)
	case plugin.C2SliverID:
		if strings.TrimSpace(values["--url"]) != "" || values["--api-key-env"] != "" {
			return "✗ --url/--api-key-env are for `c2-caldera` only\nusage: " + usage
		}
		cfg := strings.TrimSpace(values["--config"])
		bridge := strings.TrimSpace(values["--bridge-url"])
		if cfg == "" {
			return "✗ /plugin setup c2-sliver requires --config <path to the Sliver operator .cfg JSON>\nusage: " + usage
		}
		if bridge == "" {
			return "✗ /plugin setup c2-sliver requires --bridge-url <https URL of the operator HTTP/JSON bridge>\nusage: " + usage
		}
		absCfg, aerr := plugin.ResolveSliverConfigPath(cfg)
		if aerr != nil {
			return "✗ " + aerr.Error()
		}
		cfg = absCfg
		if err := plugin.ValidateSliverConfigFile(cfg); err != nil {
			return "✗ " + err.Error()
		}
		if _, verr := plugin.ValidateSetupURL(bridge); verr != nil {
			return "✗ invalid Sliver bridge URL: " + verr.Error()
		}
		token, tokErr := a.tuiResolveSetupSecret(values, "--bridge-token-env", "SLIVER_BRIDGE_TOKEN", plugin.C2SliverID, dry, noStore, "Sliver bridge bearer token (optional; input hidden; Enter to skip): ")
		if tokErr != "" {
			return "✗ " + tokErr
		}
		res, err := plugin.SetupC2Sliver(context.Background(), plugin.SetupC2Options{
			Store: a.pluginStore, Platform: a.pluginPlatformStore(),
			ConfigPath: cfg, BridgeURL: bridge, TaskRef: taskRef, DryRun: dry, KeyRef: keyRef,
			BridgeToken: token, NoStore: noStore,
		})
		if err != nil {
			return "✗ " + err.Error()
		}
		return a.tuiSetupResultText(res)
	default:
		return fmt.Sprintf("✗ unknown setup target %q — supported: c2-caldera, c2-sliver\nusage: %s", target, pluginSetupUsage)
	}
}

// tuiResolveSetupSecret resolves the value to store for a setup secret var
// from --<flag> (an env var name), the process env, an existing stored value,
// or a hidden TUI prompt. It returns "" when no value is available (setup then
// warns and prints export hints). Errors never contain values.
func (a *App) tuiResolveSetupSecret(values map[string]string, flagName, envName, pluginID string, dry, noStore bool, promptLabel string) (string, string) {
	rawName, envFlagSet := values[flagName]
	home := a.pluginStore.Layout().Home
	if envFlagSet {
		name := strings.TrimSpace(rawName)
		if name == "" {
			return "", flagName + " requires an environment variable name"
		}
		if noStore {
			return "", "choose either --no-store (print export hints) or " + flagName + " (store the secret), not both"
		}
		v := strings.TrimSpace(os.Getenv(name))
		if v == "" {
			return "", fmt.Sprintf("environment variable %s is not set (or empty); export it or omit %s to be prompted", name, flagName)
		}
		return v, ""
	}
	if noStore {
		return "", ""
	}
	if v := strings.TrimSpace(os.Getenv(envName)); v != "" {
		return v, ""
	}
	if _, src, err := plugin.ResolvePluginSecret(home, pluginID, envName, os.LookupEnv); err == nil && src == plugin.SecretSourceStored {
		return "", ""
	}
	if dry || !a.interactivePromptAvailable() {
		return "", ""
	}
	return strings.TrimSpace(a.promptSecret(promptLabel)), ""
}

// tuiSetupResultText formats a setup result and refreshes adapter visibility.
func (a *App) tuiSetupResultText(res plugin.SetupResult) string {
	out := plugin.FormatSetupResult(res)
	if res.DryRun {
		return out
	}
	a.resetPluginMCPCircuit(res.ID)
	a.reconcilePluginMCP()
	if res.TaskRef == "" {
		extra := ""
		if res.Exports != nil {
			extra = ""
		}
		_ = extra
		out += fmt.Sprintf("\nNext: bind a task with `/task use <task-ref>` (or `/task create ...`), then `/plugin use %s --task <task-ref>`, or re-run `/plugin setup %s ... --task <task-ref>`.", res.ID, res.ID)
	}
	return out
}

// pluginSecretSlash implements `/plugin secret set <id> <VAR>`,
// `/plugin secret clear <id> [VAR]` and `/plugin secret list <id>`. Values are
// read through the TUI hidden prompt and are never echoed; list shows only
// set/missing states.
func (a *App) pluginSecretSlash(args []string) string {
	if len(args) == 0 {
		return "usage: " + pluginSecretUsage
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]
	home := a.pluginStore.Layout().Home
	switch sub {
	case "set":
		if len(rest) != 2 {
			return "usage: " + pluginSecretUsage
		}
		id := plugin.NormalizePluginID(rest[0])
		name := strings.TrimSpace(rest[1])
		manifest, err := a.pluginStore.InstalledManifest(id)
		if err != nil {
			if strings.Contains(err.Error(), "permissions.secrets") {
				return "✗ " + err.Error()
			}
			return fmt.Sprintf("✗ plugin %s is not installed — `/plugin catalog` lists bundled plugins (`/plugin add`, `/plugin setup`)", id)
		}
		if serr := plugin.ValidateSecretSupport(manifest); serr != nil {
			return "✗ " + serr.Error()
		}
		if err := plugin.ValidatePluginEnvName(name); err != nil {
			return "✗ " + err.Error()
		}
		declared := false
		for _, n := range manifest.SecretEnvNames() {
			if n == name {
				declared = true
				break
			}
		}
		if !declared {
			return fmt.Sprintf("✗ %s is not declared in plugin %s permissions.secrets (declared env: refs: %v)", name, id, manifest.SecretEnvNames())
		}
		if !a.interactivePromptAvailable() {
			return fmt.Sprintf("✗ no interactive prompt available for the hidden value; use the CLI: `printf %%s \"$VALUE\" | pwnterm plugin secret set %s %s --stdin`", id, name)
		}
		value := a.promptSecret(fmt.Sprintf("Value for %s (plugin %s; input hidden): ", name, id))
		if strings.TrimSpace(value) == "" {
			return "✗ empty secret value; nothing stored"
		}
		path, serr := plugin.SetPluginEnvValues(home, id, map[string]string{name: value})
		if serr != nil {
			return "✗ " + serr.Error()
		}
		return fmt.Sprintf("✓ stored %s for %s in %s (0600; value hidden; never written to manifest/lockfile/audit)", name, id, path)
	case "clear":
		if len(rest) < 1 || len(rest) > 2 {
			return "usage: " + pluginSecretUsage
		}
		id := plugin.NormalizePluginID(rest[0])
		name := ""
		if len(rest) == 2 {
			name = strings.TrimSpace(rest[1])
			if err := plugin.ValidatePluginEnvName(name); err != nil {
				return "✗ " + err.Error()
			}
		}
		if err := plugin.ClearPluginEnvValues(home, id, name); err != nil {
			return "✗ " + err.Error()
		}
		if name == "" {
			return fmt.Sprintf("✓ cleared stored secrets for %s (plugin-env file removed if present)", id)
		}
		return fmt.Sprintf("✓ cleared stored %s for %s", name, id)
	case "list":
		if len(rest) != 1 {
			return "usage: " + pluginSecretUsage
		}
		id := plugin.NormalizePluginID(rest[0])
		manifest, err := a.pluginStore.InstalledManifest(id)
		if err != nil {
			if strings.Contains(err.Error(), "permissions.secrets") {
				return "✗ " + err.Error()
			}
			return fmt.Sprintf("✗ plugin %s is not installed — `/plugin catalog` lists bundled plugins (`/plugin add`, `/plugin setup`)", id)
		}
		if serr := plugin.ValidateSecretSupport(manifest); serr != nil {
			return "✗ " + serr.Error()
		}
		names := manifest.SecretEnvNames()
		states, serr := plugin.PluginSecretStates(home, id, names, os.LookupEnv)
		if serr != nil {
			return "✗ " + serr.Error()
		}
		if len(states) == 0 {
			return fmt.Sprintf("plugin %s declares no env: secrets", id)
		}
		var b strings.Builder
		envFile, _ := plugin.PluginEnvFile(home, id)
		fmt.Fprintf(&b, "plugin %s declared env secrets (values never shown; env store: %s):\n", id, envFile)
		for _, st := range states {
			fmt.Fprintf(&b, "  - %s: %s\n", st.Name, st.State)
		}
		return strings.TrimRight(b.String(), "\n")
	default:
		return "usage: " + pluginSecretUsage
	}
}

// pluginUseSlash implements `/plugin use <id|.pwnterm-plugin> [--task <ref>]
// [--dry-run] [--pubkey <file>] [--sha256 <hex>]`:
//   - installed id: verify + enable + allow the task (no reinstall)
//   - .pwnterm-plugin bundle: verify the bundle + operator trust policy, install
//     it if needed, enable, allow the task
//
// The task is the explicit --task when given, else the active task; neither is
// a clear error (nothing is changed). Unknown ids point at /plugin catalog.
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
			msg += "\nTry `/plugin catalog` to see bundled first-party plugins (`/plugin add <id>`, `/plugin setup c2-caldera ...`), or install a package with `pwnterm plugin use <dir|zip|.pwnterm-plugin>`."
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
		out += "\nIn this session: `/plugin use " + id + " --task " + taskRef + "` re-verifies + enables + allows the task; `/plugin catalog` lists bundled plugins (`/plugin add`, `/plugin setup`)."
	}
	return out
}
