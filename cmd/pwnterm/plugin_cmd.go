package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin"
	"github.com/expiol/pwnterm/internal/settings"
	"github.com/expiol/pwnterm/internal/storage"
)

// Operator-only plugin registry CLI.
//
// Security model (v3.4):
//   - there is NO --yes / --allow-unsigned flag on any plugin mutation;
//   - SHA-256 is mandatory for every install; executable plugin kinds also
//     require a verified detached manifest signature (official key or --pubkey);
//   - executable plugins are installed disabled and must be enabled + task
//     allowlisted separately;
//   - the model may read-only search the catalog (plugin_search) and PROPOSE
//     installing a bundled first-party plugin (plugin_install), but every
//     install requires a live interactive operator [y/N] approval (--yes /
//     AutoApprove / bypassPermissions cannot bypass; non-interactive, subagent
//     and plan-mode runs are denied); the agent tool never accepts secret
//     values and cannot install arbitrary bundles or internal development adapters; model
//     Bash calls to `pwnterm plugin ...` are still denied;
//   - no marketplace lookup and no automatic upgrade (an installed id must be
//     removed before another version can be installed).
var (
	pluginJSON         bool
	pluginSHA256       string
	pluginSignature    string
	pluginPubKey       string
	pluginTaskRef      string
	pluginOutFile      string
	pluginTaskRestrict bool
)

var pluginCmd = &cobra.Command{
	Use:   "plugin",
	Short: "Operator-only plugin registry (content packs, signed read-only adapters)",
	Long: `Operator-only plugin registry.

Quick start (operator-only, 3 steps):
  1. pwnterm plugin catalog                          bundled first-party plugins + their real requirements/commands
  2. pwnterm plugin setup c2-caldera --url <url>     configure + install the real Caldera C2 adapter
     pwnterm plugin setup c2-sliver --config <cfg> --bridge-url <url>
     pwnterm plugin add mcp-cve-kb --task <ref>      bundled read-only MCP (or playbook/report packs)
  3. ask the agent to use the tool/skill the plugin printed (e.g. c2_list_sessions, mcp__mcp-cve-kb__lookup-cve)

Core PwnTerm tools work without plugins; plugins are optional operator-configured integrations.

Agent-assisted path (still operator-approved):
  plugin_search (read-only)          the agent can look up a bundled plugin for a capability
                                     (C2/CVE/playbook/report) and report its requirements/state
  plugin_install                     the agent may PROPOSE installing one bundled first-party
                                     plugin; the live operator sees a full approval card and must
                                     type y. --yes/AutoApprove/bypassPermissions cannot bypass it;
                                     non-interactive/print/daemon/subagent/plan runs are denied and
                                     arbitrary bundles, local dirs/URLs or internal development adapters are rejected.
  secrets are entered only by the operator: /plugin secret set <id> <VAR> (hidden prompt), never
  by the model and never in chat; a missing required secret does not block install.

Other paths:
  pwnterm plugin secret set|clear|list <id> ...      operator plugin-env secret store (0600; values never echoed)
  pwnterm plugin use <id> --task <task-ref>          verify + enable + task allow (installed id)
  pwnterm plugin use <dir|zip|.pwnterm-plugin> ...   install -> enable -> task allow (--dry-run plans)
  pwnterm plugin inspect <id> [--task <ref>]         concise summary: permissions/tools/signature/auth
  pwnterm plugin doctor <id> [--task <ref>]          exact diagnosis + next command (--json)
  pwnterm plugin keygen | sign | pack                operator signing key -> detached sig -> .pwnterm-plugin bundle

Install immutable, hash-pinned plugin packages (playbook/report content packs and
signed read-only MCP/C2 adapters), verify them, toggle enablement, and grant them
to engagement tasks. Installation, enablement and task grants are operator-only:
the model can only read-only search the catalog and propose a bundled
plugin_install, which requires a live interactive operator approval (--yes /
AutoApprove / bypassPermissions cannot bypass it) and never accepts secrets;
it cannot enable/remove plugins, widen allowedPlugins or install arbitrary
bundles on its own, and --yes cannot widen a task's allowedPlugins. There is no
marketplace and no auto-upgrade.

Four-layer gate: installed -> globally enabled -> task allowedPlugins AND plugin
allowedTasks -> per-call policy. Content packs (playbook/report) may be unsigned
with a mandatory SHA-256 pin. Executable kinds (stdio-mcp/http-mcp/c2-adapter)
require a verified detached signature (compiled-in official key or --pubkey).
Binary entrypoints are accepted with either trust source and ONLY launch inside
the OS sandbox (macOS Seatbelt /usr/bin/sandbox-exec or Linux bubblewrap); when
no sandbox backend is usable they fail closed and are never run unsandboxed.`,
	Args: cobra.NoArgs,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		// Fail closed when invoked from an agent-spawned Bash/session child
		// (PWNTERM_AGENT_SUBPROCESS=1): closes `sh -c 'pwnterm plugin ...'`,
		// `$(which pwnterm) plugin ...` and scripting-language wrappers that
		// bypass the model-side text guard. The operator runs this directly.
		if err := plugin.RejectAgentSubprocess("pwnterm plugin"); err != nil {
			return err
		}
		// The global root --yes flag exists for agent approval bypass. Plugin
		// commands are operator-only and intentionally offer no such bypass:
		// reject --yes so a scripted/model-invoked invocation cannot look like
		// an auto-approved plugin mutation. Only a human-typed operator command
		// (without --yes) can install/enable/allowlist/expose a plugin.
		if autoYesFlag {
			return fmt.Errorf("--yes is not accepted for operator-only plugin commands: plugin install/enable/allowlist/remove are explicit operator actions with no bypass flag")
		}
		return nil
	},
	RunE: func(cmd *cobra.Command, args []string) error {
		return cmd.Help()
	},
}

var pluginInstallCmd = &cobra.Command{
	Use:   "install <dir|zip|https-url|.pwnterm-plugin>",
	Short: "Install an immutable plugin package (SHA-256 mandatory; bundles carry their own digest/signature)",
	Long: `Install from a local package directory, a local .zip file, a direct .zip URL
(https, or loopback http), or a single-file .pwnterm-plugin bundle. SHA-256 is
mandatory for dir/zip/URL:
  - zip/URL: sha256 of the archive bytes (` + "`pwnterm plugin hash <zip>`" + `);
  - directory: deterministic directory digest (` + "`pwnterm plugin hash <dir>`" + `).

A .pwnterm-plugin bundle (created by ` + "`pwnterm plugin pack`" + `) carries its own
package sha256, detached signature and public key, so no flags are required when
its signer matches a local <home>/plugin-keys/*.pub key (or for content packs).
Executable bundles signed by any other key require --pubkey <file>; content
packs with an unknown signer are allowed with the fingerprint printed. Optional
pins: --pubkey <file> (must equal the bundle signer) and --sha256 <hex> (must
equal the embedded package digest from ` + "`pwnterm plugin hash <bundle>`" + `).
--signature is rejected for bundles (they carry their own); the signer is
official=false and the fingerprint is always printed.

The plugin is verified (manifest schema, file hashes, signature when required,
compat range) and installed disabled under <home>/plugins/packages/<id>/<version>/.
No install hooks are run. No auto-upgrade: remove the existing id first.
For one-step bundled install+enable+task-allow use ` + "`pwnterm plugin add`" + `;
for configured real C2 adapters use ` + "`pwnterm plugin setup`" + `; ` + "`pwnterm plugin use`" + `
covers installed ids and your own bundle/dir/zip packages.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		store := plugin.NewStore("")
		// Single-file .pwnterm-plugin bundle: carries its own package digest,
		// detached signature and public key (bundle trust is checked
		// separately: local plugin-keys/*.pub, optional --pubkey pin; unknown
		// executable signers are rejected). Flags are validated, never silently
		// ignored.
		if plugin.IsBundlePath(args[0]) || strings.HasSuffix(strings.ToLower(args[0]), plugin.BundleExtension) {
			if strings.TrimSpace(pluginSignature) != "" {
				return fmt.Errorf("a .pwnterm-plugin bundle carries its own detached signature: do not pass --signature (use --pubkey to pin the signer and/or --sha256 to pin the package digest)")
			}
			trustOpts, terr := pluginBundleTrustOptions(store, pluginPubKey, pluginSHA256)
			if terr != nil {
				return terr
			}
			// Open + trust first: a wrong --sha256/--pubkey pin or an unknown
			// executable signer fails before any install state is written.
			b, trust, oerr := plugin.OpenTrustedBundle(args[0], trustOpts)
			if oerr != nil {
				return oerr
			}
			b.Cleanup()
			res, err := store.InstallBundle(context.Background(), args[0], trustOpts)
			if err != nil {
				return err
			}
			_ = store.AppendAudit("install", res.Entry, map[string]any{"sourceType": "bundle", "signerKeyId": res.Entry.SignerKeyID, "signerSource": "bundle-provided", "signerTrust": trust.Reason})
			fmt.Printf("Installed plugin %s v%s (%s) from bundle %s\n", res.Entry.ID, res.Entry.Version, res.Entry.Kind, args[0])
			fmt.Printf("  manifestSha256: %s\n  packageSha256:  %s\n", res.Entry.ManifestSHA256, res.Entry.ArchiveSHA256)
			fmt.Printf("  signature:      %s", res.Entry.SignatureStatus)
			if res.Entry.SignatureAlgorithm != "" {
				fmt.Printf(" (%s, key=%s, official=%v; bundle-provided key — never official)", res.Entry.SignatureAlgorithm, res.Entry.SignerKeyID, res.Entry.SignatureOfficial)
			}
			fmt.Println()
			fmt.Printf("  signer fingerprint: %s\n", res.Entry.SignerKeyID)
			fmt.Printf("  signer trust:   %s\n", trust.Reason)
			fmt.Printf("  source:         bundle (package sha256 + manifest signature verified; signer trust policy applied)\n")
			fmt.Printf("  state:          disabled (default)\n  package:        %s\n", res.PackagePath)
			fmt.Printf("Next: pwnterm plugin use %s --task <task-ref>  (verify + enable + task allow in one step)\n", res.Entry.ID)
			return nil
		}
		if strings.TrimSpace(pluginSHA256) == "" {
			return fmt.Errorf("--sha256 <hex> is required (SHA-256 pin is mandatory; use `pwnterm plugin hash <path>`)")
		}
		opts := plugin.InstallOptions{Source: args[0], SHA256: pluginSHA256}
		if strings.TrimSpace(pluginSignature) != "" {
			data, err := os.ReadFile(pluginSignature)
			if err != nil {
				return fmt.Errorf("read --signature %s: %w", pluginSignature, err)
			}
			opts.Signature = data
		}
		if strings.TrimSpace(pluginPubKey) != "" {
			data, err := os.ReadFile(pluginPubKey)
			if err != nil {
				return fmt.Errorf("read --pubkey %s: %w", pluginPubKey, err)
			}
			key, err := plugin.ParseTrustedKey(data)
			if err != nil {
				return fmt.Errorf("parse --pubkey %s: %w", pluginPubKey, err)
			}
			opts.TrustedKeys = append(opts.TrustedKeys, key)
		}
		// Direct zip URL installs go through the operator's egress settings:
		// --proxy flag > PWNTERM_EGRESS_PROXY > persisted settings.proxy.url >
		// standard env proxy (HTTP(S)_PROXY). The client FAILS CLOSED if a
		// pinned proxy is invalid/unreachable; there is no direct fallback.
		// (--proxy is a root persistent flag, parsed before this RunE.)
		if strings.HasPrefix(args[0], "https://") || strings.HasPrefix(args[0], "http://") {
			proxyURL := strings.TrimSpace(proxyFlag)
			if proxyURL == "" {
				proxyURL = strings.TrimSpace(os.Getenv("PWNTERM_EGRESS_PROXY"))
			}
			if proxyURL == "" {
				st, serr := settings.Load()
				if serr != nil {
					// Fail closed: an unreadable config may carry a pinned
					// egress proxy; never risk dialing direct.
					return fmt.Errorf("load settings for egress proxy: %w", serr)
				}
				if st != nil {
					proxyURL = strings.TrimSpace(st.Proxy.URL)
				}
			}
			client, cerr := plugin.NewDownloadClient(plugin.DownloadClientOptions{ProxyURL: proxyURL})
			if cerr != nil {
				return cerr
			}
			opts.HTTPClient = client
			if proxyURL != "" {
				fmt.Println("Downloading plugin archive through the pinned egress proxy (no direct fallback).")
			}
		}
		res, err := store.Install(context.Background(), opts)
		if err != nil {
			return err
		}
		_ = store.AppendAudit("install", res.Entry, map[string]any{"sourceType": res.SourceType})
		fmt.Printf("Installed plugin %s v%s (%s)\n", res.Entry.ID, res.Entry.Version, res.Entry.Kind)
		fmt.Printf("  manifestSha256: %s\n  archiveSha256:  %s\n  signature:      %s", res.Entry.ManifestSHA256, res.Entry.ArchiveSHA256, res.Entry.SignatureStatus)
		if res.Entry.SignatureAlgorithm != "" {
			fmt.Printf(" (%s, key=%s, official=%v)", res.Entry.SignatureAlgorithm, res.Entry.SignerKeyID, res.Entry.SignatureOfficial)
		}
		fmt.Println()
		fmt.Printf("  state:          disabled (default)\n  package:        %s\n", res.PackagePath)
		fmt.Printf("Next: pwnterm plugin use %s --task <task-ref>  (or: pwnterm plugin enable %s && pwnterm plugin task allow %s <task-ref>)\n", res.Entry.ID, res.Entry.ID, res.Entry.ID)
		return nil
	},
}

var pluginListCmd = &cobra.Command{
	Use:   "list",
	Short: "List installed plugins",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		store := plugin.NewStore("")
		entries, err := store.List()
		if err != nil {
			return err
		}
		if pluginJSON {
			return printPluginJSON(entries)
		}
		if len(entries) == 0 {
			fmt.Println("No extra plugins installed. Core PwnTerm tools work without plugins. Optional: real C2 (c2-caldera/c2-sliver), read-only MCP (mcp-cve-kb), playbooks/reports. Run `pwnterm plugin catalog`.")
			return nil
		}
		fmt.Printf("%-28s %-10s %-11s %-9s %-9s %s\n", "ID", "VERSION", "KIND", "ENABLED", "SIGNATURE", "ALLOWED_TASKS")
		for _, e := range entries {
			sig := string(e.SignatureStatus)
			if e.SignatureOfficial {
				sig += "/official"
			}
			allowed := "any"
			if e.TaskRestricted {
				if len(e.AllowedTasks) == 0 {
					allowed = "(none)"
				} else {
					allowed = strings.Join(e.AllowedTasks, ",")
				}
			}
			fmt.Printf("%-28s %-10s %-11s %-9v %-9s %s\n", e.ID, e.Version, e.Kind, e.Enabled, sig, allowed)
		}
		return nil
	},
}

var pluginShowCmd = &cobra.Command{
	Use:   "show <id>",
	Short: "Show an installed plugin's manifest, signature and verification detail",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		store := plugin.NewStore("")
		entry, err := store.Get(args[0])
		if err != nil {
			return err
		}
		report, verr := store.Verify(entry.ID)
		manifest, _ := readInstalledManifest(store, entry)
		if pluginJSON {
			payload := map[string]any{"entry": entry, "verifyReport": report, "manifest": manifest}
			raw, _ := json.MarshalIndent(payload, "", "  ")
			fmt.Println(string(raw))
			return nil
		}
		fmt.Printf("Plugin %s v%s (%s) — %s\n", entry.ID, entry.Version, entry.Kind, entry.Name)
		fmt.Printf("  enabled:            %v\n", entry.Enabled)
		fmt.Printf("  signature:          %s", entry.SignatureStatus)
		if entry.SignatureAlgorithm != "" {
			fmt.Printf(" (%s, key=%s, official=%v)", entry.SignatureAlgorithm, entry.SignerKeyID, entry.SignatureOfficial)
		}
		fmt.Println()
		fmt.Printf("  source:             %s (%s)\n", entry.Source, entry.SourceType)
		fmt.Printf("  archiveSha256:      %s\n  manifestSha256:     %s\n", entry.ArchiveSHA256, entry.ManifestSHA256)
		restriction := "none (unrestricted)"
		if entry.TaskRestricted {
			if len(entry.AllowedTasks) == 0 {
				restriction = "restricted to NO tasks"
			} else {
				restriction = "restricted to " + strings.Join(entry.AllowedTasks, ",")
			}
		}
		fmt.Printf("  pluginAllowedTasks: %v (taskRestricted=%v; %s)\n", entry.AllowedTasks, entry.TaskRestricted, restriction)
		fmt.Printf("  installed:          %s\n  updated:            %s\n", entry.InstalledAt.Format("2006-01-02T15:04:05Z07:00"), entry.UpdatedAt.Format("2006-01-02T15:04:05Z07:00"))
		if pkgDir, perr := store.PackageDir(entry.ID, entry.Version); perr == nil {
			fmt.Printf("  package dir:        %s\n", pkgDir)
		}
		if verr != nil || !report.OK {
			fmt.Printf("  verify:             FAILED: %s\n", strings.Join(report.Problems, "; "))
		} else {
			fmt.Printf("  verify:             ok (files=%d archiveOk=%v signatureOk=%v)\n", report.CheckedFiles, report.ArchiveOK, report.SignatureOK)
		}
		if manifest != nil {
			fmt.Printf("  description:        %s\n", manifest.Description)
			fmt.Printf("  compat:             %s | risk: %s | capabilities: %v\n", manifest.Compat.PwnTerm, manifest.RiskLevel, manifest.Capabilities)
			if manifest.Entrypoint != nil {
				fmt.Printf("  entrypoint:         type=%s path=%s url=%s\n", manifest.Entrypoint.Type, manifest.Entrypoint.Path, manifest.Entrypoint.URL)
			}
			if manifest.Permissions != nil {
				fmt.Printf("  permissions:        spawn=%v network=%v secrets=%v pluginData=%v\n", manifest.Permissions.Spawn, manifest.Permissions.Network, manifest.Permissions.Secrets, manifest.Permissions.PluginData)
			}
			if manifest.Playbook != nil {
				fmt.Printf("  playbook:           %s (loads only as plugin:%s when the task is authorized)\n", manifest.Playbook.Skill, manifest.ID)
			}
			if manifest.Report != nil {
				fmt.Printf("  report template:    %s (format=%s)\n", manifest.Report.Template, plugin.ReportFormat(manifest))
			}
			for _, t := range manifest.Tools {
				fmt.Printf("  tool:               %s readOnly=%v risk=%s scopeArgs=%v\n", t.Name, t.ReadOnly, t.Risk, t.ScopeArgs)
			}
			if manifest.C2 != nil {
				fmt.Printf("  c2:                 provider=%s operations=%v\n", manifest.C2.Provider, manifest.C2.Operations)
			}
		}
		return nil
	},
}

var pluginVerifyCmd = &cobra.Command{
	Use:   "verify <id>",
	Short: "Re-verify manifest/files/archive/signature hashes against the lockfile",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		store := plugin.NewStore("")
		report, err := store.Verify(args[0])
		if pluginJSON {
			raw, _ := json.MarshalIndent(report, "", "  ")
			fmt.Println(string(raw))
			if err != nil {
				return err
			}
			return nil
		}
		if report.OK {
			fmt.Printf("ok: plugin %s v%s verified (manifest=%s files=%d archiveChecked=%v archiveOk=%v signatureOk=%v)\n",
				report.ID, report.Version, report.ManifestSHA256, report.CheckedFiles, report.ArchiveChecked, report.ArchiveOK, report.SignatureOK)
		} else {
			fmt.Printf("FAILED: plugin %s v%s verification problems:\n", report.ID, report.Version)
			for _, p := range report.Problems {
				fmt.Printf("  - %s\n", p)
			}
		}
		for _, w := range report.Warnings {
			fmt.Printf("  warning: %s\n", w)
		}
		if err != nil {
			return err
		}
		return nil
	},
}

var pluginEnableCmd = &cobra.Command{
	Use:   "enable <id>",
	Short: "Enable an installed plugin (re-verifies package hashes + signature)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		store := plugin.NewStore("")
		entry, err := store.SetEnabled(args[0], true)
		if err != nil {
			return err
		}
		_ = store.AppendAudit("enable", entry, nil)
		fmt.Printf("Enabled plugin %s v%s. Task authorization is still required: pwnterm plugin task allow %s <task-ref>\n", entry.ID, entry.Version, entry.ID)
		return nil
	},
}

var pluginDisableCmd = &cobra.Command{
	Use:   "disable <id>",
	Short: "Disable a plugin globally (no task can load/launch it)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		store := plugin.NewStore("")
		entry, err := store.SetEnabled(args[0], false)
		if err != nil {
			return err
		}
		_ = store.AppendAudit("disable", entry, nil)
		fmt.Printf("Disabled plugin %s v%s.\n", entry.ID, entry.Version)
		return nil
	},
}

var pluginRemoveCmd = &cobra.Command{
	Use:   "remove <id>",
	Short: "Uninstall a plugin (package dir, archive, signature, lockfile entry)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		store := plugin.NewStore("")
		entry, gerr := store.Get(args[0])
		if gerr != nil {
			return gerr
		}
		if err := store.Remove(args[0]); err != nil {
			return err
		}
		_ = store.AppendAudit("remove", entry, nil)
		fmt.Printf("Removed plugin %s v%s (packages, archive, signature, plugin-env secrets, lockfile entry). Task allowlists that still name it are ignored.\n", entry.ID, entry.Version)
		return nil
	},
}

var pluginHashCmd = &cobra.Command{
	Use:   "hash <dir|zip|.pwnterm-plugin>",
	Short: "Print the SHA-256 pin for a plugin directory/zip, or a bundle's package digest",
	Long: `Print the mandatory --sha256 pin.
  - .zip file: sha256 of the archive bytes;
  - directory: deterministic package digest (pwnterm-plugin-dir-v1) over every
    regular file, including pwnterm-plugin.json;
  - .pwnterm-plugin bundle: prints "packageSha256: <hex>", the embedded package
    digest. Bundles need no pin; this value is the optional --sha256 pin for
    ` + "`plugin use/install <bundle>`" + `.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		p := args[0]
		info, err := os.Stat(p)
		if err != nil {
			return err
		}
		var digest string
		if plugin.IsBundlePath(p) {
			// A bundle needs no --sha256 pin; print its embedded package digest
			// with an explicit label. This is the optional pin value accepted by
			// `plugin use/install <bundle> --sha256 <hex>`.
			b, berr := plugin.OpenBundle(p)
			if berr != nil {
				return berr
			}
			digest = b.PackageSHA256
			b.Cleanup()
			fmt.Printf("packageSha256: %s\n", digest)
			return nil
		}
		if info.IsDir() {
			digest, err = plugin.ComputeDirSHA256(p)
		} else {
			digest, err = plugin.SHA256File(p)
		}
		if err != nil {
			return err
		}
		fmt.Println(digest)
		return nil
	},
}

var pluginTaskCmd = &cobra.Command{
	Use:   "task",
	Short: "Operator-only per-task plugin grants",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		return pluginTaskListRun()
	},
}

var pluginTaskListCmd = &cobra.Command{
	Use:   "list",
	Short: "List tasks with plugin grants (allowedPlugins / plugin allowedTasks)",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		return pluginTaskListRun()
	},
}

var pluginTaskAllowCmd = &cobra.Command{
	Use:   "allow <plugin-id> <task-ref>...",
	Short: "Grant a plugin to task(s) (task.allowedPlugins only; plugin-side restrict is separate)",
	Args:  cobra.MinimumNArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		ps, closeFn, err := openPluginPlatform()
		if err != nil {
			return err
		}
		defer closeFn()
		store := plugin.NewStore("")
		id := args[0]
		for _, ref := range args[1:] {
			if _, err := plugin.GrantPluginForTask(context.Background(), ps, store, id, ref); err != nil {
				return err
			}
			fmt.Printf("Allowed plugin %s for task %s (task.allowedPlugins only; plugin-side allowedTasks restriction unchanged)\n", plugin.NormalizePluginID(id), ref)
		}
		if entry, gerr := store.Get(id); gerr == nil {
			_ = store.AppendAudit("task_allow", entry, map[string]any{"tasks": args[1:]})
		}
		return nil
	},
}

var pluginTaskDenyCmd = &cobra.Command{
	Use:   "deny <plugin-id> <task-ref>...",
	Short: "Revoke a plugin from task(s) (task.allowedPlugins only; plugin-side restrict is separate)",
	Args:  cobra.MinimumNArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		ps, closeFn, err := openPluginPlatform()
		if err != nil {
			return err
		}
		defer closeFn()
		store := plugin.NewStore("")
		id := args[0]
		for _, ref := range args[1:] {
			if _, err := plugin.RevokePluginForTask(context.Background(), ps, store, id, ref); err != nil {
				return err
			}
			fmt.Printf("Revoked plugin %s for task %s (task.allowedPlugins only; other tasks and plugin-side restriction unchanged)\n", plugin.NormalizePluginID(id), ref)
		}
		if entry, gerr := store.Get(id); gerr == nil {
			_ = store.AppendAudit("task_deny", entry, map[string]any{"tasks": args[1:]})
		}
		return nil
	},
}

var pluginTaskRestrictCmd = &cobra.Command{
	Use:   "restrict <plugin-id> [task-ref...] [--clear]",
	Short: "Set/clear the plugin-side allowedTasks restriction (empty refs = restrict to NO tasks)",
	Long: `Set the plugin-side allowedTasks restriction. This is the ONLY command that
modifies lock.AllowedTasks / TaskRestricted; ` + "`plugin task allow|deny`" + ` manage only
task.allowedPlugins.

  - restrict <id> PWN-1 PWN-2   : only those tasks may use the plugin
  - restrict <id>               : restricted to NO tasks (empty = none, not all)
  - restrict <id> --clear       : remove the plugin-side restriction entirely
    (task.allowedPlugins is still required for any task to use the plugin)`,
	Args: cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		store := plugin.NewStore("")
		id := args[0]
		if pluginTaskRestrict {
			entry, err := store.ClearAllowedTasks(id)
			if err != nil {
				return err
			}
			_ = store.AppendAudit("task_restrict_clear", entry, nil)
			fmt.Printf("Cleared plugin %s plugin-side allowedTasks restriction (no plugin-side restriction; task.allowedPlugins is still required)\n", entry.ID)
			return nil
		}
		refs := append([]string(nil), args[1:]...)
		entry, err := store.SetAllowedTasks(id, refs)
		if err != nil {
			return err
		}
		_ = store.AppendAudit("task_restrict", entry, map[string]any{"allowedTasks": entry.AllowedTasks, "taskRestricted": entry.TaskRestricted})
		if len(entry.AllowedTasks) == 0 {
			fmt.Printf("Plugin %s is now restricted to NO tasks (empty set = none; task.allowedPlugins cannot override; use `plugin task restrict %s --clear` to remove the restriction)\n", entry.ID, entry.ID)
		} else {
			fmt.Printf("Plugin %s restricted to tasks=%v (task.allowedPlugins still required; use `plugin task restrict %s --clear` to remove the restriction)\n", entry.ID, entry.AllowedTasks, entry.ID)
		}
		return nil
	},
}

var pluginRenderCmd = &cobra.Command{
	Use:   "render <id> --task <task-ref>",
	Short: "Render an authorized report content pack for a task (read-only)",
	Long: `Render a report content pack with safe placeholder substitution.
Requires the plugin to be enabled and authorized for the task. Never executes Go
templates/scripts and never changes the built-in report templates.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if strings.TrimSpace(pluginTaskRef) == "" {
			return fmt.Errorf("--task <task-ref> is required: report packs are authorized per task")
		}
		ps, closeFn, err := openPluginPlatform()
		if err != nil {
			return err
		}
		defer closeFn()
		store := plugin.NewStore("")
		out, err := plugin.RenderInstalledReport(context.Background(), store, ps, args[0], pluginTaskRef)
		if err != nil {
			return err
		}
		if strings.TrimSpace(pluginOutFile) != "" {
			if err := os.WriteFile(pluginOutFile, []byte(out), 0o600); err != nil {
				return err
			}
			fmt.Printf("Rendered report from plugin %s for task %s -> %s (%d bytes)\n", args[0], pluginTaskRef, pluginOutFile, len(out))
			return nil
		}
		fmt.Print(out)
		if !strings.HasSuffix(out, "\n") {
			fmt.Println()
		}
		return nil
	},
}

func initPluginCmd() {
	pluginInstallCmd.Flags().StringVar(&pluginSHA256, "sha256", "", "mandatory SHA-256 pin (zip bytes hash or directory digest from `pwnterm plugin hash`)")
	pluginInstallCmd.Flags().StringVar(&pluginSignature, "signature", "", "detached manifest signature (minisign file or raw/base64 Ed25519); required for executable kinds")
	pluginInstallCmd.Flags().StringVar(&pluginPubKey, "pubkey", "", "operator-trusted public key (minisign pubkey or 32-byte Ed25519); satisfies the signature rule for every executable kind, including binary entrypoints (which launch only inside the OS sandbox)")
	pluginListCmd.Flags().BoolVar(&pluginJSON, "json", false, "emit JSON")
	pluginShowCmd.Flags().BoolVar(&pluginJSON, "json", false, "emit JSON")
	pluginVerifyCmd.Flags().BoolVar(&pluginJSON, "json", false, "emit JSON")
	pluginTaskRestrictCmd.Flags().BoolVar(&pluginTaskRestrict, "clear", false, "remove the plugin-side allowedTasks restriction entirely (TaskRestricted=false)")
	pluginRenderCmd.Flags().StringVar(&pluginTaskRef, "task", "", "task reference (PWN-N or task id) the report pack is authorized for")
	pluginRenderCmd.Flags().StringVar(&pluginOutFile, "out", "", "write rendered report to file (0600) instead of stdout")

	pluginTaskCmd.AddCommand(pluginTaskListCmd, pluginTaskAllowCmd, pluginTaskDenyCmd, pluginTaskRestrictCmd)
	pluginCmd.AddCommand(pluginInstallCmd, pluginListCmd, pluginShowCmd, pluginVerifyCmd, pluginEnableCmd, pluginDisableCmd, pluginRemoveCmd, pluginHashCmd, pluginTaskCmd, pluginRenderCmd)
	initPluginUXCmd()
	pluginSecretCmd.AddCommand(pluginSecretSetCmd, pluginSecretClearCmd, pluginSecretListCmd)
	pluginCmd.AddCommand(pluginHelpCmd,
		pluginCatalogCmd, pluginExamplesAliasCmd,
		pluginAddCmd, pluginDemoAliasCmd,
		pluginSetupCmd, pluginSecretCmd,
		pluginUseCmd, pluginKeygenCmd, pluginSignCmd, pluginPackCmd, pluginInspectCmd, pluginDoctorCmd)
	rootCmd.AddCommand(pluginCmd)
}

func printPluginJSON(v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(raw))
	return nil
}

func readInstalledManifest(store *plugin.Store, entry plugin.LockEntry) (*plugin.Manifest, error) {
	pkgDir, err := store.PackageDir(entry.ID, entry.Version)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Join(pkgDir, plugin.ManifestFileName))
	if err != nil {
		return nil, err
	}
	m, err := plugin.ParseManifest(data)
	if err != nil {
		return nil, err
	}
	return &m, nil
}

func openPluginPlatform() (*platform.Store, func(), error) {
	layout := storage.Current()
	if _, err := os.Stat(layout.PlatformFile); err != nil {
		if os.IsNotExist(err) {
			return nil, nil, fmt.Errorf("no workspace database at %s; run a task first (pwnterm task create ...)", layout.PlatformFile)
		}
		return nil, nil, err
	}
	ps, err := platform.Open(layout.PlatformFile)
	if err != nil {
		return nil, nil, err
	}
	return ps, func() { _ = ps.Close() }, nil
}

func pluginTaskListRun() error {
	ps, closeFn, err := openPluginPlatform()
	if err != nil {
		return err
	}
	defer closeFn()
	store := plugin.NewStore("")
	grants, err := plugin.ListPluginTaskGrants(context.Background(), ps, store)
	if err != nil {
		return err
	}
	if pluginJSON {
		return printPluginJSON(grants)
	}
	if len(grants) == 0 {
		fmt.Println("No task plugin grants. Grant with: pwnterm plugin task allow <plugin-id> <task-ref>")
		return nil
	}
	for _, g := range grants {
		fmt.Printf("- %s (%s) allowedPlugins=%v pluginAllowedTasks=%v — %s\n", g.IssueKey, g.TaskID, g.AllowedPlugins, g.PluginAllowedTasks, g.TaskName)
	}
	return nil
}

// init wraps the hidden first-party adapter dispatcher with the agent-subprocess
// sentinel guard. It lives here (plugin_cmd.go sorts after plugin_adapter_cmd.go,
// whose init has already registered the command) so the adapter workstreams can
// keep editing plugin_adapter_cmd.go without conflicting. The first-party MCP/C2
// launcher spawns adapters with the sentinel stripped via
// plugin.AdapterEnvironment / plugin.StripAgentSubprocessEnv.
func init() {
	if pluginAdapterCmd == nil {
		return
	}
	prevPre := pluginAdapterCmd.PreRunE
	pluginAdapterCmd.PreRunE = func(cmd *cobra.Command, args []string) error {
		if err := plugin.RejectAgentSubprocess("pwnterm __plugin-adapter"); err != nil {
			return err
		}
		if prevPre != nil {
			return prevPre(cmd, args)
		}
		return nil
	}
	prevRun := pluginAdapterCmd.RunE
	if prevRun != nil {
		pluginAdapterCmd.RunE = func(cmd *cobra.Command, args []string) error {
			if err := plugin.RejectAgentSubprocess("pwnterm __plugin-adapter"); err != nil {
				return err
			}
			return prevRun(cmd, args)
		}
	}
}
