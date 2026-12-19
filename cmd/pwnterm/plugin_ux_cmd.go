package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin"
	"github.com/expiol/pwnterm/internal/storage"
)

// v3.5 plugin UX commands (all still operator-only: the pluginCmd
// PersistentPreRunE rejects --yes and the PWNTERM_AGENT_SUBPROCESS sentinel;
// the model has no plugin install/enable/grant tool).
var (
	pluginUseTask      string
	pluginUseDryRun    bool
	pluginUseSHA256    string
	pluginUseSignature string
	pluginUsePubKey    string
	pluginDemoTask     string
	pluginDemoDryRun   bool
	pluginInspectTask  string
	pluginDoctorTask   string
	pluginKeygenName   string
	pluginKeygenForce  bool
	pluginSignKey      string
	pluginSignOut      string
	pluginPackKey      string
	pluginPackOut      string
	pluginPackForce    bool
)

var pluginHelpCmd = &cobra.Command{
	Use:   "help",
	Short: "Show the plugin quickstart and command guide",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		if cmd.Parent() != nil {
			return cmd.Parent().Help()
		}
		return cmd.Help()
	},
}

var pluginExamplesCmd = &cobra.Command{
	Use:     "examples",
	Aliases: []string{"demos"},
	Short:   "List the embedded demo plugins (offline, no repo files needed)",
	Long: `List the six demo packages embedded in this binary. Each entry shows the
plugin id, kind, description, requirements, installed/enabled state and the
exact one-step command. Demos install from the embedded catalog with an
ephemeral local demo signature; no network or repository checkout is needed.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runPluginExamples()
	},
}

var pluginDemoCmd = &cobra.Command{
	Use:   "demo [demo-id]",
	Short: "Install + enable (+ task allow) an embedded demo in one step",
	Long: `One-step embedded demo flow: install (if needed) -> enable -> optional task allow.

  pwnterm plugin demo                     same as ` + "`pwnterm plugin examples`" + `
  pwnterm plugin demo c2-mock --task PWN-1
  pwnterm plugin demo mcp-cve-kb --task tsk_... --dry-run

Works offline: the package comes from the embedded catalog in this binary, not
from examples/ in the repository or the current directory. Installs go through
Store.Install (mandatory SHA-256, manifest/file/compat validation, signature
verification, lockfile). The embedded manifest is signed at install time with a
fresh ephemeral local Ed25519 key; the public key is recorded in the lockfile
so ` + "`plugin verify`" + ` re-verifies the retained signature. The signer is a
local demo key (official=false) and binary provenance is the embedded catalog.

Idempotent: an already-installed id is never reinstalled/replaced — it is
verified, re-enabled if needed, and granted when --task is given. A bad --task
is rejected before anything is installed, enabled or granted.`,
	Args: cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if len(args) == 0 {
			return runPluginExamples()
		}
		return runPluginDemo(args[0])
	},
}

var pluginUseCmd = &cobra.Command{
	Use:   "use <id|dir|zip|.pwnterm-plugin>",
	Short: "One-step verify + enable (+ task allow); installs a local dir/zip/bundle first",
	Long: `One-step plugin activation, operator-only:

  pwnterm plugin use c2-mock --task PWN-1
      installed id: verify + enable + task allow (no reinstall, idempotent)

  pwnterm plugin use ./my-plugin --sha256 <hex> --signature <sig> --pubkey <key> --task PWN-1
  pwnterm plugin use ./my-plugin.zip --sha256 <hex> --signature <sig> --pubkey <key>
      local dir/zip: the same mandatory SHA-256 pin and detached signature flags
      as ` + "`plugin install`" + `; then install -> enable -> task allow

  pwnterm plugin use ./c2-mock.pwnterm-plugin --task PWN-1
      bundle: verifies the bundle-provided signature/public key/hash, prints the
      signer fingerprint (official=false, trust-on-first-use), then installs ->
      enables -> task allow

--dry-run validates everything and prints the plan without changing any state.
The task reference is validated before any mutation. No --yes flag exists.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runPluginUse(args[0])
	},
}

var pluginKeygenCmd = &cobra.Command{
	Use:   "keygen [--name <name>] [--force]",
	Short: "Generate an operator-local Ed25519 plugin signing keypair",
	Long: `Generate an operator-local Ed25519 keypair under <home>/plugin-keys/:

  <name>.key   PKCS#8 PEM private key (0600)
  <name>.pub   raw 32-byte Ed25519 public key (0600; accepted by --pubkey)

Default name: "default". Existing key files are never overwritten without
--force (overwriting invalidates signatures made with the old key). These are
operator keys, not compiled-in official PwnTerm keys.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		kp, err := plugin.Keygen(storage.Current().Home, pluginKeygenName, pluginKeygenForce)
		if err != nil {
			return err
		}
		fmt.Printf("✓ Generated Ed25519 plugin signing key %q\n", kp.Name)
		fmt.Printf("  private key: %s (0600, PKCS#8 PEM — keep it secret)\n", kp.PrivateKeyPath)
		fmt.Printf("  public key:  %s (raw 32-byte Ed25519; pass to --pubkey)\n", kp.PublicKeyPath)
		fmt.Printf("  fingerprint: %s\n", kp.Fingerprint)
		fmt.Printf("Next: pwnterm plugin pack <dir|zip> --key %s   (sign + single-file bundle)\n", kp.Name)
		return nil
	},
}

var pluginSignCmd = &cobra.Command{
	Use:   "sign <dir|zip> [--key <name|path>] [--out <file>]",
	Short: "Sign a package manifest (detached signature written OUTSIDE the package)",
	Long: `Read pwnterm-plugin.json from a package directory or .zip, sign its raw bytes
with an operator Ed25519 key and write a detached raw 64-byte signature.

  --key <name|path>  key name under <home>/plugin-keys or a key file path
                     (default: the "default" key created by ` + "`plugin keygen`" + `)
  --out <file>       signature path; default <source>.sig (a sibling of the
                     package, never inside the package directory)

The signature is written outside the package: writing it inside a directory
package would make it an undeclared/tampered file. To install the signed
package use ` + "`plugin use <dir|zip> --sha256 <pin> --signature <sig> --pubkey <pub>`" + `
(or ` + "`plugin pack`" + ` for a single-file .pwnterm-plugin bundle).`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		res, err := plugin.SignSource(plugin.SignOptions{
			Source: args[0],
			KeyRef: pluginSignKey,
			Out:    pluginSignOut,
			Home:   storage.Current().Home,
		})
		if err != nil {
			return err
		}
		fmt.Printf("✓ Signed plugin %s v%s (ed25519 key=%s)\n", res.ID, res.Version, res.SignerKeyID)
		fmt.Printf("  signature: %s\n  signatureSha256: %s\n", res.SignaturePath, res.SignatureSHA256)
		fmt.Printf("  manifestSha256: %s\n", res.ManifestSHA256)
		fmt.Printf("  sha256: %s  (--sha256 pin for this %s)\n", res.SourceSHA256, res.SourceType)
		pub := res.PublicKeyPath
		if pub == "" {
			pub = "<key>.pub"
		}
		fmt.Printf("Next: pwnterm plugin use %s --sha256 %s --signature %s --pubkey %s\n", args[0], res.SourceSHA256, res.SignaturePath, pub)
		fmt.Printf("  or pack a single-file bundle: pwnterm plugin pack %s --key %s\n", args[0], res.SignerKey)
		return nil
	},
}

var pluginPackCmd = &cobra.Command{
	Use:   "pack <dir|zip> [--key <name|path>] [--out <file>] [--force]",
	Short: "Sign + pack a single-file .pwnterm-plugin bundle",
	Long: `Sign the package manifest and pack a single-file .pwnterm-plugin bundle (zip):
  bundle.json, pwnterm-plugin.sig, pwnterm-plugin.pub, plugin/... (package tree)

The signature is verified with the bundle-provided public key at use/install
time; the bundle is NOT an official trust root (signer fingerprint is printed,
official=false, trust-on-first-use). The bundle carries its own package SHA-256,
signature and public key, so ` + "`pwnterm plugin use <bundle>`" + ` needs no flags.

  --out <file>   output path; default <source>.pwnterm-plugin ("*.zip" suffix
                 replaced), written next to the package, never inside it
  --force        overwrite an existing bundle

Every entry is allowlisted: traversal, symlinks, directory entries, duplicate
names and undeclared bundle entries are rejected on open/install.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		res, err := plugin.PackBundle(plugin.PackOptions{
			Source: args[0],
			KeyRef: pluginPackKey,
			Out:    pluginPackOut,
			Force:  pluginPackForce,
			Home:   storage.Current().Home,
		})
		if err != nil {
			return err
		}
		fmt.Printf("✓ Packed plugin %s v%s into %s (%d bytes, %d files)\n", res.ID, res.Version, res.BundlePath, res.SizeBytes, res.Files)
		fmt.Printf("  packageSha256:  %s\n  manifestSha256: %s\n", res.PackageSHA256, res.ManifestSHA256)
		fmt.Printf("  signer: ed25519 key=%s (bundle-provided key; official=false — trust-on-first-use)\n", res.SignerKeyID)
		fmt.Printf("Next: pwnterm plugin use %s --task <task-ref>   (verify + install + enable + task allow)\n", res.BundlePath)
		return nil
	},
}

var pluginInspectCmd = &cobra.Command{
	Use:   "inspect <id> [--task <task-ref>]",
	Short: "Concise summary: permissions, tools, signature, sandbox, task auth",
	Long: `Human-readable summary of an installed plugin: kind/description, signature
key fingerprint + official flag, permissions (network/secrets/spawn/pluginData),
declared tools (readOnly), C2 provider/operations, playbook/report payload,
sandbox requirement and — with --task — the authorization state for that task.
This is not the raw manifest dump (use ` + "`plugin show`" + ` for that).`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		var ps *platform.Store
		if strings.TrimSpace(pluginInspectTask) != "" {
			var closeFn func()
			var err error
			ps, closeFn, err = openPluginPlatform()
			if err != nil {
				return err
			}
			defer closeFn()
		}
		ins, err := plugin.InspectInstalled(plugin.NewStore(""), ps, args[0], pluginInspectTask)
		if err != nil {
			return err
		}
		if pluginJSON {
			return printPluginJSON(ins)
		}
		fmt.Println(plugin.FormatInspection(ins))
		return nil
	},
}

var pluginDoctorCmd = &cobra.Command{
	Use:   "doctor <id> [--task <task-ref>] [--json]",
	Short: "Diagnose why a plugin is not usable and print the exact next command",
	Long: `Check, step by step, whether a plugin is usable (for the given task):

  installed (suggests the embedded demo when one exists), verify ok, enabled,
  task restriction, task allow (when --task is given; otherwise reported as
  not checked), executable signature, sandbox backend for binary entrypoints,
  C2 provider requirements (required env vars, endpoint allowlist, network) and
  content-pack kind.

Prints ✓ / ✗ / ○ lines with the exact next command for every failed check.
With --task the task reference is validated too. Exits non-zero when the
plugin is NOT usable for the requested context; --json emits the report.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		var ps *platform.Store
		if strings.TrimSpace(pluginDoctorTask) != "" {
			var closeFn func()
			var err error
			ps, closeFn, err = openPluginPlatform()
			if err != nil {
				return err
			}
			defer closeFn()
		}
		rep, err := plugin.Doctor(context.Background(), plugin.DoctorOptions{
			Store:    plugin.NewStore(""),
			Platform: ps,
			ID:       args[0],
			TaskRef:  pluginDoctorTask,
		})
		if err != nil {
			return err
		}
		if pluginJSON {
			if perr := printPluginJSON(rep); perr != nil {
				return perr
			}
		} else {
			fmt.Println(plugin.FormatDoctor(rep))
		}
		if !rep.Usable {
			next := ""
			if rep.NextCommand != "" {
				next = "; next: " + rep.NextCommand
			}
			return fmt.Errorf("plugin %s is not usable: %s%s", rep.ID, rep.Summary, next)
		}
		return nil
	},
}

func initPluginUXCmd() {
	pluginExamplesCmd.Flags().BoolVar(&pluginJSON, "json", false, "emit JSON")

	pluginDemoCmd.Flags().StringVar(&pluginDemoTask, "task", "", "task reference (PWN-N or task id) to allow the demo for")
	pluginDemoCmd.Flags().BoolVar(&pluginDemoDryRun, "dry-run", false, "print the plan without installing/enabling/granting")

	pluginUseCmd.Flags().StringVar(&pluginUseTask, "task", "", "task reference (PWN-N or task id) to allow the plugin for")
	pluginUseCmd.Flags().BoolVar(&pluginUseDryRun, "dry-run", false, "validate and print the plan without changing state")
	pluginUseCmd.Flags().StringVar(&pluginUseSHA256, "sha256", "", "mandatory SHA-256 pin for a dir/zip source (not needed for an installed id or a .pwnterm-plugin bundle)")
	pluginUseCmd.Flags().StringVar(&pluginUseSignature, "signature", "", "detached manifest signature file for a dir/zip source (required for executable kinds)")
	pluginUseCmd.Flags().StringVar(&pluginUsePubKey, "pubkey", "", "operator-trusted public key file for a dir/zip source (minisign pubkey or raw 32-byte Ed25519)")

	pluginKeygenCmd.Flags().StringVar(&pluginKeygenName, "name", plugin.DefaultKeyName, "key name under <home>/plugin-keys/")
	pluginKeygenCmd.Flags().BoolVar(&pluginKeygenForce, "force", false, "overwrite existing key files (invalidates old signatures)")

	pluginSignCmd.Flags().StringVar(&pluginSignKey, "key", "", "signing key name under <home>/plugin-keys or a key file path (default: \"default\")")
	pluginSignCmd.Flags().StringVar(&pluginSignOut, "out", "", "signature output path (default: <source>.sig sibling, outside the package)")

	pluginPackCmd.Flags().StringVar(&pluginPackKey, "key", "", "signing key name under <home>/plugin-keys or a key file path (default: \"default\")")
	pluginPackCmd.Flags().StringVar(&pluginPackOut, "out", "", "bundle output path (default: <source>.pwnterm-plugin, outside the package)")
	pluginPackCmd.Flags().BoolVar(&pluginPackForce, "force", false, "overwrite an existing bundle")

	pluginInspectCmd.Flags().StringVar(&pluginInspectTask, "task", "", "task reference to report authorization state for")
	pluginInspectCmd.Flags().BoolVar(&pluginJSON, "json", false, "emit JSON")

	pluginDoctorCmd.Flags().StringVar(&pluginDoctorTask, "task", "", "task reference to check task authorization for")
	pluginDoctorCmd.Flags().BoolVar(&pluginJSON, "json", false, "emit JSON")
}

// ---------------------------------------------------------------------------
// plugin examples

func runPluginExamples() error {
	store := plugin.NewStore("")
	entries, err := store.List()
	if err != nil {
		return err
	}
	byID := map[string]plugin.LockEntry{}
	for _, e := range entries {
		byID[e.ID] = e
	}
	demos, err := plugin.ListDemos()
	if err != nil {
		return err
	}
	if pluginJSON {
		type demoJSON struct {
			plugin.DemoInfo
			Installed bool   `json:"installed"`
			Enabled   bool   `json:"enabled"`
			State     string `json:"state"`
		}
		out := make([]demoJSON, 0, len(demos))
		for _, d := range demos {
			e, ok := byID[d.ID]
			state := "not installed"
			if ok {
				if e.Enabled {
					state = "installed, enabled"
				} else {
					state = "installed, disabled"
				}
			}
			out = append(out, demoJSON{DemoInfo: d, Installed: ok, Enabled: e.Enabled, State: state})
		}
		return printPluginJSON(out)
	}
	fmt.Printf("Embedded demo plugins (%d) — shipped in this pwnterm binary; offline, no repo files needed:\n", len(demos))
	for _, d := range demos {
		state := "not installed"
		if e, ok := byID[d.ID]; ok {
			if e.Enabled {
				state = "installed, enabled"
			} else {
				state = "installed, disabled"
			}
		}
		fmt.Printf("\n  %s  [%s]  %s\n", d.ID, d.Kind, d.Name)
		fmt.Printf("    description:  %s\n", d.Description)
		for i, r := range d.Requirements {
			label := "requirements:"
			if i > 0 {
				label = ""
			}
			fmt.Printf("    %-13s  %s\n", label, r)
		}
		fmt.Printf("    state:        %s\n", state)
		fmt.Printf("    try:          %s\n", d.SuggestedCommand)
		if d.NextPrompt != "" {
			fmt.Printf("    after install: %s\n", d.NextPrompt)
		}
	}
	fmt.Println()
	fmt.Println("Next: pwnterm plugin demo <id> --task <task-ref>   (install + enable + task allow in one step)")
	fmt.Println("      pwnterm plugin use <id> --task <task-ref>    (verify + enable + task allow an installed plugin)")
	fmt.Println("      pwnterm plugin doctor <id> --task <task-ref> (diagnose missing steps)")
	return nil
}

// ---------------------------------------------------------------------------
// plugin demo

func runPluginDemo(id string) error {
	ctx := context.Background()
	store := plugin.NewStore("")
	var ps *platform.Store
	var closeFn func()
	if strings.TrimSpace(pluginDemoTask) != "" {
		var err error
		ps, closeFn, err = openPluginPlatform()
		if err != nil {
			return err
		}
		defer closeFn()
	}
	res, err := plugin.EnsureDemo(ctx, plugin.DemoOptions{
		Store:    store,
		Platform: ps,
		ID:       id,
		TaskRef:  pluginDemoTask,
		DryRun:   pluginDemoDryRun,
	})
	if err != nil {
		if res.DryRun && len(res.Plan) > 0 {
			printDemoResult(res)
		}
		return err
	}
	printDemoResult(res)
	if res.AuthBlocked {
		return fmt.Errorf("plugin %s is enabled but task authorization is blocked: %s", res.Demo.ID, res.AuthBlockedReason)
	}
	return nil
}

func printDemoResult(res plugin.DemoResult) {
	if res.DryRun {
		fmt.Println("Dry run — no changes made.")
		for _, p := range res.Plan {
			fmt.Printf("  - %s\n", p)
		}
		printSurfaces("What would be available:", res.Surfaces)
		if res.NextPrompt != "" {
			fmt.Printf("Next prompt: %s\n", res.NextPrompt)
		}
		if res.NextCommand != "" {
			fmt.Printf("Next: %s\n", res.NextCommand)
		}
		return
	}
	fmt.Println()
	if res.InstalledNow {
		fmt.Printf("✓ Installed demo %s v%s from the embedded catalog (offline; no repo files)\n", res.Demo.ID, res.Demo.Version)
	} else if res.Reused {
		fmt.Printf("✓ Demo %s v%s already installed — skipped reinstall (no replace); verified and reused\n", res.Demo.ID, res.Demo.Version)
	}
	fmt.Printf("  kind:        %s — %s\n", res.Demo.Kind, res.Demo.Name)
	fmt.Printf("  signature:   %s", res.Entry.SignatureStatus)
	if res.Entry.SignatureAlgorithm != "" {
		fmt.Printf(" (%s, key=%s, official=%v)", res.Entry.SignatureAlgorithm, res.Entry.SignerKeyID, res.Entry.SignatureOfficial)
	}
	fmt.Println()
	if res.InstalledNow || res.SignatureLocal {
		fmt.Printf("  signer:      ephemeral local demo key generated for this install (not an official PwnTerm key; recorded in the lockfile and re-verified by `pwnterm plugin verify`)\n")
		fmt.Printf("  provenance:  embedded demo catalog in this pwnterm binary (no repo files, no network)\n")
	} else {
		fmt.Printf("  provenance:  embedded demo catalog in this pwnterm binary (existing install kept; no reinstall)\n")
	}
	fmt.Printf("  verify:      ok (files=%d archiveOk=%v signatureOk=%v)\n", res.Verify.CheckedFiles, res.Verify.ArchiveOK, res.Verify.SignatureOK)
	fmt.Printf("  state:       enabled")
	if res.EnabledNow {
		fmt.Printf(" (enabled now)")
	} else {
		fmt.Printf(" (already enabled)")
	}
	fmt.Println()
	if res.TaskRef == "" {
		fmt.Printf("  task:        not granted (no --task given) — no task may load/launch it yet\n")
	} else {
		tl := res.TaskIssueKey
		if tl == "" {
			tl = res.TaskID
		}
		switch {
		case res.TaskGranted:
			fmt.Printf("  task:        %s (%s) — AUTHORIZED (allowedPlugins granted now; plugin-side restriction unchanged and permits it)\n", tl, res.TaskID)
		case res.AlreadyAuthorized:
			fmt.Printf("  task:        %s (%s) — AUTHORIZED (already allowed; no changes)\n", tl, res.TaskID)
		default:
			fmt.Printf("  task:        %s (%s) — AUTHORIZED\n", tl, res.TaskID)
		}
	}
	if res.AuthBlocked {
		fmt.Printf("  task auth:   BLOCKED — %s\n", res.AuthBlockedReason)
	}
	printSurfaces("What's now available:", res.Surfaces)
	if res.NextPrompt != "" {
		fmt.Printf("Next prompt: %s\n", res.NextPrompt)
	}
	if res.NextCommand != "" {
		fmt.Printf("Next: %s\n", res.NextCommand)
	}
}

func printSurfaces(title string, surfaces []string) {
	if len(surfaces) == 0 {
		return
	}
	fmt.Println(title)
	for _, s := range surfaces {
		fmt.Printf("  - %s\n", s)
	}
}

// ---------------------------------------------------------------------------
// plugin use

func runPluginUse(src string) error {
	ctx := context.Background()
	src = strings.TrimSpace(src)
	if src == "" {
		return fmt.Errorf("plugin id or path is required")
	}
	store := plugin.NewStore("")
	taskRef := strings.TrimSpace(pluginUseTask)

	// Validate the task reference BEFORE any mutation (including for local
	// dir/zip/bundle installs).
	var ps *platform.Store
	if taskRef != "" {
		var closeFn func()
		var err error
		ps, closeFn, err = openPluginPlatform()
		if err != nil {
			return err
		}
		defer closeFn()
		if _, terr := plugin.LookupTaskForPluginGrant(ctx, ps, taskRef); terr != nil {
			return terr
		}
	}

	lower := strings.ToLower(src)
	pathLike := strings.ContainsAny(src, `/\`) || strings.HasPrefix(src, ".") ||
		strings.HasSuffix(lower, plugin.BundleExtension) || strings.HasSuffix(lower, ".zip")
	if !pathLike {
		if _, gerr := store.Get(src); gerr == nil {
			return useInstalledAndPrint(ctx, store, ps, src, taskRef)
		}
		// Bare filename present in the CWD: treat as a path.
		if st, serr := os.Stat(src); serr != nil || (!st.IsDir() && !st.Mode().IsRegular()) {
			if _, ok := plugin.GetDemo(src); ok {
				return fmt.Errorf("plugin %s is not installed — install the embedded demo in one step: pwnterm plugin demo %s%s (or pass a package dir/zip/.pwnterm-plugin path)", src, src, taskSuffix(taskRef))
			}
			return fmt.Errorf("plugin %q is not installed and no such file/directory exists; run `pwnterm plugin examples` or `pwnterm plugin list`", src)
		}
	}
	if _, serr := os.Stat(src); serr != nil {
		return fmt.Errorf("plugin source %q: %w", src, serr)
	}
	if plugin.IsBundlePath(src) {
		return useBundlePath(ctx, store, ps, src, taskRef)
	}
	return useLoosePath(ctx, store, ps, src, taskRef)
}

func taskSuffix(taskRef string) string {
	if strings.TrimSpace(taskRef) == "" {
		return ""
	}
	return " --task " + taskRef
}

func useInstalledAndPrint(ctx context.Context, store *plugin.Store, ps *platform.Store, id, taskRef string) error {
	res, err := plugin.UseInstalled(ctx, plugin.UseOptions{Store: store, Platform: ps, ID: id, TaskRef: taskRef, DryRun: pluginUseDryRun})
	if err != nil {
		if res.DryRun && len(res.Plan) > 0 {
			printUseResult(res)
		}
		return err
	}
	printUseResult(res)
	if res.AuthBlocked {
		return fmt.Errorf("plugin %s is enabled but task authorization is blocked: %s (next: pwnterm plugin task restrict %s --clear)", id, res.AuthBlockedReason, id)
	}
	return nil
}

func printUseResult(res plugin.UseResult) {
	if res.DryRun {
		fmt.Println("Dry run — no changes made.")
		for _, p := range res.Plan {
			fmt.Printf("  - %s\n", p)
		}
		printSurfaces("What would be available:", res.Surfaces)
		if res.NextPrompt != "" {
			fmt.Printf("Next prompt: %s\n", res.NextPrompt)
		}
		if res.NextCommand != "" {
			fmt.Printf("Next: %s\n", res.NextCommand)
		}
		return
	}
	state := "already enabled"
	if res.EnabledNow {
		state = "enabled now"
	}
	fmt.Printf("✓ plugin %s v%s [%s] verified — %s\n", res.Entry.ID, res.Entry.Version, res.Entry.Kind, state)
	fmt.Printf("  signature: %s", res.Entry.SignatureStatus)
	if res.Entry.SignatureAlgorithm != "" {
		fmt.Printf(" (%s, key=%s, official=%v)", res.Entry.SignatureAlgorithm, res.Entry.SignerKeyID, res.Entry.SignatureOfficial)
	}
	fmt.Println()
	fmt.Printf("  verify:    ok (files=%d archiveOk=%v signatureOk=%v)\n", res.Verify.CheckedFiles, res.Verify.ArchiveOK, res.Verify.SignatureOK)
	if res.TaskRef == "" {
		fmt.Printf("  task:      not granted (no --task given) — no task may load/launch it yet\n")
	} else {
		tl := res.TaskIssueKey
		if tl == "" {
			tl = res.TaskID
		}
		switch {
		case res.TaskGranted:
			fmt.Printf("  task:      %s (%s) — AUTHORIZED (allowedPlugins granted now; plugin-side restriction unchanged and permits it)\n", tl, res.TaskID)
		case res.AlreadyAuthorized:
			fmt.Printf("  task:      %s (%s) — AUTHORIZED (already allowed; no changes)\n", tl, res.TaskID)
		default:
			fmt.Printf("  task:      %s (%s) — AUTHORIZED\n", tl, res.TaskID)
		}
	}
	if res.AlreadyEnabled {
		fmt.Printf("  enabled:   was already enabled (no reinstall, no package changes)\n")
	}
	printSurfaces("What's now available:", res.Surfaces)
	if res.NextPrompt != "" {
		fmt.Printf("Next prompt: %s\n", res.NextPrompt)
	}
	if res.NextCommand != "" {
		fmt.Printf("Next: %s\n", res.NextCommand)
	}
}

func useBundlePath(ctx context.Context, store *plugin.Store, ps *platform.Store, path, taskRef string) error {
	if strings.TrimSpace(pluginUseSHA256) != "" || strings.TrimSpace(pluginUseSignature) != "" || strings.TrimSpace(pluginUsePubKey) != "" {
		return fmt.Errorf("a .pwnterm-plugin bundle is self-verifying (it carries its own sha256, signature and public key): do not pass --sha256/--signature/--pubkey; run `pwnterm plugin use %s`", path)
	}
	b, err := plugin.OpenBundle(path)
	if err != nil {
		return err
	}
	defer b.Cleanup()
	id := b.Manifest.ID
	existing, gerr := store.Get(id)
	if gerr == nil {
		if !strings.EqualFold(existing.ArchiveSHA256, b.PackageSHA256) {
			return fmt.Errorf("plugin %s is already installed at version %s with different content (installed sha256 %s, bundle package sha256 %s); no in-place upgrade/replace — remove it first: pwnterm plugin remove %s", id, existing.Version, existing.ArchiveSHA256, b.PackageSHA256, id)
		}
		fmt.Printf("Bundle verified: plugin %s v%s matches the installed package (packageSha256 %s); no reinstall.\n", id, b.Manifest.Version, b.PackageSHA256)
		fmt.Printf("  signer: ed25519 key=%s (bundle-provided key; official=false — trust-on-first-use)\n", b.PublicKey.KeyID)
		return useInstalledAndPrint(ctx, store, ps, id, taskRef)
	}
	if !errors.Is(gerr, plugin.ErrNotInstalled) {
		return gerr
	}
	if pluginUseDryRun {
		fmt.Println("Dry run — no changes made.")
		fmt.Printf("Bundle verified: %s\n", b.Path)
		fmt.Printf("  plugin: %s v%s [%s] — %s\n", id, b.Manifest.Version, b.Manifest.Kind, b.Manifest.Name)
		fmt.Printf("  packageSha256: %s\n", b.PackageSHA256)
		fmt.Printf("  signer: ed25519 key=%s (bundle-provided key; official=false — trust-on-first-use)\n", b.PublicKey.KeyID)
		fmt.Printf("  would install the verified package, then enable it\n")
		if taskRef != "" {
			fmt.Printf("  would allow plugin %s for task %s (task.allowedPlugins)\n", id, taskRef)
		} else {
			fmt.Printf("  no --task: plugin would be enabled but NOT authorized for any task\n")
		}
		printSurfaces("What would be available:", plugin.AvailableSurfaces(&b.Manifest, taskRef))
		if p := plugin.NextPromptForManifest(&b.Manifest, taskRef); p != "" {
			fmt.Printf("Next prompt: %s\n", p)
		}
		if taskRef == "" {
			fmt.Printf("Next: pwnterm plugin use %s --task <task-ref>\n", b.Path)
		}
		return nil
	}
	res, err := store.InstallBundle(ctx, path)
	if err != nil {
		return err
	}
	_ = store.AppendAudit("install", res.Entry, map[string]any{"sourceType": "bundle", "signerKeyId": res.Entry.SignerKeyID, "signerSource": "bundle-provided"})
	fmt.Printf("✓ Installed plugin %s v%s (%s) from bundle %s\n", res.Entry.ID, res.Entry.Version, res.Entry.Kind, b.Path)
	fmt.Printf("  signature: verified (%s, key=%s, official=%v; bundle-provided key — trust-on-first-use)\n", res.Entry.SignatureAlgorithm, res.Entry.SignerKeyID, res.Entry.SignatureOfficial)
	fmt.Printf("  signer fingerprint: %s\n", res.Entry.SignerKeyID)
	fmt.Printf("  packageSha256: %s\n", res.Entry.ArchiveSHA256)
	return useInstalledAndPrint(ctx, store, ps, id, taskRef)
}

func useLoosePath(ctx context.Context, store *plugin.Store, ps *platform.Store, path, taskRef string) error {
	if strings.HasPrefix(path, "https://") || strings.HasPrefix(path, "http://") {
		return fmt.Errorf("plugin use accepts an installed id, a local dir/zip, or a .pwnterm-plugin bundle (not a URL): for a direct zip URL run `pwnterm plugin install <url> --sha256 <hex>` then `pwnterm plugin use <id>%s`", taskSuffix(taskRef))
	}
	sha := strings.TrimSpace(pluginUseSHA256)
	if sha == "" {
		return fmt.Errorf("--sha256 <hex> is required for a directory/zip install: run `pwnterm plugin hash %s` and pass --sha256 <hex>, or build a self-verifying bundle with `pwnterm plugin pack %s --key <key>` and run `pwnterm plugin use <bundle.pwnterm-plugin>`", path, path)
	}
	var sig []byte
	if s := strings.TrimSpace(pluginUseSignature); s != "" {
		data, rerr := os.ReadFile(s)
		if rerr != nil {
			return fmt.Errorf("read --signature %s: %w", s, rerr)
		}
		sig = data
	}
	var keys []plugin.TrustedKey
	if p := strings.TrimSpace(pluginUsePubKey); p != "" {
		data, rerr := os.ReadFile(p)
		if rerr != nil {
			return fmt.Errorf("read --pubkey %s: %w", p, rerr)
		}
		key, kerr := plugin.ParseTrustedKey(data)
		if kerr != nil {
			return fmt.Errorf("parse --pubkey %s: %w", p, kerr)
		}
		keys = append(keys, key)
	}
	src, err := plugin.PreflightLocalSource(path, sha, sig, keys)
	if err != nil {
		return err
	}
	defer src.Cleanup()
	id := src.Manifest.ID
	existing, gerr := store.Get(id)
	if gerr == nil {
		if !strings.EqualFold(existing.ArchiveSHA256, src.SHA256) {
			return fmt.Errorf("plugin %s is already installed at version %s with different content (installed sha256 %s, this source %s); no in-place upgrade/replace — remove it first: pwnterm plugin remove %s", id, existing.Version, existing.ArchiveSHA256, src.SHA256, id)
		}
		fmt.Printf("Source verified: plugin %s v%s matches the installed package (sha256 %s); no reinstall.\n", id, src.Manifest.Version, src.SHA256)
		return useInstalledAndPrint(ctx, store, ps, id, taskRef)
	}
	if !errors.Is(gerr, plugin.ErrNotInstalled) {
		return gerr
	}
	if pluginUseDryRun {
		fmt.Println("Dry run — no changes made.")
		fmt.Printf("Verified %s package: plugin %s v%s [%s] — %s\n", src.SourceType, id, src.Manifest.Version, src.Manifest.Kind, src.Manifest.Name)
		fmt.Printf("  sha256: %s\n", src.SHA256)
		fmt.Printf("  signature: %s", src.Signature.Status)
		if src.Signature.Algorithm != "" {
			fmt.Printf(" (%s, key=%s, official=%v)", src.Signature.Algorithm, src.Signature.KeyID, src.Signature.Official)
		}
		fmt.Println()
		fmt.Printf("  would install the verified package, then enable it\n")
		if taskRef != "" {
			fmt.Printf("  would allow plugin %s for task %s (task.allowedPlugins)\n", id, taskRef)
		} else {
			fmt.Printf("  no --task: plugin would be enabled but NOT authorized for any task\n")
		}
		printSurfaces("What would be available:", plugin.AvailableSurfaces(&src.Manifest, taskRef))
		if p := plugin.NextPromptForManifest(&src.Manifest, taskRef); p != "" {
			fmt.Printf("Next prompt: %s\n", p)
		}
		if taskRef == "" {
			fmt.Printf("Next: pwnterm plugin use %s --sha256 %s%s\n", path, sha, taskSuffix(taskRef))
		}
		return nil
	}
	res, err := store.Install(ctx, plugin.InstallOptions{Source: src.Source, SHA256: src.SHA256, Signature: sig, TrustedKeys: keys})
	if err != nil {
		return err
	}
	_ = store.AppendAudit("install", res.Entry, map[string]any{"sourceType": res.SourceType})
	fmt.Printf("✓ Installed plugin %s v%s (%s) from %s (sha256 %s)\n", res.Entry.ID, res.Entry.Version, res.Entry.Kind, src.SourceType, res.Entry.ArchiveSHA256)
	return useInstalledAndPrint(ctx, store, ps, id, taskRef)
}
