package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"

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

	pluginCatalogIncludeTest bool

	pluginAddTask     string
	pluginAddDryRun   bool
	pluginAddKey      string
	pluginAddTestOnly bool

	pluginSetupURL              string
	pluginSetupConfig           string
	pluginSetupBridgeURL        string
	pluginSetupTask             string
	pluginSetupDryRun           bool
	pluginSetupKey              string
	pluginSetupNoStore          bool
	pluginSetupAPIKeyEnv        string
	pluginSetupAPIKeyStdin      bool
	pluginSetupBridgeTokenEnv   string
	pluginSetupBridgeTokenStdin bool

	pluginSecretStdin bool

	pluginInspectTask string
	pluginDoctorTask  string
	pluginKeygenName  string
	pluginKeygenForce bool
	pluginSignKey     string
	pluginSignOut     string
	pluginPackKey     string
	pluginPackOut     string
	pluginPackForce   bool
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

var pluginCatalogCmd = &cobra.Command{
	Use:   "catalog",
	Short: "List bundled first-party plugins and how to add/set up each one",
	Long: `List the bundled first-party plugins (embedded in this binary; no repo files
or network needed): their real requirements, installed state and the exact
command to add or set up each one.

  c2-caldera, c2-sliver    real C2 adapters  -> pwnterm plugin setup <id> ...
  mcp-cve-kb               read-only CVE lookup (small offline fixture) -> pwnterm plugin add mcp-cve-kb --task <ref>
  playbook-authz-review    example playbook  -> pwnterm plugin add <id> --task <ref>
  report-executive-brief   example report    -> pwnterm plugin add <id> --task <ref>

Bring your own plugin: pwnterm plugin use <bundle|dir|zip> --task <ref> (build
with plugin keygen/sign/pack). Core PwnTerm tools work without any plugin.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runPluginCatalog(pluginCatalogIncludeTest)
	},
}

// pluginExamplesAliasCmd is the hidden backwards-compatible alias for the old
// name of `plugin catalog`. It is intentionally not shown in help/completion.
var pluginExamplesAliasCmd = &cobra.Command{
	Use:    "examples",
	Hidden: true,
	Args:   cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runPluginCatalog(pluginCatalogIncludeTest)
	},
}

var pluginAddCmd = &cobra.Command{
	Use:   "add [bundled-id]",
	Short: "Add a bundled first-party plugin: install + enable (+ task allow) in one step",
	Long: `Add a bundled first-party plugin from the catalog (embedded in this binary):

  pwnterm plugin add mcp-cve-kb --task PWN-1
  pwnterm plugin add playbook-authz-review --task tsk_...
  pwnterm plugin add report-executive-brief --task tsk_... --dry-run

What it does: install (if not already present) -> enable -> optional task allow.
The bundled manifest is signed with your persistent local operator key
(<home>/plugin-keys/default.key, auto-created on first use; override with
--key <name|path>; official=false) and installed through Store.Install with the
mandatory hash/file/compat/signature verification and lockfile. Idempotent: an
existing install is verified/re-enabled and granted, never replaced. A bad
--task is rejected before any mutation.

c2-caldera / c2-sliver are real integrations that need your endpoint/config:
use pwnterm plugin setup c2-caldera ... / pwnterm plugin setup c2-sliver ...
instead. No --yes flag exists.`,
	Args: cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if len(args) == 0 {
			return runPluginCatalog(pluginCatalogIncludeTest)
		}
		return runPluginAdd(args[0])
	},
}

// pluginDemoAliasCmd is a hidden deprecated alias for `plugin add` kept for
// script compatibility. It is not advertised anywhere and prints no demo
// wording; the visible command is `plugin add`.
var pluginDemoAliasCmd = &cobra.Command{
	Use:    "demo [bundled-id]",
	Hidden: true,
	Args:   cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if len(args) == 0 {
			return runPluginCatalog(pluginCatalogIncludeTest)
		}
		return runPluginAdd(args[0])
	},
}

var pluginSetupCmd = &cobra.Command{
	Use:   "setup <c2-caldera|c2-sliver> [flags]",
	Short: "Configure + install a real first-party C2 adapter (Caldera or Sliver)",
	Long: `Configure and install a real C2 adapter with your own endpoint/config:

  pwnterm plugin setup c2-caldera --url https://caldera.example:8443 --task PWN-1
  pwnterm plugin setup c2-caldera --url http://127.0.0.1:8888 --api-key-env CALDERA_API_KEY
  pwnterm plugin setup c2-sliver --config ~/sliver.cfg --bridge-url https://bridge.example:8443 --task PWN-1

setup rewrites the bundled manifest's permissions.network to the URL's
host:port (https required for non-loopback; loopback http allowed; no embedded
credentials/fragment/query; metadata/link-local rejected), signs with your local
operator key (default auto-created), installs through Store.Install, enables and
(optional) allows the task. Idempotent: the same configured package is reused; a
different configuration is refused until you run plugin remove.

Secrets: the Caldera API key is read from --api-key-stdin, --api-key-env <VAR>,
an existing stored value, or a hidden terminal prompt. The optional Sliver
bridge token: --bridge-token-stdin / --bridge-token-env <VAR> /
SLIVER_BRIDGE_TOKEN / hidden prompt. Values are stored 0600 in
<home>/plugin-env/<id>.env and never written to the manifest, lockfile, audit
log, output or errors. --no-store disables storing and prints export hints.

In a terminal a missing --url (and missing Sliver --config/--bridge-url)
prompts; non-interactive runs require the flags. --dry-run validates and prints
the plan without writing anything (no key generation, no env file, no install).`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runPluginSetup(cmd, args[0])
	},
}

var pluginSecretCmd = &cobra.Command{
	Use:   "secret",
	Short: "Manage operator-stored plugin secrets (plugin-env, 0600; values never echoed)",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		return cmd.Help()
	},
}

var pluginSecretSetCmd = &cobra.Command{
	Use:   "set <plugin-id> <VAR> [--stdin]",
	Short: "Store one manifest-declared env secret (hidden prompt or --stdin)",
	Long: `Store a secret value for a manifest-declared env: ref in
<home>/plugin-env/<plugin-id>.env (0600, atomic). The value is read from a
hidden terminal prompt, or from stdin with --stdin for scripts/tests. It is
never echoed and never written to the manifest/lockfile/audit log.

Only variables declared in the installed plugin's permissions.secrets as
env:VAR are accepted. Process env (operator export) takes precedence over the
stored value at adapter launch.`,
	Args: cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runPluginSecretSet(args[0], args[1])
	},
}

var pluginSecretClearCmd = &cobra.Command{
	Use:   "clear <plugin-id> [VAR]",
	Short: "Remove one stored secret, or every stored secret for the plugin",
	Args:  cobra.RangeArgs(1, 2),
	RunE: func(cmd *cobra.Command, args []string) error {
		var name string
		if len(args) == 2 {
			name = args[1]
		}
		return runPluginSecretClear(args[0], name)
	},
}

var pluginSecretListCmd = &cobra.Command{
	Use:   "list <plugin-id> [--json]",
	Short: "List manifest-declared env vars with set/missing state (never values)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runPluginSecretList(args[0])
	},
}

var pluginUseCmd = &cobra.Command{
	Use:   "use <id|dir|zip|.pwnterm-plugin>",
	Short: "One-step verify + enable (+ task allow); installs a local dir/zip/bundle first",
	Long: `One-step plugin activation, operator-only:

  pwnterm plugin use mcp-cve-kb --task PWN-1
      installed id (after plugin add/setup): verify + enable + task allow (no reinstall, idempotent)

  pwnterm plugin use ./my-plugin --sha256 <hex> --signature <sig> --pubkey <key> --task PWN-1
  pwnterm plugin use ./my-plugin.zip --sha256 <hex> --signature <sig> --pubkey <key>
      local dir/zip: the same mandatory SHA-256 pin and detached signature flags
      as ` + "`plugin install`" + `; then install -> enable -> task allow

  pwnterm plugin use ./mcp-cve-kb.pwnterm-plugin --task PWN-1
      bundle: verifies bundle.json, the detached signature and the package
      digest with the bundle-provided key, then installs -> enables -> task allow.
      The signer is not silently trusted: it is accepted at zero friction only
      when it matches a local <home>/plugin-keys/*.pub key (e.g. pack with your
      own key); executable bundles by any other signer require --pubkey <file>.
      Content packs with an unknown signer are allowed with the fingerprint
      printed. Optional pins: --pubkey <file> (must equal the bundle signer) and
      --sha256 <hex> (must equal the package digest shown by 'plugin hash
      <bundle>'). --signature is rejected for bundles (they carry their own).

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
time; the signer is never an official trust root (official=false, fingerprint
printed). It is auto-trusted at zero friction only when it matches a local
<home>/plugin-keys/*.pub key (e.g. you packed with your own key); executable
bundles signed by an external key require --pubkey <file>, while content packs
with an unknown signer are allowed and print the fingerprint. The bundle also
carries its package SHA-256 (optional --sha256 pin, see 'plugin hash <bundle>').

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
		fmt.Printf("  signer: ed25519 key=%s (bundle-provided key; official=false — accepted at use/install when it matches a local plugin-keys/*.pub or an explicit --pubkey)\n", res.SignerKeyID)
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

  installed (suggests the bundled plugin add/setup command when one exists), verify ok, enabled,
  task restriction, task authorization, executable signature, sandbox backend
  for binary entrypoints, C2 provider requirements (required env vars,
  endpoint allowlist https/loopback policy, Sliver config JSON+PEM validation,
  network) and content-pack kind.

With --task the reference is validated and the report is USABLE / NOT USABLE
for that task. Without --task the report is READY / NOT READY: READY requires
at least one workspace task that actually authorizes the plugin (enabled +
task.allowedPlugins + plugin-side restriction); zero authorizing tasks is NOT
READY with 'plugin use <id> --task <task-ref>' guidance. Env values and config
file contents are never echoed (CALDERA_URL / SLIVER_CONFIG / tokens stay
secret).

Prints ✓ / ✗ / ○ lines with the exact next command for every failed check.
Exits non-zero when not usable/ready; --json emits the machine-readable report.`,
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
		} else if _, statErr := os.Stat(storage.Current().PlatformFile); statErr == nil {
			// No --task: readiness is evaluated against the tasks in the
			// workspace, so open the platform DB when it exists. A missing DB
			// is fine (zero tasks can authorize => NOT READY).
			if opened, closeFn, oerr := openPluginPlatform(); oerr == nil {
				ps = opened
				defer closeFn()
			}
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
	pluginCatalogCmd.Flags().BoolVar(&pluginCatalogIncludeTest, "include-test", false, "include hidden internal test-only adapters (development/testing only)")
	pluginCatalogCmd.Flags().BoolVar(&pluginJSON, "json", false, "emit JSON")
	_ = pluginCatalogCmd.Flags().MarkHidden("include-test")
	pluginExamplesAliasCmd.Flags().BoolVar(&pluginCatalogIncludeTest, "include-test", false, "include hidden internal test-only adapters (development/testing only)")
	pluginExamplesAliasCmd.Flags().BoolVar(&pluginJSON, "json", false, "emit JSON")
	_ = pluginExamplesAliasCmd.Flags().MarkHidden("include-test")

	for _, c := range []*cobra.Command{pluginAddCmd, pluginDemoAliasCmd} {
		c.Flags().StringVar(&pluginAddTask, "task", "", "task reference (PWN-N or task id) to allow the plugin for")
		c.Flags().BoolVar(&pluginAddDryRun, "dry-run", false, "print the plan without installing/enabling/granting")
		c.Flags().StringVar(&pluginAddKey, "key", "", "operator signing key name under <home>/plugin-keys or a key file path (default: auto-created \"default\")")
		c.Flags().BoolVar(&pluginAddTestOnly, "test-only", false, "allow adding a hidden internal test-only adapter (development/testing only)")
		_ = c.Flags().MarkHidden("test-only")
	}

	pluginSetupCmd.Flags().StringVar(&pluginSetupURL, "url", "", "Caldera URL (c2-caldera): https for non-loopback, loopback http allowed")
	pluginSetupCmd.Flags().StringVar(&pluginSetupConfig, "config", "", "Sliver operator .cfg JSON path (c2-sliver)")
	pluginSetupCmd.Flags().StringVar(&pluginSetupBridgeURL, "bridge-url", "", "Sliver HTTP/JSON bridge URL (c2-sliver)")
	pluginSetupCmd.Flags().StringVar(&pluginSetupTask, "task", "", "task reference to allow the configured plugin for")
	pluginSetupCmd.Flags().BoolVar(&pluginSetupDryRun, "dry-run", false, "validate and print the plan without writing anything")
	pluginSetupCmd.Flags().StringVar(&pluginSetupKey, "key", "", "operator signing key name under <home>/plugin-keys or a key file path (default: auto-created \"default\")")
	pluginSetupCmd.Flags().BoolVar(&pluginSetupNoStore, "no-store", false, "do not write the operator plugin-env file; print export hints instead")
	pluginSetupCmd.Flags().StringVar(&pluginSetupAPIKeyEnv, "api-key-env", "", "read the Caldera API key from this existing environment variable (default CALDERA_API_KEY)")
	pluginSetupCmd.Flags().BoolVar(&pluginSetupAPIKeyStdin, "api-key-stdin", false, "read the Caldera API key from stdin (scripts/tests; not a command-line value)")
	pluginSetupCmd.Flags().StringVar(&pluginSetupBridgeTokenEnv, "bridge-token-env", "", "read the optional Sliver bridge token from this existing environment variable (default SLIVER_BRIDGE_TOKEN)")
	pluginSetupCmd.Flags().BoolVar(&pluginSetupBridgeTokenStdin, "bridge-token-stdin", false, "read the optional Sliver bridge token from stdin (scripts/tests)")

	pluginSecretSetCmd.Flags().BoolVar(&pluginSecretStdin, "stdin", false, "read the secret value from stdin instead of a hidden terminal prompt")
	pluginSecretListCmd.Flags().BoolVar(&pluginJSON, "json", false, "emit JSON")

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
// plugin catalog

func runPluginCatalog(includeTest bool) error {
	store := plugin.NewStore("")
	entries, err := store.List()
	if err != nil {
		return err
	}
	byID := map[string]plugin.LockEntry{}
	for _, e := range entries {
		byID[e.ID] = e
	}
	catalog, err := plugin.ListCatalog(includeTest)
	if err != nil {
		return err
	}
	stateOf := func(id string) string {
		e, ok := byID[id]
		if !ok {
			return "not installed"
		}
		if e.Enabled {
			return "installed, enabled"
		}
		return "installed, disabled"
	}
	if pluginJSON {
		type catalogJSON struct {
			plugin.CatalogEntry
			Installed bool   `json:"installed"`
			Enabled   bool   `json:"enabled"`
			State     string `json:"state"`
		}
		out := make([]catalogJSON, 0, len(catalog))
		for _, c := range catalog {
			e, ok := byID[c.ID]
			out = append(out, catalogJSON{CatalogEntry: c, Installed: ok, Enabled: e.Enabled, State: stateOf(c.ID)})
		}
		return printPluginJSON(out)
	}
	fmt.Printf("Bundled first-party plugins (%d) — shipped in this pwnterm binary; no repo files or network needed.\n", len(catalog))
	fmt.Println("Core PwnTerm tools work without plugins. Plugins add optional real C2 adapters, read-only MCP tools, playbooks and report templates.")
	for _, c := range catalog {
		state := stateOf(c.ID)
		if c.TestOnly {
			state += " (test-only internal adapter)"
		}
		fmt.Printf("\n  %s  [%s]  %s\n", c.ID, c.Kind, c.Name)
		fmt.Printf("    description:  %s\n", c.Description)
		for i, r := range c.Requirements {
			label := "requirements:"
			if i > 0 {
				label = ""
			}
			fmt.Printf("    %-13s  %s\n", label, r)
		}
		fmt.Printf("    state:        %s\n", state)
		fmt.Printf("    command:      %s\n", c.Command)
		if c.NextPrompt != "" {
			fmt.Printf("    next:         %s\n", c.NextPrompt)
		}
	}
	fmt.Println()
	fmt.Println("Your own plugin:")
	fmt.Println("    pwnterm plugin use <bundle.pwnterm-plugin|dir|zip> --task <task-ref>")
	fmt.Println("    pwnterm plugin keygen / sign / pack    (local operator key, detached signature, single-file bundle)")
	fmt.Println()
	if includeTest {
		fmt.Println("Test-only internal adapters are listed above; they are not user plugins.")
	}
	fmt.Println("Next: `pwnterm plugin setup c2-caldera --url <https-url> --task <task-ref>` or `pwnterm plugin add mcp-cve-kb --task <task-ref>`")
	return nil
}

// ---------------------------------------------------------------------------
// plugin add

func runPluginAdd(id string) error {
	ctx := context.Background()
	store := plugin.NewStore("")
	var ps *platform.Store
	var closeFn func()
	if strings.TrimSpace(pluginAddTask) != "" {
		var err error
		ps, closeFn, err = openPluginPlatform()
		if err != nil {
			return err
		}
		defer closeFn()
	}
	res, err := plugin.EnsureAdd(ctx, plugin.AddOptions{
		Store:    store,
		Platform: ps,
		ID:       id,
		TaskRef:  pluginAddTask,
		DryRun:   pluginAddDryRun,
		KeyRef:   pluginAddKey,
		TestOnly: pluginAddTestOnly,
	})
	if err != nil {
		if res.DryRun && len(res.Plan) > 0 {
			printAddResult(res)
		}
		return err
	}
	printAddResult(res)
	if res.AuthBlocked {
		return fmt.Errorf("plugin %s is enabled but task authorization is blocked: %s", res.Catalog.ID, res.AuthBlockedReason)
	}
	return nil
}

func printAddResult(res plugin.AddResult) {
	if res.DryRun {
		fmt.Println("Dry run — no changes made.")
		for _, p := range res.Plan {
			fmt.Printf("  - %s\n", p)
		}
		printSurfaces("What would be available:", res.Surfaces)
		if line := plugin.NextPromptLine(res.NextPrompt); line != "" {
			fmt.Println(line)
		}
		if res.NextCommand != "" {
			fmt.Printf("Next: %s\n", res.NextCommand)
		}
		return
	}
	fmt.Println()
	if res.InstalledNow {
		fmt.Printf("✓ Added bundled plugin %s v%s (%s) — signed with your local operator key (official=false)\n", res.Catalog.ID, res.Catalog.Version, res.Entry.Kind)
	} else if res.Reused {
		fmt.Printf("✓ Bundled plugin %s v%s already installed — skipped reinstall (no replace); verified and reused\n", res.Catalog.ID, res.Catalog.Version)
	}
	if res.Catalog.TestOnly {
		fmt.Println("  note:         test-only internal reference adapter (hidden from the default catalog; not a user plugin)")
	}
	if res.KeyPath != "" {
		created := ""
		if res.KeyCreated {
			created = " — created now"
		}
		fmt.Printf("  operator key: %s (ed25519 fingerprint %s, official=false%s)\n", res.KeyPath, res.KeyID, created)
	} else if res.KeyID != "" {
		fmt.Printf("  operator key: fingerprint %s (existing lockfile signer, official=false)\n", res.KeyID)
	}
	fmt.Printf("  signature:    %s", res.Entry.SignatureStatus)
	if res.Entry.SignatureAlgorithm != "" {
		fmt.Printf(" (%s, key=%s, official=%v)", res.Entry.SignatureAlgorithm, res.Entry.SignerKeyID, res.Entry.SignatureOfficial)
	}
	fmt.Println()
	fmt.Printf("  verify:       ok (files=%d archiveOk=%v signatureOk=%v)\n", res.Verify.CheckedFiles, res.Verify.ArchiveOK, res.Verify.SignatureOK)
	state := "enabled (already enabled)"
	if res.EnabledNow {
		state = "enabled now"
	}
	fmt.Printf("  state:        %s\n", state)
	if res.TaskRef == "" {
		fmt.Printf("  task:         not granted (no --task given) — no task may load/launch it yet\n")
	} else {
		tl := res.TaskIssueKey
		if tl == "" {
			tl = res.TaskID
		}
		switch {
		case res.TaskGranted:
			fmt.Printf("  task:         %s (%s) — AUTHORIZED (allowedPlugins granted now; plugin-side restriction unchanged and permits it)\n", tl, res.TaskID)
		case res.AlreadyAuthorized:
			fmt.Printf("  task:         %s (%s) — AUTHORIZED (already allowed; no changes)\n", tl, res.TaskID)
		default:
			fmt.Printf("  task:         %s (%s) — AUTHORIZED\n", tl, res.TaskID)
		}
	}
	if res.AuthBlocked {
		fmt.Printf("  task auth:    BLOCKED — %s\n", res.AuthBlockedReason)
	}
	printSurfaces("What's now available:", res.Surfaces)
	if line := plugin.NextPromptLine(res.NextPrompt); line != "" {
		fmt.Println(line)
	}
	if res.NextCommand != "" {
		fmt.Printf("Next: %s\n", res.NextCommand)
	}
}

// ---------------------------------------------------------------------------
// plugin setup (real C2 adapters)

func stdinIsTerminal() bool { return term.IsTerminal(int(os.Stdin.Fd())) }

// readLinePrompt prints a prompt to stderr and reads one line from stdin.
func readLinePrompt(label string) (string, error) {
	fmt.Fprint(os.Stderr, label)
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && strings.TrimSpace(line) == "" {
		if errors.Is(err, io.EOF) {
			return "", nil
		}
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// readHiddenPrompt reads a secret from the terminal without echo.
func readHiddenPrompt(label string) (string, error) {
	fmt.Fprint(os.Stderr, label)
	data, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(data), "\r\n"), nil
}

// readStdinSecret reads a secret value from stdin for scripts/tests. Only
// trailing newlines are trimmed; the value is never echoed.
func readStdinSecret() (string, error) {
	data, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
	if err != nil {
		return "", fmt.Errorf("read secret from stdin: %w", err)
	}
	return strings.TrimRight(string(data), "\r\n"), nil
}

func runPluginSetup(cmd *cobra.Command, sub string) error {
	sub = strings.ToLower(strings.TrimSpace(sub))
	home := storage.Current().Home
	var ps *platform.Store
	var closeFn func()
	if strings.TrimSpace(pluginSetupTask) != "" {
		var err error
		ps, closeFn, err = openPluginPlatform()
		if err != nil {
			return err
		}
		defer closeFn()
	}
	changed := func(name string) bool { return cmd.Flags().Changed(name) }

	switch sub {
	case plugin.C2CalderaID:
		for _, f := range []string{"config", "bridge-url", "bridge-token-env", "bridge-token-stdin"} {
			if changed(f) {
				return fmt.Errorf("--%s is only valid for `pwnterm plugin setup c2-sliver`", f)
			}
		}
		if changed("api-key-env") && strings.TrimSpace(pluginSetupAPIKeyEnv) == "" {
			return fmt.Errorf("--api-key-env requires an environment variable name")
		}
		if changed("bridge-token-env") && strings.TrimSpace(pluginSetupBridgeTokenEnv) == "" {
			return fmt.Errorf("--bridge-token-env requires an environment variable name")
		}
		urlStr := strings.TrimSpace(pluginSetupURL)
		if urlStr == "" && stdinIsTerminal() {
			v, rerr := readLinePrompt("Caldera URL (https://host:port; loopback http allowed): ")
			if rerr != nil {
				return rerr
			}
			urlStr = v
		}
		if urlStr == "" {
			return fmt.Errorf("--url is required in non-interactive mode (e.g. --url https://caldera.example:8443); in a terminal you are prompted for it")
		}
		if _, verr := plugin.ValidateSetupURL(urlStr); verr != nil {
			return fmt.Errorf("invalid Caldera URL: %w", verr)
		}
		apiKey, kerr := resolveCalderaAPIKey(cmd, home)
		if kerr != nil {
			return kerr
		}
		res, err := plugin.SetupC2Caldera(context.Background(), plugin.SetupC2Options{
			Store:    plugin.NewStore(""),
			Platform: ps,
			URL:      urlStr,
			TaskRef:  pluginSetupTask,
			DryRun:   pluginSetupDryRun,
			KeyRef:   pluginSetupKey,
			APIKey:   apiKey,
			NoStore:  pluginSetupNoStore,
		})
		if err != nil {
			return err
		}
		fmt.Println(plugin.FormatSetupResult(res))
		if res.AuthBlocked {
			return fmt.Errorf("plugin %s is enabled but task authorization is blocked: %s", res.ID, res.AuthBlockedReason)
		}
		return nil
	case plugin.C2SliverID:
		for _, f := range []string{"url", "api-key-env", "api-key-stdin"} {
			if changed(f) {
				return fmt.Errorf("--%s is only valid for `pwnterm plugin setup c2-caldera`", f)
			}
		}
		if changed("api-key-env") && strings.TrimSpace(pluginSetupAPIKeyEnv) == "" {
			return fmt.Errorf("--api-key-env requires an environment variable name")
		}
		cfg := strings.TrimSpace(pluginSetupConfig)
		bridge := strings.TrimSpace(pluginSetupBridgeURL)
		if stdinIsTerminal() {
			if cfg == "" {
				v, rerr := readLinePrompt("Sliver operator config path (.cfg JSON): ")
				if rerr != nil {
					return rerr
				}
				cfg = v
			}
			if bridge == "" {
				v, rerr := readLinePrompt("Sliver bridge URL (https://host:port; loopback http allowed): ")
				if rerr != nil {
					return rerr
				}
				bridge = v
			}
		}
		if cfg == "" {
			return fmt.Errorf("--config <path to the Sliver operator .cfg JSON> is required (you are prompted for it in a terminal)")
		}
		if bridge == "" {
			return fmt.Errorf("--bridge-url <https URL of the operator HTTP/JSON bridge> is required (you are prompted for it in a terminal)")
		}
		absCfg, aerr := plugin.ResolveSliverConfigPath(cfg)
		if aerr != nil {
			return aerr
		}
		cfg = absCfg
		if err := plugin.ValidateSliverConfigFile(cfg); err != nil {
			return err
		}
		if _, verr := plugin.ValidateSetupURL(bridge); verr != nil {
			return fmt.Errorf("invalid Sliver bridge URL: %w", verr)
		}
		token, terr := resolveSliverBridgeToken(cmd, home)
		if terr != nil {
			return terr
		}
		res, err := plugin.SetupC2Sliver(context.Background(), plugin.SetupC2Options{
			Store:       plugin.NewStore(""),
			Platform:    ps,
			ConfigPath:  cfg,
			BridgeURL:   bridge,
			TaskRef:     pluginSetupTask,
			DryRun:      pluginSetupDryRun,
			KeyRef:      pluginSetupKey,
			BridgeToken: token,
			NoStore:     pluginSetupNoStore,
		})
		if err != nil {
			return err
		}
		fmt.Println(plugin.FormatSetupResult(res))
		if res.AuthBlocked {
			return fmt.Errorf("plugin %s is enabled but task authorization is blocked: %s", res.ID, res.AuthBlockedReason)
		}
		return nil
	default:
		return fmt.Errorf("unknown setup target %q — supported: c2-caldera, c2-sliver (see `pwnterm plugin catalog`)", sub)
	}
}

// resolveCalderaAPIKey resolves the value to store for CALDERA_API_KEY from
// the explicit flags/env, the existing stored secret, or a hidden terminal
// prompt. It never echoes a value. In non-interactive runs with no key source
// it returns "" and setup proceeds with a warning + export hint (doctor will
// report NOT READY until a key is set).
func resolveCalderaAPIKey(cmd *cobra.Command, home string) (string, error) {
	changed := cmd.Flags().Changed("api-key-env")
	useStdin := pluginSetupAPIKeyStdin
	noStore := pluginSetupNoStore
	if noStore && (changed || useStdin) {
		return "", fmt.Errorf("choose either --no-store (print export hints) or --api-key-env/--api-key-stdin (store the key), not both")
	}
	if useStdin {
		v, err := readStdinSecret()
		if err != nil {
			return "", err
		}
		if v == "" {
			return "", fmt.Errorf("no API key provided on stdin (--api-key-stdin)")
		}
		return v, nil
	}
	envName := "CALDERA_API_KEY"
	if changed {
		envName = strings.TrimSpace(pluginSetupAPIKeyEnv)
		if envName == "" {
			return "", fmt.Errorf("--api-key-env requires an environment variable name")
		}
	}
	if v := strings.TrimSpace(os.Getenv(envName)); v != "" {
		return v, nil
	}
	if changed {
		return "", fmt.Errorf("environment variable %s is not set (or empty); export it, use --api-key-stdin, or omit --api-key-env to be prompted in a terminal", envName)
	}
	if pluginSetupDryRun || noStore {
		return "", nil
	}
	if _, src, err := plugin.ResolvePluginSecret(home, plugin.C2CalderaID, "CALDERA_API_KEY", os.LookupEnv); err == nil && src == plugin.SecretSourceStored {
		return "", nil
	}
	if stdinIsTerminal() {
		return readHiddenPrompt("Caldera API key (input hidden; Enter to skip): ")
	}
	// Non-interactive with no key source: proceed without a key; setup warns
	// and prints exact next steps (doctor reports NOT READY until set).
	return "", nil
}

// resolveSliverBridgeToken resolves the optional Sliver bridge bearer token.
// Missing token is fine (optional); explicit --bridge-token-env with an unset
// variable is an error; stdin/prompt values are never echoed.
func resolveSliverBridgeToken(cmd *cobra.Command, home string) (string, error) {
	changed := cmd.Flags().Changed("bridge-token-env")
	useStdin := pluginSetupBridgeTokenStdin
	noStore := pluginSetupNoStore
	if noStore && (changed || useStdin) {
		return "", fmt.Errorf("choose either --no-store (print export hints) or --bridge-token-env/--bridge-token-stdin (store the token), not both")
	}
	if useStdin {
		v, err := readStdinSecret()
		if err != nil {
			return "", err
		}
		return v, nil
	}
	envName := "SLIVER_BRIDGE_TOKEN"
	if changed {
		envName = strings.TrimSpace(pluginSetupBridgeTokenEnv)
		if envName == "" {
			return "", fmt.Errorf("--bridge-token-env requires an environment variable name")
		}
	}
	if v := strings.TrimSpace(os.Getenv(envName)); v != "" {
		return v, nil
	}
	if changed {
		return "", fmt.Errorf("environment variable %s is not set (or empty); export it, use --bridge-token-stdin, or omit --bridge-token-env (the token is optional)", envName)
	}
	if pluginSetupDryRun || noStore {
		return "", nil
	}
	if _, src, err := plugin.ResolvePluginSecret(home, plugin.C2SliverID, "SLIVER_BRIDGE_TOKEN", os.LookupEnv); err == nil && src == plugin.SecretSourceStored {
		return "", nil
	}
	if stdinIsTerminal() {
		return readHiddenPrompt("Sliver bridge bearer token (optional; input hidden; Enter to skip): ")
	}
	return "", nil
}

// ---------------------------------------------------------------------------
// plugin secret

func runPluginSecretSet(id, name string) error {
	store := plugin.NewStore("")
	id = plugin.NormalizePluginID(id)
	name = strings.TrimSpace(name)
	manifest, err := store.InstalledManifest(id)
	if err != nil {
		if strings.Contains(err.Error(), "permissions.secrets") {
			return err
		}
		return fmt.Errorf("plugin %s is not installed — add/setup/use it first: %w", id, err)
	}
	if serr := plugin.ValidateSecretSupport(manifest); serr != nil {
		return serr
	}
	if err := plugin.ValidatePluginEnvName(name); err != nil {
		return err
	}
	declared := map[string]bool{}
	for _, n := range manifest.SecretEnvNames() {
		declared[n] = true
	}
	if !declared[name] {
		return fmt.Errorf("%s is not declared in plugin %s permissions.secrets (declared env: refs: %v)", name, id, manifest.SecretEnvNames())
	}
	var value string
	if pluginSecretStdin {
		v, rerr := readStdinSecret()
		if rerr != nil {
			return rerr
		}
		value = v
		if value == "" {
			return fmt.Errorf("no secret value on stdin")
		}
	} else if stdinIsTerminal() {
		v, rerr := readHiddenPrompt(fmt.Sprintf("Value for %s (plugin %s; input hidden): ", name, id))
		if rerr != nil {
			return rerr
		}
		if v == "" {
			return fmt.Errorf("empty secret value; nothing stored")
		}
		value = v
	} else {
		return fmt.Errorf("no terminal for a hidden prompt: pipe the value via --stdin (e.g. `printf %%s \"$VALUE\" | pwnterm plugin secret set %s %s --stdin`)", id, name)
	}
	path, err := plugin.SetPluginEnvValues(store.Layout().Home, id, map[string]string{name: value})
	if err != nil {
		return err
	}
	fmt.Printf("✓ stored %s for %s in %s (0600; value hidden; never written to manifest/lockfile/audit)\n", name, id, path)
	return nil
}

func runPluginSecretClear(id, name string) error {
	store := plugin.NewStore("")
	id = plugin.NormalizePluginID(id)
	if name != "" {
		if err := plugin.ValidatePluginEnvName(name); err != nil {
			return err
		}
		if manifest, err := store.InstalledManifest(id); err == nil {
			declared := false
			for _, n := range manifest.SecretEnvNames() {
				if n == name {
					declared = true
					break
				}
			}
			if !declared {
				return fmt.Errorf("%s is not declared in plugin %s permissions.secrets", name, id)
			}
		}
	}
	if err := plugin.ClearPluginEnvValues(store.Layout().Home, id, name); err != nil {
		return err
	}
	if name == "" {
		fmt.Printf("✓ cleared stored secrets for %s (plugin-env file removed if present)\n", id)
	} else {
		fmt.Printf("✓ cleared stored %s for %s\n", name, id)
	}
	return nil
}

func runPluginSecretList(id string) error {
	store := plugin.NewStore("")
	id = plugin.NormalizePluginID(id)
	manifest, err := store.InstalledManifest(id)
	if err != nil {
		if strings.Contains(err.Error(), "permissions.secrets") {
			return err
		}
		return fmt.Errorf("plugin %s is not installed — add/setup/use it first: %w", id, err)
	}
	if serr := plugin.ValidateSecretSupport(manifest); serr != nil {
		return serr
	}
	names := manifest.SecretEnvNames()
	states, err := plugin.PluginSecretStates(store.Layout().Home, id, names, os.LookupEnv)
	if err != nil {
		return err
	}
	if pluginJSON {
		return printPluginJSON(states)
	}
	envFile, _ := plugin.PluginEnvFile(store.Layout().Home, id)
	if len(states) == 0 {
		fmt.Printf("plugin %s declares no env: secrets\n", id)
		return nil
	}
	fmt.Printf("plugin %s declared env secrets (values never shown; env store: %s):\n", id, envFile)
	for _, st := range states {
		fmt.Printf("  - %s: %s\n", st.Name, st.State)
	}
	return nil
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
			if _, ok := plugin.GetCatalogEntry(src); ok {
				hint := plugin.CatalogInstallHint(src)
				if ref := strings.TrimSpace(taskRef); ref != "" {
					hint = strings.ReplaceAll(hint, "<task-ref>", ref)
				}
				return fmt.Errorf("plugin %s is not installed — run `%s` (or pass a package dir/zip/.pwnterm-plugin path)", src, hint)
			}
			return fmt.Errorf("plugin %q is not installed and no such file/directory exists; run `pwnterm plugin catalog` or `pwnterm plugin list`", src)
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

// pluginBundleTrustOptions builds the operator trust options for a bundle from
// the --pubkey / --sha256 flags (both optional). --signature is rejected for
// bundles elsewhere (a bundle carries its own detached signature).
func pluginBundleTrustOptions(store *plugin.Store, pubKeyPath, sha string) (plugin.BundleTrustOptions, error) {
	opts := plugin.BundleTrustOptions{Home: store.Layout().Home, ExpectedSHA256: strings.TrimSpace(sha)}
	if p := strings.TrimSpace(pubKeyPath); p != "" {
		key, err := plugin.LoadTrustedKeyFile(p)
		if err != nil {
			return opts, fmt.Errorf("read --pubkey %s: %w", p, err)
		}
		opts.PinPublicKey = &key
	}
	return opts, nil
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
			if line := plugin.NextPromptLine(res.NextPrompt); line != "" {
				fmt.Println(line)
			}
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
		if line := plugin.NextPromptLine(res.NextPrompt); line != "" {
			fmt.Println(line)
		}
	}
	if res.NextCommand != "" {
		fmt.Printf("Next: %s\n", res.NextCommand)
	}
}

func useBundlePath(ctx context.Context, store *plugin.Store, ps *platform.Store, path, taskRef string) error {
	if strings.TrimSpace(pluginUseSignature) != "" {
		return fmt.Errorf("a .pwnterm-plugin bundle carries its own detached signature: do not pass --signature (pass --pubkey to pin the signer and/or --sha256 to pin the package digest)")
	}
	trustOpts, terr := pluginBundleTrustOptions(store, pluginUsePubKey, pluginUseSHA256)
	if terr != nil {
		return terr
	}
	// Open + trust first: a wrong --sha256/--pubkey pin, or an executable-kind
	// bundle signed by an unknown external key without --pubkey, fails before
	// anything is installed or planned.
	b, trust, err := plugin.OpenTrustedBundle(path, trustOpts)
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
		fmt.Printf("  signer: ed25519 key=%s (bundle-provided key; official=false — %s)\n", b.PublicKey.KeyID, trust.Reason)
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
		fmt.Printf("  signer: ed25519 key=%s (bundle-provided key; official=false)\n", b.PublicKey.KeyID)
		fmt.Printf("  signer trust: %s\n", trust.Reason)
		fmt.Printf("  would install the verified package, then enable it\n")
		if taskRef != "" {
			fmt.Printf("  would allow plugin %s for task %s (task.allowedPlugins)\n", id, taskRef)
		} else {
			fmt.Printf("  no --task: plugin would be enabled but NOT authorized for any task\n")
		}
		printSurfaces("What would be available:", plugin.AvailableSurfaces(&b.Manifest, taskRef))
		if line := plugin.NextPromptLine(plugin.NextPromptForManifest(&b.Manifest, taskRef)); line != "" {
			fmt.Println(line)
		}
		if taskRef == "" {
			fmt.Printf("Next: pwnterm plugin use %s --task <task-ref>\n", b.Path)
		}
		return nil
	}
	res, err := store.InstallBundle(ctx, path, trustOpts)
	if err != nil {
		return err
	}
	_ = store.AppendAudit("install", res.Entry, map[string]any{"sourceType": "bundle", "signerKeyId": res.Entry.SignerKeyID, "signerSource": "bundle-provided", "signerTrust": trust.Reason})
	fmt.Printf("✓ Installed plugin %s v%s (%s) from bundle %s\n", res.Entry.ID, res.Entry.Version, res.Entry.Kind, b.Path)
	fmt.Printf("  signature: verified (%s, key=%s, official=%v; bundle-provided key — never official)\n", res.Entry.SignatureAlgorithm, res.Entry.SignerKeyID, res.Entry.SignatureOfficial)
	fmt.Printf("  signer fingerprint: %s\n", res.Entry.SignerKeyID)
	fmt.Printf("  signer trust: %s\n", trust.Reason)
	fmt.Printf("  packageSha256: %s\n", res.Entry.ArchiveSHA256)
	return useInstalledAndPrint(ctx, store, ps, id, taskRef)
}

func useLoosePath(ctx context.Context, store *plugin.Store, ps *platform.Store, path, taskRef string) error {
	if strings.HasPrefix(path, "https://") || strings.HasPrefix(path, "http://") {
		return fmt.Errorf("plugin use accepts an installed id, a local dir/zip, or a .pwnterm-plugin bundle (not a URL): for a direct zip URL run `pwnterm plugin install <url> --sha256 <hex>` then `pwnterm plugin use <id>%s`", taskSuffix(taskRef))
	}
	sha := strings.TrimSpace(pluginUseSHA256)
	if sha == "" {
		return fmt.Errorf("--sha256 <hex> is required for a directory/zip install: run `pwnterm plugin hash %s` and pass --sha256 <hex>, or build a signed .pwnterm-plugin bundle with `pwnterm plugin pack %s --key <key>` and run `pwnterm plugin use <bundle.pwnterm-plugin>`", path, path)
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
			if line := plugin.NextPromptLine(p); line != "" {
				fmt.Println(line)
			}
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
