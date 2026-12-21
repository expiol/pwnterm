package plugin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin/bundledassets"
)

// EmbeddedPluginRoot is the directory prefix of the bundled first-party plugin
// catalog inside internal/plugin/bundledassets.
const EmbeddedPluginRoot = "plugins"

// Catalog actions: how a bundled plugin is installed.
const (
	// CatalogActionAdd means `plugin add <id>` installs it as-is (no config).
	CatalogActionAdd = "add"
	// CatalogActionSetup means the plugin needs real configuration and must be
	// installed with `plugin setup <id> ...` (c2-caldera, c2-sliver).
	CatalogActionSetup = "setup"
	// CatalogActionTestOnly is an internal reference adapter hidden from the
	// default catalog; it requires `plugin add --test-only <id>`.
	CatalogActionTestOnly = "test-only"
)

// CatalogEntry is one bundled first-party plugin shown by `plugin catalog`.
// Bundled packages are embedded in the pwnterm binary; nothing is fetched from
// the network or read from the repository/working directory.
type CatalogEntry struct {
	ID           string   `json:"id"`
	Version      string   `json:"version"`
	Name         string   `json:"name"`
	Kind         Kind     `json:"kind"`
	Description  string   `json:"description"`
	Requirements []string `json:"requirements"`
	NextPrompt   string   `json:"nextPrompt,omitempty"`
	// Action is "add", "setup" or "test-only".
	Action string `json:"action"`
	// Command is the CLI command (with placeholders) that installs/configures
	// this plugin; TUICommand is the equivalent /plugin invocation.
	Command    string `json:"command"`
	TUICommand string `json:"tuiCommand,omitempty"`
	TestOnly   bool   `json:"testOnly,omitempty"`
}

type catalogMeta struct {
	Action       string
	Requirements []string
	NextPrompt   string
	Command      string
	TUICommand   string
	// Keywords are extra agent-search terms (including Chinese aliases) for
	// plugin_search. They are not shown in the operator catalog.
	Keywords []string
}

// catalogMetaByID carries the human requirements/commands/next-step hints that
// cannot be derived mechanically from the manifest. Every bundled package must
// have an entry; TestEmbeddedPluginAssetsMatchExamples enforces that.
var catalogMetaByID = map[string]catalogMeta{
	"c2-caldera": {
		Action: CatalogActionSetup,
		Requirements: []string{
			"your Caldera server URL (https for non-loopback; loopback http allowed)",
			"Caldera API key from CALDERA_API_KEY (hidden prompt; stored 0600 in the operator plugin-env store, or exported)",
			"setup rewrites permissions.network to the URL's host:port and keeps the CALDERA_API_KEY/CALDERA_URL env contract",
		},
		NextPrompt: "ask the agent to run `c2_list_sessions` (c2_task_execute / c2_task_stop still require live per-call operator approval)",
		Command:    "pwnterm plugin setup c2-caldera --url <https-url> --task <task-ref>",
		TUICommand: "/plugin setup c2-caldera --url <https-url> --task <task-ref>",
		Keywords:   []string{"c2", "caldera", "command and control", "adversary emulation", "red team", "c2 server", "命令与控制"},
	},
	"c2-sliver": {
		Action: CatalogActionSetup,
		Requirements: []string{
			"Sliver operator .cfg JSON (SLIVER_CONFIG; validated for lhost/lport + PEM certificate/key material)",
			"operator-run HTTP/JSON bridge URL (https for non-loopback; loopback http allowed); setup rewrites permissions.network to its host:port",
			"optional bridge bearer token (SLIVER_BRIDGE_TOKEN; stored 0600 or exported, never echoed)",
		},
		NextPrompt: "ask the agent to run `c2_list_sessions` (c2_task_execute / c2_task_stop still require live per-call operator approval)",
		Command:    "pwnterm plugin setup c2-sliver --config <sliver-operator.cfg> --bridge-url <https-url> --task <task-ref>",
		TUICommand: "/plugin setup c2-sliver --config <sliver-operator.cfg> --bridge-url <https-url> --task <task-ref>",
		Keywords:   []string{"c2", "sliver", "implant", "beacon", "command and control", "bridge", "命令与控制"},
	},
	"mcp-cve-kb": {
		Action: CatalogActionAdd,
		Requirements: []string{
			"no configuration (bundled first-party CVE lookup over a small offline fixture; honest, not a full CVE database)",
			"builtin stdio adapter: no third-party binary, no sandbox, no network",
		},
		NextPrompt: "ask the agent to call `mcp__mcp-cve-kb__lookup-cve` with {\"cve\":\"CVE-2021-44228\"} (or `mcp__mcp-cve-kb__search-cves` with {\"query\":\"log4j\"})",
		Command:    "pwnterm plugin add mcp-cve-kb --task <task-ref>",
		TUICommand: "/plugin add mcp-cve-kb --task <task-ref>",
		Keywords:   []string{"cve", "mcp", "vulnerability", "nvd", "cve lookup", "漏洞"},
	},
	"playbook-authz-review": {
		Action: CatalogActionAdd,
		Requirements: []string{
			"no configuration (bundled example playbook content pack)",
		},
		NextPrompt: "ask the agent to load the skill `plugin:playbook-authz-review`",
		Command:    "pwnterm plugin add playbook-authz-review --task <task-ref>",
		TUICommand: "/plugin add playbook-authz-review --task <task-ref>",
		Keywords:   []string{"playbook", "authz", "authorization", "授权", "idor", "bola", "access control", "privilege boundary"},
	},
	"report-executive-brief": {
		Action: CatalogActionAdd,
		Requirements: []string{
			"no configuration (bundled example report template)",
		},
		NextPrompt: "operator action: run `pwnterm plugin render report-executive-brief --task <task-ref>` — report packs are rendered by the operator CLI, not by the agent",
		Command:    "pwnterm plugin add report-executive-brief --task <task-ref>",
		TUICommand: "/plugin add report-executive-brief --task <task-ref>",
		Keywords:   []string{"report", "executive", "brief", "template", "报告"},
	},
	"c2-mock": {
		Action: CatalogActionTestOnly,
		Requirements: []string{
			"test-only reference adapter (deterministic in-memory mock; opens no network)",
			"not a user plugin: hidden from the default catalog; explicit `plugin add --test-only c2-mock` only",
		},
		NextPrompt: "ask the agent to run `c2_list_sessions` (c2_task_execute / c2_task_stop still require live per-call operator approval)",
		Command:    "pwnterm plugin add --test-only c2-mock --task <task-ref>",
		TUICommand: "/plugin add --test-only c2-mock --task <task-ref>",
	},
}

// extractBundledFiles writes the bundled package <id> into destDir. Every file
// comes from the binary's embedded FS; nothing is read from the repo or the
// working directory.
func extractBundledFiles(id, destDir string) (int, error) {
	if err := ValidateID(id); err != nil {
		return 0, err
	}
	root := path.Join(EmbeddedPluginRoot, id)
	info, err := fs.Stat(bundledassets.Plugins, root)
	if err != nil || !info.IsDir() {
		return 0, fmt.Errorf("%w: %s", ErrNotInstalled, id)
	}
	count := 0
	err = fs.WalkDir(bundledassets.Plugins, root, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return rerr
		}
		if rel == "." {
			return os.MkdirAll(destDir, 0o700)
		}
		rel = filepath.ToSlash(rel)
		target, jerr := safeJoin(destDir, rel)
		if jerr != nil {
			return jerr
		}
		if d.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		data, derr := fs.ReadFile(bundledassets.Plugins, p)
		if derr != nil {
			return derr
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(target, data, 0o600); err != nil {
			return err
		}
		count++
		return nil
	})
	if err != nil {
		return count, err
	}
	return count, nil
}

// ExtractBundledPlugin writes the bundled first-party package <id> into
// destDir. Production installs always go through EnsureAdd / SetupC2* so the
// signature/verification/lockfile path is used.
func ExtractBundledPlugin(id, destDir string) error {
	_, err := extractBundledFiles(NormalizePluginID(id), destDir)
	return err
}

// EmbeddedPluginSHA256 returns the deterministic package-tree digest (the same
// pwnterm-plugin-dir-v1 value ComputeDirSHA256 returns for an extracted copy)
// of the bundled package <id>. It hashes the embedded FS directly, with no temp
// directory, so provenance can be checked before claiming bundle provenance.
func EmbeddedPluginSHA256(id string) (string, error) {
	id = NormalizePluginID(id)
	if err := ValidateID(id); err != nil {
		return "", err
	}
	root := path.Join(EmbeddedPluginRoot, id)
	info, err := fs.Stat(bundledassets.Plugins, root)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("%w: %s", ErrNotInstalled, id)
	}
	type fileDigest struct{ rel, sha string }
	var files []fileDigest
	err = fs.WalkDir(bundledassets.Plugins, root, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if d.IsDir() {
			return nil
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return rerr
		}
		data, derr := fs.ReadFile(bundledassets.Plugins, p)
		if derr != nil {
			return derr
		}
		sum := sha256.Sum256(data)
		files = append(files, fileDigest{rel: filepath.ToSlash(rel), sha: hex.EncodeToString(sum[:])})
		return nil
	})
	if err != nil {
		return "", err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].rel < files[j].rel })
	h := sha256.New()
	_, _ = io.WriteString(h, dirDigestDomain)
	for _, f := range files {
		_, _ = io.WriteString(h, f.rel+"\x00"+f.sha+"\n")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// verifyBundledProvenance refuses to treat an already-installed package as a
// bundled first-party plugin when its verified package-tree digest differs from
// the embedded digest. It never mutates, never reinstalls, and never claims
// bundled provenance for a different package.
func verifyBundledProvenance(store *Store, id string) error {
	embeddedDigest, eerr := EmbeddedPluginSHA256(id)
	if eerr != nil {
		return eerr
	}
	entry, gerr := store.Get(id)
	if gerr != nil {
		return gerr
	}
	reinstallHint := CatalogInstallHint(id)
	if _, verr := store.Verify(id); verr != nil {
		return fmt.Errorf("%w: run `pwnterm plugin remove %s`, then re-run `%s` to reinstall the bundled package", verr, id, reinstallHint)
	}
	pkgDir, perr := store.PackageDir(entry.ID, entry.Version)
	if perr != nil {
		return perr
	}
	installedDigest, derr := ComputeDirSHA256(pkgDir)
	if derr != nil {
		return derr
	}
	if !strings.EqualFold(installedDigest, embeddedDigest) {
		return fmt.Errorf("plugin %s is already installed at v%s (package tree sha256 %s) but that is NOT the bundled first-party package (bundled sha256 %s): refusing to reuse it or claim bundled provenance. Remove it first with `pwnterm plugin remove %s`, then re-run `%s`; or keep using the existing package with `pwnterm plugin use %s ...`", id, entry.Version, installedDigest, embeddedDigest, id, reinstallHint, id)
	}
	return nil
}

// ListCatalog returns the bundled first-party plugin catalog sorted by id.
// Test-only internal adapters (c2-mock) are excluded unless includeTest is
// true; they are never part of the user-facing catalog.
func ListCatalog(includeTest bool) ([]CatalogEntry, error) {
	var out []CatalogEntry
	entries, err := fs.ReadDir(bundledassets.Plugins, EmbeddedPluginRoot)
	if err != nil {
		return nil, fmt.Errorf("read bundled plugin catalog: %w", err)
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		info, ok, ierr := loadCatalogEntry(e.Name())
		if ierr != nil {
			return nil, ierr
		}
		if !ok {
			continue
		}
		if info.TestOnly && !includeTest {
			continue
		}
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// GetCatalogEntry returns one bundled plugin entry by id (including test-only
// entries; callers decide whether to advertise it).
func GetCatalogEntry(id string) (CatalogEntry, bool) {
	info, ok, err := loadCatalogEntry(NormalizePluginID(id))
	if err != nil || !ok {
		return CatalogEntry{}, false
	}
	return info, true
}

func loadCatalogEntry(id string) (CatalogEntry, bool, error) {
	if err := ValidateID(id); err != nil {
		return CatalogEntry{}, false, nil
	}
	raw, err := fs.ReadFile(bundledassets.Plugins, path.Join(EmbeddedPluginRoot, id, ManifestFileName))
	if err != nil {
		return CatalogEntry{}, false, nil
	}
	m, perr := ParseManifest(raw)
	if perr != nil {
		return CatalogEntry{}, false, fmt.Errorf("bundled plugin %s has an invalid manifest: %w", id, perr)
	}
	meta, hasMeta := catalogMetaByID[id]
	reqs := meta.Requirements
	if !hasMeta || len(reqs) == 0 {
		reqs = deriveCatalogRequirements(&m)
	}
	next := meta.NextPrompt
	if next == "" {
		next = NextPromptForManifest(&m, "")
	}
	action := meta.Action
	if action == "" {
		action = CatalogActionAdd
	}
	cmd := meta.Command
	if cmd == "" {
		cmd = fmt.Sprintf("pwnterm plugin add %s --task <task-ref>", m.ID)
	}
	return CatalogEntry{
		ID:           m.ID,
		Version:      m.Version,
		Name:         m.Name,
		Kind:         m.Kind,
		Description:  m.Description,
		Requirements: append([]string(nil), reqs...),
		NextPrompt:   next,
		Action:       action,
		Command:      cmd,
		TUICommand:   meta.TUICommand,
		TestOnly:     action == CatalogActionTestOnly,
	}, true, nil
}

func deriveCatalogRequirements(m *Manifest) []string {
	switch m.Kind {
	case KindPlaybook:
		return []string{"no configuration (read-only playbook content pack)"}
	case KindReport:
		return []string{"no configuration (read-only report template)"}
	}
	var reqs []string
	if m.Permissions != nil {
		for _, ref := range m.Permissions.Secrets {
			reqs = append(reqs, "secret "+ref)
		}
		for _, n := range m.Permissions.Network {
			reqs = append(reqs, "network "+n)
		}
	}
	if len(reqs) == 0 {
		reqs = append(reqs, "no configuration")
	}
	return reqs
}

// CatalogInstallHint returns the operator command that installs or sets up
// bundled plugin id (with placeholders). It is used in errors/doctor/next-step
// hints so those never point at the removed demo flow. Hidden test-only
// adapters never advertise their hidden add command: callers get the generic
// local-package hint instead.
func CatalogInstallHint(id string) string {
	entry, ok := GetCatalogEntry(id)
	if !ok || entry.TestOnly {
		return "pwnterm plugin use <dir|zip|.pwnterm-plugin> --task <task-ref>"
	}
	return entry.Command
}

// CatalogActionFor reports the catalog action for id ("add"/"setup"/"test-only")
// and whether the id is bundled at all.
func CatalogActionFor(id string) (string, bool) {
	entry, ok := GetCatalogEntry(id)
	if !ok {
		return "", false
	}
	return entry.Action, true
}

// readEmbeddedBundledManifest reads and parses the bundled manifest without
// installing it.
func readEmbeddedBundledManifest(id string) (Manifest, []byte, error) {
	raw, err := fs.ReadFile(bundledassets.Plugins, path.Join(EmbeddedPluginRoot, id, ManifestFileName))
	if err != nil {
		return Manifest{}, nil, err
	}
	m, err := ParseManifest(raw)
	if err != nil {
		return Manifest{}, nil, err
	}
	return m, raw, nil
}

// AddOptions configures `plugin add <bundled-id>`: install the bundled
// first-party package (if not already installed), sign with a local operator
// key, enable and optionally allow for a task.
type AddOptions struct {
	Store    *Store
	Platform *platform.Store
	ID       string
	TaskRef  string
	DryRun   bool
	// KeyRef selects the operator signing key (name under <home>/plugin-keys
	// or a key file path). Empty uses the persistent "default" key, which is
	// created on demand (a dry run never creates it).
	KeyRef string
	// TestOnly permits adding a test-only internal reference adapter such as
	// c2-mock. It is required for those hidden ids.
	TestOnly bool
}

// AddResult reports what `plugin add` did (or would do with DryRun).
type AddResult struct {
	Catalog           CatalogEntry `json:"catalog"`
	Entry             LockEntry    `json:"entry,omitempty"`
	Verify            VerifyReport `json:"verify,omitempty"`
	Reused            bool         `json:"reused,omitempty"`
	InstalledNow      bool         `json:"installedNow,omitempty"`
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
	KeyPath           string       `json:"keyPath,omitempty"`
	KeyID             string       `json:"keyId,omitempty"`
	KeyCreated        bool         `json:"keyCreated,omitempty"`
	KeyWouldCreate    bool         `json:"keyWouldCreate,omitempty"`
}

// EnsureAdd is the one-step bundled-plugin add flow:
//
//	install (if needed, signed with a local operator key) -> enable -> optional task allow
//
// It never reinstalls/replaces an already-installed id: an existing entry must
// match the verified bundled package tree digest (provenance), then is enabled
// if needed and (with --task) granted. Installs go through Store.Install with
// its mandatory hash, manifest/file/compat and signature verification; the
// signing key is a persistent local operator key under <home>/plugin-keys
// (default "default", auto-created on first real add), never an official key
// (official=false), and the public key is recorded in the lockfile so
// Store.Verify re-verifies the signature later.
//
// c2-caldera/c2-sliver require real configuration and are refused here with a
// `plugin setup ...` hint. c2-mock is test-only: hidden from the catalog and
// requires opts.TestOnly. The task reference is validated BEFORE any mutation.
func EnsureAdd(ctx context.Context, opts AddOptions) (AddResult, error) {
	var res AddResult
	if opts.Store == nil {
		return res, fmt.Errorf("plugin store is required")
	}
	id := NormalizePluginID(opts.ID)
	entryInfo, ok := GetCatalogEntry(id)
	if !ok {
		return res, fmt.Errorf("unknown bundled plugin %q — run `pwnterm plugin catalog` to list the bundled first-party plugins", opts.ID)
	}
	res.Catalog = entryInfo
	res.TaskRef = strings.TrimSpace(opts.TaskRef)
	res.DryRun = opts.DryRun
	home := opts.Store.Layout().Home

	if entryInfo.Action == CatalogActionSetup {
		return res, fmt.Errorf("bundled plugin %s needs real configuration and is not installed by `plugin add`: run `%s`", id, entryInfo.Command)
	}
	if entryInfo.TestOnly && !opts.TestOnly {
		// Hidden internal adapters are not advertised: without the explicit
		// hidden --test-only flag they look like any unknown bundled id (no
		// c2-mock / --test-only hint is printed).
		return res, fmt.Errorf("unknown bundled plugin %q — run `pwnterm plugin catalog` to list the bundled first-party plugins", opts.ID)
	}

	// Task validation FIRST, before any install/enable/grant/key creation.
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

	_, gerr := opts.Store.Get(id)
	installed := gerr == nil
	if gerr != nil && !isNotInstalledErr(gerr) {
		return res, gerr
	}
	if installed {
		// Same-id package already installed: it is only the bundled plugin when
		// its verified package tree matches the embedded digest. A different
		// same-id package is refused (never reused, never replaced).
		if perr := verifyBundledProvenance(opts.Store, id); perr != nil {
			return res, perr
		}
	}

	if opts.DryRun {
		if installed {
			out, err := applyInstalledUse(ctx, opts.Store, opts.Platform, id, task, res.TaskRef, true)
			res.Entry = out.Entry
			res.Verify = out.Verify
			res.Reused = true
			res.Plan = append([]string{"already installed: " + id + " v" + out.Entry.Version + " — would NOT reinstall (no replace); would verify and reuse"}, out.Plan...)
			res.Surfaces = AvailableSurfaces(&out.Manifest, res.TaskRef)
			res.NextPrompt = NextPromptForManifest(&out.Manifest, res.TaskRef)
			res.KeyID = out.Entry.SignerKeyID
			res.AuthBlocked = out.AuthBlocked
			res.AuthBlockedReason = out.AuthBlockedReason
			if err != nil {
				return res, err
			}
			res.NextCommand = fmt.Sprintf("pwnterm plugin add %s --task %s", id, firstNonEmpty(res.TaskRef, "<task-ref>"))
			return res, nil
		}
		keyInfo, kerr := PrepareOperatorSigningKey(home, opts.KeyRef, false)
		if kerr != nil {
			return res, kerr
		}
		res.KeyPath = keyInfo.Path
		res.KeyID = keyInfo.KeyID
		res.KeyWouldCreate = keyInfo.WouldCreate
		keyPlan := fmt.Sprintf("would sign the bundled manifest with the local operator key %s (fingerprint %s; official=false; provenance = bundled catalog)", keyInfo.Path, firstNonEmpty(keyInfo.KeyID, "<new key>"))
		if keyInfo.WouldCreate {
			keyPlan = fmt.Sprintf("would generate the local operator signing key %s (auto-created default key; editable via --key) and sign the bundled manifest (official=false; provenance = bundled catalog)", keyInfo.Path)
		}
		res.DryRun = true
		res.Plan = []string{
			fmt.Sprintf("would install bundled plugin %s v%s (%s); offline, no repo files", entryInfo.ID, entryInfo.Version, entryInfo.Kind),
			keyPlan,
			"would verify the signature + hashes + lockfile, then would enable the plugin",
		}
		if task != nil {
			res.Plan = append(res.Plan, fmt.Sprintf("would allow plugin %s for task %s (task.allowedPlugins)", id, taskLabel(task)))
		} else {
			res.Plan = append(res.Plan, "no --task: plugin would be enabled but NOT authorized for any task")
		}
		pkg := &Manifest{ID: entryInfo.ID, Kind: entryInfo.Kind}
		if m, _, merr := readEmbeddedBundledManifest(id); merr == nil {
			pkg = &m
		}
		res.Surfaces = AvailableSurfaces(pkg, res.TaskRef)
		res.NextPrompt = NextPromptForManifest(pkg, res.TaskRef)
		if res.TaskRef == "" {
			res.NextCommand = fmt.Sprintf("pwnterm plugin add %s --task <task-ref>", id)
		}
		return res, nil
	}

	if installed {
		// Idempotent reuse: never reinstall/replace; verify, enable, grant.
		out, err := applyInstalledUse(ctx, opts.Store, opts.Platform, id, task, res.TaskRef, false)
		res.Entry = out.Entry
		res.Verify = out.Verify
		res.Reused = true
		res.AlreadyEnabled = out.AlreadyEnabled
		res.EnabledNow = out.EnabledNow
		res.TaskGranted = out.TaskGranted
		res.AlreadyAuthorized = out.AlreadyAuthorized
		res.AuthBlocked = out.AuthBlocked
		res.AuthBlockedReason = out.AuthBlockedReason
		res.KeyID = out.Entry.SignerKeyID
		res.Surfaces = AvailableSurfaces(&out.Manifest, res.TaskRef)
		res.NextPrompt = NextPromptForManifest(&out.Manifest, res.TaskRef)
		if err != nil {
			return res, err
		}
		res.NextCommand = addNextCommand(&out.Manifest, id, res.TaskRef)
		_ = opts.Store.AppendAudit("add", res.Entry, map[string]any{"reused": true, "taskRef": res.TaskRef, "enabledNow": res.EnabledNow, "taskGranted": res.TaskGranted})
		return res, nil
	}

	// Fresh install from the bundled catalog. Prepare (or create) the local
	// operator signing key first; this is a write, so it happens only after all
	// read-only validation above succeeded.
	keyInfo, kerr := PrepareOperatorSigningKey(home, opts.KeyRef, true)
	if kerr != nil {
		return res, kerr
	}

	tmpRoot, terr := os.MkdirTemp("", "pwnterm-add-"+id+"-*")
	if terr != nil {
		return res, fmt.Errorf("create add staging directory: %w", terr)
	}
	defer os.RemoveAll(tmpRoot)
	pkgDir := filepath.Join(tmpRoot, id)
	if _, xerr := extractBundledFiles(id, pkgDir); xerr != nil {
		return res, fmt.Errorf("extract bundled plugin %s: %w", id, xerr)
	}
	digest, herr := ComputeDirSHA256(pkgDir)
	if herr != nil {
		return res, fmt.Errorf("hash bundled plugin %s: %w", id, herr)
	}
	manifestBytes, rerr := os.ReadFile(filepath.Join(pkgDir, ManifestFileName))
	if rerr != nil {
		return res, fmt.Errorf("read bundled plugin manifest: %w", rerr)
	}
	sig := SignManifestEd25519(keyInfo.PrivateKey, manifestBytes)
	installRes, ierr := opts.Store.Install(ctx, InstallOptions{
		Source:          pkgDir,
		SHA256:          digest,
		Signature:       sig,
		TrustedKeys:     []TrustedKey{keyInfo.PublicKey},
		SourceLabel:     "bundled:" + id,
		SourceTypeLabel: "bundled",
	})
	if ierr != nil {
		return res, fmt.Errorf("install bundled plugin %s: %w", id, ierr)
	}
	res.InstalledNow = true
	res.KeyPath = keyInfo.Path
	res.KeyID = keyInfo.KeyID
	res.KeyCreated = keyInfo.Created
	res.Entry = installRes.Entry
	_ = opts.Store.AppendAudit("install", installRes.Entry, map[string]any{"sourceType": "bundled", "bundled": true, "keyId": keyInfo.KeyID, "keyCreated": keyInfo.Created, "keyPath": keyInfo.Path})

	entry, eerr := opts.Store.SetEnabled(id, true)
	if eerr != nil {
		return res, fmt.Errorf("enable bundled plugin %s: %w", id, eerr)
	}
	res.Entry = entry
	res.EnabledNow = true
	_ = opts.Store.AppendAudit("enable", entry, map[string]any{"via": "plugin add"})

	// Prove the recorded local operator signer re-verifies right away.
	report, verr := opts.Store.Verify(id)
	res.Verify = report
	if verr != nil {
		return res, fmt.Errorf("installed bundled plugin %s failed post-install verification: %w", id, verr)
	}

	if task != nil {
		if _, gerr := GrantPluginForTask(ctx, opts.Platform, opts.Store, id, res.TaskRef); gerr != nil {
			return res, fmt.Errorf("grant bundled plugin %s to task %s: %w", id, res.TaskRef, gerr)
		}
		res.TaskGranted = true
		_ = opts.Store.AppendAudit("task_allow", entry, map[string]any{"taskRef": res.TaskRef, "via": "plugin add"})
		// Re-load the task: the copy loaded before the grant has a stale
		// AllowedPlugins list and would make the post-grant check fail.
		if fresh, ferr := opts.Platform.GetTask(ctx, res.TaskRef); ferr == nil {
			task = &fresh
		}
		if aerr := opts.Store.PluginAuthorizedForTask(id, *task); aerr != nil {
			res.AuthBlocked = true
			res.AuthBlockedReason = aerr.Error()
			return res, fmt.Errorf("bundled plugin %s installed and enabled, but NOT authorized for task %s: %w — run `pwnterm plugin task restrict %s --clear` (or `pwnterm plugin task restrict %s %s`)", id, res.TaskRef, aerr, id, id, res.TaskRef)
		}
	}
	if updated, uerr := opts.Store.Get(id); uerr == nil {
		res.Entry = updated
	}
	res.Surfaces = AvailableSurfaces(&installRes.Manifest, res.TaskRef)
	res.NextPrompt = NextPromptForManifest(&installRes.Manifest, res.TaskRef)
	res.NextCommand = addNextCommand(&installRes.Manifest, id, res.TaskRef)
	_ = opts.Store.AppendAudit("add", res.Entry, map[string]any{"reused": false, "taskRef": res.TaskRef, "keyId": keyInfo.KeyID, "keyCreated": keyInfo.Created, "taskGranted": res.TaskGranted})
	return res, nil
}

func addNextCommand(m *Manifest, id, taskRef string) string {
	if strings.TrimSpace(taskRef) == "" {
		return fmt.Sprintf("pwnterm plugin use %s --task <task-ref>", id)
	}
	if m != nil && m.Kind == KindReport {
		return fmt.Sprintf("pwnterm plugin render %s --task %s", id, taskRef)
	}
	return ""
}

func isNotInstalledErr(err error) bool {
	return errors.Is(err, ErrNotInstalled)
}
