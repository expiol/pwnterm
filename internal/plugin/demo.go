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
	"github.com/expiol/pwnterm/internal/plugin/demoassets"
)

// EmbeddedDemoRoot is the directory prefix of the embedded demo catalog.
const EmbeddedDemoRoot = "plugins"

// DemoInfo is one embedded demo package. Demos are copied into the pwnterm
// binary (internal/plugin/demoassets) so `plugin examples|demo` work from any
// installation without repo files, network access, or a particular CWD.
type DemoInfo struct {
	ID           string   `json:"id"`
	Version      string   `json:"version"`
	Name         string   `json:"name"`
	Kind         Kind     `json:"kind"`
	Description  string   `json:"description"`
	Requirements []string `json:"requirements"`
	NextPrompt   string   `json:"nextPrompt,omitempty"`
	// SuggestedCommand is the exact one-step command (with a <task-ref>
	// placeholder) to install+enable+authorize this demo.
	SuggestedCommand string `json:"suggestedCommand"`
}

type demoMeta struct {
	Requirements []string
	NextPrompt   string
}

// demoMetaByID carries the human requirements/next-step hints that cannot be
// derived mechanically from the manifest. Every embedded demo must have an
// entry; TestEmbeddedDemoAssetsMatchExamples enforces that.
var demoMetaByID = map[string]demoMeta{
	"mcp-cve-kb": {
		Requirements: []string{
			"no configuration (offline bundled CVE fixture)",
			"builtin stdio adapter: no third-party binary, no sandbox, no network",
		},
		NextPrompt: "ask the agent to call `mcp__mcp-cve-kb__lookup-cve` with {\"cve\":\"CVE-2021-44228\"} (or `mcp__mcp-cve-kb__search-cves` with {\"query\":\"log4j\"})",
	},
	"c2-mock": {
		Requirements: []string{
			"no configuration (deterministic in-memory mock; opens no network)",
		},
		NextPrompt: "ask the agent to run `c2_list_sessions` (c2_task_execute / c2_task_stop still require live per-call operator approval)",
	},
	"c2-caldera": {
		Requirements: []string{
			"env CALDERA_API_KEY (required)",
			"env CALDERA_URL (optional; defaults to http://<permissions.network entry>)",
			"network 127.0.0.1:8888 allowlisted in the manifest (edit the manifest for a remote Caldera)",
		},
		NextPrompt: "export CALDERA_API_KEY=... (and optionally CALDERA_URL=...), then ask the agent to run `c2_list_sessions`",
	},
	"c2-sliver": {
		Requirements: []string{
			"env SLIVER_CONFIG (required; path to a Sliver operator .cfg JSON)",
			"env SLIVER_BRIDGE_URL (optional; defaults to http://<permissions.network entry>)",
			"env SLIVER_BRIDGE_TOKEN (optional bearer token)",
			"network 127.0.0.1:8080 allowlisted in the manifest (your HTTP/JSON bridge)",
		},
		NextPrompt: "export SLIVER_CONFIG=/path/to/sliver.cfg (and SLIVER_BRIDGE_URL/TOKEN as needed), then ask the agent to run `c2_list_sessions`",
	},
	"playbook-authz-review": {
		Requirements: []string{
			"no configuration (read-only playbook content pack)",
		},
		NextPrompt: "ask the agent to load the skill `plugin:playbook-authz-review`",
	},
	"report-executive-brief": {
		Requirements: []string{
			"no configuration (read-only report template)",
		},
		NextPrompt: "operator action: run `pwnterm plugin render report-executive-brief --task <task-ref>` — report packs are rendered by the operator CLI, not by the agent",
	},
}

// extractDemoFiles writes the embedded demo package <id> into destDir. Every
// file comes from the binary's embedded FS; nothing is read from the repo or
// the working directory.
func extractDemoFiles(id, destDir string) (int, error) {
	if err := ValidateID(id); err != nil {
		return 0, err
	}
	root := path.Join(EmbeddedDemoRoot, id)
	info, err := fs.Stat(demoassets.Plugins, root)
	if err != nil || !info.IsDir() {
		return 0, fmt.Errorf("%w: %s", ErrNotInstalled, id)
	}
	count := 0
	err = fs.WalkDir(demoassets.Plugins, root, func(p string, d fs.DirEntry, werr error) error {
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
		data, derr := fs.ReadFile(demoassets.Plugins, p)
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

// ExtractDemo writes the embedded demo package <id> into destDir. It is
// exported for tests and for future tooling; production installs go through
// EnsureDemo so the signature/verification/lockfile path is always used.
func ExtractDemo(id, destDir string) error {
	_, err := extractDemoFiles(NormalizePluginID(id), destDir)
	return err
}

// EmbeddedDemoSHA256 returns the deterministic package-tree digest (the same
// pwnterm-plugin-dir-v1 value ComputeDirSHA256 returns for an extracted copy)
// of the embedded demo package <id>. It hashes the embedded FS directly, with
// no temp directory, so EnsureDemo can compare an already-installed package
// against the embedded catalog before claiming embedded-demo provenance.
func EmbeddedDemoSHA256(id string) (string, error) {
	id = NormalizePluginID(id)
	if err := ValidateID(id); err != nil {
		return "", err
	}
	root := path.Join(EmbeddedDemoRoot, id)
	info, err := fs.Stat(demoassets.Plugins, root)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("%w: %s", ErrNotInstalled, id)
	}
	type fileDigest struct{ rel, sha string }
	var files []fileDigest
	err = fs.WalkDir(demoassets.Plugins, root, func(p string, d fs.DirEntry, werr error) error {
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
		data, derr := fs.ReadFile(demoassets.Plugins, p)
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

// verifyEmbeddedDemoProvenance refuses to treat an already-installed package
// as the embedded demo when its verified package-tree digest differs from the
// embedded demo digest. It never mutates state, never reinstalls, and never
// claims embedded-catalog provenance for a different package.
func verifyEmbeddedDemoProvenance(store *Store, id string) error {
	embeddedDigest, eerr := EmbeddedDemoSHA256(id)
	if eerr != nil {
		return eerr
	}
	entry, gerr := store.Get(id)
	if gerr != nil {
		return gerr
	}
	if _, verr := store.Verify(id); verr != nil {
		return fmt.Errorf("%w: run `pwnterm plugin remove %s` then `pwnterm plugin demo %s` to reinstall from the embedded catalog", verr, id, id)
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
		return fmt.Errorf("plugin %s is already installed at v%s (package tree sha256 %s) but that is NOT the embedded demo package (embedded demo sha256 %s): refusing to reuse it or claim embedded-catalog provenance. Remove it first with `pwnterm plugin remove %s`, then re-run `pwnterm plugin demo %s`; or keep using the existing package with `pwnterm plugin use %s ...`", id, entry.Version, installedDigest, embeddedDigest, id, id, id)
	}
	return nil
}

// ListDemos returns the embedded demo catalog sorted by id.
func ListDemos() ([]DemoInfo, error) {
	var demos []DemoInfo
	entries, err := fs.ReadDir(demoassets.Plugins, EmbeddedDemoRoot)
	if err != nil {
		return nil, fmt.Errorf("read embedded demo catalog: %w", err)
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		info, ok, ierr := loadDemo(e.Name())
		if ierr != nil {
			return nil, ierr
		}
		if ok {
			demos = append(demos, info)
		}
	}
	sort.Slice(demos, func(i, j int) bool { return demos[i].ID < demos[j].ID })
	return demos, nil
}

// GetDemo returns one embedded demo by id.
func GetDemo(id string) (DemoInfo, bool) {
	info, ok, err := loadDemo(NormalizePluginID(id))
	if err != nil || !ok {
		return DemoInfo{}, false
	}
	return info, true
}

func loadDemo(id string) (DemoInfo, bool, error) {
	if err := ValidateID(id); err != nil {
		return DemoInfo{}, false, nil
	}
	raw, err := fs.ReadFile(demoassets.Plugins, path.Join(EmbeddedDemoRoot, id, ManifestFileName))
	if err != nil {
		return DemoInfo{}, false, nil
	}
	m, perr := ParseManifest(raw)
	if perr != nil {
		return DemoInfo{}, false, fmt.Errorf("embedded demo %s has an invalid manifest: %w", id, perr)
	}
	meta, hasMeta := demoMetaByID[id]
	reqs := meta.Requirements
	if !hasMeta || len(reqs) == 0 {
		reqs = deriveDemoRequirements(&m)
	}
	next := meta.NextPrompt
	if next == "" {
		next = NextPromptForManifest(&m, "")
	}
	return DemoInfo{
		ID:               m.ID,
		Version:          m.Version,
		Name:             m.Name,
		Kind:             m.Kind,
		Description:      m.Description,
		Requirements:     append([]string(nil), reqs...),
		NextPrompt:       next,
		SuggestedCommand: fmt.Sprintf("pwnterm plugin demo %s --task <task-ref>", m.ID),
	}, true, nil
}

func deriveDemoRequirements(m *Manifest) []string {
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

// DemoOptions configures EnsureDemo.
type DemoOptions struct {
	Store    *Store
	Platform *platform.Store
	ID       string
	TaskRef  string
	DryRun   bool
}

// DemoResult reports what `plugin demo` did (or would do with DryRun).
type DemoResult struct {
	Demo              DemoInfo     `json:"demo"`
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
	SignatureLocal    bool         `json:"signatureLocal,omitempty"`
}

// EnsureDemo is the one-step embedded demo flow:
//
//	install (if needed) -> enable -> optional task allow
//
// It never reinstalls/replaces an already-installed id: an existing entry is
// verified, enabled if needed, and (with --task) granted. All installs go
// through Store.Install with its mandatory hash, file, compat and signature
// verification; the embedded demo manifest is signed at install time with a
// fresh ephemeral local Ed25519 key and the public key is recorded in the
// lockfile so Store.Verify re-verifies the signature later. The operator is
// told that the signer is a local demo key (official=false) and that package
// provenance is the embedded catalog.
//
// The task reference is validated BEFORE any mutation: a typo in --task fails
// without installing, enabling or granting anything.
func EnsureDemo(ctx context.Context, opts DemoOptions) (DemoResult, error) {
	var res DemoResult
	if opts.Store == nil {
		return res, fmt.Errorf("plugin store is required")
	}
	id := NormalizePluginID(opts.ID)
	demo, ok := GetDemo(id)
	if !ok {
		return res, fmt.Errorf("unknown demo %q — run `pwnterm plugin examples` to list the embedded demos", opts.ID)
	}
	res.Demo = demo
	res.TaskRef = strings.TrimSpace(opts.TaskRef)
	res.DryRun = opts.DryRun

	// Task validation FIRST, before any install/enable/grant.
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
		// Same-id package already installed: it is only the embedded demo when
		// its verified package tree matches the embedded demo digest. A
		// different same-id package is refused (never treated as embedded, and
		// never replaced).
		if perr := verifyEmbeddedDemoProvenance(opts.Store, id); perr != nil {
			return res, perr
		}
	}

	if opts.DryRun {
		if installed {
			out, err := applyInstalledUse(ctx, opts.Store, opts.Platform, id, task, res.TaskRef, true)
			res.Entry = out.Entry
			res.Verify = out.Verify
			res.Reused = true
			res.DryRun = true
			res.Plan = append([]string{"already installed: " + id + " v" + out.Entry.Version + " — would NOT reinstall (no replace); would verify and reuse"}, out.Plan...)
			res.Surfaces = AvailableSurfaces(&out.Manifest, res.TaskRef)
			res.NextPrompt = NextPromptForManifest(&out.Manifest, res.TaskRef)
			res.AuthBlocked = out.AuthBlocked
			res.AuthBlockedReason = out.AuthBlockedReason
			if err != nil {
				return res, err
			}
			res.NextCommand = fmt.Sprintf("pwnterm plugin demo %s --task %s", id, firstNonEmpty(res.TaskRef, "<task-ref>"))
			return res, nil
		}
		res.DryRun = true
		res.Plan = []string{
			fmt.Sprintf("would install demo %s v%s (%s) from the embedded catalog; offline, no repo files", demo.ID, demo.Version, demo.Kind),
			"would sign the embedded manifest with a fresh ephemeral local Ed25519 demo key (official=false; provenance = embedded catalog)",
			"would verify the signature + hashes + lockfile, then would enable the plugin",
		}
		if task != nil {
			res.Plan = append(res.Plan, fmt.Sprintf("would allow plugin %s for task %s (task.allowedPlugins)", id, taskLabel(task)))
		} else {
			res.Plan = append(res.Plan, "no --task: plugin would be enabled but NOT authorized for any task")
		}
		pkg := &Manifest{ID: demo.ID, Kind: demo.Kind}
		// Build a surface hint from the embedded manifest without installing.
		if m, raw, merr := readEmbeddedDemoManifest(id); merr == nil {
			_ = raw
			pkg = &m
		}
		res.Surfaces = AvailableSurfaces(pkg, res.TaskRef)
		res.NextPrompt = NextPromptForManifest(pkg, res.TaskRef)
		if res.TaskRef == "" {
			res.NextCommand = fmt.Sprintf("pwnterm plugin demo %s --task <task-ref>", id)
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
		res.Surfaces = AvailableSurfaces(&out.Manifest, res.TaskRef)
		res.NextPrompt = NextPromptForManifest(&out.Manifest, res.TaskRef)
		if err != nil {
			return res, err
		}
		res.NextCommand = demoNextCommand(&out.Manifest, id, res.TaskRef)
		_ = opts.Store.AppendAudit("demo", res.Entry, map[string]any{"reused": true, "taskRef": res.TaskRef, "enabledNow": res.EnabledNow, "taskGranted": res.TaskGranted})
		return res, nil
	}

	// Fresh install from the embedded catalog. Store.Install is the ONLY write
	// path: mandatory SHA-256 digest, manifest/file validation, signature
	// verification, compat range and lockfile update all still apply.
	tmpRoot, terr := os.MkdirTemp("", "pwnterm-demo-"+id+"-*")
	if terr != nil {
		return res, fmt.Errorf("create demo staging directory: %w", terr)
	}
	defer os.RemoveAll(tmpRoot)
	pkgDir := filepath.Join(tmpRoot, id)
	if _, xerr := extractDemoFiles(id, pkgDir); xerr != nil {
		return res, fmt.Errorf("extract embedded demo %s: %w", id, xerr)
	}
	digest, herr := ComputeDirSHA256(pkgDir)
	if herr != nil {
		return res, fmt.Errorf("hash embedded demo %s: %w", id, herr)
	}
	manifestBytes, rerr := os.ReadFile(filepath.Join(pkgDir, ManifestFileName))
	if rerr != nil {
		return res, fmt.Errorf("read embedded demo manifest: %w", rerr)
	}
	// Ephemeral local demo key: generated per install, never persisted, never
	// an official key. The matching public key is passed as a trusted key and
	// recorded in the lockfile (SignerPublicKey) so Verify re-verifies the
	// retained signature later.
	pub, priv, kerr := GenerateSigningKey()
	if kerr != nil {
		return res, fmt.Errorf("generate ephemeral demo signing key: %w", kerr)
	}
	sig := SignManifestEd25519(priv, manifestBytes)
	installRes, ierr := opts.Store.Install(ctx, InstallOptions{
		Source:      pkgDir,
		SHA256:      digest,
		Signature:   sig,
		TrustedKeys: []TrustedKey{TrustedKeyFromEd25519(pub)},
	})
	if ierr != nil {
		return res, fmt.Errorf("install embedded demo %s: %w", id, ierr)
	}
	res.InstalledNow = true
	res.SignatureLocal = true
	res.Entry = installRes.Entry
	_ = opts.Store.AppendAudit("install", installRes.Entry, map[string]any{"sourceType": "embedded-demo", "ephemeralDemoKey": true})

	entry, eerr := opts.Store.SetEnabled(id, true)
	if eerr != nil {
		return res, fmt.Errorf("enable embedded demo %s: %w", id, eerr)
	}
	res.Entry = entry
	res.EnabledNow = true
	_ = opts.Store.AppendAudit("enable", entry, map[string]any{"via": "plugin demo"})

	// Prove the recorded ephemeral signer public key re-verifies right away.
	report, verr := opts.Store.Verify(id)
	res.Verify = report
	if verr != nil {
		return res, fmt.Errorf("installed demo %s failed post-install verification: %w", id, verr)
	}

	if task != nil {
		if _, gerr := GrantPluginForTask(ctx, opts.Platform, opts.Store, id, res.TaskRef); gerr != nil {
			return res, fmt.Errorf("grant demo %s to task %s: %w", id, res.TaskRef, gerr)
		}
		res.TaskGranted = true
		_ = opts.Store.AppendAudit("task_allow", entry, map[string]any{"taskRef": res.TaskRef, "via": "plugin demo"})
		// Re-load the task: the copy loaded before the grant has a stale
		// AllowedPlugins list and would make the post-grant check fail.
		if fresh, ferr := opts.Platform.GetTask(ctx, res.TaskRef); ferr == nil {
			task = &fresh
		}
		if aerr := opts.Store.PluginAuthorizedForTask(id, *task); aerr != nil {
			res.AuthBlocked = true
			res.AuthBlockedReason = aerr.Error()
			return res, fmt.Errorf("demo %s installed and enabled, but NOT authorized for task %s: %w — run `pwnterm plugin task restrict %s --clear` (or `pwnterm plugin task restrict %s %s`)", id, res.TaskRef, aerr, id, id, res.TaskRef)
		}
	}
	if updated, uerr := opts.Store.Get(id); uerr == nil {
		res.Entry = updated
	}
	res.Surfaces = AvailableSurfaces(&installRes.Manifest, res.TaskRef)
	res.NextPrompt = NextPromptForManifest(&installRes.Manifest, res.TaskRef)
	res.NextCommand = demoNextCommand(&installRes.Manifest, id, res.TaskRef)
	_ = opts.Store.AppendAudit("demo", res.Entry, map[string]any{"reused": false, "taskRef": res.TaskRef, "ephemeralDemoKey": true, "taskGranted": res.TaskGranted})
	return res, nil
}

func demoNextCommand(m *Manifest, id, taskRef string) string {
	if strings.TrimSpace(taskRef) == "" {
		return fmt.Sprintf("pwnterm plugin use %s --task <task-ref>", id)
	}
	if m != nil && m.Kind == KindReport {
		return fmt.Sprintf("pwnterm plugin render %s --task %s", id, taskRef)
	}
	return ""
}

func readEmbeddedDemoManifest(id string) (Manifest, []byte, error) {
	raw, err := fs.ReadFile(demoassets.Plugins, path.Join(EmbeddedDemoRoot, id, ManifestFileName))
	if err != nil {
		return Manifest{}, nil, err
	}
	m, err := ParseManifest(raw)
	if err != nil {
		return Manifest{}, nil, err
	}
	return m, raw, nil
}

func isNotInstalledErr(err error) bool {
	return errors.Is(err, ErrNotInstalled)
}
