package plugin

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/storage"
)

// Real C2 setup wizard core (design v3.5.1).
//
// `plugin setup c2-caldera` / `plugin setup c2-sliver` take the bundled
// first-party manifest, rewrite permissions.network to the operator's real
// endpoint host:port, sign with a local operator key (default "default",
// auto-created on first use), install via Store.Install (same hash/file/
// compat/signature gates), enable and optionally allow a task.
//
// Secret values (Caldera API key, optional Sliver bridge token) are never
// written to the manifest, lockfile, audit log, output or errors. They are
// stored in the operator plugin-env store (<home>/plugin-env/<id>.env, 0600)
// unless --no-store, and are only printed as placeholder export hints.
const (
	// C2CalderaID is the bundled Caldera adapter plugin id.
	C2CalderaID = "c2-caldera"
	// C2SliverID is the bundled Sliver adapter plugin id.
	C2SliverID = "c2-sliver"
)

// SetupEndpoint is a validated C2 endpoint derived from an operator URL.
type SetupEndpoint struct {
	// HostPort is the canonical host:port written to permissions.network.
	HostPort string
	// URL is the normalized scheme://host:port form (no credentials, query or
	// fragment). It is safe to display/store.
	URL string
	// Scheme is "http" or "https".
	Scheme string
	// Loopback reports whether the endpoint is a loopback host (only loopback
	// endpoints may use plain http).
	Loopback bool
}

// ValidateSetupURL validates an operator-supplied C2 endpoint with the same
// policy the adapters enforce at runtime:
//   - http(s) only; https required for non-loopback hosts; loopback http OK;
//   - no embedded credentials, no query string, no fragment;
//   - host:port is canonicalized (IPv6 bracketed); default ports 443/80 apply;
//   - unspecified / metadata / link-local / multicast literal addresses rejected.
//
// The returned URL contains only scheme://host:port (never userinfo/query).
func ValidateSetupURL(raw string) (SetupEndpoint, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return SetupEndpoint{}, fmt.Errorf("URL is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return SetupEndpoint{}, fmt.Errorf("invalid URL (value not shown)")
	}
	if u.User != nil {
		return SetupEndpoint{}, fmt.Errorf("URL must not embed credentials; pass the API key/token as a secret instead")
	}
	if u.RawQuery != "" {
		return SetupEndpoint{}, fmt.Errorf("URL must not contain a query string")
	}
	if u.Fragment != "" {
		return SetupEndpoint{}, fmt.Errorf("URL must not contain a fragment")
	}
	if p := strings.TrimSpace(u.Path); p != "" && p != "/" {
		return SetupEndpoint{}, fmt.Errorf("URL must not contain a path: the adapter derives its API paths from the endpoint host:port")
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "http", "https":
	default:
		return SetupEndpoint{}, fmt.Errorf("URL must be http(s) (got scheme %q)", u.Scheme)
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return SetupEndpoint{}, fmt.Errorf("URL must include a host")
	}
	if host == "0.0.0.0" || host == "::" || isMetadataHost(host) {
		return SetupEndpoint{}, fmt.Errorf("URL host is not allowed (unspecified or metadata address)")
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
			return SetupEndpoint{}, fmt.Errorf("URL host is not allowed (unspecified/link-local/multicast address)")
		}
	}
	port := u.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	} else if p, perr := strconv.Atoi(port); perr != nil || p < 1 || p > 65535 {
		return SetupEndpoint{}, fmt.Errorf("URL has an invalid port")
	}
	loopback := isLoopbackHost(host)
	if scheme == "http" && !loopback {
		return SetupEndpoint{}, fmt.Errorf("https is required for non-loopback endpoints (plain http is allowed only for loopback)")
	}
	hostPort := net.JoinHostPort(host, port)
	return SetupEndpoint{
		HostPort: hostPort,
		URL:      scheme + "://" + hostPort,
		Scheme:   scheme,
		Loopback: loopback,
	}, nil
}

// ResolveSliverConfigPath expands a leading "~/" (or bare "~") to the
// operator's OS home directory and forces an absolute, cleaned path. Adapters
// are launched with a private working directory and HOME, so a relative or
// tilde SLIVER_CONFIG would otherwise fail with ENOENT at adapter launch. The
// path is resolved against the caller's cwd at setup time and that absolute
// path is what gets validated and stored.
func ResolveSliverConfigPath(path string) (string, error) {
	return resolveSliverConfigPath("", path, false)
}

// ResolveSliverConfigPathIn is ResolveSliverConfigPath resolved against an
// explicit base directory (the session cwd, e.g. App.config.Cwd) when path is
// relative. When resolveSymlinks is requested (the agent plugin_install path),
// an existing target is canonicalized with filepath.EvalSymlinks so the
// approval card, approval ticket fingerprint and the SLIVER_CONFIG written by
// SetupC2Sliver all use the same absolute path. If the file does not exist the
// cleaned absolute path is returned and validation reports a generic error.
func ResolveSliverConfigPathIn(cwd, path string, resolveSymlinks bool) (string, error) {
	return resolveSliverConfigPath(cwd, path, resolveSymlinks)
}

func resolveSliverConfigPath(cwd, path string, resolveSymlinks bool) (string, error) {
	p := strings.TrimSpace(path)
	if p == "" {
		return "", fmt.Errorf("sliver operator config path is empty")
	}
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		home := storage.UserHomeDir()
		if strings.TrimSpace(home) == "" {
			return "", fmt.Errorf("cannot resolve ~ in the Sliver operator config path: operator home directory is unavailable")
		}
		if p == "~" {
			p = home
		} else {
			p = filepath.Join(home, p[2:])
		}
	}
	if !filepath.IsAbs(p) {
		base := strings.TrimSpace(cwd)
		if base == "" {
			abs, aerr := filepath.Abs(p)
			if aerr != nil {
				return "", fmt.Errorf("resolve Sliver operator config path: %w", aerr)
			}
			p = abs
		} else {
			p = filepath.Join(base, p)
		}
	}
	p = filepath.Clean(p)
	if resolveSymlinks {
		if resolved, eerr := filepath.EvalSymlinks(p); eerr == nil {
			p = resolved
		}
	}
	return p, nil
}

// ValidateSliverConfigFile reads and structurally validates a Sliver operator
// .cfg JSON (lhost/lport + PEM certificate/key material) with the same rules
// the c2-sliver adapter and doctor use. Errors never echo the path or content
// (the value could be inline JSON containing secrets).
func ValidateSliverConfigFile(path string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return fmt.Errorf("sliver operator config path is empty")
	}
	info, serr := os.Stat(path)
	if serr != nil {
		return fmt.Errorf("sliver operator config is not a readable file (value not shown; it may be missing or inline JSON)")
	}
	if info.IsDir() {
		return fmt.Errorf("sliver operator config path is a directory, not the .cfg file (value not shown)")
	}
	raw, rerr := os.ReadFile(path)
	if rerr != nil {
		return fmt.Errorf("sliver operator config is not readable (value not shown)")
	}
	if err := validateSliverOperatorConfigLocal(raw); err != nil {
		return fmt.Errorf("not a valid Sliver operator config: %w", err)
	}
	return nil
}

// SetupC2Options configures SetupC2Caldera / SetupC2Sliver. Secret values are
// passed in already-resolved by the caller (hidden prompt, --api-key-env,
// --api-key-stdin, or an existing stored value) and are never returned.
type SetupC2Options struct {
	Store    *Store
	Platform *platform.Store
	// TaskRef, when non-empty, is validated BEFORE any mutation and allowed
	// for the plugin after enable.
	TaskRef string
	DryRun  bool
	// KeyRef selects the operator signing key (name/path); empty uses the
	// persistent "default" key, auto-created when absent.
	KeyRef string
	// URL is the Caldera URL for c2-caldera (--url).
	URL string
	// ConfigPath and BridgeURL are the c2-sliver inputs (--config, --bridge-url).
	ConfigPath string
	BridgeURL  string
	// APIKey is the Caldera API key value to persist (empty = none provided).
	APIKey string
	// BridgeToken is the optional Sliver bridge bearer token to persist.
	BridgeToken string
	// NoStore disables writing the operator plugin-env file (--no-store); the
	// result then prints export hints instead.
	NoStore bool
	// Env overrides os.Getenv for env-presence warnings (tests).
	Env func(string) string
	// Home overrides the operator home for the signing-key/env store (tests).
	Home string
	// Now overrides audit-ish timestamps (tests); currently unused by core.
	Now time.Time
}

// SetupResult reports what `plugin setup` did (or would do with DryRun). It
// never contains secret values (only variable names, paths and states).
type SetupResult struct {
	ID                string       `json:"id"`
	Version           string       `json:"version"`
	Kind              Kind         `json:"kind"`
	Name              string       `json:"name"`
	Endpoint          string       `json:"endpoint"`    // host:port in permissions.network
	EndpointURL       string       `json:"endpointUrl"` // normalized scheme://host:port (no credentials)
	ConfigPath        string       `json:"configPath,omitempty"`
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
	KeyPath           string       `json:"keyPath,omitempty"`
	KeyID             string       `json:"keyId,omitempty"`
	KeyCreated        bool         `json:"keyCreated,omitempty"`
	KeyWouldCreate    bool         `json:"keyWouldCreate,omitempty"`
	Warnings          []string     `json:"warnings,omitempty"`
	Exports           []string     `json:"exports,omitempty"`
	DoctorCommand     string       `json:"doctorCommand,omitempty"`
	NextCommand       string       `json:"nextCommand,omitempty"`
	NextPrompt        string       `json:"nextPrompt,omitempty"`
	Surfaces          []string     `json:"surfaces,omitempty"`
	EnvFile           string       `json:"envFile,omitempty"`
	StoredVars        []string     `json:"storedVars,omitempty"`
	NoStore           bool         `json:"noStore,omitempty"`
	// ExistingEnvFile is the pre-existing <id>.env path that --no-store left
	// untouched (it is never removed implicitly; warn instead of claiming
	// nothing is stored).
	ExistingEnvFile string `json:"existingEnvFile,omitempty"`
}

type setupSpec struct {
	id          string
	endpoint    SetupEndpoint
	configPath  string
	storeValues map[string]string // env values to persist (never echoed)
}

// SetupC2Caldera configures and installs the bundled Caldera REST v2 adapter
// for the operator's real Caldera endpoint (permissions.network rewritten to
// the URL host:port, CALDERA_API_KEY/CALDERA_URL env contract preserved).
func SetupC2Caldera(ctx context.Context, opts SetupC2Options) (SetupResult, error) {
	if opts.Store == nil {
		return SetupResult{}, fmt.Errorf("plugin store is required")
	}
	if strings.TrimSpace(opts.ConfigPath) != "" || strings.TrimSpace(opts.BridgeURL) != "" {
		return SetupResult{}, fmt.Errorf("c2-caldera is configured with --url <Caldera URL>; --config/--bridge-url are for c2-sliver")
	}
	endpoint, err := ValidateSetupURL(opts.URL)
	if err != nil {
		return SetupResult{}, fmt.Errorf("invalid Caldera URL: %w", err)
	}
	spec := &setupSpec{
		id:          C2CalderaID,
		endpoint:    endpoint,
		storeValues: map[string]string{"CALDERA_URL": endpoint.URL},
	}
	if strings.TrimSpace(opts.APIKey) != "" {
		spec.storeValues["CALDERA_API_KEY"] = opts.APIKey
	}
	return runSetup(ctx, opts, spec)
}

// SetupC2Sliver configures and installs the bundled Sliver adapter for the
// operator's Sliver operator config + HTTP/JSON bridge URL (permissions.network
// rewritten to the bridge host:port, SLIVER_CONFIG/SLIVER_BRIDGE_URL/
// SLIVER_BRIDGE_TOKEN env contract preserved).
func SetupC2Sliver(ctx context.Context, opts SetupC2Options) (SetupResult, error) {
	if opts.Store == nil {
		return SetupResult{}, fmt.Errorf("plugin store is required")
	}
	if strings.TrimSpace(opts.URL) != "" {
		return SetupResult{}, fmt.Errorf("c2-sliver is configured with --config <op.cfg> --bridge-url <url>; --url is for c2-caldera")
	}
	cfg := strings.TrimSpace(opts.ConfigPath)
	if cfg == "" {
		return SetupResult{}, fmt.Errorf("c2-sliver requires --config <path to the Sliver operator .cfg JSON>")
	}
	// Adapters launch with a private cwd/HOME: resolve relative and ~/ paths
	// to an absolute path at setup time, validate that file, and store that
	// absolute path as SLIVER_CONFIG.
	absCfg, aerr := ResolveSliverConfigPath(cfg)
	if aerr != nil {
		return SetupResult{}, aerr
	}
	cfg = absCfg
	if err := ValidateSliverConfigFile(cfg); err != nil {
		return SetupResult{}, err
	}
	endpoint, err := ValidateSetupURL(opts.BridgeURL)
	if err != nil {
		return SetupResult{}, fmt.Errorf("invalid Sliver bridge URL: %w", err)
	}
	spec := &setupSpec{
		id:         C2SliverID,
		endpoint:   endpoint,
		configPath: cfg,
		storeValues: map[string]string{
			"SLIVER_CONFIG":     cfg,
			"SLIVER_BRIDGE_URL": endpoint.URL,
		},
	}
	if strings.TrimSpace(opts.BridgeToken) != "" {
		spec.storeValues["SLIVER_BRIDGE_TOKEN"] = opts.BridgeToken
	}
	return runSetup(ctx, opts, spec)
}

// buildConfiguredBundledPackage stages the bundled plugin with a rewritten
// permissions.network and returns the staged dir (caller removes cleanup), the
// validated manifest/bytes and deterministic digest.
func buildConfiguredBundledPackage(id string, network []string) (pkgDir string, cleanup func(), manifest Manifest, manifestBytes []byte, digest string, err error) {
	tmpRoot, terr := os.MkdirTemp("", "pwnterm-setup-"+id+"-*")
	if terr != nil {
		return "", nil, Manifest{}, nil, "", fmt.Errorf("create setup staging directory: %w", terr)
	}
	cleanup = func() { _ = os.RemoveAll(tmpRoot) }
	pkgDir = filepath.Join(tmpRoot, id)
	fail := func(e error) (string, func(), Manifest, []byte, string, error) {
		cleanup()
		return "", nil, Manifest{}, nil, "", e
	}
	if _, xerr := extractBundledFiles(id, pkgDir); xerr != nil {
		return fail(fmt.Errorf("extract bundled plugin %s: %w", id, xerr))
	}
	_, m, merr := readAndValidateStagedManifest(pkgDir)
	if merr != nil {
		return fail(fmt.Errorf("read bundled manifest %s: %w", id, merr))
	}
	if m.Permissions == nil {
		return fail(fmt.Errorf("bundled plugin %s has no permissions block", id))
	}
	m.Permissions.Network = append([]string(nil), network...)
	mb, jerr := json.MarshalIndent(&m, "", "  ")
	if jerr != nil {
		return fail(jerr)
	}
	mb = append(mb, '\n')
	m2, perr := ParseManifest(mb)
	if perr != nil {
		return fail(fmt.Errorf("rewritten manifest for %s is invalid: %w", id, perr))
	}
	if werr := os.WriteFile(filepath.Join(pkgDir, ManifestFileName), mb, 0o600); werr != nil {
		return fail(werr)
	}
	if verr := verifyStagedFiles(pkgDir, m2); verr != nil {
		return fail(verr)
	}
	if cerr := ValidatePackageContent(pkgDir, &m2); cerr != nil {
		return fail(cerr)
	}
	digest, derr := ComputeDirSHA256(pkgDir)
	if derr != nil {
		return fail(derr)
	}
	return pkgDir, cleanup, m2, mb, digest, nil
}

func envLookupFrom(fn func(string) string) func(string) (string, bool) {
	if fn == nil {
		fn = os.Getenv
	}
	return func(name string) (string, bool) {
		v := fn(name)
		return v, v != ""
	}
}

func setupDoctorCommand(id, taskRef string) string {
	if strings.TrimSpace(taskRef) != "" {
		return fmt.Sprintf("pwnterm plugin doctor %s --task %s", id, taskRef)
	}
	return fmt.Sprintf("pwnterm plugin doctor %s --task <task-ref>", id)
}

func shellQuote(value string) string {
	if value == "" {
		return "''"
	}
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

// runSetup is the shared configured-bundled-plugin install flow.
func runSetup(ctx context.Context, opts SetupC2Options, spec *setupSpec) (SetupResult, error) {
	res := SetupResult{
		ID:            spec.id,
		Endpoint:      spec.endpoint.HostPort,
		EndpointURL:   spec.endpoint.URL,
		ConfigPath:    spec.configPath,
		NoStore:       opts.NoStore,
		TaskRef:       strings.TrimSpace(opts.TaskRef),
		DryRun:        opts.DryRun,
		DoctorCommand: setupDoctorCommand(spec.id, opts.TaskRef),
	}
	if catalog, ok := GetCatalogEntry(spec.id); ok {
		res.Version = catalog.Version
		res.Kind = catalog.Kind
		res.Name = catalog.Name
	}
	home := strings.TrimSpace(opts.Home)
	if home == "" {
		home = opts.Store.Layout().Home
	}
	envFn := opts.Env
	if envFn == nil {
		envFn = os.Getenv
	}
	// Task validation FIRST, before any mutation.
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

	pkgDir, cleanup, manifest, manifestBytes, digest, err := buildConfiguredBundledPackage(spec.id, []string{spec.endpoint.HostPort})
	if err != nil {
		return res, err
	}
	defer cleanup()
	res.Surfaces = AvailableSurfaces(&manifest, res.TaskRef)
	res.NextPrompt = NextPromptForManifest(&manifest, res.TaskRef)
	envFile, _ := PluginEnvFile(home, spec.id)
	if !opts.NoStore {
		res.EnvFile = envFile
	} else {
		// --no-store never removes an existing stored env file: record it so
		// output/warnings do not claim that nothing is stored.
		res.ExistingEnvFile = existingPluginEnvFile(home, spec.id)
	}

	existing, gerr := opts.Store.Get(spec.id)
	installed := gerr == nil
	if gerr != nil && !isNotInstalledErr(gerr) {
		return res, gerr
	}
	if installed {
		// Provenance: the installed package must verify and its tree digest must
		// equal the package this setup would install. A different configuration
		// (e.g. another URL/bridge) is never replaced in place.
		if _, verr := opts.Store.Verify(spec.id); verr != nil {
			return res, fmt.Errorf("%w: run `pwnterm plugin remove %s`, then re-run `%s`", verr, spec.id, catalogInstallHintForTask(spec.id, res.TaskRef))
		}
		instPkg, perr := opts.Store.PackageDir(spec.id, existing.Version)
		if perr != nil {
			return res, perr
		}
		instDigest, derr := ComputeDirSHA256(instPkg)
		if derr != nil {
			return res, derr
		}
		if !strings.EqualFold(instDigest, digest) {
			return res, fmt.Errorf("plugin %s is already installed at v%s with a different configuration (installed package tree sha256 %s, this setup expects %s): there is no in-place update — remove it first with `pwnterm plugin remove %s`, then re-run `%s`", spec.id, existing.Version, instDigest, digest, spec.id, catalogInstallHintForTask(spec.id, res.TaskRef))
		}
	}

	if opts.DryRun {
		if installed {
			out, oerr := applyInstalledUse(ctx, opts.Store, opts.Platform, spec.id, task, res.TaskRef, true)
			res.Entry = out.Entry
			res.Verify = out.Verify
			res.Reused = true
			res.Plan = append([]string{fmt.Sprintf("already installed: %s v%s matches this configuration — would NOT reinstall (no replace); would verify and reuse", spec.id, out.Entry.Version)}, out.Plan...)
			res.KeyID = out.Entry.SignerKeyID
			res.AuthBlocked = out.AuthBlocked
			res.AuthBlockedReason = out.AuthBlockedReason
			if oerr != nil {
				return res, oerr
			}
		} else {
			keyInfo, kerr := PrepareOperatorSigningKey(home, opts.KeyRef, false)
			if kerr != nil {
				return res, kerr
			}
			res.KeyPath = keyInfo.Path
			res.KeyID = keyInfo.KeyID
			res.KeyWouldCreate = keyInfo.WouldCreate
			keyPlan := fmt.Sprintf("would sign the configured manifest with the local operator key %s (fingerprint %s; official=false)", keyInfo.Path, firstNonEmpty(keyInfo.KeyID, "<new key>"))
			if keyInfo.WouldCreate {
				keyPlan = fmt.Sprintf("would generate the local operator signing key %s (auto-created default key) and sign the configured manifest (official=false)", keyInfo.Path)
			}
			res.Plan = []string{
				fmt.Sprintf("would build bundled plugin %s v%s (%s) with permissions.network=%v", spec.id, res.Version, res.Kind, []string{spec.endpoint.HostPort}),
				keyPlan,
				"would verify + install, then would enable the plugin",
			}
			if task != nil {
				res.Plan = append(res.Plan, fmt.Sprintf("would allow plugin %s for task %s (task.allowedPlugins)", spec.id, taskLabel(task)))
			} else {
				res.Plan = append(res.Plan, "no --task: plugin would be enabled but NOT authorized for any task")
			}
		}
		if opts.NoStore {
			plan := "would NOT store any secrets (--no-store); export hints below"
			if res.ExistingEnvFile != "" {
				plan = "would NOT store any new secrets (--no-store); the existing stored env file " + res.ExistingEnvFile + " would remain in use — clear it with `pwnterm plugin secret clear " + spec.id + "` to stop using stored values"
			}
			res.Plan = append(res.Plan, plan)
		} else {
			res.Plan = append(res.Plan, fmt.Sprintf("would store env values %v in %s (0600; values never shown)", sortedStringKeys(spec.storeValues), envFile))
		}
		res.Warnings = setupWarnings(spec, opts, envFn, home, res.StoredVars)
		res.Exports = setupExports(spec, opts, envFn, home)
		if res.TaskRef == "" {
			res.NextCommand = fmt.Sprintf("pwnterm plugin use %s --task <task-ref>", spec.id)
		}
		return res, nil
	}

	if installed {
		// Idempotent reuse of the matching configured package.
		out, oerr := applyInstalledUse(ctx, opts.Store, opts.Platform, spec.id, task, res.TaskRef, false)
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
		if oerr != nil {
			return res, oerr
		}
	} else {
		keyInfo, kerr := PrepareOperatorSigningKey(home, opts.KeyRef, true)
		if kerr != nil {
			return res, kerr
		}
		res.KeyPath = keyInfo.Path
		res.KeyID = keyInfo.KeyID
		res.KeyCreated = keyInfo.Created
		sig := SignManifestEd25519(keyInfo.PrivateKey, manifestBytes)
		installRes, ierr := opts.Store.Install(ctx, InstallOptions{
			Source:          pkgDir,
			SHA256:          digest,
			Signature:       sig,
			TrustedKeys:     []TrustedKey{keyInfo.PublicKey},
			SourceLabel:     "bundled:" + spec.id,
			SourceTypeLabel: "bundled",
		})
		if ierr != nil {
			return res, fmt.Errorf("install %s: %w", spec.id, ierr)
		}
		res.InstalledNow = true
		res.Entry = installRes.Entry
		_ = opts.Store.AppendAudit("install", installRes.Entry, map[string]any{"sourceType": "bundled", "bundled": true, "setup": true, "endpoint": spec.endpoint.HostPort, "keyId": keyInfo.KeyID, "keyCreated": keyInfo.Created, "keyPath": keyInfo.Path})
		entry, eerr := opts.Store.SetEnabled(spec.id, true)
		if eerr != nil {
			return res, fmt.Errorf("enable %s: %w", spec.id, eerr)
		}
		res.Entry = entry
		res.EnabledNow = true
		_ = opts.Store.AppendAudit("enable", entry, map[string]any{"via": "plugin setup"})
		report, verr := opts.Store.Verify(spec.id)
		res.Verify = report
		if verr != nil {
			return res, fmt.Errorf("installed %s failed post-install verification: %w", spec.id, verr)
		}
		if task != nil {
			if _, gerr := GrantPluginForTask(ctx, opts.Platform, opts.Store, spec.id, res.TaskRef); gerr != nil {
				return res, fmt.Errorf("grant %s to task %s: %w", spec.id, res.TaskRef, gerr)
			}
			res.TaskGranted = true
			_ = opts.Store.AppendAudit("task_allow", entry, map[string]any{"taskRef": res.TaskRef, "via": "plugin setup"})
			if fresh, ferr := opts.Platform.GetTask(ctx, res.TaskRef); ferr == nil {
				task = &fresh
			}
			if aerr := opts.Store.PluginAuthorizedForTask(spec.id, *task); aerr != nil {
				res.AuthBlocked = true
				res.AuthBlockedReason = aerr.Error()
				return res, fmt.Errorf("%s installed and enabled, but NOT authorized for task %s: %w — run `pwnterm plugin task restrict %s --clear` (or `pwnterm plugin task restrict %s %s`)", spec.id, res.TaskRef, aerr, spec.id, spec.id, res.TaskRef)
			}
		}
		if updated, uerr := opts.Store.Get(spec.id); uerr == nil {
			res.Entry = updated
		}
	}

	// Persist operator env values (only manifest-declared env: refs, never
	// secrets in manifest/lockfile/audit/output). Values stay in memory only.
	if !opts.NoStore {
		declared := map[string]bool{}
		for _, n := range manifest.SecretEnvNames() {
			declared[n] = true
		}
		values := map[string]string{}
		for k, v := range spec.storeValues {
			if declared[k] && strings.TrimSpace(v) != "" {
				values[k] = v
			}
		}
		if len(values) > 0 {
			if _, serr := SetPluginEnvValues(home, spec.id, values); serr != nil {
				return res, fmt.Errorf("plugin %s is installed and enabled, but storing the operator env file failed: %w (fix it and run `pwnterm plugin secret set %s <VAR>`; values are never echoed)", spec.id, serr, spec.id)
			}
			res.StoredVars = sortedStringKeys(values)
			res.EnvFile = envFile
		}
	}

	res.Warnings = setupWarnings(spec, opts, envFn, home, res.StoredVars)
	res.Exports = setupExports(spec, opts, envFn, home)
	if res.TaskRef == "" {
		res.NextCommand = fmt.Sprintf("pwnterm plugin use %s --task <task-ref>", spec.id)
	}
	_ = opts.Store.AppendAudit("setup", res.Entry, map[string]any{"provider": spec.id, "endpoint": spec.endpoint.HostPort, "reused": res.Reused, "taskRef": res.TaskRef, "noStore": opts.NoStore, "storedVars": res.StoredVars})
	return res, nil
}

func sortedStringKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k, v := range m {
		if strings.TrimSpace(v) != "" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// setupWarnings checks the effective env presence (process env first, then the
// operator plugin-env store) for the setup's required config. It never fails
// the install and never echoes values. It runs after any store write so the
// result reflects what the adapter will actually see.
func setupWarnings(spec *setupSpec, opts SetupC2Options, env func(string) string, home string, storedVars []string) []string {
	var warnings []string
	if opts.NoStore {
		if existing := existingPluginEnvFile(home, spec.id); existing != "" {
			warnings = append(warnings, "an existing stored env file "+existing+" remains untouched (--no-store does not remove it): its values may still be used — remove it with `pwnterm plugin secret clear "+spec.id+"`")
		}
	}
	lookup := envLookupFrom(env)
	switch spec.id {
	case C2CalderaID:
		val, src, err := ResolvePluginSecret(home, spec.id, "CALDERA_API_KEY", lookup)
		if err != nil {
			warnings = append(warnings, "operator plugin-env store is not readable: "+err.Error()+"; stored secrets are not loaded")
		}
		if val == "" && err == nil {
			warnings = append(warnings, "CALDERA_API_KEY is not set (env or stored): export it or run `pwnterm plugin secret set c2-caldera CALDERA_API_KEY`; `plugin doctor c2-caldera` will report NOT USABLE until it is set")
		}
		_ = src
		if rawURL := strings.TrimSpace(env("CALDERA_URL")); rawURL != "" {
			if detail, ok, _ := c2EndpointCheck("CALDERA_URL", rawURL, []string{spec.endpoint.HostPort}, "caldera"); !ok {
				warnings = append(warnings, "CALDERA_URL is set in the process environment but is not usable for this setup: "+detail+" (value not shown). Unset it or point it at "+spec.endpoint.URL)
			}
		}
	case C2SliverID:
		cfgVal, cfgSrc, err := ResolvePluginSecret(home, spec.id, "SLIVER_CONFIG", lookup)
		if err != nil {
			warnings = append(warnings, "operator plugin-env store is not readable: "+err.Error()+"; stored secrets are not loaded")
		} else if cfgVal == "" {
			warnings = append(warnings, "SLIVER_CONFIG is not set (env or stored): export it to the Sliver operator .cfg path or run `pwnterm plugin secret set c2-sliver SLIVER_CONFIG`")
		} else if verr := ValidateSliverConfigFile(cfgVal); verr != nil {
			warnings = append(warnings, "SLIVER_CONFIG is set ("+string(cfgSrc)+") but is not usable: "+verr.Error())
		}
		if spec.configPath != "" && cfgSrc == SecretSourceEnv {
			if envCfg := strings.TrimSpace(env("SLIVER_CONFIG")); envCfg != "" && envCfg != spec.configPath {
				warnings = append(warnings, "SLIVER_CONFIG is set in the process environment and takes precedence over the stored path; unset it or export the same path used for setup")
			}
		}
		urlVal, _, uerr := ResolvePluginSecret(home, spec.id, "SLIVER_BRIDGE_URL", lookup)
		if uerr != nil {
			warnings = append(warnings, "operator plugin-env store is not readable: "+uerr.Error()+"; stored secrets are not loaded")
		} else if strings.TrimSpace(urlVal) == "" {
			warnings = append(warnings, "SLIVER_BRIDGE_URL is not set (env or stored): export it or run `pwnterm plugin secret set c2-sliver SLIVER_BRIDGE_URL`")
		} else if detail, ok, _ := c2EndpointCheck("SLIVER_BRIDGE_URL", urlVal, []string{spec.endpoint.HostPort}, "sliver"); !ok {
			warnings = append(warnings, "SLIVER_BRIDGE_URL is set but is not usable for this setup: "+detail+" (value not shown)")
		}
	case C2MockID:
		// no configuration
	}
	_ = storedVars
	return warnings
}

// setupExports builds operator export hints. Export steps are printed only for
// --no-store (nothing is persisted) or for variables that remain missing after
// this setup (not in the process env and not stored in the plugin-env file).
// Already-stored values get no export line. Secret values are always
// placeholders; non-secret sliver config path/URL are shown (shell-quoted).
func setupExports(spec *setupSpec, opts SetupC2Options, env func(string) string, home string) []string {
	if opts.NoStore {
		switch spec.id {
		case C2CalderaID:
			return []string{
				"export CALDERA_API_KEY=<your Caldera API key>",
				"export CALDERA_URL=" + shellQuote(spec.endpoint.URL),
			}
		case C2SliverID:
			return []string{
				"export SLIVER_CONFIG=" + shellQuote(spec.configPath),
				"export SLIVER_BRIDGE_URL=" + shellQuote(spec.endpoint.URL),
				"export SLIVER_BRIDGE_TOKEN=<optional bearer token>",
			}
		}
		return nil
	}
	lookup := envLookupFrom(env)
	// effective reports whether name is (or will be) set for the adapter:
	// process env wins; otherwise a value being stored by this setup or an
	// already-stored value counts. Missing vars get export hints.
	effective := func(name string) bool {
		if strings.TrimSpace(env(name)) != "" {
			return true
		}
		if strings.TrimSpace(spec.storeValues[name]) != "" {
			return true
		}
		val, _, err := ResolvePluginSecret(home, spec.id, name, lookup)
		return err == nil && strings.TrimSpace(val) != ""
	}
	var lines []string
	add := func(name string, line string) {
		if !effective(name) {
			lines = append(lines, line)
		}
	}
	switch spec.id {
	case C2CalderaID:
		add("CALDERA_API_KEY", "export CALDERA_API_KEY=<your Caldera API key>")
		add("CALDERA_URL", "export CALDERA_URL="+shellQuote(spec.endpoint.URL))
	case C2SliverID:
		add("SLIVER_CONFIG", "export SLIVER_CONFIG="+shellQuote(spec.configPath))
		add("SLIVER_BRIDGE_URL", "export SLIVER_BRIDGE_URL="+shellQuote(spec.endpoint.URL))
		add("SLIVER_BRIDGE_TOKEN", "export SLIVER_BRIDGE_TOKEN=<optional bearer token>")
	}
	return lines
}

// existingPluginEnvFile returns the plugin-env file path when a file (regular,
// symlink, anything) already exists at that location; empty otherwise.
func existingPluginEnvFile(home, id string) string {
	path, err := PluginEnvFile(home, id)
	if err != nil {
		return ""
	}
	if _, lerr := os.Lstat(path); lerr == nil {
		return path
	}
	return ""
}

// FormatSetupResult renders a SetupResult as human-readable text: plan (dry
// run) or summary + env-store state + warnings + what's available + exact next
// steps. It never prints secret values (only variable names/placeholders).
func FormatSetupResult(res SetupResult) string {
	var b strings.Builder
	head := fmt.Sprintf("%s v%s (%s)", res.ID, res.Version, res.Kind)
	if res.DryRun {
		b.WriteString("Dry run — no changes made.\n")
		b.WriteString("Plugin " + head + " — endpoint " + res.Endpoint + "\n")
		for _, p := range res.Plan {
			fmt.Fprintf(&b, "  - %s\n", p)
		}
		if len(res.Warnings) > 0 {
			b.WriteString("Warnings:\n")
			for _, w := range res.Warnings {
				fmt.Fprintf(&b, "  - %s\n", w)
			}
		}
		if len(res.Surfaces) > 0 {
			b.WriteString("What would be available:\n")
			for _, s := range res.Surfaces {
				fmt.Fprintf(&b, "  - %s\n", s)
			}
		}
		if len(res.Exports) > 0 {
			b.WriteString("Export hints (for reference):\n")
			for _, e := range res.Exports {
				fmt.Fprintf(&b, "  %s\n", e)
			}
		}
		if line := NextPromptLine(res.NextPrompt); line != "" {
			b.WriteString(line + "\n")
		}
		if res.NextCommand != "" {
			fmt.Fprintf(&b, "Next: %s\n", res.NextCommand)
		}
		return strings.TrimRight(b.String(), "\n")
	}

	if res.InstalledNow {
		fmt.Fprintf(&b, "✓ Set up %s v%s (%s) — bundled first-party plugin configured for endpoint %s\n", res.ID, res.Version, res.Kind, res.Endpoint)
	} else if res.Reused {
		fmt.Fprintf(&b, "✓ %s v%s (%s) is already installed with this configuration — re-verified and reused (no reinstall)\n", res.ID, res.Version, res.Kind)
	}
	if res.KeyPath != "" {
		created := ""
		if res.KeyCreated {
			created = " — created now"
		}
		fmt.Fprintf(&b, "  operator key: %s (ed25519 fingerprint %s, official=false%s)\n", res.KeyPath, firstNonEmpty(res.KeyID, "?"), created)
	} else if res.KeyID != "" {
		fmt.Fprintf(&b, "  operator key: fingerprint %s (existing lockfile signer, official=false)\n", res.KeyID)
	}
	fmt.Fprintf(&b, "  endpoint:     %s (permissions.network=%v)\n", res.Endpoint, []string{res.Endpoint})
	if res.ConfigPath != "" {
		fmt.Fprintf(&b, "  sliver config: %s (validated JSON + PEM fields)\n", res.ConfigPath)
	}
	fmt.Fprintf(&b, "  verify:       ok (files=%d archiveOk=%v signatureOk=%v)\n", res.Verify.CheckedFiles, res.Verify.ArchiveOK, res.Verify.SignatureOK)
	state := "enabled (already enabled)"
	if res.EnabledNow {
		state = "enabled now"
	}
	fmt.Fprintf(&b, "  state:        %s\n", state)
	if res.TaskRef == "" {
		b.WriteString("  task:         not granted (no --task given)\n")
	} else {
		tl := res.TaskIssueKey
		if tl == "" {
			tl = res.TaskID
		}
		switch {
		case res.TaskGranted:
			fmt.Fprintf(&b, "  task:         %s — AUTHORIZED (allowedPlugins granted now; plugin-side restriction unchanged and permits it)\n", tl)
		case res.AlreadyAuthorized:
			fmt.Fprintf(&b, "  task:         %s — AUTHORIZED (already allowed; no changes)\n", tl)
		default:
			fmt.Fprintf(&b, "  task:         %s — AUTHORIZED\n", tl)
		}
	}
	if res.NoStore {
		b.WriteString("  env store:    not written (--no-store); export the variables in Next steps\n")
	} else if len(res.StoredVars) > 0 {
		fmt.Fprintf(&b, "  env store:    %s (0600; values hidden)\n", res.EnvFile)
		fmt.Fprintf(&b, "  stored vars:  %v\n", res.StoredVars)
	}
	if len(res.Warnings) > 0 {
		b.WriteString("Warnings:\n")
		for _, w := range res.Warnings {
			fmt.Fprintf(&b, "  - %s\n", w)
		}
	}
	if len(res.Surfaces) > 0 {
		b.WriteString("What's now available:\n")
		for _, s := range res.Surfaces {
			fmt.Fprintf(&b, "  - %s\n", s)
		}
	}
	b.WriteString("Next steps:\n")
	n := 1
	for _, e := range res.Exports {
		fmt.Fprintf(&b, "  %d. %s\n", n, e)
		n++
	}
	if res.DoctorCommand != "" {
		fmt.Fprintf(&b, "  %d. %s\n", n, res.DoctorCommand)
		n++
	}
	if line := NextPromptLine(res.NextPrompt); line != "" {
		fmt.Fprintf(&b, "  %d. %s\n", n, line)
	}
	if !res.NoStore && len(res.StoredVars) > 0 {
		b.WriteString("  Stored values are used only when the matching environment variable is unset (process env takes precedence). PwnTerm never prints stored values.\n")
	}
	if res.NoStore {
		if res.ExistingEnvFile != "" {
			b.WriteString("  --no-store: no new values were stored, but the existing stored env file " + res.ExistingEnvFile + " remains and may still be used. Remove it with `pwnterm plugin secret clear " + res.ID + "` to stop using stored values.\n")
		} else {
			b.WriteString("  --no-store: nothing was stored; export the variables above in your shell before using the plugin.\n")
		}
	}
	if res.NextCommand != "" {
		fmt.Fprintf(&b, "Next: %s\n", res.NextCommand)
	}
	return strings.TrimRight(b.String(), "\n")
}

// C2MockID is the internal test-only reference adapter id (hidden from the
// user catalog).
const C2MockID = "c2-mock"
