package plugin

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"

	"github.com/expiol/pwnterm/internal/storage"
)

// Operator plugin secret store (design "secret A").
//
// The operator can store manifest-declared `env:VAR` secret values in a
// private per-plugin env file under <home>/plugin-env/<plugin-id>.env:
//
//	directory 0700, file 0600, written atomically (temp + fsync + rename)
//	format: KEY=value lines, '#' comments and blank lines ignored
//
// The file is the ONLY place a secret value is persisted. Values are never
// written to the plugin manifest, lockfile, audit log, command output, doctor
// output, errors or the plugin package. Adapters receive stored values ONLY
// for the env var names their verified manifest declares in permissions.secrets,
// and ONLY when the operator has not exported the variable in the process
// environment (process env wins over stored).
const (
	// PluginEnvDirName is the per-home secret store directory.
	PluginEnvDirName = "plugin-env"
	// maxPluginEnvFileBytes bounds a single env file.
	maxPluginEnvFileBytes = 256 * 1024
	// maxPluginEnvVars bounds the number of variables in one env file.
	maxPluginEnvVars = 256
)

var pluginEnvNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// ValidatePluginEnvName validates a POSIX environment variable name used by the
// operator plugin secret store.
func ValidatePluginEnvName(name string) error {
	if !pluginEnvNamePattern.MatchString(name) {
		return fmt.Errorf("invalid environment variable name %q: expected [A-Za-z_][A-Za-z0-9_]*", name)
	}
	return nil
}

func validatePluginEnvValue(name, value string) error {
	if strings.ContainsAny(value, "\n\r\x00") {
		return fmt.Errorf("value for %s contains a newline/NUL byte; single-line env values only (use --no-store and export it in your shell instead)", name)
	}
	return nil
}

// PluginEnvDir returns the operator plugin secret store directory
// (<home>/plugin-env). Empty home resolves storage.Current().Home.
func PluginEnvDir(home string) string {
	if strings.TrimSpace(home) == "" {
		home = storage.Current().Home
	}
	return filepath.Join(home, PluginEnvDirName)
}

// PluginEnvFile returns <home>/plugin-env/<plugin-id>.env after validating the
// plugin id (no path traversal).
func PluginEnvFile(home, id string) (string, error) {
	id = NormalizePluginID(id)
	if err := ValidateID(id); err != nil {
		return "", err
	}
	if strings.TrimSpace(home) == "" {
		home = storage.Current().Home
	}
	return filepath.Join(PluginEnvDir(home), id+".env"), nil
}

// checkPluginEnvDir validates the operator plugin-env directory when it
// exists: it must be a real directory (not a symlink) with no group/other
// permission bits (0700 on Unix). A missing directory is fine. The same rule
// applies to reading and writing.
func checkPluginEnvDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("plugin env directory %s: %w", dir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("plugin env directory %s is a symlink; refusing to store or load operator secrets", dir)
	}
	if !info.IsDir() {
		return fmt.Errorf("plugin env directory %s is not a directory", dir)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("plugin env directory %s has insecure permissions %#o; run `chmod 700 %s` (must not be group/other accessible)", dir, info.Mode().Perm(), dir)
	}
	return nil
}

// ReadPluginEnv parses <home>/plugin-env/<id>.env. A missing file (or missing
// plugin-env directory) returns an empty map and nil error. Both the
// plugin-env directory and the file are Lstat-checked: must be real (not
// symlinks) with no group/other permission bits (0700 dir / 0600 file on
// Unix). Errors never include secret values.
func ReadPluginEnv(home, id string) (map[string]string, error) {
	out := map[string]string{}
	path, err := PluginEnvFile(home, id)
	if err != nil {
		return nil, err
	}
	if derr := checkPluginEnvDir(filepath.Dir(path)); derr != nil {
		return nil, derr
	}
	info, lerr := os.Lstat(path)
	if lerr != nil {
		if errors.Is(lerr, os.ErrNotExist) {
			return out, nil
		}
		return nil, fmt.Errorf("read plugin env file: %w", lerr)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("plugin env file %s is a symlink; refusing to load operator secrets from a symlink", path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("plugin env file %s is not a regular file", path)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("plugin env file %s has insecure permissions %#o; run `chmod 600 %s` (must not be group/other accessible)", path, info.Mode().Perm(), path)
	}
	if info.Size() > maxPluginEnvFileBytes {
		return nil, fmt.Errorf("plugin env file %s is too large (%d bytes, max %d)", path, info.Size(), maxPluginEnvFileBytes)
	}
	data, rerr := os.ReadFile(path)
	if rerr != nil {
		return nil, fmt.Errorf("read plugin env file: %w", rerr)
	}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	for i, line := range lines {
		lineNo := i + 1
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("plugin env file %s line %d: expected KEY=value", path, lineNo)
		}
		if err := ValidatePluginEnvName(key); err != nil {
			return nil, fmt.Errorf("plugin env file %s line %d: %w", path, lineNo, err)
		}
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("plugin env file %s line %d: duplicate variable %s", path, lineNo, key)
		}
		if verr := validatePluginEnvValue(key, value); verr != nil {
			return nil, fmt.Errorf("plugin env file %s line %d: %w", path, lineNo, verr)
		}
		out[key] = value
		if len(out) > maxPluginEnvVars {
			return nil, fmt.Errorf("plugin env file %s has too many variables (max %d)", path, maxPluginEnvVars)
		}
	}
	return out, nil
}

func renderPluginEnv(values map[string]string) []byte {
	names := make([]string, 0, len(values))
	for k := range values {
		names = append(names, k)
	}
	sort.Strings(names)
	var b strings.Builder
	b.WriteString("# PwnTerm operator plugin secrets — mode 0600, never commit. Managed by `pwnterm plugin secret`.\n")
	b.WriteString("# Values are injected ONLY for manifest-declared env: refs; process env takes precedence.\n")
	for _, k := range names {
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(values[k])
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

// writePluginEnvAtomic writes the env file with 0600 inside a 0700 directory
// using a temp file + fsync + rename. The file is never written through a
// symlink (rename replaces the link itself).
func writePluginEnvAtomic(home, id string, values map[string]string) (string, error) {
	path, err := PluginEnvFile(home, id)
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("prepare plugin env directory: %w", err)
	}
	if derr := checkPluginEnvDir(dir); derr != nil {
		return "", derr
	}
	if len(values) == 0 {
		if rerr := os.Remove(path); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return "", fmt.Errorf("remove plugin env file: %w", rerr)
		}
		return path, nil
	}
	if err := writeFileAtomic(path, renderPluginEnv(values), 0o600); err != nil {
		return "", fmt.Errorf("write plugin env file: %w", err)
	}
	return path, nil
}

// SetPluginEnvValues merges values into the operator store for plugin id.
// An empty value deletes that variable. Values are validated (name + single
// line) and written atomically with 0600 permissions. The values are never
// returned or logged.
func SetPluginEnvValues(home, id string, values map[string]string) (string, error) {
	if len(values) == 0 {
		return PluginEnvFile(home, id)
	}
	existing, err := ReadPluginEnv(home, id)
	if err != nil {
		return "", err
	}
	for name, value := range values {
		if err := ValidatePluginEnvName(name); err != nil {
			return "", err
		}
		if value == "" {
			delete(existing, name)
			continue
		}
		if err := validatePluginEnvValue(name, value); err != nil {
			return "", err
		}
		existing[name] = value
	}
	return writePluginEnvAtomic(home, id, existing)
}

// ClearPluginEnvValues removes the named variables (or every stored variable
// for the plugin when names is empty). It is idempotent.
func ClearPluginEnvValues(home, id string, names ...string) error {
	// Drop empty entries so ClearPluginEnvValues(home, id, "") behaves like
	// clearing every stored variable (callers often pass an optional VAR).
	filtered := make([]string, 0, len(names))
	for _, n := range names {
		if strings.TrimSpace(n) != "" {
			filtered = append(filtered, n)
		}
	}
	names = filtered
	if len(names) == 0 {
		path, err := PluginEnvFile(home, id)
		if err != nil {
			return err
		}
		if derr := checkPluginEnvDir(filepath.Dir(path)); derr != nil {
			return derr
		}
		if rerr := os.Remove(path); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return fmt.Errorf("remove plugin env file: %w", rerr)
		}
		return nil
	}
	existing, err := ReadPluginEnv(home, id)
	if err != nil {
		return err
	}
	changed := false
	for _, name := range names {
		if _, ok := existing[name]; ok {
			delete(existing, name)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	_, err = writePluginEnvAtomic(home, id, existing)
	return err
}

// RemovePluginEnv deletes the per-plugin env file (used by Store.Remove).
func RemovePluginEnv(home, id string) error {
	path, err := PluginEnvFile(home, id)
	if err != nil {
		return err
	}
	if derr := checkPluginEnvDir(filepath.Dir(path)); derr != nil {
		return derr
	}
	if rerr := os.Remove(path); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
		return fmt.Errorf("remove plugin env file: %w", rerr)
	}
	return nil
}

// SecretSource describes where an effective secret value came from.
type SecretSource string

const (
	SecretSourceNone   SecretSource = ""
	SecretSourceEnv    SecretSource = "env"
	SecretSourceStored SecretSource = "stored"
)

// SecretState is the operator-facing state string for one env var. It never
// contains a value: "set (env)", "set (stored, hidden)" or "not set".
type SecretState string

const (
	SecretStateMissing SecretState = "not set"
	SecretStateEnv     SecretState = "set (env)"
	SecretStateStored  SecretState = "set (stored, hidden)"
)

// PluginSecretStatus is one doctor/secret-list row (name + state, never value).
type PluginSecretStatus struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	Source string `json:"source,omitempty"` // env | stored
}

func secretStateOf(value string, source SecretSource) SecretState {
	switch {
	case source == SecretSourceEnv && value != "":
		return SecretStateEnv
	case source == SecretSourceStored && value != "":
		return SecretStateStored
	default:
		return SecretStateMissing
	}
}

// ResolvePluginSecret returns the effective value for name and its source.
// Precedence: non-empty process env var first, else the operator plugin-env
// store. The value must never be logged or echoed. A malformed/insecure store
// file is an error (fail closed), not a silent skip.
func ResolvePluginSecret(home, id, name string, lookup func(string) (string, bool)) (string, SecretSource, error) {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if err := ValidatePluginEnvName(name); err != nil {
		return "", SecretSourceNone, err
	}
	if v, ok := lookup(name); ok && v != "" {
		return v, SecretSourceEnv, nil
	}
	if strings.TrimSpace(home) == "" {
		home = storage.Current().Home
	}
	stored, err := ReadPluginEnv(home, id)
	if err != nil {
		return "", SecretSourceNone, err
	}
	if v, ok := stored[name]; ok && v != "" {
		return v, SecretSourceStored, nil
	}
	return "", SecretSourceNone, nil
}

// PluginSecretStates reports the state of each declared env var for doctor and
// `plugin secret list`: set (env), set (stored, hidden), or not set. Only the
// passed names are considered; values are never returned.
func PluginSecretStates(home, id string, names []string, lookup func(string) (string, bool)) ([]PluginSecretStatus, error) {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if strings.TrimSpace(home) == "" {
		home = storage.Current().Home
	}
	stored, err := ReadPluginEnv(home, id)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	out := make([]PluginSecretStatus, 0, len(names))
	for _, name := range names {
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		var (
			value  string
			source SecretSource
		)
		if v, ok := lookup(name); ok && v != "" {
			value, source = v, SecretSourceEnv
		} else if v, ok := stored[name]; ok && v != "" {
			value, source = v, SecretSourceStored
		}
		out = append(out, PluginSecretStatus{Name: name, State: string(secretStateOf(value, source)), Source: string(source)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// ResolveAdapterSecretEnv builds the NAME=value pairs for an adapter launch.
// names must already be the manifest-declared, launcher-validated env names.
// Process env wins over stored values. Only the passed names are read; never
// any unrelated key. Errors (e.g. insecure env file) fail the launch closed.
func ResolveAdapterSecretEnv(home, id string, names []string, lookup func(string) (string, bool)) ([]string, error) {
	if strings.TrimSpace(home) == "" {
		home = storage.Current().Home
	}
	if lookup == nil {
		lookup = os.LookupEnv
	}
	stored, err := ReadPluginEnv(home, id)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(names))
	for _, name := range names {
		if seen[name] {
			continue
		}
		if err := ValidatePluginEnvName(name); err != nil {
			continue
		}
		seen[name] = true
		if v, ok := lookup(name); ok && v != "" {
			out = append(out, name+"="+v)
			continue
		}
		if v, ok := stored[name]; ok && v != "" {
			out = append(out, name+"="+v)
		}
	}
	sort.Strings(out)
	return out, nil
}

// DeclaredEnvNames returns the sorted env: names declared by an installed
// plugin manifest (or an arbitrary manifest via Manifest.SecretEnvNames).
func DeclaredEnvNames(m *Manifest) []string {
	if m == nil {
		return nil
	}
	return m.SecretEnvNames()
}
