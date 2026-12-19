package browser

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/expiol/pwnterm/internal/storage"
)

const (
	// ProfileNameMaxLen bounds a named persistent browser profile name. Names
	// are deliberately restricted to a filesystem-safe subset (lowercase ASCII
	// letters, digits, dash and underscore): no dots, spaces, path separators or
	// Unicode look-alikes, so a name can never describe a path.
	ProfileNameMaxLen = 64
	// ProfilesDirEnv overrides the root directory that holds named persistent
	// browser profiles.
	ProfilesDirEnv = "PWNTERM_BROWSER_PROFILES_DIR"
	// profilesDirName is the default root below the PwnTerm home directory.
	profilesDirName = "browser-profiles"
)

// profileNameRE matches 1-64 lowercase ASCII letters, digits, dash or
// underscore. The leading character class intentionally also allows "-" and
// "_": directory names are never passed to a shell or used as a flag.
var profileNameRE = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)

// ValidateProfileName validates a named persistent browser profile name.
// Names are 1-64 characters of lowercase letters, digits, dash or underscore;
// dots, spaces and path separators are rejected so a profile name is always a
// single path segment below the profiles root.
func ValidateProfileName(name string) error {
	if name == "" {
		return fmt.Errorf("browser profile name is required")
	}
	if len(name) > ProfileNameMaxLen {
		return fmt.Errorf("browser profile name is too long (%d chars; max %d)", len(name), ProfileNameMaxLen)
	}
	if !profileNameRE.MatchString(name) {
		return fmt.Errorf("invalid browser profile name %q: use 1-%d lowercase letters, digits, dash or underscore (no dots, spaces or path separators)", name, ProfileNameMaxLen)
	}
	return nil
}

// ProfilesRoot resolves the root directory that contains named persistent
// browser profiles. Precedence: explicit override, PWNTERM_BROWSER_PROFILES_DIR,
// then <pwnterm home>/browser-profiles (storage.Current().Home, which itself
// honours PWNTERM_HOME / HOME). The root is created lazily on first use.
func ProfilesRoot(override string) string {
	if v := strings.TrimSpace(override); v != "" {
		return v
	}
	if v := strings.TrimSpace(os.Getenv(ProfilesDirEnv)); v != "" {
		return v
	}
	return filepath.Join(storage.Current().Home, profilesDirName)
}

// resolveProfilesRoot validates the profiles root and, when create is true,
// creates it with mode 0700 and tightens an existing root to 0700. A symlinked
// root or a non-directory root is rejected. It returns the symlink-resolved
// absolute root and whether the root exists (or was created).
func resolveProfilesRoot(root string, create bool) (resolved string, exists bool, err error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", false, fmt.Errorf("resolve browser profiles root: %w", err)
	}
	st, lerr := os.Lstat(abs)
	switch {
	case lerr == nil:
		if st.Mode()&os.ModeSymlink != 0 {
			return "", false, fmt.Errorf("browser profiles root %q must not be a symlink", abs)
		}
		if !st.IsDir() {
			return "", false, fmt.Errorf("browser profiles root %q is not a directory", abs)
		}
		if create {
			if err := os.Chmod(abs, 0o700); err != nil {
				return "", false, fmt.Errorf("secure browser profiles root: %w", err)
			}
		}
	case os.IsNotExist(lerr):
		if !create {
			return abs, false, nil
		}
		if err := os.MkdirAll(abs, 0o700); err != nil {
			return "", false, fmt.Errorf("create browser profiles root: %w", err)
		}
		if err := os.Chmod(abs, 0o700); err != nil {
			return "", false, fmt.Errorf("secure browser profiles root: %w", err)
		}
	default:
		return "", false, fmt.Errorf("inspect browser profiles root: %w", lerr)
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", false, fmt.Errorf("resolve browser profiles root: %w", err)
	}
	if create {
		info, err := os.Stat(real)
		if err != nil {
			return "", false, fmt.Errorf("inspect browser profiles root: %w", err)
		}
		if info.Mode().Perm() != 0o700 {
			return "", false, fmt.Errorf("browser profiles root %q must be mode 0700 (got %04o)", real, info.Mode().Perm())
		}
	}
	return real, true, nil
}

// ensureProfileDir validates name, ensures the profiles root exists and resolves
// the named profile directory below it. Profile directories are created with
// mode 0700 and tightened to 0700 when they already exist. A symlinked profile
// directory (or a path that resolves anywhere but <root>/<name>) is rejected;
// all filesystem access to the name goes through os.Root so a name can never
// traverse outside the profiles root.
func ensureProfileDir(root, name string) (dir string, created bool, err error) {
	if err := ValidateProfileName(name); err != nil {
		return "", false, err
	}
	resolvedRoot, _, err := resolveProfilesRoot(root, true)
	if err != nil {
		return "", false, err
	}
	r, err := os.OpenRoot(resolvedRoot)
	if err != nil {
		return "", false, fmt.Errorf("open browser profiles root: %w", err)
	}
	defer func() { _ = r.Close() }()

	st, lerr := r.Lstat(name)
	switch {
	case lerr == nil:
		if st.Mode()&os.ModeSymlink != 0 {
			return "", false, fmt.Errorf("browser profile %q: refusing to use a symlinked profile directory", name)
		}
		if !st.IsDir() {
			return "", false, fmt.Errorf("browser profile %q: path exists and is not a directory", name)
		}
	case os.IsNotExist(lerr):
		if err := r.Mkdir(name, 0o700); err != nil {
			return "", false, fmt.Errorf("create browser profile %q: %w", name, err)
		}
		created = true
	default:
		return "", false, fmt.Errorf("inspect browser profile %q: %w", name, lerr)
	}
	if err := r.Chmod(name, 0o700); err != nil {
		if created {
			_ = r.RemoveAll(name)
		}
		return "", false, fmt.Errorf("secure browser profile %q: %w", name, err)
	}
	dir = filepath.Join(resolvedRoot, name)
	// Defence in depth: os.Root already refuses escapes, but also require the
	// fully resolved profile directory to be exactly <resolved root>/<name>.
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		if created {
			_ = r.RemoveAll(name)
		}
		return "", false, fmt.Errorf("resolve browser profile %q: %w", name, err)
	}
	if realDir != dir {
		if created {
			_ = r.RemoveAll(name)
		}
		return "", false, fmt.Errorf("browser profile %q resolves outside the browser profiles root", name)
	}
	return dir, created, nil
}

// removeProfileDir removes a named profile directory below the profiles root.
// It never creates the root, refuses symlinked directories, and verifies the
// resolved path is exactly <root>/<name> before removing anything.
func removeProfileDir(root, name string) error {
	if err := ValidateProfileName(name); err != nil {
		return err
	}
	resolvedRoot, exists, err := resolveProfilesRoot(root, false)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("browser profile %q does not exist", name)
	}
	r, err := os.OpenRoot(resolvedRoot)
	if err != nil {
		return fmt.Errorf("open browser profiles root: %w", err)
	}
	defer func() { _ = r.Close() }()

	st, lerr := r.Lstat(name)
	if os.IsNotExist(lerr) {
		return fmt.Errorf("browser profile %q does not exist", name)
	}
	if lerr != nil {
		return fmt.Errorf("inspect browser profile %q: %w", name, lerr)
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to delete browser profile %q: the path is a symlink", name)
	}
	if !st.IsDir() {
		return fmt.Errorf("browser profile %q is not a directory", name)
	}
	dir := filepath.Join(resolvedRoot, name)
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return fmt.Errorf("resolve browser profile %q: %w", name, err)
	}
	if realDir != dir {
		return fmt.Errorf("browser profile %q resolves outside the browser profiles root", name)
	}
	if err := r.RemoveAll(name); err != nil {
		return fmt.Errorf("delete browser profile %q: %w", name, err)
	}
	return nil
}

// ProfileInfo is the read-only descriptor returned by Manager.Profiles. It
// deliberately carries only the name, whether the profile directory exists and
// whether a live session currently uses it: cookie and localStorage contents are
// never read or returned.
type ProfileInfo struct {
	Name   string `json:"name"`
	Exists bool   `json:"exists"`
	Active bool   `json:"active"`
}

// Profiles returns the named persistent profiles known under the profiles root
// plus any live/opening session profile. It never reads profile contents and
// never creates the root.
func (m *Manager) Profiles() ([]ProfileInfo, error) {
	root, exists, err := resolveProfilesRoot(m.profilesRoot(), false)
	if err != nil {
		return nil, err
	}
	names := map[string]bool{}
	onDisk := map[string]bool{}
	if exists {
		entries, rerr := os.ReadDir(root)
		if rerr != nil {
			return nil, fmt.Errorf("read browser profiles root: %w", rerr)
		}
		for _, entry := range entries {
			name := entry.Name()
			if ValidateProfileName(name) != nil {
				continue
			}
			// DirEntry.IsDir is false for symlinks, so a symlinked profile
			// directory is never listed as a usable profile.
			if !entry.IsDir() {
				continue
			}
			names[name] = true
			onDisk[name] = true
		}
	}
	m.mu.Lock()
	for _, s := range m.sessions {
		if s != nil && s.profile != "" {
			names[s.profile] = true
		}
	}
	for name := range m.openingProfiles {
		names[name] = true
	}
	m.mu.Unlock()
	out := make([]ProfileInfo, 0, len(names))
	for name := range names {
		out = append(out, ProfileInfo{Name: name, Exists: onDisk[name], Active: m.profileIsActive(name)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// DeleteProfile deletes a named persistent profile directory. It refuses while
// any live (or still-opening) session uses the profile, and only ever removes
// <profiles root>/<name> after validating the name and the resolved path.
func (m *Manager) DeleteProfile(name string) error {
	name = strings.TrimSpace(name)
	if err := ValidateProfileName(name); err != nil {
		return err
	}
	m.mu.Lock()
	inUseBy := ""
	opening := false
	for _, s := range m.sessions {
		if s != nil && s.profile == name {
			inUseBy = s.ID
			break
		}
	}
	if inUseBy == "" && m.openingProfiles[name] {
		opening = true
	}
	m.mu.Unlock()
	if inUseBy != "" {
		return fmt.Errorf("browser profile %q is in use by active browser session %s; close the session before deleting it", name, inUseBy)
	}
	if opening {
		return fmt.Errorf("browser profile %q is currently being opened; retry after that open finishes", name)
	}
	return removeProfileDir(m.profilesRoot(), name)
}

// reserveProfile rejects a second live or in-flight session for the same
// named profile. Chrome keeps a process lock per user-data directory, and a
// clear rejection avoids a half-started session or surprising cookie sharing
// between concurrent sessions.
func (m *Manager) reserveProfile(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.sessions {
		if s != nil && s.profile == name {
			return fmt.Errorf("browser profile %q is already in use by browser session %s; close it first", name, s.ID)
		}
	}
	if m.openingProfiles == nil {
		m.openingProfiles = make(map[string]bool)
	}
	if m.openingProfiles[name] {
		return fmt.Errorf("browser profile %q is already being opened; wait for it to start or close it", name)
	}
	m.openingProfiles[name] = true
	return nil
}

func (m *Manager) releaseProfile(name string) {
	m.mu.Lock()
	delete(m.openingProfiles, name)
	m.mu.Unlock()
}

// profileIsActive reports whether a live session or a launch in progress uses
// the named profile.
func (m *Manager) profileIsActive(name string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.sessions {
		if s != nil && s.profile == name {
			return true
		}
	}
	return m.openingProfiles[name]
}
