package browser

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateProfileName(t *testing.T) {
	valid := []string{
		"a", "work", "work-2026", "_hidden", "0", "a1_-", strings.Repeat("a", ProfileNameMaxLen),
	}
	for _, name := range valid {
		if err := ValidateProfileName(name); err != nil {
			t.Errorf("ValidateProfileName(%q) = %v, want nil", name, err)
		}
	}
	invalid := []string{
		"", "Work", "a b", " a", "a ", "a.b", ".", "..", "../escape", "a/b", `a\b`,
		"a:b", "a\x00b", "a\nb", "café", strings.Repeat("a", ProfileNameMaxLen+1),
	}
	for _, name := range invalid {
		err := ValidateProfileName(name)
		if err == nil {
			t.Errorf("ValidateProfileName(%q) = nil, want error", name)
			continue
		}
		if !strings.Contains(err.Error(), "profile name") {
			t.Errorf("ValidateProfileName(%q) error = %q, want it to mention profile name", name, err)
		}
	}
}

func TestProfilesRootResolution(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	envRoot := filepath.Join(t.TempDir(), "env-profiles")
	override := filepath.Join(t.TempDir(), "override-profiles")
	t.Setenv("PWNTERM_HOME", home)
	t.Setenv(ProfilesDirEnv, "")

	if got, want := ProfilesRoot(""), filepath.Join(home, "browser-profiles"); got != want {
		t.Fatalf("ProfilesRoot(\"\") with PWNTERM_HOME = %q, want %q", got, want)
	}
	t.Setenv(ProfilesDirEnv, envRoot)
	if got := ProfilesRoot(""); got != envRoot {
		t.Fatalf("ProfilesRoot(\"\") with env = %q, want %q", got, envRoot)
	}
	if got := ProfilesRoot("  "); got != envRoot {
		t.Fatalf("ProfilesRoot(blank) = %q, want env root %q", got, envRoot)
	}
	if got := ProfilesRoot(override); got != override {
		t.Fatalf("ProfilesRoot(override) = %q, want %q", got, override)
	}
}

// TestProfileDirPermissionsAndGuards exercises the named-profile filesystem
// guards without launching Chrome: 0700 root/profile directories, tightened
// existing roots, symlink/escape refusal, and non-directory refusal.
func TestProfileDirPermissionsAndGuards(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "profiles")
	dir, created, err := ensureProfileDir(root, "work")
	if err != nil {
		t.Fatalf("ensureProfileDir(work): %v", err)
	}
	if !created {
		t.Fatal("ensureProfileDir(work) created = false, want true for a new directory")
	}
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatalf("EvalSymlinks(root): %v", err)
	}
	if want := filepath.Join(realRoot, "work"); dir != want {
		t.Fatalf("profile dir = %q, want %q", dir, want)
	}
	for _, p := range []string{root, dir} {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat %s: %v", p, err)
		}
		if st.Mode().Perm() != 0o700 {
			t.Fatalf("%s mode = %04o, want 0700", p, st.Mode().Perm())
		}
	}
	if _, createdAgain, err := ensureProfileDir(root, "work"); err != nil || createdAgain {
		t.Fatalf("second ensureProfileDir(work) = created=%v err=%v, want created=false nil", createdAgain, err)
	}

	// An existing looser root is tightened to 0700, as is an existing profile.
	looseRoot := filepath.Join(base, "loose")
	if err := os.MkdirAll(looseRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(looseRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ensureProfileDir(looseRoot, "existing"); err != nil {
		t.Fatalf("ensureProfileDir(looseRoot): %v", err)
	}
	if st, _ := os.Stat(looseRoot); st.Mode().Perm() != 0o700 {
		t.Fatalf("existing profiles root mode = %04o, want 0700", st.Mode().Perm())
	}
	existingDir := filepath.Join(looseRoot, "existing")
	if err := os.Chmod(existingDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ensureProfileDir(looseRoot, "existing"); err != nil {
		t.Fatalf("ensureProfileDir(existing): %v", err)
	}
	if st, _ := os.Stat(existingDir); st.Mode().Perm() != 0o700 {
		t.Fatalf("existing profile dir mode = %04o, want 0700", st.Mode().Perm())
	}

	// A symlinked profile directory pointing outside the root is refused and the
	// outside directory is left untouched.
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ensureProfileDir(root, "link"); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("ensureProfileDir(symlink) error = %v, want symlink refusal", err)
	}
	if st, err := os.Stat(outside); err != nil || !st.IsDir() {
		t.Fatalf("outside directory changed: st=%v err=%v", st, err)
	}

	// A regular file in place of the profile directory is refused.
	if err := os.WriteFile(filepath.Join(root, "plain"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ensureProfileDir(root, "plain"); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("ensureProfileDir(file) error = %v, want not a directory", err)
	}

	// A symlinked profiles root is refused instead of followed.
	linkRoot := filepath.Join(base, "root-link")
	if err := os.Symlink(root, linkRoot); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ensureProfileDir(linkRoot, "escaped"); err == nil || !strings.Contains(err.Error(), "must not be a symlink") {
		t.Fatalf("ensureProfileDir(symlink root) error = %v, want symlink refusal", err)
	}

	// Path traversal names are rejected before any filesystem work, and no
	// escaped directory is created next to the root.
	for _, name := range []string{"../escape", "a/b", "..", "."} {
		if _, _, err := ensureProfileDir(root, name); err == nil || !strings.Contains(err.Error(), "profile name") {
			t.Fatalf("ensureProfileDir(%q) error = %v, want profile name validation", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(base, "escape")); !os.IsNotExist(err) {
		t.Fatalf("path traversal created %s", filepath.Join(base, "escape"))
	}
}

func TestApplyOpenOptionsHeadlessAndProfile(t *testing.T) {
	m := NewManager(Config{Headless: true, UserDataDir: "/tmp/global-profile", ProfilesDir: t.TempDir()})

	cfg, profile, err := m.applyOpenOptions(BrowserOpenOptions{})
	if err != nil || profile != "" || !cfg.Headless || cfg.UserDataDir != "/tmp/global-profile" {
		t.Fatalf("zero options = cfg=%+v profile=%q err=%v", cfg, profile, err)
	}

	// A per-open Headless override wins for that launch but never mutates the
	// manager default.
	off := false
	cfg, _, err = m.applyOpenOptions(BrowserOpenOptions{Headless: &off})
	if err != nil || cfg.Headless {
		t.Fatalf("Headless=false override = cfg.Headless %v err=%v, want false", cfg.Headless, err)
	}
	if !m.Config().Headless || m.Config().UserDataDir != "/tmp/global-profile" {
		t.Fatalf("per-open override mutated manager config: %+v", m.Config())
	}
	on := true
	headedDefault := NewManager(Config{Headless: false})
	cfg, _, err = headedDefault.applyOpenOptions(BrowserOpenOptions{Headless: &on})
	if err != nil || !cfg.Headless {
		t.Fatalf("Headless=true override on headed default = %v err=%v, want true", cfg.Headless, err)
	}
	if headedDefault.Config().Headless {
		t.Fatalf("per-open override mutated headed manager default")
	}

	// A named profile overrides the manager-level UserDataDir.
	cfg, profile, err = m.applyOpenOptions(BrowserOpenOptions{Profile: " work "})
	if err != nil || profile != "work" || cfg.UserDataDir != "" {
		t.Fatalf("Profile=work = cfg.UserDataDir %q profile %q err=%v", cfg.UserDataDir, profile, err)
	}
	cfg, _, err = m.applyOpenOptions(BrowserOpenOptions{UserDataDir: "/tmp/override"})
	if err != nil || cfg.UserDataDir != "/tmp/override" {
		t.Fatalf("UserDataDir override = %q err=%v", cfg.UserDataDir, err)
	}

	// Profile and an explicit UserDataDir in the same open conflict.
	if _, _, err := m.applyOpenOptions(BrowserOpenOptions{Profile: "work", UserDataDir: t.TempDir()}); err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("Profile+UserDataDir error = %v, want mutually exclusive", err)
	}

	// Invalid names are rejected here (before Chrome discovery or any
	// filesystem side effects).
	root := filepath.Join(t.TempDir(), "profiles")
	bad := NewManager(Config{ChromePath: filepath.Join(t.TempDir(), "no-chrome"), ProfilesDir: root})
	if _, _, err := bad.applyOpenOptions(BrowserOpenOptions{Profile: "../escape"}); err == nil || !strings.Contains(err.Error(), "profile name") {
		t.Fatalf("invalid profile error = %v, want profile name validation", err)
	}
}

func TestLaunchWithOptionsValidatesBeforeChrome(t *testing.T) {
	root := filepath.Join(t.TempDir(), "profiles")
	m := NewManager(Config{ChromePath: filepath.Join(t.TempDir(), "no-such-chrome"), ProfilesDir: root})

	if _, err := m.LaunchWithOptions(context.Background(), BrowserOpenOptions{Profile: "../escape"}); err == nil || !strings.Contains(err.Error(), "profile name") {
		t.Fatalf("traversal profile error = %v, want profile name validation before Chrome discovery", err)
	}
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatalf("invalid profile created the profiles root: stat err=%v", err)
	}
	if _, err := m.LaunchWithOptions(context.Background(), BrowserOpenOptions{Profile: "work", UserDataDir: t.TempDir()}); err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("profile+user data dir error = %v, want mutually exclusive", err)
	}
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatalf("conflicting options created the profiles root: stat err=%v", err)
	}

	// A valid profile reaches Chrome discovery, which fails for this manager;
	// the failed launch must not create the root, leave a session, or hold the
	// profile reservation (a retry gets the same Chrome error, not "already
	// being opened").
	for i := 0; i < 2; i++ {
		if _, err := m.LaunchWithOptions(context.Background(), BrowserOpenOptions{Profile: "work"}); err == nil || !strings.Contains(err.Error(), "chrome executable") {
			t.Fatalf("attempt %d: launch error = %v, want missing chrome executable", i, err)
		}
	}
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatalf("failed launch created the profiles root: stat err=%v", err)
	}
	if got := m.List(); len(got) != 0 {
		t.Fatalf("failed launch left live sessions: %+v", got)
	}
	m.mu.Lock()
	reserved := len(m.openingProfiles)
	m.mu.Unlock()
	if reserved != 0 {
		t.Fatalf("failed launch leaked %d profile reservation(s)", reserved)
	}
}

func TestProfilesListDeleteAndActiveGuard(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "profiles")
	m := NewManager(Config{ChromePath: filepath.Join(t.TempDir(), "no-chrome"), ProfilesDir: root})

	// Listing a nonexistent root returns an empty list and never creates it.
	got, err := m.Profiles()
	if err != nil || len(got) != 0 {
		t.Fatalf("Profiles() on missing root = %v err=%v, want empty", got, err)
	}
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatalf("Profiles() created the profiles root: stat err=%v", err)
	}

	for _, name := range []string{"beta", "alpha"} {
		if _, _, err := ensureProfileDir(root, name); err != nil {
			t.Fatalf("ensureProfileDir(%s): %v", name, err)
		}
	}
	// Non-profile entries under the root must not be listed: a regular file, an
	// invalid-named directory, and a symlinked directory.
	if err := os.WriteFile(filepath.Join(root, "notes.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "Bad.Name"), 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "linked")); err != nil {
		t.Fatal(err)
	}
	// Cookie-like contents inside a profile must never appear in listings.
	const secret = "COOKIE-SECRET-VALUE"
	if err := os.WriteFile(filepath.Join(root, "alpha", "Cookies"), []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err = m.Profiles()
	if err != nil {
		t.Fatalf("Profiles(): %v", err)
	}
	if len(got) != 2 || got[0] != (ProfileInfo{Name: "alpha", Exists: true}) || got[1] != (ProfileInfo{Name: "beta", Exists: true}) {
		t.Fatalf("Profiles() = %+v, want sorted alpha/beta existing and inactive", got)
	}
	raw, _ := json.Marshal(got)
	if strings.Contains(string(raw), secret) || strings.Contains(string(raw), "Cookies") {
		t.Fatalf("profile listing leaked profile contents: %s", raw)
	}

	// A live session marks its profile active and blocks deletion.
	m.mu.Lock()
	m.sessions["br_active"] = &Session{ID: "br_active", profile: "alpha"}
	m.mu.Unlock()
	got, _ = m.Profiles()
	if len(got) != 2 || got[0].Name != "alpha" || !got[0].Active {
		t.Fatalf("Profiles() with active alpha = %+v", got)
	}
	err = m.DeleteProfile("alpha")
	if err == nil || !strings.Contains(err.Error(), "in use") || !strings.Contains(err.Error(), "br_active") {
		t.Fatalf("DeleteProfile(active alpha) error = %v, want in-use refusal naming br_active", err)
	}
	if _, statErr := os.Stat(filepath.Join(root, "alpha")); statErr != nil {
		t.Fatalf("active profile directory was removed: %v", statErr)
	}

	// An in-flight open also blocks deletion and is listed (exists=false).
	m.mu.Lock()
	m.openingProfiles["opening"] = true
	m.mu.Unlock()
	if err := m.DeleteProfile("opening"); err == nil || !strings.Contains(err.Error(), "being opened") {
		t.Fatalf("DeleteProfile(opening) error = %v, want being-opened refusal", err)
	}
	got, _ = m.Profiles()
	foundOpening := false
	for _, p := range got {
		if p.Name == "opening" {
			foundOpening = true
			if p.Exists || !p.Active {
				t.Fatalf("opening profile info = %+v, want exists=false active=true", p)
			}
		}
	}
	if !foundOpening {
		t.Fatalf("in-flight profile missing from listing: %+v", got)
	}
	m.mu.Lock()
	delete(m.openingProfiles, "opening")
	m.mu.Unlock()

	// Deleting a non-active profile removes exactly its directory.
	if err := m.DeleteProfile("beta"); err != nil {
		t.Fatalf("DeleteProfile(beta): %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(root, "beta")); !os.IsNotExist(statErr) {
		t.Fatalf("beta directory still exists after delete: %v", statErr)
	}
	if err := m.DeleteProfile("beta"); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("second DeleteProfile(beta) error = %v, want does not exist", err)
	}
	if _, statErr := os.Stat(root); statErr != nil {
		t.Fatalf("deleting a profile removed the profiles root: %v", statErr)
	}

	// Symlinked profile directories are refused (and the target is intact).
	if err := m.DeleteProfile("linked"); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("DeleteProfile(symlink) error = %v, want symlink refusal", err)
	}
	if st, statErr := os.Stat(outside); statErr != nil || !st.IsDir() {
		t.Fatalf("symlink target was affected by refused delete: st=%v err=%v", st, statErr)
	}

	// Traversal names never touch the filesystem.
	for _, name := range []string{"../outside", "a/b", "..", ".", "Bad.Name"} {
		if err := m.DeleteProfile(name); err == nil || !strings.Contains(err.Error(), "profile name") {
			t.Fatalf("DeleteProfile(%q) error = %v, want profile name validation", name, err)
		}
	}
	if st, statErr := os.Stat(outside); statErr != nil || !st.IsDir() {
		t.Fatalf("traversal delete affected outside directory: st=%v err=%v", st, statErr)
	}
}

func TestProfilesUseEnvRootAndPWNTERMHomeDefault(t *testing.T) {
	home := t.TempDir()
	t.Setenv("PWNTERM_HOME", home)
	t.Setenv(ProfilesDirEnv, "")
	m := NewManager(Config{ChromePath: filepath.Join(home, "no-chrome")})
	wantRoot := filepath.Join(home, "browser-profiles")
	if got := m.ProfilesRoot(); got != wantRoot {
		t.Fatalf("ProfilesRoot() with PWNTERM_HOME = %q, want %q", got, wantRoot)
	}
	if _, _, err := ensureProfileDir(m.ProfilesRoot(), "from-home"); err != nil {
		t.Fatalf("ensureProfileDir under PWNTERM_HOME root: %v", err)
	}
	got, err := m.Profiles()
	if err != nil || len(got) != 1 || got[0].Name != "from-home" || !got[0].Exists {
		t.Fatalf("Profiles() under PWNTERM_HOME root = %+v err=%v", got, err)
	}

	envRoot := filepath.Join(t.TempDir(), "env-profiles")
	t.Setenv(ProfilesDirEnv, envRoot)
	m2 := NewManager(Config{ChromePath: filepath.Join(home, "no-chrome")})
	if got := m2.ProfilesRoot(); got != envRoot {
		t.Fatalf("ProfilesRoot() with env = %q, want %q", got, envRoot)
	}
	if _, _, err := ensureProfileDir(m2.ProfilesRoot(), "from-env"); err != nil {
		t.Fatalf("ensureProfileDir under env root: %v", err)
	}
	got, err = m2.Profiles()
	if err != nil || len(got) != 1 || got[0].Name != "from-env" {
		t.Fatalf("Profiles() under env root = %+v err=%v", got, err)
	}

	// An explicit Config.ProfilesDir wins over the environment.
	override := filepath.Join(t.TempDir(), "config-profiles")
	m3 := NewManager(Config{ChromePath: filepath.Join(home, "no-chrome"), ProfilesDir: override})
	if got := m3.ProfilesRoot(); got != override {
		t.Fatalf("ProfilesRoot() with config override = %q, want %q", got, override)
	}
}
