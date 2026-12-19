package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
)

// bubblewrap constructs a brand-new mount namespace for every launch:
//
//   - /usr (and /lib*, /bin, /sbin) read-only from the host,
//   - a small, explicit set of /etc files (dynamic loader cache, DNS/TLS
//     configuration, passwd/group, timezone) read-only,
//   - /proc and /dev provided by bwrap,
//   - the plugin package directory read-only at its real path,
//   - the per-process private directory read-write at its real path,
//   - no host $HOME, no host /tmp, no other writable host path,
//   - network namespace unshared unless Spec.Network is true.
//
// All user paths are canonical (EvalSymlinks) and every missing ancestor
// directory is created with --dir before the bind mount, so the same absolute
// path (package dir, executable, private dir, HOME, TMPDIR, cwd) is valid
// inside and outside the sandbox.
//
// bwrap cannot filter network by host or port; when Network is true the child
// shares the host network namespace and can reach host/loopback services. This
// is documented on Spec.

// bwrapSystemDirs are bound read-only at the same path when they exist.
var bwrapSystemDirs = []string{"/usr"}

// bwrapMergedDirs are directories that are commonly symlinks into /usr on
// usr-merged distributions (Ubuntu/Debian/Fedora). A symlink is recreated
// inside the sandbox with --symlink; a real directory is ro-bound.
var bwrapMergedDirs = []string{"/lib", "/lib64", "/bin", "/sbin"}

// bwrapEtcDirs are /etc subdirectories needed for dynamic loading, DNS and
// TLS trust. They are read-only.
var bwrapEtcDirs = []string{
	"/etc/ld.so.conf.d",
	"/etc/ssl",
	"/etc/pki",
	"/etc/ca-certificates",
	"/etc/alternatives",
}

// bwrapEtcFiles are individual /etc files bound read-only. Symlinks (e.g.
// /etc/resolv.conf -> /run/systemd/resolve/stub-resolv.conf, /etc/localtime ->
// /usr/share/zoneinfo/...) are resolved on the host first and the resolved
// target is bound at the original path.
var bwrapEtcFiles = []string{
	"/etc/ld.so.cache",
	"/etc/ld.so.conf",
	"/etc/nsswitch.conf",
	"/etc/hosts",
	"/etc/resolv.conf",
	"/etc/localtime",
	"/etc/passwd",
	"/etc/group",
	"/etc/os-release",
	"/etc/host.conf",
	"/etc/gai.conf",
}

// bwrapSystemRoots lists the sandbox paths created by the system bind rules.
// Ancestor directories under these roots already exist in the sandbox and
// must not be re-created with --dir.
var bwrapSystemRoots = []string{"/usr", "/etc", "/lib", "/lib64", "/bin", "/sbin", "/proc", "/dev"}

// bwrapArgv builds the full bubblewrap invocation for one sandboxed launch.
func bwrapArgv(info Info, spec Spec, rs resolvedSpec) ([]string, error) {
	argv := []string{
		info.Path,
		"--die-with-parent",
		"--new-session",
		"--unshare-user",
		"--unshare-pid",
		"--unshare-ipc",
		"--unshare-uts",
		"--unshare-cgroup-try",
	}
	if !spec.Network {
		argv = append(argv, "--unshare-net")
	}

	// Read-only system tree.
	for _, d := range bwrapSystemDirs {
		if isDir(d) {
			argv = append(argv, "--ro-bind", d, d)
		}
	}
	for _, d := range bwrapMergedDirs {
		if target, err := os.Readlink(d); err == nil {
			// usr-merge: /bin -> usr/bin. Recreate the symlink so absolute
			// paths like /bin/sh resolve through the read-only /usr bind.
			argv = append(argv, "--symlink", target, d)
			continue
		}
		if isDir(d) {
			argv = append(argv, "--ro-bind", d, d)
		}
	}

	// Selected /etc entries. /etc itself is a fresh empty directory; only
	// the explicit files/dirs below are bound from the host.
	argv = append(argv, "--dir", "/etc")
	for _, d := range bwrapEtcDirs {
		real, ok := resolveExisting(d)
		if !ok {
			continue
		}
		if isDir(real) {
			argv = append(argv, "--ro-bind", real, d)
		}
	}
	for _, f := range bwrapEtcFiles {
		real, ok := resolveExisting(f)
		if !ok {
			continue
		}
		argv = append(argv, "--ro-bind", real, f)
	}

	argv = append(argv,
		"--proc", "/proc",
		"--dev", "/dev",
	)

	// Plugin package (read-only) and private directory (read-write), mounted
	// at the same absolute paths the caller uses for argv/HOME/TMPDIR/cwd.
	for _, ro := range rs.ro {
		argv = appendBwrapDirChain(argv, ro)
		argv = append(argv, "--ro-bind", ro, ro)
	}
	for _, rw := range rs.rw {
		argv = appendBwrapDirChain(argv, rw)
		argv = append(argv, "--bind", rw, rw)
	}
	// The fresh root tmpfs (and every --dir ancestor created on it) must not
	// be writable: only the bind-mounted private directory may be written.
	// --remount-ro affects only the root mount point, not the /proc, /dev or
	// private-dir bind mounts underneath it.
	argv = append(argv, "--remount-ro", "/")
	if len(rs.rw) > 0 {
		argv = append(argv, "--chdir", rs.rw[0])
	}

	argv = append(argv, "--", rs.target)
	argv = append(argv, spec.Argv[1:]...)
	return argv, nil
}

// appendBwrapDirChain creates the missing ancestors of dest (and dest itself)
// inside the fresh sandbox root so the following bind mount has a destination.
// Directories that live under a read-only system root already exist and are
// skipped.
func appendBwrapDirChain(argv []string, dest string) []string {
	clean := filepath.Clean(dest)
	var chain []string
	cur := clean
	for cur != "/" && cur != "." && cur != "" {
		chain = append(chain, cur)
		cur = filepath.Dir(cur)
	}
	// chain is leaf -> root; create top-down.
	for i := len(chain) - 1; i >= 0; i-- {
		p := chain[i]
		if underBwrapSystemRoot(p) {
			continue
		}
		argv = append(argv, "--dir", p)
	}
	return argv
}

func underBwrapSystemRoot(p string) bool {
	for _, root := range bwrapSystemRoots {
		if pathWithin(root, p) {
			return true
		}
	}
	return false
}

func isDir(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

func resolveExisting(p string) (string, bool) {
	if _, err := os.Lstat(p); err != nil {
		return "", false
	}
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", false
	}
	if _, err := os.Stat(real); err != nil {
		return "", false
	}
	return real, true
}

// String renders a Spec for diagnostics without exposing anything sensitive
// (paths and ports only; argv[1:] are never printed by callers).
func (s Spec) String() string {
	return fmt.Sprintf("sandbox.Spec{argv0:%q, ro:%v, rw:%v, network:%v, ports:%v}",
		firstArg(s.Argv), s.ReadOnlyPaths, s.ReadWritePaths, s.Network, s.NetworkPorts)
}

func firstArg(argv []string) string {
	if len(argv) == 0 {
		return ""
	}
	return argv[0]
}
