package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// The macOS Seatbelt profile is default-deny. Everything a typical Go plugin
// binary needs at runtime is listed explicitly:
//
//   - the target executable (process-exec + file-read),
//   - a small set of system read-only roots (dyld cache, system libraries,
//     timezone data, TLS roots, localtime/resolv.conf/hosts, /dev/null etc.),
//   - the plugin package directory (read-only, at its real path),
//   - the per-process private directory (read-write, at its real path).
//
// Nothing under the operator's home directory is readable except the
// ancestor-directory metadata required for os.Executable()/os.Getwd() to
// resolve the package path. file-read-metadata is NEVER granted globally: a
// plugin must not be able to probe ~/.ssh/id_ed25519 by stat().
//
// The plugin cannot fork or exec anything other than its own executable
// (process-fork is denied and process-exec is a single literal), and network
// rules are only emitted when Spec.Network is true.
var seatbeltSystemDirs = []string{
	"/usr/lib",
	"/usr/share",
	"/System",
	"/Library/Preferences",
	"/Library/Keychains",
	"/private/var/db/dyld",
	"/private/var/db/timezone",
	"/private/etc/ssl",
}

var seatbeltSystemFiles = []string{
	"/private/etc/resolv.conf",
	"/private/etc/hosts",
	"/private/etc/localtime",
	"/private/etc/passwd",
	"/private/etc/group",
	"/private/etc/protocols",
	"/private/etc/services",
	"/dev/null",
	"/dev/zero",
	"/dev/random",
	"/dev/urandom",
}

// seatbeltTopLevelMetadata lists directory metadata that is always readable:
// "/" itself (required for the Go runtime to start under default-deny) and
// the top-level symlink spellings (/etc -> /private/etc, /var -> /private/var,
// /tmp -> /private/tmp) used by the system paths above.
var seatbeltTopLevelMetadata = []string{
	"/",
	"/private",
	"/private/tmp",
	"/private/var",
	"/private/var/run",
	"/private/etc",
	"/var",
	"/tmp",
	"/etc",
	"/usr",
	"/usr/lib",
	"/System",
	"/dev",
	"/Library",
	"/Users",
}

// mDNSResponderSocket is the macOS system resolver unix socket. DNS lookups
// from a sandboxed process go through it (the Go resolver's cgo path and
// libsystem both use it), so it is allowed only when network is granted.
const mDNSResponderSocket = "/private/var/run/mDNSResponder"

type seatbeltRules struct {
	reads  []string // full path rules: literal path or subpath
	metas  []string // literal directory paths for file-read-metadata
	procs  []string // literal executable paths for process-exec
	writes []string // full path rules for file-write*
}

// addSeatbeltRule records a literal (file) or subpath (dir) rule.
func addSeatbeltRule(set map[string]bool, dir bool, p string) {
	if p == "" {
		return
	}
	if dir {
		set["(subpath "+sbplQuote(p)+")"] = true
	} else {
		set["(literal "+sbplQuote(p)+")"] = true
	}
}

// pathAliasVariants expands a path with the common macOS /private symlink
// spellings in both directions so both /etc/... and /private/etc/... match.
func pathAliasVariants(p string) []string {
	out := []string{p}
	for _, pair := range [][2]string{
		{"/private/etc", "/etc"},
		{"/private/var", "/var"},
		{"/private/tmp", "/tmp"},
	} {
		if strings.HasPrefix(p, pair[0]+"/") || p == pair[0] {
			out = append(out, pair[1]+strings.TrimPrefix(p, pair[0]))
		}
		if strings.HasPrefix(p, pair[1]+"/") || p == pair[1] {
			out = append(out, pair[0]+strings.TrimPrefix(p, pair[1]))
		}
	}
	return out
}

func addPathAndAliases(dir bool, raw string, reads map[string]bool, metas map[string]bool, addAncestors bool) {
	if raw == "" {
		return
	}
	for _, alias := range pathAliasVariants(raw) {
		if _, err := os.Lstat(alias); err != nil {
			continue
		}
		addSeatbeltRule(reads, dir, alias)
		if addAncestors {
			addAncestorLiterals(alias, metas, true)
		}
	}
	real, err := filepath.EvalSymlinks(raw)
	if err != nil {
		return
	}
	if real != raw {
		for _, alias := range pathAliasVariants(real) {
			if _, err := os.Lstat(alias); err != nil {
				continue
			}
			addSeatbeltRule(reads, dir, alias)
			if addAncestors {
				addAncestorLiterals(alias, metas, true)
			}
		}
	}
	if addAncestors {
		addAncestorLiterals(real, metas, true)
	}
}

// addAncestorLiterals adds every ancestor directory of p as a literal metadata
// rule. If includeSelf is true and p is a directory it is included too.
func addAncestorLiterals(p string, metas map[string]bool, includeSelf bool) {
	clean := filepath.Clean(p)
	cur := clean
	first := true
	for {
		if first && !includeSelf {
			// skip p itself; start at its parent
		} else if cur != "" {
			metas[cur] = true
		}
		first = false
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
}

func buildSeatbeltRules(rs resolvedSpec) seatbeltRules {
	reads := map[string]bool{}
	metas := map[string]bool{}
	procs := map[string]bool{}
	writes := map[string]bool{}

	// Target: only the canonical executable may be exec'd. Both spellings may
	// be read; process-exec is restricted to the literal target(s).
	addSeatbeltRule(reads, false, rs.target)
	addSeatbeltRule(reads, false, rs.targetRaw)
	procs[rs.target] = true
	procs[rs.targetRaw] = true
	addAncestorLiterals(rs.target, metas, true)

	// Plugin package and other read-only trees.
	for i, ro := range rs.ro {
		fi, err := os.Stat(ro)
		dir := err == nil && fi.IsDir()
		addPathAndAliases(dir, ro, reads, metas, true)
		if i < len(rs.roRaw) {
			addPathAndAliases(dir, rs.roRaw[i], reads, metas, true)
		}
	}
	// Private read-write tree(s).
	for i, rw := range rs.rw {
		addPathAndAliases(true, rw, reads, metas, true)
		if i < len(rs.rwRaw) {
			addPathAndAliases(true, rs.rwRaw[i], reads, metas, true)
		}
		addSeatbeltRule(writes, true, rw)
		if i < len(rs.rwRaw) {
			addSeatbeltRule(writes, true, rs.rwRaw[i])
		}
	}

	// System read-only roots. Missing paths are skipped: the profile is built
	// from what actually exists on this host.
	for _, dir := range seatbeltSystemDirs {
		addPathAndAliases(true, dir, reads, metas, true)
	}
	for _, file := range seatbeltSystemFiles {
		addPathAndAliases(false, file, reads, metas, true)
	}

	// "/" is required for the Go runtime to start under default-deny; the
	// remaining top-level entries are directory metadata only.
	reads["(literal \"/\")"] = true
	for _, p := range seatbeltTopLevelMetadata {
		metas[p] = true
	}

	// /dev/null is the only write outside the private directory.
	writes["(literal \"/dev/null\")"] = true

	return seatbeltRules{
		reads:  sortedKeys(reads),
		metas:  sortedKeys(metas),
		procs:  sortedKeys(procs),
		writes: sortedKeys(writes),
	}
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// sbplQuote renders a Scheme string literal for a path. Paths are validated to
// contain no NUL/CR/LF; backslashes and double quotes are escaped defensively
// so a hostile directory name can never break out of the literal.
func sbplQuote(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '\\', '"':
			b.WriteByte('\\')
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// seatbeltArgv builds the full sandbox-exec invocation. The profile is passed
// inline via -p (never through a shell) so no profile file has to live on
// disk.
func seatbeltArgv(info Info, spec Spec, rs resolvedSpec) ([]string, error) {
	profile := seatbeltProfile(rs, spec)
	argv := make([]string, 0, len(spec.Argv)+3)
	argv = append(argv, info.Path, "-p", profile, rs.target)
	argv = append(argv, spec.Argv[1:]...)
	return argv, nil
}

// seatbeltProfile renders the SBPL profile for one sandboxed launch.
func seatbeltProfile(rs resolvedSpec, spec Spec) string {
	rules := buildSeatbeltRules(rs)

	var b strings.Builder
	b.WriteString("(version 1)\n")
	b.WriteString("(deny default)\n")

	if spec.AllowSubprocesses {
		b.WriteString("(allow process-exec)\n")
		b.WriteString("(allow process-fork)\n")
		b.WriteString("(allow signal)\n")
		b.WriteString("(allow process-info-pidinfo)\n")
	} else {
		b.WriteString("(allow process-exec\n")
		for _, p := range rules.procs {
			fmt.Fprintf(&b, "  %s\n", "(literal "+sbplQuote(p)+")")
		}
		b.WriteString(")\n")
		b.WriteString("(allow signal (target self))\n")
		b.WriteString("(allow process-info-pidinfo (target self))\n")
	}
	b.WriteString("(allow sysctl-read)\n")

	// Mach services needed by libsystem for DNS/user lookup and by the
	// Security framework (trustd) for TLS certificate verification.
	b.WriteString("(allow mach-lookup\n")
	for _, svc := range []string{
		"com.apple.system.opendirectoryd.libinfo",
		"com.apple.trustd",
		"com.apple.trustd.agent",
		"com.apple.SecurityServer",
	} {
		fmt.Fprintf(&b, "  (global-name %s)\n", sbplQuote(svc))
	}
	b.WriteString(")\n")

	b.WriteString("(allow file-read-metadata\n")
	for _, p := range rules.metas {
		fmt.Fprintf(&b, "  (literal %s)\n", sbplQuote(p))
	}
	b.WriteString(")\n")

	b.WriteString("(allow file-read*\n")
	for _, rule := range rules.reads {
		fmt.Fprintf(&b, "  %s\n", rule)
	}
	b.WriteString(")\n")

	b.WriteString("(allow file-write*\n")
	for _, rule := range rules.writes {
		fmt.Fprintf(&b, "  %s\n", rule)
	}
	b.WriteString(")\n")

	if spec.Network {
		b.WriteString("(allow system-socket)\n")
		b.WriteString("(allow network-outbound\n")
		if len(rs.ports) == 0 {
			// Network was requested without a port restriction: allow all
			// outbound network. (plugin.SandboxArgv always passes the
			// manifest's ports when permissions.network is non-empty.)
			b.WriteString(")\n")
		} else {
			if _, err := os.Stat(mDNSResponderSocket); err == nil {
				fmt.Fprintf(&b, "  (remote unix-socket (path-literal %s))\n", sbplQuote(mDNSResponderSocket))
			}
			// DNS: both the mDNSResponder unix socket above and classic port
			// 53 are allowed so pure-Go (CGO_ENABLED=0) resolvers work too.
			for _, p := range rs.ports {
				fmt.Fprintf(&b, "  (remote tcp %s)\n", sbplQuote(fmt.Sprintf("*:%d", p)))
				fmt.Fprintf(&b, "  (remote udp %s)\n", sbplQuote(fmt.Sprintf("*:%d", p)))
			}
			b.WriteString("  (remote tcp \"*:53\")\n")
			b.WriteString("  (remote udp \"*:53\")\n")
			b.WriteString(")\n")
		}
	}
	return b.String()
}
