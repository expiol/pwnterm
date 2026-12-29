package tools

import (
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"
)

// resolveSafeAuditPath canonicalizes a local file or directory path for
// read-only offline triage tools, evaluates symlinks across the full path chain,
// and blocks access to sensitive operator host state (PwnTerm's own home
// directory, SSH/GPG keys, cloud/container/package credential stores, and
// /etc/shadow or /etc/sudoers).
func resolveSafeAuditPath(rawPath string) (string, os.FileInfo, error) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return "", nil, fmt.Errorf("path is required")
	}
	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		return "", nil, fmt.Errorf("resolve path %q: %w", trimmed, err)
	}
	if err := checkBlockedOperatorPath(absPath); err != nil {
		return "", nil, err
	}
	resolved, eerr := filepath.EvalSymlinks(absPath)
	if eerr != nil {
		// Propagate missing-file / permission errors via os.Stat below while still
		// checking any resolvable parent symlink prefix first.
		if parentEval := evalExistingPrefix(absPath); parentEval != "" {
			if err := checkBlockedOperatorPath(parentEval); err != nil {
				return "", nil, err
			}
		}
		info, serr := os.Stat(absPath)
		if serr != nil {
			return "", nil, fmt.Errorf("stat %q: %w", trimmed, serr)
		}
		return absPath, info, nil
	}
	if err := checkBlockedOperatorPath(resolved); err != nil {
		return "", nil, err
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", nil, fmt.Errorf("stat %q: %w", trimmed, err)
	}
	return resolved, info, nil
}

// readBoundedSafeAuditFile resolves symlinks on candidate, enforces the blocked
// operator path policy, verifies the target is a regular file within maxBytes
// (rejecting FIFOs, device nodes such as /dev/zero, and oversized targets), and
// reads at most maxBytes using io.LimitReader.
func readBoundedSafeAuditFile(candidate string, maxBytes int64) ([]byte, error) {
	resolved, info, err := resolveSafeAuditPath(candidate)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing to read non-regular file %q", candidate)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("file %q (%d bytes) exceeds %d MiB offline audit cap", candidate, info.Size(), maxBytes/(1024*1024))
	}
	f, err := os.Open(resolved)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(buf)) > maxBytes {
		return nil, fmt.Errorf("file %q grew past %d MiB offline audit cap during read", candidate, maxBytes/(1024*1024))
	}
	return buf, nil
}

func evalExistingPrefix(absPath string) string {
	cur := filepath.Clean(absPath)
	var tail []string
	for {
		if eval, err := filepath.EvalSymlinks(cur); err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				eval = filepath.Join(eval, tail[i])
			}
			return filepath.Clean(eval)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return ""
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func checkBlockedOperatorPath(candidate string) error {
	clean := filepath.Clean(candidate)
	candidates := []string{clean}
	if eval, err := filepath.EvalSymlinks(clean); err == nil {
		candidates = append(candidates, filepath.Clean(eval))
	} else if parentEval := evalExistingPrefix(clean); parentEval != "" {
		candidates = append(candidates, parentEval)
	}

	var blockedRoots []string
	addRoot := func(p string) {
		if strings.TrimSpace(p) == "" {
			return
		}
		c := filepath.Clean(p)
		blockedRoots = append(blockedRoots, c)
		if eval, err := filepath.EvalSymlinks(c); err == nil {
			blockedRoots = append(blockedRoots, filepath.Clean(eval))
		}
	}

	if pwnHome := strings.TrimSpace(os.Getenv("PWNTERM_HOME")); pwnHome != "" {
		if abs, err := filepath.Abs(pwnHome); err == nil {
			addRoot(abs)
		}
	}
	home, herr := os.UserHomeDir()
	if herr != nil || strings.TrimSpace(home) == "" {
		if current, uerr := user.Current(); uerr == nil {
			home = current.HomeDir
		}
	}
	if strings.TrimSpace(home) != "" {
		for _, rel := range []string{
			".pwnterm",
			".ssh",
			".gnupg",
			".aws",
			".kube",
			".azure",
			filepath.Join(".config", "gcloud"),
			filepath.Join(".docker", "config.json"),
			".netrc",
			".npmrc",
			".pypirc",
		} {
			addRoot(filepath.Join(home, rel))
		}
	}
	for _, sysPath := range []string{"/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d"} {
		addRoot(sysPath)
	}

	for _, cand := range candidates {
		for _, root := range blockedRoots {
			if root == "" {
				continue
			}
			if cand == root || strings.HasPrefix(cand, root+string(filepath.Separator)) {
				return fmt.Errorf("access to sensitive operator host path %q is blocked by audit path policy", candidate)
			}
		}
	}
	return nil
}

func maskSecretPreview(val string) string {
	s := strings.TrimSpace(val)
	n := len(s)
	if n == 0 {
		return ""
	}
	if n <= 8 {
		return fmt.Sprintf("[REDACTED len=%d]", n)
	}
	return fmt.Sprintf("%s...%s (len=%d)", s[:4], s[n-4:], n)
}
