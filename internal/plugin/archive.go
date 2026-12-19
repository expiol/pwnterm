package plugin

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// dirDigestDomain separates the directory digest from plain file hashes.
const dirDigestDomain = "pwnterm-plugin-dir-v1\n"

// MaxDownloadBytes caps direct zip URL downloads.
const MaxDownloadBytes = MaxPackageBytes

// SHA256Bytes returns the lowercase hex SHA-256 of data.
func SHA256Bytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// SHA256File returns the lowercase hex SHA-256 of a file's contents.
func SHA256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ComputeDirSHA256 computes the deterministic digest an operator pins with
// --sha256 when installing from a local directory:
//
//	SHA256("pwnterm-plugin-dir-v1\n" || for each sorted regular file:
//	       relPath + "\x00" + fileSHA256 + "\n")
//
// Every regular file in the directory (including pwnterm-plugin.json) is
// included. Symlinks and irregular files are rejected.
func ComputeDirSHA256(dir string) (string, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%s is not a directory", dir)
	}
	entries, err := collectDirFiles(dir)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, _ = io.WriteString(h, dirDigestDomain)
	for _, e := range entries {
		_, _ = io.WriteString(h, e.rel+"\x00"+e.sha256+"\n")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

type dirFile struct {
	rel    string
	abs    string
	size   int64
	sha256 string
}

// collectDirFiles walks dir rejecting symlinks, special files, duplicate
// case-insensitive names and oversize packages.
func collectDirFiles(dir string) ([]dirFile, error) {
	var out []dirFile
	var total int64
	seenFold := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if err := ValidateRelativePath(rel); err != nil {
			return fmt.Errorf("package contains invalid path: %w", err)
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		mode := info.Mode()
		if mode&os.ModeSymlink != 0 {
			return fmt.Errorf("package contains symlink %q (symlinks are not allowed)", rel)
		}
		if mode.IsDir() {
			return nil
		}
		if !mode.IsRegular() {
			return fmt.Errorf("package contains irregular file %q (mode %s)", rel, mode)
		}
		if len(out)+1 > MaxManifestFiles {
			return fmt.Errorf("package contains too many files (max %d)", MaxManifestFiles)
		}
		if info.Size() > MaxFileBytes {
			return fmt.Errorf("package file %q is too large (%d bytes, max %d)", rel, info.Size(), MaxFileBytes)
		}
		total += info.Size()
		if total > MaxPackageBytes {
			return fmt.Errorf("package is too large (%d bytes, max %d)", total, MaxPackageBytes)
		}
		key := strings.ToLower(rel)
		if prev, ok := seenFold[key]; ok && prev != rel {
			return fmt.Errorf("package paths %q and %q collide case-insensitively", prev, rel)
		}
		seenFold[key] = rel
		sum, err := SHA256File(p)
		if err != nil {
			return fmt.Errorf("hash %q: %w", rel, err)
		}
		out = append(out, dirFile{rel: rel, abs: p, size: info.Size(), sha256: sum})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].rel < out[j].rel })
	return out, nil
}

// ExtractZipToDir safely extracts a plugin zip into destDir (which must not
// exist). It rejects path traversal, absolute paths, symlinks, special files,
// duplicate/case-colliding names, encrypted entries, zip bombs (per-file,
// total and compression-ratio limits) and size-header mismatches. Files are
// written 0600 inside 0700 directories with O_EXCL.
func ExtractZipToDir(zipPath, destDir string) error {
	if _, err := os.Stat(destDir); err == nil {
		return fmt.Errorf("extraction destination %s already exists", destDir)
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return fmt.Errorf("open plugin archive: %w", err)
	}
	defer zr.Close()
	if len(zr.File) == 0 {
		return fmt.Errorf("plugin archive is empty")
	}
	if len(zr.File) > MaxPackageFiles*4 {
		return fmt.Errorf("plugin archive has too many entries (%d)", len(zr.File))
	}
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return err
	}
	seen := map[string]string{}
	seenFold := map[string]string{}
	fileCount := 0
	var total uint64
	for _, f := range zr.File {
		name := f.Name
		if strings.ContainsAny(name, "\\\x00") {
			return fmt.Errorf("unsafe zip entry %q: backslash/NUL", name)
		}
		if f.Flags&0x1 != 0 {
			return fmt.Errorf("unsafe zip entry %q: encrypted entries are not allowed", name)
		}
		isDir := strings.HasSuffix(name, "/")
		trimmed := strings.TrimSuffix(name, "/")
		if trimmed == "" {
			return fmt.Errorf("unsafe zip entry %q: empty name", name)
		}
		if strings.HasPrefix(trimmed, "/") || (len(trimmed) > 1 && trimmed[1] == ':') {
			return fmt.Errorf("unsafe zip entry %q: absolute path", name)
		}
		if err := ValidateRelativePath(trimmed); err != nil {
			return fmt.Errorf("unsafe zip entry %q: %w", name, err)
		}
		if prev, ok := seen[trimmed]; ok {
			return fmt.Errorf("duplicate zip entry %q (also %q)", trimmed, prev)
		}
		seen[trimmed] = name
		key := strings.ToLower(trimmed)
		if prev, ok := seenFold[key]; ok && prev != trimmed {
			return fmt.Errorf("zip entries %q and %q collide case-insensitively", prev, trimmed)
		}
		seenFold[key] = trimmed

		mode := f.Mode()
		if mode&os.ModeSymlink != 0 {
			return fmt.Errorf("unsafe zip entry %q: symlinks are not allowed", name)
		}
		target := filepath.Join(destDir, filepath.FromSlash(trimmed))
		relCheck, rerr := filepath.Rel(destDir, target)
		if rerr != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
			return fmt.Errorf("unsafe zip entry %q: escapes extraction root", name)
		}
		if isDir {
			if mode != 0 && !mode.IsDir() {
				return fmt.Errorf("unsafe zip entry %q: directory with non-directory mode", name)
			}
			if err := os.MkdirAll(target, 0o700); err != nil {
				return err
			}
			continue
		}
		if mode != 0 && !mode.IsRegular() {
			return fmt.Errorf("unsafe zip entry %q: irregular file mode %s", name, mode)
		}
		fileCount++
		if fileCount > MaxPackageFiles {
			return fmt.Errorf("plugin archive contains too many files (max %d)", MaxPackageFiles)
		}
		if f.UncompressedSize64 > MaxFileBytes {
			return fmt.Errorf("zip entry %q is too large (%d bytes, max %d)", name, f.UncompressedSize64, MaxFileBytes)
		}
		if f.UncompressedSize64 > 1<<20 && f.CompressedSize64 > 0 {
			if ratio := f.UncompressedSize64 / f.CompressedSize64; ratio > MaxZipCompression {
				return fmt.Errorf("zip entry %q has suspicious compression ratio %d:1 (max %d:1)", name, ratio, MaxZipCompression)
			}
		}
		total += f.UncompressedSize64
		if total > MaxPackageBytes {
			return fmt.Errorf("plugin archive expands to too many bytes (%d, max %d)", total, MaxPackageBytes)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		if err := extractZipFile(f, target); err != nil {
			return err
		}
	}
	return nil
}

func extractZipFile(f *zip.File, target string) error {
	rc, err := f.Open()
	if err != nil {
		return fmt.Errorf("open zip entry %q: %w", f.Name, err)
	}
	defer rc.Close()
	out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create %q: %w", target, err)
	}
	limited := io.LimitReader(rc, int64(MaxFileBytes)+1)
	written, copyErr := io.Copy(out, limited)
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(target)
		return fmt.Errorf("extract zip entry %q: %w", f.Name, copyErr)
	}
	if closeErr != nil {
		_ = os.Remove(target)
		return fmt.Errorf("close %q: %w", target, closeErr)
	}
	if written > int64(MaxFileBytes) {
		_ = os.Remove(target)
		return fmt.Errorf("zip entry %q exceeds max file size", f.Name)
	}
	if uint64(written) != f.UncompressedSize64 {
		_ = os.Remove(target)
		return fmt.Errorf("zip entry %q declared %d bytes but yielded %d (forged/bomb header)", f.Name, f.UncompressedSize64, written)
	}
	return nil
}

// CopyDirToStaging copies a source plugin directory into a fresh staging dir
// under destDir with the same safety checks as zip extraction (no symlinks,
// size limits, case-collision checks), writing files 0600.
func CopyDirToStaging(srcDir, destDir string) error {
	if _, err := os.Stat(destDir); err == nil {
		return fmt.Errorf("staging destination %s already exists", destDir)
	}
	entries, err := collectDirFiles(srcDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return err
	}
	for _, e := range entries {
		target := filepath.Join(destDir, filepath.FromSlash(e.rel))
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		src, err := os.Open(e.abs)
		if err != nil {
			return err
		}
		info, statErr := src.Stat()
		if statErr != nil || !info.Mode().IsRegular() {
			_ = src.Close()
			return fmt.Errorf("source file %q changed type during copy", e.rel)
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			_ = src.Close()
			return err
		}
		written, copyErr := io.Copy(out, io.LimitReader(src, MaxFileBytes+1))
		closeErr := out.Close()
		_ = src.Close()
		if copyErr != nil {
			return fmt.Errorf("copy %q: %w", e.rel, copyErr)
		}
		if closeErr != nil {
			return closeErr
		}
		if written != e.size || written > MaxFileBytes {
			return fmt.Errorf("source file %q changed size during copy", e.rel)
		}
	}
	return nil
}

// ValidateDownloadURL enforces the direct-zip URL policy: https only, or
// loopback http for local testing, with no embedded credentials.
func ValidateDownloadURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid plugin source URL: %w", err)
	}
	if u.User != nil {
		return fmt.Errorf("plugin source URL must not embed credentials")
	}
	if u.Hostname() == "" {
		return fmt.Errorf("plugin source URL must include a host")
	}
	host := strings.ToLower(u.Hostname())
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if !isLoopbackHost(host) {
			return fmt.Errorf("plugin source URL: plain http is only allowed for loopback hosts (use https)")
		}
		return nil
	default:
		return fmt.Errorf("plugin source URL: unsupported scheme %q (https or loopback http only)", u.Scheme)
	}
}

// DownloadZip fetches a direct zip URL into destPath (0600), capped at
// MaxDownloadBytes with a bounded timeout, https-or-loopback-http policy and
// redirect re-validation.
func DownloadZip(ctx context.Context, rawURL, destPath string) (int64, error) {
	if err := ValidateDownloadURL(rawURL); err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	client := &http.Client{
		Timeout: 60 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects fetching plugin archive")
			}
			return ValidateDownloadURL(req.URL.String())
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/zip, application/octet-stream")
	req.Header.Set("User-Agent", "pwnterm-plugin/1")
	resp, err := client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("download plugin archive: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("download plugin archive: HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > MaxDownloadBytes {
		return 0, fmt.Errorf("plugin archive too large (%d bytes, max %d)", resp.ContentLength, MaxDownloadBytes)
	}
	out, err := os.OpenFile(destPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, err
	}
	written, copyErr := io.Copy(out, io.LimitReader(resp.Body, MaxDownloadBytes+1))
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(destPath)
		return 0, fmt.Errorf("download plugin archive: %w", copyErr)
	}
	if closeErr != nil {
		_ = os.Remove(destPath)
		return 0, closeErr
	}
	if written > MaxDownloadBytes {
		_ = os.Remove(destPath)
		return 0, fmt.Errorf("plugin archive too large (max %d bytes)", MaxDownloadBytes)
	}
	return written, nil
}

// IsLoopbackHost reports whether host is a loopback host name or IP.
func IsLoopbackHost(host string) bool { return isLoopbackHost(host) }

// ValidateHostPort validates a host:port allowlist entry and returns its
// canonical form.
func ValidateHostPort(entry string) (string, error) {
	hostPort, _, err := parseHostPort(entry)
	return hostPort, err
}

// HostPortFromURL extracts the canonical host:port of an http(s) URL.
func HostPortFromURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", fmt.Errorf("missing host")
	}
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "https":
			port = "443"
		case "http":
			port = "80"
		default:
			return "", fmt.Errorf("unsupported scheme")
		}
	}
	return net.JoinHostPort(host, port), nil
}

// packageFileSet returns the sorted relative paths of every regular file under
// dir, rejecting symlinks and irregular entries.
func packageFileSet(dir string) ([]string, error) {
	entries, err := collectDirFiles(dir)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.rel)
	}
	return out, nil
}

// isDir reports whether path exists and is a directory.
func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// isRegularFile reports whether path exists as a regular file.
func isRegularFile(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular()
}

var errUnsafeArchive = errors.New("unsafe plugin archive")

// ensure path stays within root after joining a validated relative path.
func safeJoin(root, rel string) (string, error) {
	clean := path.Clean(rel)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", errUnsafeArchive
	}
	full := filepath.Join(root, filepath.FromSlash(clean))
	relCheck, err := filepath.Rel(root, full)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", errUnsafeArchive
	}
	return full, nil
}
