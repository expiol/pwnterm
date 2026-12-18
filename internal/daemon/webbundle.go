package daemon

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/storage"
)

const (
	webBundleAssetName = "pwnterm-web-ui.tar.gz"
	webBundleMetaFile  = "bundle-meta.json"
	maxWebBundleBytes  = 40 << 20 // 40 MiB safety cap
	defaultReleaseRepo = "expiol/pwnterm"
)

// WebBundleMetadata records exactly which verified release bundle is installed
// so the daemon and operator can display the active version and SHA-256.
type WebBundleMetadata struct {
	Version     string    `json:"version"`
	Asset       string    `json:"asset"`
	SHA256      string    `json:"sha256"`
	InstalledAt time.Time `json:"installedAt"`
}

// ReadWebBundleMetadata reads bundle-meta.json from a bundle directory.
func ReadWebBundleMetadata(dir string) (WebBundleMetadata, bool) {
	raw, err := os.ReadFile(filepath.Join(dir, webBundleMetaFile))
	if err != nil {
		return WebBundleMetadata{}, false
	}
	var meta WebBundleMetadata
	if json.Unmarshal(raw, &meta) != nil || meta.SHA256 == "" {
		return WebBundleMetadata{}, false
	}
	return meta, true
}

func writeWebBundleMetadata(dir string, meta WebBundleMetadata) error {
	raw, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, webBundleMetaFile), append(raw, '\n'), 0o644)
}

// WebBundlePath returns the local directory caching the downloaded Web Workspace bundle
// for version (or PWNTERM_WEB_DIR when overridden for local dev / offline deployments).
func WebBundlePath(version string) string {
	if override := strings.TrimSpace(os.Getenv("PWNTERM_WEB_DIR")); override != "" {
		return override
	}
	v := sanitizeVersionTag(version)
	return filepath.Join(storage.Current().Home, "web", v)
}

func sanitizeVersionTag(version string) string {
	v := strings.TrimPrefix(strings.TrimSpace(version), "v")
	if v == "" || v == "dev" {
		return "latest"
	}
	var b strings.Builder
	for _, r := range v {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "latest"
	}
	return b.String()
}

// HasCachedWebBundle reports whether a valid Web Workspace bundle already exists on disk.
func HasCachedWebBundle(version string) (string, bool) {
	dir := WebBundlePath(version)
	if info, err := os.Stat(filepath.Join(dir, "index.html")); err == nil && !info.IsDir() && info.Size() > 0 {
		return dir, true
	}
	// Check ~/.pwnterm/web/current only when its recorded bundle version matches
	// the requested version (or when version is unset/"latest"), so an older
	// uploaded bundle never masks a newer release version.
	curDir := filepath.Join(storage.Current().Home, "web", "current")
	if info, err := os.Stat(filepath.Join(curDir, "index.html")); err == nil && !info.IsDir() && info.Size() > 0 {
		wantTag := sanitizeVersionTag(version)
		if wantTag == "latest" {
			return curDir, true
		}
		if meta, ok := ReadWebBundleMetadata(curDir); ok && sanitizeVersionTag(meta.Version) == wantTag {
			return curDir, true
		}
	}
	return dir, false
}

// BestAvailableWebBundle returns the exact cached bundle for version if present,
// otherwise the most recently modified cached bundle under <PWNTERM_HOME>/web/*
// so `/remote local` can launch the React SPA instantaneously while fetching the
// exact version bundle in the background.
func BestAvailableWebBundle(version string) (string, bool) {
	if dir, ok := HasCachedWebBundle(version); ok {
		return dir, true
	}
	webRoot := filepath.Join(storage.Current().Home, "web")
	entries, err := os.ReadDir(webRoot)
	if err != nil {
		return "", false
	}
	var bestDir string
	var bestMod time.Time
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		cand := filepath.Join(webRoot, entry.Name())
		idxInfo, serr := os.Stat(filepath.Join(cand, "index.html"))
		if serr != nil || idxInfo.IsDir() || idxInfo.Size() == 0 {
			continue
		}
		if bestDir == "" || idxInfo.ModTime().After(bestMod) {
			bestDir = cand
			bestMod = idxInfo.ModTime()
		}
	}
	if bestDir != "" {
		return bestDir, true
	}
	return "", false
}

// EnsureWebBundle lazily downloads and verifies the standalone React Kanban & Remote Control
// Web bundle on first `/remote` or `pwnterm hub` launch so normal CLI usage carries zero
// frontend payload overhead.
func EnsureWebBundle(ctx context.Context, version string, progress func(string)) (string, error) {
	if dir, ok := HasCachedWebBundle(version); ok {
		return dir, nil
	}
	targetDir := WebBundlePath(version)

	baseDownload := strings.TrimRight(strings.TrimSpace(os.Getenv("PWNTERM_WEB_BUNDLE_BASE_URL")), "/")
	if baseDownload == "" {
		releaseRoot := strings.TrimRight(strings.TrimSpace(os.Getenv("PWNTERM_UPDATE_DOWNLOAD_BASE_URL")), "/")
		if releaseRoot == "" {
			releaseRoot = "https://github.com/" + defaultReleaseRepo
		}
		tag := sanitizeVersionTag(version)
		if tag == "latest" {
			baseDownload = releaseRoot + "/releases/latest/download"
		} else {
			baseDownload = releaseRoot + "/releases/download/v" + tag
		}
	}

	bundleURL := baseDownload + "/" + webBundleAssetName
	checksumsURL := baseDownload + "/checksums.txt"

	if progress != nil {
		progress("Downloading PwnTerm Web Workspace bundle (" + webBundleAssetName + ")…")
	}

	reqCtx := ctx
	if reqCtx == nil {
		reqCtx = context.Background()
	}
	dlCtx, cancel := context.WithTimeout(reqCtx, 60*time.Second)
	defer cancel()

	client := &http.Client{Timeout: 60 * time.Second}

	// Fail closed: the expected SHA-256 must come from the checksums file of the
	// exact requested release. Missing/unreachable/malformed checksums or a
	// silent fallback to another version would make verification meaningless.
	expectedSHA, err := fetchExpectedBundleSHA(dlCtx, client, checksumsURL)
	if err != nil {
		return "", fmt.Errorf("refusing to install unverified web bundle: %w", err)
	}

	req, err := http.NewRequestWithContext(dlCtx, http.MethodGet, bundleURL, nil) //nolint:gosec // G704: release bundle URL comes from pinned GitHub repo or explicit operator PWNTERM_WEB_BUNDLE_BASE_URL
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req) //nolint:gosec // G704: see above
	if err != nil {
		return "", fmt.Errorf("download web bundle: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download web bundle %s returned HTTP %d", bundleURL, resp.StatusCode)
	}

	parentDir := filepath.Dir(targetDir)
	if err := os.MkdirAll(parentDir, 0o755); err != nil {
		return "", err
	}
	tmpTar, err := os.CreateTemp(parentDir, "web-bundle-*.tar.gz")
	if err != nil {
		return "", err
	}
	tmpTarPath := tmpTar.Name()
	defer func() { _ = os.Remove(tmpTarPath) }()

	hasher := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(tmpTar, hasher), io.LimitReader(resp.Body, maxWebBundleBytes+1))
	_ = tmpTar.Close()
	if copyErr != nil {
		return "", fmt.Errorf("read web bundle stream: %w", copyErr)
	}
	if written > maxWebBundleBytes {
		return "", errors.New("web bundle exceeds 40 MiB safety limit")
	}

	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if expectedSHA == "" {
		return "", errors.New("refusing to install unverified web bundle: empty expected checksum")
	}
	if !strings.EqualFold(actualSHA, expectedSHA) {
		return "", fmt.Errorf("web bundle SHA-256 mismatch: got %s, want %s", actualSHA, expectedSHA)
	}

	stageDir := targetDir + ".staging-" + fmt.Sprintf("%d", time.Now().UnixNano())
	defer func() { _ = os.RemoveAll(stageDir) }()
	if err := extractTarGzSafe(tmpTarPath, stageDir); err != nil {
		return "", err
	}
	if _, err := os.Stat(filepath.Join(stageDir, "index.html")); err != nil {
		return "", fmt.Errorf("extracted web bundle missing index.html: %w", err)
	}
	meta := WebBundleMetadata{
		Version:     strings.TrimPrefix(strings.TrimSpace(version), "v"),
		Asset:       webBundleAssetName,
		SHA256:      actualSHA,
		InstalledAt: time.Now().UTC(),
	}
	if err := writeWebBundleMetadata(stageDir, meta); err != nil {
		return "", fmt.Errorf("write web bundle metadata: %w", err)
	}
	_ = os.RemoveAll(targetDir)
	if err := os.Rename(stageDir, targetDir); err != nil {
		return "", err
	}
	if progress != nil {
		progress("Web Workspace bundle cached at " + targetDir)
	}
	return targetDir, nil
}

func fetchExpectedBundleSHA(ctx context.Context, client *http.Client, checksumsURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, checksumsURL, nil) //nolint:gosec // G704: release checksums URL comes from pinned GitHub repo or explicit operator PWNTERM_WEB_BUNDLE_BASE_URL
	if err != nil {
		return "", fmt.Errorf("build checksum request: %w", err)
	}
	resp, err := client.Do(req) //nolint:gosec // G704: see above
	if err != nil {
		return "", fmt.Errorf("fetch checksums %s: %w", checksumsURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("fetch checksums %s: HTTP %d", checksumsURL, resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return "", fmt.Errorf("read checksums %s: %w", checksumsURL, err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) >= 2 && strings.TrimPrefix(fields[1], "*") == webBundleAssetName {
			digest := strings.ToLower(fields[0])
			if len(digest) != 64 {
				return "", fmt.Errorf("malformed checksum entry for %s", webBundleAssetName)
			}
			if _, derr := hex.DecodeString(digest); derr != nil {
				return "", fmt.Errorf("malformed checksum entry for %s: %w", webBundleAssetName, derr)
			}
			return digest, nil
		}
	}
	return "", fmt.Errorf("checksums file %s has no entry for %s", checksumsURL, webBundleAssetName)
}

func extractTarGzSafe(archivePath, destDir string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("gunzip web bundle: %w", err)
	}
	defer gz.Close()

	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return err
	}
	cleanDest := filepath.Clean(destDir)
	tr := tar.NewReader(gz)
	var totalOut int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("untar web bundle: %w", err)
		}
		rel := filepath.Clean(strings.TrimLeft(hdr.Name, "/\\"))
		if rel == "." || rel == "" {
			continue
		}
		if strings.HasPrefix(rel, "..") {
			return fmt.Errorf("unsafe archive path %q", hdr.Name)
		}
		outPath := filepath.Join(cleanDest, rel)
		if outPath != cleanDest && !strings.HasPrefix(outPath, cleanDest+string(os.PathSeparator)) {
			return fmt.Errorf("archive path escapes destination: %q", hdr.Name)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(outPath, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
				return err
			}
			outFile, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
			if err != nil {
				return err
			}
			n, copyErr := io.Copy(outFile, io.LimitReader(tr, maxWebBundleBytes-totalOut+1))
			_ = outFile.Close()
			if copyErr != nil {
				return copyErr
			}
			totalOut += n
			if totalOut > maxWebBundleBytes {
				return errors.New("extracted web bundle exceeds safety limit")
			}
		}
	}
	return nil
}

// ActiveWebBundle returns the currently resolved Web bundle directory and its
// verified metadata. When the bundle was provisioned outside EnsureWebBundle
// (for example a cloud deploy's web/current), metadata is synthesized from the
// requested version and SHA-256 is empty.
func ActiveWebBundle(version string) (string, WebBundleMetadata, bool) {
	dir, ok := HasCachedWebBundle(version)
	if !ok {
		return "", WebBundleMetadata{}, false
	}
	if meta, mok := ReadWebBundleMetadata(dir); mok {
		return dir, meta, true
	}
	return dir, WebBundleMetadata{Version: strings.TrimPrefix(strings.TrimSpace(version), "v"), Asset: webBundleAssetName}, true
}
