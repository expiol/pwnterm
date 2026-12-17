package daemon

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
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
	maxWebBundleBytes  = 40 << 20 // 40 MiB safety cap
	defaultReleaseRepo = "expiol/pwnterm"
)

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
	// Also check ~/.pwnterm/web/current fallback (e.g. uploaded via cloud auto-deploy)
	curDir := filepath.Join(storage.Current().Home, "web", "current")
	if info, err := os.Stat(filepath.Join(curDir, "index.html")); err == nil && !info.IsDir() && info.Size() > 0 {
		return curDir, true
	}
	return dir, false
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
		tag := sanitizeVersionTag(version)
		if tag == "latest" {
			baseDownload = "https://github.com/" + defaultReleaseRepo + "/releases/latest/download"
		} else {
			baseDownload = "https://github.com/" + defaultReleaseRepo + "/releases/download/v" + tag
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

	expectedSHA := fetchExpectedBundleSHA(dlCtx, client, checksumsURL)
	if expectedSHA == "" && baseDownload != "https://github.com/"+defaultReleaseRepo+"/releases/latest/download" {
		// If current dev/unreleased version tag has no uploaded asset yet, fall back to latest release.
		fallbackBase := "https://github.com/" + defaultReleaseRepo + "/releases/latest/download"
		if sha := fetchExpectedBundleSHA(dlCtx, client, fallbackBase+"/checksums.txt"); sha != "" {
			expectedSHA = sha
			bundleURL = fallbackBase + "/" + webBundleAssetName
		}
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
	if expectedSHA != "" && !strings.EqualFold(actualSHA, expectedSHA) {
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
	_ = os.RemoveAll(targetDir)
	if err := os.Rename(stageDir, targetDir); err != nil {
		return "", err
	}
	if progress != nil {
		progress("Web Workspace bundle cached at " + targetDir)
	}
	return targetDir, nil
}

func fetchExpectedBundleSHA(ctx context.Context, client *http.Client, checksumsURL string) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, checksumsURL, nil) //nolint:gosec // G704: release checksums URL comes from pinned GitHub repo or explicit operator PWNTERM_WEB_BUNDLE_BASE_URL
	if err != nil {
		return ""
	}
	resp, err := client.Do(req) //nolint:gosec // G704: see above
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) >= 2 && strings.TrimPrefix(fields[1], "*") == webBundleAssetName && len(fields[0]) == 64 {
			return strings.ToLower(fields[0])
		}
	}
	return ""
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
