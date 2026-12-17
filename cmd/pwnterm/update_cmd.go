package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/storage"
	"github.com/expiol/pwnterm/internal/update"
)

var updateForceFlag bool

var updateCmd = &cobra.Command{
	Use:     "update",
	Aliases: []string{"upgrade"},
	Short:   "Check for and install the latest PwnTerm release with SHA-256 verification",
	RunE:    runSelfUpdate,
}

func init() {
	updateCmd.Flags().BoolVar(&updateForceFlag, "force", false, "reinstall the latest release even when already up to date")
}

func runSelfUpdate(cmd *cobra.Command, args []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	layout := storage.Current()
	res, err := update.Check(ctx, update.Options{
		CurrentVersion: version,
		CacheFile:      layout.UpdateCheckFile,
		APIURL:         os.Getenv("PWNTERM_UPDATE_CHECK_URL"),
		Timeout:        15 * time.Second,
		CacheTTL:       1 * time.Millisecond, // force fresh check
	})
	if err != nil {
		return fmt.Errorf("check latest release: %w", err)
	}
	if !res.Available && !updateForceFlag {
		fmt.Printf("PwnTerm v%s is already the latest version.\n", version)
		return nil
	}

	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	asset := fmt.Sprintf("pwnterm-%s-%s%s", runtime.GOOS, runtime.GOARCH, ext)
	base := fmt.Sprintf("%s/releases/download/v%s", constants.ProductURL, res.LatestVersion)

	fmt.Printf("Downloading %s (v%s)…\n", asset, res.LatestVersion)
	checksumsBytes, err := downloadBytes(ctx, base+"/checksums.txt", 1<<20)
	if err != nil {
		return fmt.Errorf("download checksums.txt: %w", err)
	}
	expectedHash := ""
	for _, line := range strings.Split(string(checksumsBytes), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) >= 2 && strings.TrimPrefix(fields[1], "*") == asset {
			expectedHash = strings.ToLower(fields[0])
			break
		}
	}
	if expectedHash == "" {
		return fmt.Errorf("asset %s not listed in checksums.txt (unsupported platform %s/%s)", asset, runtime.GOOS, runtime.GOARCH)
	}

	binBytes, err := downloadBytes(ctx, base+"/"+asset, 128<<20)
	if err != nil {
		return fmt.Errorf("download %s: %w", asset, err)
	}
	sum := sha256.Sum256(binBytes)
	actualHash := hex.EncodeToString(sum[:])
	if actualHash != expectedHash {
		return fmt.Errorf("SHA-256 mismatch for %s: got %s, want %s", asset, actualHash, expectedHash)
	}

	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable path: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = resolved
	}
	tmpFile, err := os.CreateTemp(filepath.Dir(exePath), ".pwnterm-update-*")
	if err != nil {
		return fmt.Errorf("create staging binary in %s (check write permissions): %w", filepath.Dir(exePath), err)
	}
	tmpPath := tmpFile.Name()
	defer func() { _ = os.Remove(tmpPath) }()

	if _, err := tmpFile.Write(binBytes); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("write staging binary: %w", err)
	}
	if err := tmpFile.Chmod(0o755); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("chmod staging binary: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		_ = os.Remove(exePath + ".old")
		_ = os.Rename(exePath, exePath+".old")
	}
	if err := os.Rename(tmpPath, exePath); err != nil {
		return fmt.Errorf("replace %s: %w", exePath, err)
	}
	fmt.Printf("✓ Updated PwnTerm to v%s (%s)\n", res.LatestVersion, exePath)
	return nil
}

func downloadBytes(ctx context.Context, url string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "pwnterm-updater/"+constants.Version)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s -> HTTP %d", url, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxBytes))
}
