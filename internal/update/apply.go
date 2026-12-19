package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	defaultReleaseBase = "https://github.com/expiol/pwnterm"
	maxChecksumsBytes  = 1 << 20
	maxBinaryBytes     = 128 << 20
)

// ErrAlreadyLatest is returned by Apply when no newer release is available and
// Force is false. Callers (e.g. the CLI) may treat it as a non-error result.
var ErrAlreadyLatest = errors.New("already the latest version")

// Progress reports one coarse-grained apply stage. Percent is only populated
// during binary download (throttled to every 10% by the downloader).
type Progress struct {
	Stage   string `json:"stage"`
	Message string `json:"message,omitempty"`
	Version string `json:"version,omitempty"`
	Percent int    `json:"percent,omitempty"`
}

// ApplyOptions configures a self-update apply. Every network/disk destination
// is injectable so tests can exercise the full path against a fake release.
type ApplyOptions struct {
	CurrentVersion string
	APIURL         string       // update check API (defaults to GitHub latest)
	ReleaseBaseURL string       // release download base (defaults to GitHub)
	TargetExecPath string       // binary to replace (defaults to os.Executable)
	CacheFile      string       // update check cache file
	Force          bool         // reinstall even when already current (tests/daemon only)
	Client         *http.Client // defaults to http.DefaultClient; may tunnel through a pinned proxy
	Progress       func(Progress)
}

// ApplyResult reports the newly installed version and executable path.
type ApplyResult struct {
	Version  string
	ExecPath string
}

// Apply checks for a newer release, downloads and SHA-256-verifies the current
// platform binary against the release checksums.txt, then atomically replaces
// the target executable (rename-over on Unix, `.exe.old` backup on Windows).
func Apply(ctx context.Context, opts ApplyOptions) (ApplyResult, error) {
	client := opts.Client
	if client == nil {
		client = http.DefaultClient
	}
	emit := func(p Progress) {
		if opts.Progress != nil {
			opts.Progress(p)
		}
	}

	current := NormalizeVersion(opts.CurrentVersion)

	emit(Progress{Stage: "checking", Message: "Checking latest release", Version: current})
	res, err := Check(ctx, Options{
		CurrentVersion: current,
		CacheFile:      opts.CacheFile,
		APIURL:         opts.APIURL,
		Timeout:        15 * time.Second,
		CacheTTL:       time.Millisecond, // an explicit apply always checks fresh
		Client:         client,
	})
	if err != nil {
		return ApplyResult{}, fmt.Errorf("check latest release: %w", err)
	}
	if !res.Available && !opts.Force {
		return ApplyResult{}, fmt.Errorf("%w (v%s)", ErrAlreadyLatest, current)
	}
	newVersion := res.LatestVersion
	if newVersion == "" {
		newVersion = current
	}

	execPath := strings.TrimSpace(opts.TargetExecPath)
	if execPath == "" {
		exe, exeErr := os.Executable()
		if exeErr != nil {
			return ApplyResult{}, fmt.Errorf("resolve executable path: %w", exeErr)
		}
		if resolved, rerr := filepath.EvalSymlinks(exe); rerr == nil {
			exe = resolved
		}
		execPath = exe
	}

	base := strings.TrimRight(strings.TrimSpace(opts.ReleaseBaseURL), "/")
	if base == "" {
		base = defaultReleaseBase
	}
	base += "/releases/download/v" + newVersion

	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	asset := fmt.Sprintf("pwnterm-%s-%s%s", runtime.GOOS, runtime.GOARCH, ext)

	emit(Progress{Stage: "downloading_checksums", Message: "Downloading checksums.txt", Version: newVersion})
	checksumsBytes, err := fetchSmall(ctx, client, base+"/checksums.txt", maxChecksumsBytes, current)
	if err != nil {
		return ApplyResult{}, fmt.Errorf("download checksums.txt: %w", err)
	}
	expectedSHA, err := expectedAssetSHA(checksumsBytes, asset)
	if err != nil {
		return ApplyResult{}, err
	}

	emit(Progress{Stage: "downloading", Message: "Downloading " + asset, Version: newVersion, Percent: 0})
	tmpPath, err := downloadVerified(ctx, client, base+"/"+asset, filepath.Dir(execPath), maxBinaryBytes, expectedSHA, current, func(pct int) {
		emit(Progress{Stage: "downloading", Message: "Downloading " + asset, Version: newVersion, Percent: pct})
	})
	if err != nil {
		return ApplyResult{}, err
	}
	defer func() { _ = os.Remove(tmpPath) }()

	if err := os.Chmod(tmpPath, 0o755); err != nil {
		return ApplyResult{}, fmt.Errorf("chmod staging binary: %w", err)
	}

	emit(Progress{Stage: "installing", Message: "Installing " + asset, Version: newVersion, Percent: 100})
	if err := installBinary(tmpPath, execPath); err != nil {
		return ApplyResult{}, err
	}
	emit(Progress{Stage: "installed", Message: "Updated to v" + newVersion, Version: newVersion, Percent: 100})
	return ApplyResult{Version: newVersion, ExecPath: execPath}, nil
}

// installBinary atomically replaces the target binary. On Unix the staged file
// is already in the same directory, so rename(2) is atomic. On Windows the
// running image cannot be overwritten, so the current binary is first renamed
// to `<exe>.old` and the new one is placed at the original path.
func installBinary(tmpPath, execPath string) error {
	if runtime.GOOS == "windows" {
		_ = os.Remove(execPath + ".old")
		if err := os.Rename(execPath, execPath+".old"); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("backup running %s: %w", execPath, err)
		}
	}
	if err := os.Rename(tmpPath, execPath); err != nil {
		return fmt.Errorf("replace %s: %w", execPath, err)
	}
	return nil
}

func expectedAssetSHA(checksums []byte, asset string) (string, error) {
	for _, line := range strings.Split(string(checksums), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) >= 2 && strings.TrimPrefix(fields[1], "*") == asset {
			digest := strings.ToLower(strings.TrimSpace(fields[0]))
			if len(digest) != 64 {
				return "", fmt.Errorf("malformed checksum entry for %s", asset)
			}
			if _, err := hex.DecodeString(digest); err != nil {
				return "", fmt.Errorf("malformed checksum entry for %s: %w", asset, err)
			}
			return digest, nil
		}
	}
	return "", fmt.Errorf("asset %s not listed in checksums.txt (unsupported platform %s/%s)", asset, runtime.GOOS, runtime.GOARCH)
}

func fetchSmall(ctx context.Context, client *http.Client, url string, maxBytes int64, version string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "pwnterm-updater/"+NormalizeVersion(version))
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s -> HTTP %d", url, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxBytes))
}

// downloadVerified streams url into a temp file in dir while hashing, enforces
// the byte cap, verifies the SHA-256, and reports coarse percentage progress.
func downloadVerified(ctx context.Context, client *http.Client, url, dir string, maxBytes int64, expectedSHA, version string, progress func(int)) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "pwnterm-updater/"+NormalizeVersion(version))
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GET %s -> HTTP %d", url, resp.StatusCode)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(dir, ".pwnterm-update-*")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()

	hasher := sha256.New()
	var written int64
	total := resp.ContentLength
	lastPct := -1
	buf := make([]byte, 32*1024)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			written += int64(n)
			if written > maxBytes {
				_ = tmp.Close()
				_ = os.Remove(tmpPath)
				return "", fmt.Errorf("download exceeds %d byte safety limit", maxBytes)
			}
			if _, werr := tmp.Write(buf[:n]); werr != nil {
				_ = tmp.Close()
				_ = os.Remove(tmpPath)
				return "", werr
			}
			_, _ = hasher.Write(buf[:n])
			if total > 0 && progress != nil {
				pct := int(written * 100 / total)
				if pct >= lastPct+10 || pct == 100 {
					progress(pct)
					lastPct = pct
				}
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
			return "", rerr
		}
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	actual := hex.EncodeToString(hasher.Sum(nil))
	if !strings.EqualFold(actual, expectedSHA) {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("SHA-256 mismatch: got %s, want %s", actual, expectedSHA)
	}
	return tmpPath, nil
}

// mergeEnv merges two env slices; later keys override earlier ones in place.
func mergeEnv(base, extra []string) []string {
	order := make([]string, 0, len(base)+len(extra))
	vals := make(map[string]string, len(base)+len(extra))
	add := func(kv string) {
		key, _, _ := strings.Cut(kv, "=")
		if _, ok := vals[key]; !ok {
			order = append(order, key)
		}
		vals[key] = kv
	}
	for _, kv := range base {
		add(kv)
	}
	for _, kv := range extra {
		add(kv)
	}
	out := make([]string, 0, len(order))
	for _, key := range order {
		out = append(out, vals[key])
	}
	return out
}

func setEnv(env []string, key, value string) []string {
	return mergeEnv(env, []string{key + "=" + value})
}

// supervisorRestart reports whether the process runs under a supervisor that
// should perform the restart (systemd/launchd) instead of self re-execing.
func supervisorRestart() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("PWNTERM_UPDATE_RESTART"))) {
	case "exit", "1", "true", "yes", "on":
		return true
	}
	return os.Getenv("INVOCATION_ID") != "" || os.Getenv("NOTIFY_SOCKET") != ""
}

// CleanupOldExecutable silently removes a leftover "<exe>.old" backup produced
// by a previous Windows self-update. It is safe to call on every platform and
// on every startup.
func CleanupOldExecutable() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	if resolved, rerr := filepath.EvalSymlinks(exe); rerr == nil {
		exe = resolved
	}
	_ = os.Remove(exe + ".old")
}
