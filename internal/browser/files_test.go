package browser

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const filesTestReportBody = "report body 123\n"
const filesTestSecondBody = "SECOND-BODY-4567"

const filesTestPage = `<!doctype html>
<html><head><title>Files Test</title></head>
<body>
<h1>files</h1>
<input id="file" type="file" name="one">
<input id="files" type="file" name="many" multiple>
<input id="text" type="text" name="text">
<a id="dl" href="/download/report.txt">report</a>
<a id="dl2" href="/download/second.bin">second</a>
<a id="dl3" href="/download/third.txt">third</a>
<button id="btn" onclick="window.btnClicked = true">btn</button>
<script>
window.fileInfo = null;
window.filesInfo = null;
document.getElementById('file').addEventListener('change', function () {
	window.fileInfo = {count: this.files.length, name: this.files[0] ? this.files[0].name : '', size: this.files[0] ? this.files[0].size : 0};
});
document.getElementById('files').addEventListener('change', function () {
	window.filesInfo = Array.from(this.files).map(function (f) { return f.name + ':' + f.size; });
});
</script>
</body></html>`

func filesTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(filesTestPage))
		case "/download/report.txt":
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Disposition", `attachment; filename="report.txt"`)
			_, _ = w.Write([]byte(filesTestReportBody))
		case "/download/second.bin":
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Disposition", `attachment; filename="second.bin"`)
			_, _ = w.Write([]byte(filesTestSecondBody))
		case "/download/third.txt":
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Disposition", `attachment; filename="third.txt"`)
			_, _ = w.Write([]byte("third-body"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func launchFileTestSession(t *testing.T) (*Session, *httptest.Server) {
	t.Helper()
	chrome := requireBrowserChrome(t)
	srv := filesTestServer(t)
	mgr := NewManager(browserTestConfig(t, chrome))
	t.Cleanup(func() { _ = mgr.CloseAll() })
	sess, err := mgr.Launch(context.Background())
	if err != nil {
		t.Fatalf("Launch: %v", err)
	}
	if err := sess.Navigate(srv.URL + "/"); err != nil {
		t.Fatalf("Navigate: %v", err)
	}
	waitBrowserEval(t, sess, `document.readyState + ':' + !!document.getElementById('dl')`, "complete:true", 5*time.Second)
	return sess, srv
}

// ---------- upload ----------

func TestResolveUploadPathsValidation(t *testing.T) {
	workspace := t.TempDir()
	mustWrite := func(name, content string) string {
		t.Helper()
		p := filepath.Join(workspace, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return p
	}
	mustWrite("a.txt", "aaa")
	mustWrite("sub/b.txt", "bbbb")
	if err := os.MkdirAll(filepath.Join(workspace, "dir"), 0o755); err != nil {
		t.Fatalf("mkdir dir: %v", err)
	}
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("outside"), 0o600); err != nil {
		t.Fatalf("write outside: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(workspace, "escape-link.txt")); err != nil {
		t.Fatalf("symlink outside: %v", err)
	}
	if err := os.Symlink(filepath.Join(workspace, "a.txt"), filepath.Join(workspace, "inside-link.txt")); err != nil {
		t.Fatalf("symlink inside: %v", err)
	}

	// Workspace-relative paths resolve against cwd; names and sizes are reported.
	got, err := ResolveUploadPaths([]string{"a.txt", "sub/b.txt", "./a.txt"}, workspace)
	if err != nil {
		t.Fatalf("ResolveUploadPaths relative: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("resolved %d files (want 2 after dedupe): %+v", len(got), got)
	}
	if got[0].Name != "a.txt" || got[0].Size != 3 || got[1].Name != "b.txt" || got[1].Size != 4 {
		t.Fatalf("resolved files = %+v", got)
	}
	if !filepath.IsAbs(got[0].Path) {
		t.Fatalf("resolved path is not absolute: %q", got[0].Path)
	}

	// Absolute paths are allowed inside and outside the workspace (resolved
	// through symlinks such as macOS /var -> /private/var).
	realOutside, err := filepath.EvalSymlinks(outside)
	if err != nil {
		t.Fatalf("EvalSymlinks outside: %v", err)
	}
	abs, err := ResolveUploadPaths([]string{outside}, workspace)
	if err != nil || len(abs) != 1 || abs[0].Path != realOutside || abs[0].Name != "outside.txt" {
		t.Fatalf("absolute upload outside workspace = %+v err=%v, want %q", abs, err, realOutside)
	}

	// A workspace-relative symlink that resolves inside is fine; one that
	// resolves outside is rejected as a symlink escape.
	inLink, err := ResolveUploadPaths([]string{"inside-link.txt"}, workspace)
	if err != nil || len(inLink) != 1 || inLink[0].Name != "a.txt" {
		t.Fatalf("inside symlink = %+v err=%v", inLink, err)
	}
	if _, err := ResolveUploadPaths([]string{"escape-link.txt"}, workspace); err == nil || !strings.Contains(err.Error(), "outside the working directory") {
		t.Fatalf("escaping symlink error = %v", err)
	}
	if _, err := ResolveUploadPaths([]string{"../escape.txt"}, workspace); err == nil || !strings.Contains(err.Error(), "escapes the working directory") {
		t.Fatalf("dotdot escape error = %v", err)
	}
	// The same symlink passed as an explicit absolute path is allowed.
	if _, err := ResolveUploadPaths([]string{filepath.Join(workspace, "escape-link.txt")}, workspace); err != nil {
		t.Fatalf("absolute symlink path: %v", err)
	}

	// Validation failures never echo file contents and never launch Chrome.
	cases := []struct {
		name  string
		paths []string
		cwd   string
		want  string
	}{
		{"no paths", nil, workspace, "at least one path"},
		{"empty path", []string{" "}, workspace, "is empty"},
		{"relative without cwd", []string{"a.txt"}, "", "no working directory"},
		{"missing", []string{"missing.txt"}, workspace, "does not exist"},
		{"directory", []string{"dir"}, workspace, "regular file"},
		{"too many", []string{"a.txt", "a.txt", "a.txt", "a.txt", "a.txt", "a.txt", "a.txt", "a.txt", "a.txt"}, workspace, "at most 8 files"},
		{"nul byte", []string{"a\x00.txt"}, workspace, "NUL"},
	}
	for _, tc := range cases {
		_, err := ResolveUploadPaths(tc.paths, tc.cwd)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want containing %q", tc.name, err, tc.want)
		}
	}

	// Count/size bounds are enforced with metadata only.
	big := filepath.Join(workspace, "big.bin")
	if f, err := os.Create(big); err != nil {
		t.Fatalf("create big: %v", err)
	} else {
		if err := f.Truncate(MaxUploadTotalBytes + 1); err != nil {
			t.Fatalf("truncate big: %v", err)
		}
		_ = f.Close()
	}
	if _, err := ResolveUploadPaths([]string{big}, workspace); err == nil || !strings.Contains(err.Error(), "upload limit") {
		t.Fatalf("oversized upload error = %v", err)
	}
}

func TestSessionUploadSingleAndMultipleFiles(t *testing.T) {
	sess, _ := launchFileTestSession(t)
	dir := t.TempDir()
	a := filepath.Join(dir, "alpha.txt")
	b := filepath.Join(dir, "beta.txt")
	if err := os.WriteFile(a, []byte("alpha-content"), 0o600); err != nil {
		t.Fatalf("write alpha: %v", err)
	}
	if err := os.WriteFile(b, []byte("beta"), 0o600); err != nil {
		t.Fatalf("write beta: %v", err)
	}

	res, err := sess.UploadFiles("#file", []string{a})
	if err != nil {
		t.Fatalf("UploadFiles: %v", err)
	}
	if res.FileCount != 1 || res.Files[0].Name != "alpha.txt" || res.TotalBytes != int64(len("alpha-content")) {
		t.Fatalf("upload result = %+v", res)
	}
	waitBrowserEval(t, sess, `window.fileInfo && window.fileInfo.name`, "alpha.txt", 5*time.Second)
	waitBrowserEval(t, sess, `window.fileInfo && window.fileInfo.size`, len("alpha-content"), 5*time.Second)
	waitBrowserEval(t, sess, `window.fileInfo && window.fileInfo.count`, 1, 5*time.Second)

	multi, err := sess.UploadFiles("#files", []string{a, b})
	if err != nil {
		t.Fatalf("UploadFiles multiple: %v", err)
	}
	if multi.FileCount != 2 || multi.TotalBytes != int64(len("alpha-content")+len("beta")) {
		t.Fatalf("multi upload result = %+v", multi)
	}
	waitBrowserEval(t, sess, `window.filesInfo && window.filesInfo.length`, 2, 5*time.Second)
	waitBrowserEval(t, sess, `JSON.stringify(window.filesInfo)`, `["alpha.txt:13","beta.txt:4"]`, 5*time.Second)

	// Selector/type/path validation errors are descriptive and do not include
	// file contents.
	if _, err := sess.UploadFiles("#text", []string{a}); err == nil || !strings.Contains(err.Error(), "not an <input type=\"file\">") {
		t.Fatalf("non-file input error = %v", err)
	}
	if _, err := sess.UploadFiles("#missing", []string{a}); err == nil || !strings.Contains(err.Error(), "matched no element") {
		t.Fatalf("missing selector error = %v", err)
	}
	if _, err := sess.UploadFiles("#file", []string{a, b}); err == nil || !strings.Contains(err.Error(), "multiple") {
		t.Fatalf("multiple upload to single input error = %v", err)
	}
	if _, err := sess.UploadFiles("", []string{a}); err == nil || !strings.Contains(err.Error(), "selector") {
		t.Fatalf("empty selector error = %v", err)
	}
	if _, err := sess.UploadFiles("#file", nil); err == nil || !strings.Contains(err.Error(), "at least one path") {
		t.Fatalf("no paths error = %v", err)
	}
	// Direct Session callers must pass absolute paths (the tool resolves
	// workspace-relative paths with ResolveUploadPaths first).
	if _, err := sess.UploadFiles("#file", []string{"alpha.txt"}); err == nil || !strings.Contains(err.Error(), "no working directory") {
		t.Fatalf("relative path to Session.UploadFiles error = %v", err)
	}
	// The failed attempts must not have changed the still-selected file.
	waitBrowserEval(t, sess, `window.fileInfo && window.fileInfo.name`, "alpha.txt", 5*time.Second)
}

// ---------- downloads ----------

func TestSessionDownloadClickListWaitAndCleanup(t *testing.T) {
	sess, _ := launchFileTestSession(t)
	dir := sess.DownloadDir()
	if dir == "" || !strings.HasPrefix(dir, filepath.Join(os.TempDir(), downloadDirPrefix)) {
		t.Fatalf("download dir = %q, want under %s", dir, filepath.Join(os.TempDir(), downloadDirPrefix))
	}

	// download = click + wait for the newly completed file.
	batch, err := sess.DownloadClick("#dl", 20*time.Second)
	if err != nil {
		t.Fatalf("DownloadClick #dl: %v", err)
	}
	if batch.Count != 1 || len(batch.Files) != 1 {
		t.Fatalf("first download batch = %+v", batch)
	}
	f := batch.Files[0]
	if f.Name != "report.txt" || f.Size != int64(len(filesTestReportBody)) || f.Path != filepath.Join(dir, "report.txt") {
		t.Fatalf("first download file = %+v", f)
	}
	body, err := os.ReadFile(f.Path)
	if err != nil || string(body) != filesTestReportBody {
		t.Fatalf("downloaded report content = %q err=%v", body, err)
	}

	// A second download returns only the new file (the first is acknowledged).
	batch, err = sess.DownloadClick("#dl2", 20*time.Second)
	if err != nil {
		t.Fatalf("DownloadClick #dl2: %v", err)
	}
	if batch.Count != 1 || batch.Files[0].Name != "second.bin" || batch.Files[0].Size != int64(len(filesTestSecondBody)) {
		t.Fatalf("second download batch = %+v", batch)
	}

	// Re-downloading a file with an existing name must not overwrite or stall:
	// Chrome saves under a GUID (allowAndName) and we rename to a unique
	// "report (1).txt". A plain click followed by download_wait still sees it
	// (even if it finished before the wait started); prior files are not
	// repeated.
	if err := sess.ClickSelector("#dl"); err != nil {
		t.Fatalf("ClickSelector #dl: %v", err)
	}
	waited, err := sess.WaitDownloads(20 * time.Second)
	if err != nil {
		t.Fatalf("WaitDownloads: %v", err)
	}
	if waited.Count != 1 {
		t.Fatalf("wait batch = %+v, want the single new report download", waited)
	}
	wf := waited.Files[0]
	if wf.Name != "report (1).txt" || wf.Size != int64(len(filesTestReportBody)) {
		t.Fatalf("waited file = %+v, want collision-renamed report (1).txt", wf)
	}
	wbody, err := os.ReadFile(wf.Path)
	if err != nil || string(wbody) != filesTestReportBody {
		t.Fatalf("renamed download content = %q err=%v", wbody, err)
	}
	if orig, err := os.ReadFile(filepath.Join(dir, "report.txt")); err != nil || string(orig) != filesTestReportBody {
		t.Fatalf("original download was overwritten: %q err=%v", orig, err)
	}

	// A download action also reports files that completed since the last wait
	// (the prior wait acknowledged them, so only the new third file appears).
	batch, err = sess.DownloadClick("#dl3", 20*time.Second)
	if err != nil {
		t.Fatalf("DownloadClick #dl3: %v", err)
	}
	if batch.Count != 1 || batch.Files[0].Name != "third.txt" || batch.Files[0].Size != int64(len("third-body")) {
		t.Fatalf("third download batch = %+v", batch)
	}

	// downloads lists all four completed files, newest first, with sizes.
	list, err := sess.Downloads()
	if err != nil {
		t.Fatalf("Downloads: %v", err)
	}
	if list.Count != 4 || len(list.Files) != 4 || list.Truncated || list.InProgress != 0 {
		t.Fatalf("download listing = %+v", list)
	}
	if list.Files[0].Name != "third.txt" || list.Files[len(list.Files)-1].Name != "report.txt" {
		t.Fatalf("download listing order = %v, want newest first (third.txt ... report.txt)", list.Files)
	}
	if list.Limit != MaxDownloadFiles || list.Dir != dir {
		t.Fatalf("download listing metadata = %+v", list)
	}
	var total int64
	for _, d := range list.Files {
		total += d.Size
		if _, err := os.Stat(d.Path); err != nil {
			t.Errorf("listed download %q missing on disk: %v", d.Path, err)
		}
		if filepath.Dir(d.Path) != dir {
			t.Errorf("listed download path %q outside %q", d.Path, dir)
		}
	}
	if list.TotalBytes != total {
		t.Fatalf("download total bytes = %d, want %d", list.TotalBytes, total)
	}

	// Nothing new is pending: wait times out cleanly.
	start := time.Now()
	if _, err := sess.WaitDownloads(400 * time.Millisecond); !errors.Is(err, ErrDownloadTimeout) {
		t.Fatalf("WaitDownloads with nothing pending error = %v, want ErrDownloadTimeout", err)
	}
	if time.Since(start) < 300*time.Millisecond {
		t.Fatalf("WaitDownloads returned before its timeout (%s)", time.Since(start))
	}

	// Closing the session removes the per-session download directory.
	oldDir := sess.DownloadDir()
	if err := sess.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Stat(oldDir); !os.IsNotExist(err) {
		t.Fatalf("download dir %q still exists after Close: %v", oldDir, err)
	}
	if _, err := sess.Downloads(); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("Downloads after Close error = %v, want ErrSessionClosed", err)
	}
}

func TestSessionDownloadAfterPlainClickFromSessionStart(t *testing.T) {
	// Downloads are configured at Launch: a plain selector click followed by
	// download_wait must work without any prior download action.
	sess, _ := launchFileTestSession(t)
	if err := sess.ClickSelector("#dl2"); err != nil {
		t.Fatalf("ClickSelector #dl2: %v", err)
	}
	batch, err := sess.WaitDownloads(20 * time.Second)
	if err != nil {
		t.Fatalf("WaitDownloads after plain click from session start: %v", err)
	}
	if batch.Count != 1 || batch.Files[0].Name != "second.bin" || batch.Files[0].Size != int64(len(filesTestSecondBody)) {
		t.Fatalf("wait batch = %+v, want second.bin", batch)
	}
}

func TestFinalizeDownloadsBounds(t *testing.T) {
	dir := t.TempDir()
	s := &Session{ID: "br_test_bounds", downloadDir: dir}
	mk := func(name string, size int64, mod time.Time) DownloadFile {
		t.Helper()
		p := filepath.Join(dir, name)
		f, err := os.Create(p)
		if err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
		if err := f.Truncate(size); err != nil {
			t.Fatalf("truncate %s: %v", name, err)
		}
		_ = f.Close()
		if err := os.Chtimes(p, mod, mod); err != nil {
			t.Fatalf("chtimes %s: %v", name, err)
		}
		return DownloadFile{Name: name, Path: p, Size: size, ModTime: mod}
	}
	now := time.Now()
	// 34 completed files with increasing mtimes: the two oldest are evicted so
	// at most MaxDownloadFiles remain.
	var newFiles []DownloadFile
	for i := 0; i < MaxDownloadFiles+2; i++ {
		newFiles = append(newFiles, mk(fmt.Sprintf("f%02d.bin", i), 10, now.Add(time.Duration(i)*time.Second)))
	}
	batch, err := s.finalizeDownloads(newFiles)
	if err != nil {
		t.Fatalf("finalizeDownloads count bound: %v", err)
	}
	if batch.Count != MaxDownloadFiles {
		t.Fatalf("count bound kept %d files, want %d", batch.Count, MaxDownloadFiles)
	}
	if len(batch.Evicted) != 2 || batch.Evicted[0] != "f00.bin" || batch.Evicted[1] != "f01.bin" {
		t.Fatalf("evicted = %v, want oldest f00.bin, f01.bin", batch.Evicted)
	}
	if _, err := os.Stat(filepath.Join(dir, "f00.bin")); !os.IsNotExist(err) {
		t.Fatalf("evicted f00.bin still present: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "f02.bin")); err != nil {
		t.Fatalf("newest file missing after eviction: %v", err)
	}
	// Finalize again with the remaining files: everything is already reported
	// and already acked, so nothing is evicted.
	remaining, _, _, _ := scanDownloads(dir)
	if _, err := s.finalizeDownloads(remaining); err != nil {
		t.Fatalf("finalizeDownloads within bounds: %v", err)
	}
	if got, _, _, _ := scanDownloads(dir); len(got) != MaxDownloadFiles {
		t.Fatalf("files after idempotent finalize = %d, want %d", len(got), MaxDownloadFiles)
	}

	// Per-file bound: an oversized new file is removed and reported as an error.
	oversized := mk("huge.bin", MaxDownloadFileBytes+1, now.Add(time.Minute))
	if _, err := s.finalizeDownloads([]DownloadFile{oversized}); err == nil || !strings.Contains(err.Error(), "per-file limit") || !strings.Contains(err.Error(), "huge.bin") {
		t.Fatalf("oversized download error = %v", err)
	}
	if _, err := os.Stat(oversized.Path); !os.IsNotExist(err) {
		t.Fatalf("oversized download was not removed: %v", err)
	}
}

func TestFinalizeDownloadsTotalByteBound(t *testing.T) {
	dir := t.TempDir()
	s := &Session{ID: "br_test_total", downloadDir: dir}
	now := time.Now()
	var newFiles []DownloadFile
	// Five sparse 60 MiB files: each is within the per-file limit, but the
	// 300 MiB total exceeds MaxDownloadTotalBytes (256 MiB), so the oldest one
	// is evicted to get back under the bound.
	for i := 0; i < 5; i++ {
		name := fmt.Sprintf("big%d.bin", i)
		p := filepath.Join(dir, name)
		f, err := os.Create(p)
		if err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
		if err := f.Truncate(MaxDownloadFileBytes - 4<<20); err != nil {
			t.Fatalf("truncate %s: %v", name, err)
		}
		_ = f.Close()
		mod := now.Add(time.Duration(i) * time.Second)
		if err := os.Chtimes(p, mod, mod); err != nil {
			t.Fatalf("chtimes: %v", err)
		}
		newFiles = append(newFiles, DownloadFile{Name: name, Path: p, Size: MaxDownloadFileBytes - 4<<20, ModTime: mod})
	}
	batch, err := s.finalizeDownloads(newFiles)
	if err != nil {
		t.Fatalf("finalizeDownloads total bound: %v", err)
	}
	if len(batch.Evicted) != 1 || batch.Evicted[0] != "big0.bin" {
		t.Fatalf("evicted = %v, want big0.bin", batch.Evicted)
	}
	if batch.Count != 4 {
		t.Fatalf("batch count = %d, want 4", batch.Count)
	}
	if _, err := os.Stat(filepath.Join(dir, "big0.bin")); !os.IsNotExist(err) {
		t.Fatalf("oldest big file not evicted: %v", err)
	}
}

func TestDownloadNameSafetyAndDir(t *testing.T) {
	good := []string{"report.txt", "a b (1).bin", "archive.tar.gz", "数据.csv"}
	for _, n := range good {
		if !safeDownloadName(n) {
			t.Errorf("safeDownloadName(%q) = false, want true", n)
		}
	}
	bad := []string{"", ".", "..", "../etc/passwd", `..\windows\win.ini`, "sub/file", `sub\file`, ".hidden", "a\x00b"}
	for _, n := range bad {
		if safeDownloadName(n) {
			t.Errorf("safeDownloadName(%q) = true, want false", n)
		}
	}
	for name, want := range map[string]string{
		"report.txt.crdownload": "report.txt",
		"foo.tmp":               "foo",
		"x.download":            "x",
		"report.txt":            "",
	} {
		base, ok := isDownloadInProgressName(name)
		if base != want || ok != (want != "") {
			t.Errorf("isDownloadInProgressName(%q) = (%q,%v), want (%q,%v)", name, base, ok, want, want != "")
		}
	}
	// A hostile session id must never escape the download base directory.
	base := filepath.Join(os.TempDir(), downloadDirPrefix)
	for _, id := range []string{"../../etc", "a/b", `a\b`, "..", ""} {
		dir := downloadDirFor(id)
		rel, err := filepath.Rel(base, dir)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.Dir(dir) != base {
			t.Errorf("downloadDirFor(%q) = %q escapes %q", id, dir, base)
		}
	}
	// Page-suggested names are sanitised to one safe path component.
	for suggested, want := range map[string]string{
		"report.txt":             "report.txt",
		"../../etc/passwd":       "passwd",
		`..\..\windows\evil.exe`: "evil.exe",
		"":                       "download",
		"..":                     "download",
		".hidden":                "download.hidden",
		"bad\x00name.txt":        "badname.txt",
		"partial.crdownload":     "partial.crdownload.bin",
	} {
		if got := sanitizeDownloadFilename(suggested, "guid-1234"); got != want {
			t.Errorf("sanitizeDownloadFilename(%q) = %q, want %q", suggested, got, want)
		}
	}
	long := strings.Repeat("a", 300) + ".txt"
	if got := sanitizeDownloadFilename(long, "guid"); len(got) > maxDownloadNameLen || !strings.HasSuffix(got, ".txt") || !safeDownloadName(got) {
		t.Errorf("sanitizeDownloadFilename(long) = %q (len %d), want <= %d ending .txt", got, len(got), maxDownloadNameLen)
	}
	// Hidden and in-progress markers are not reported as completed downloads.
	dir := t.TempDir()
	write := func(name string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	write("done.txt")
	write("inprogress.bin.crdownload")
	write(".hidden")
	if err := os.Symlink(filepath.Join(dir, "done.txt"), filepath.Join(dir, "link.txt")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	files, pending, inProgress, err := scanDownloads(dir)
	if err != nil {
		t.Fatalf("scanDownloads: %v", err)
	}
	if len(files) != 1 || files[0].Name != "done.txt" {
		t.Fatalf("scan completed = %+v, want only done.txt", files)
	}
	if inProgress != 1 || !pending["inprogress.bin"] {
		t.Fatalf("scan pending = %v inProgress=%d", pending, inProgress)
	}
}
