package browser

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/chromedp/cdproto/browser"
	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/chromedp"
)

const (
	// DefaultDownloadTimeout is how long download/download_wait wait for a
	// download to finish when the caller supplies no timeout.
	DefaultDownloadTimeout = 15 * time.Second
	// MaxDownloadTimeout caps download/download_wait waits.
	MaxDownloadTimeout = 60 * time.Second
	// MaxDownloadFiles is the number of completed files retained in the
	// per-session download directory. When exceeded, the oldest files are
	// evicted (and reported) after a download completes.
	MaxDownloadFiles = 32
	// MaxDownloadFileBytes is the largest completed file kept. A larger file is
	// removed and the download action reports an error naming it.
	MaxDownloadFileBytes int64 = 64 << 20
	// MaxDownloadTotalBytes bounds the combined size of retained files; the
	// oldest files are evicted until the directory fits.
	MaxDownloadTotalBytes int64 = 256 << 20

	downloadPollInterval = 100 * time.Millisecond
	downloadStableTicks  = 2
	downloadDirPrefix    = "pwnterm-browser-downloads"
	// maxDownloadStates bounds the in-memory event state map. Completed and
	// acknowledged states are pruned after each wait, so this only matters for
	// long unacknowledged bursts or very many concurrent downloads.
	maxDownloadStates = 256
	// maxDownloadNameLen bounds the final on-disk filename we derive from a
	// page-suggested name.
	maxDownloadNameLen = 180
)

// ErrDownloadTimeout is returned when no download completes within the timeout.
var ErrDownloadTimeout = errors.New("browser download timed out")

// DownloadFile describes one completed file in the session download directory.
type DownloadFile struct {
	Name    string    `json:"name"`
	Path    string    `json:"path"`
	Size    int64     `json:"size"`
	ModTime time.Time `json:"modified_at"`
}

// DownloadList is the bounded listing returned by Session.Downloads.
type DownloadList struct {
	Dir        string         `json:"dir"`
	Files      []DownloadFile `json:"files"`
	Count      int            `json:"count"`
	TotalBytes int64          `json:"total_bytes"`
	InProgress int            `json:"in_progress"`
	Truncated  bool           `json:"truncated"`
	Limit      int            `json:"limit"`
}

// DownloadBatch is the result of a download (click + wait) or download_wait
// action: the files that completed since the previous download/download_wait
// call, plus any older files evicted to stay within the count/size bounds.
type DownloadBatch struct {
	Dir        string         `json:"dir"`
	Files      []DownloadFile `json:"files"`
	Count      int            `json:"count"`
	TotalBytes int64          `json:"total_bytes"`
	Evicted    []string       `json:"evicted,omitempty"`
	InProgress int            `json:"in_progress"`
}

// downloadEventState is the per-download (GUID) state derived from
// Browser.downloadWillBegin / Browser.downloadProgress events. With
// allowAndName Chrome saves the in-progress file as <guid>.crdownload and the
// completed file as <guid>; on completion we rename it to a sanitised unique
// name derived from the suggested filename.
type downloadEventState struct {
	guid      string
	suggested string
	url       string
	state     browser.DownloadProgressState
	received  float64
	total     float64
	finalName string
	errText   string
	started   time.Time
	finished  time.Time
}

// downloadDirFor returns the per-session download directory under the OS temp
// directory. Session ids are generated internally and never contain path
// separators, but the base name is still sanitised defensively.
func downloadDirFor(sessionID string) string {
	safe := strings.NewReplacer("/", "_", "\\", "_", "..", "_").Replace(strings.TrimSpace(sessionID))
	if safe == "" {
		safe = "session"
	}
	return filepath.Join(os.TempDir(), downloadDirPrefix, safe)
}

// DownloadDir returns the per-session download directory. Downloads land here
// until the session is closed, when the directory is removed. Files persisted
// as task artifacts survive in the artifact store.
func (s *Session) DownloadDir() string {
	if s == nil {
		return ""
	}
	return s.downloadDir
}

// ensureDownloadDir creates the private download directory (idempotent).
func (s *Session) ensureDownloadDir() error {
	if s.downloadDir == "" {
		return fmt.Errorf("download directory is not configured for session %s", s.ID)
	}
	if err := os.MkdirAll(s.downloadDir, 0o700); err != nil {
		return fmt.Errorf("create browser download dir: %w", err)
	}
	return nil
}

// configureDownloads creates the download dir and configures the default
// browser context with Browser.setDownloadBehavior (allowAndName +
// eventsEnabled) on the browser-level CDP session. allowAndName makes Chrome
// save each download under its GUID, so page-suggested filenames can neither
// traverse paths nor silently overwrite earlier files; we rename completed
// downloads ourselves. The configuration is browser-wide (all tabs) and runs
// once per session. It does not take Session.mu, so it works while a dialog is
// pending.
func (s *Session) configureDownloads() error {
	if s.downloadsConfigured.Load() {
		return nil
	}
	if s == nil || s.closed.Load() {
		return ErrSessionClosed
	}
	if err := s.ensureDownloadDir(); err != nil {
		return err
	}
	c := chromedp.FromContext(s.ctx)
	if c == nil || c.Browser == nil {
		return fmt.Errorf("configure browser downloads: browser-level CDP session unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := browser.SetDownloadBehavior(browser.SetDownloadBehaviorBehaviorAllowAndName).
		WithDownloadPath(s.downloadDir).
		WithEventsEnabled(true).
		Do(cdp.WithExecutor(ctx, c.Browser))
	if err != nil {
		return fmt.Errorf("configure browser downloads: %w", err)
	}
	// Reset event state for this configuration; the listener is installed at
	// Launch before any download can begin.
	s.dlEventsMu.Lock()
	s.dlStates = map[string]*downloadEventState{}
	s.dlOrder = nil
	s.dlEventsMu.Unlock()
	s.downloadsConfigured.Store(true)
	return nil
}

// isDownloadInProgressName reports whether name is a Chrome in-progress
// download marker (foo.bin.crdownload) and returns the expected final base
// name.
func isDownloadInProgressName(name string) (base string, ok bool) {
	lower := strings.ToLower(name)
	for _, suffix := range []string{".crdownload", ".download", ".tmp"} {
		if strings.HasSuffix(lower, suffix) {
			return name[:len(name)-len(suffix)], true
		}
	}
	return "", false
}

// safeDownloadName rejects names that could escape the download directory or
// hide a path component. os.ReadDir only yields single path components, so this
// is defence in depth before joining and reporting a path.
func safeDownloadName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	if strings.ContainsAny(name, `/\`) || strings.ContainsRune(name, 0) {
		return false
	}
	if strings.HasPrefix(name, ".") {
		return false
	}
	return filepath.Base(name) == name
}

// scanDownloads reads the session download directory. It returns completed
// files (newest first), the in-progress marker bookkeeping, and the count of
// in-progress files. Only regular, non-symlink, non-hidden files are reported.
func scanDownloads(dir string) (files []DownloadFile, pendingBases map[string]bool, inProgress int, err error) {
	pendingBases = map[string]bool{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, pendingBases, 0, nil
		}
		return nil, pendingBases, 0, err
	}
	for _, ent := range entries {
		name := ent.Name()
		if !safeDownloadName(name) {
			continue
		}
		if base, inProg := isDownloadInProgressName(name); inProg {
			pendingBases[base] = true
			inProgress++
			continue
		}
		if ent.IsDir() || ent.Type()&os.ModeSymlink != 0 {
			continue
		}
		info, statErr := ent.Info()
		if statErr != nil {
			continue
		}
		if !info.Mode().IsRegular() {
			continue
		}
		path := filepath.Join(dir, name)
		// Never report a path outside the download directory.
		if !pathWithin(dir, path) {
			continue
		}
		files = append(files, DownloadFile{Name: name, Path: path, Size: info.Size(), ModTime: info.ModTime().UTC()})
	}
	sort.Slice(files, func(i, j int) bool {
		if !files[i].ModTime.Equal(files[j].ModTime) {
			return files[i].ModTime.After(files[j].ModTime)
		}
		return files[i].Name < files[j].Name
	})
	return files, pendingBases, inProgress, nil
}

// Downloads lists the completed files in the session download directory,
// newest first, bounded to MaxDownloadFiles entries. Count/TotalBytes reflect
// all completed files even when the returned slice is truncated. InProgress is
// the number of downloads Chrome reports as still running. It does not require
// Chrome to be contacted.
func (s *Session) Downloads() (DownloadList, error) {
	if s == nil || s.closed.Load() {
		return DownloadList{}, ErrSessionClosed
	}
	if s.downloadDir == "" {
		return DownloadList{}, fmt.Errorf("download directory is not configured for session %s", s.ID)
	}
	files, _, markerInProgress, err := scanDownloads(s.downloadDir)
	if err != nil {
		return DownloadList{}, fmt.Errorf("list browser downloads: %w", err)
	}
	inProgress := s.downloadsInProgress()
	if inProgress == 0 {
		inProgress = markerInProgress
	}
	list := DownloadList{
		Dir:        s.downloadDir,
		Files:      make([]DownloadFile, 0),
		Count:      len(files),
		InProgress: inProgress,
		Limit:      MaxDownloadFiles,
	}
	for _, f := range files {
		list.TotalBytes += f.Size
	}
	if len(files) > MaxDownloadFiles {
		list.Files = append(list.Files, files[:MaxDownloadFiles]...)
		list.Truncated = true
	} else {
		list.Files = append(list.Files, files...)
	}
	return list, nil
}

func clampDownloadTimeout(timeout time.Duration) time.Duration {
	if timeout <= 0 {
		return DefaultDownloadTimeout
	}
	if timeout > MaxDownloadTimeout {
		return MaxDownloadTimeout
	}
	return timeout
}

// DownloadClick clicks the first element matching selector on the active tab
// and waits up to timeout for the page-initiated download(s) to complete. It
// returns the files that completed since the previous download/download_wait
// call (or since session start) after enforcing the per-file/count/total
// bounds. Files older than the session directory's limits may be evicted and
// are reported in Evicted. A download that exceeds MaxDownloadFileBytes is
// removed and the call returns an error naming the file.
func (s *Session) DownloadClick(selector string, timeout time.Duration) (DownloadBatch, error) {
	sel := strings.TrimSpace(selector)
	if sel == "" {
		return DownloadBatch{}, fmt.Errorf("download selector is required")
	}
	if s == nil || s.closed.Load() {
		return DownloadBatch{}, ErrSessionClosed
	}
	timeout = clampDownloadTimeout(timeout)
	s.downloadMu.Lock()
	defer s.downloadMu.Unlock()
	if err := s.configureDownloads(); err != nil {
		return DownloadBatch{}, err
	}
	if err := s.ClickSelector(sel); err != nil {
		return DownloadBatch{}, fmt.Errorf("click for download %q: %w", sel, err)
	}
	batch, err := s.waitForDownloads(timeout)
	if err != nil {
		return DownloadBatch{}, err
	}
	s.ackDownloads()
	return batch, nil
}

// WaitDownloads waits up to timeout for downloads that are in progress when it
// is called (or that start while waiting) to complete. It returns completed
// files that have not yet been reported by a previous download/download_wait
// call (so a download triggered by a plain click before this call is still
// returned); files already reported by an earlier download action are not
// repeated. Bounds and eviction behave like DownloadClick.
func (s *Session) WaitDownloads(timeout time.Duration) (DownloadBatch, error) {
	if s == nil || s.closed.Load() {
		return DownloadBatch{}, ErrSessionClosed
	}
	timeout = clampDownloadTimeout(timeout)
	s.downloadMu.Lock()
	defer s.downloadMu.Unlock()
	if err := s.configureDownloads(); err != nil {
		return DownloadBatch{}, err
	}
	batch, err := s.waitForDownloads(timeout)
	if err != nil {
		return DownloadBatch{}, err
	}
	s.ackDownloads()
	return batch, nil
}

// waitForDownloads waits until at least one completed, not-yet-reported
// download exists and Chrome reports no download in progress for two
// consecutive ticks, or until timeout. Callers hold s.downloadMu.
func (s *Session) waitForDownloads(timeout time.Duration) (DownloadBatch, error) {
	deadline := time.Now().Add(timeout)
	stable := 0
	for {
		if s.closed.Load() {
			return DownloadBatch{}, ErrSessionClosed
		}
		newFiles, inFlight, err := s.unackedCompletedDownloads()
		if err != nil {
			return DownloadBatch{}, err
		}
		if len(newFiles) > 0 && inFlight == 0 {
			stable++
			if stable >= downloadStableTicks {
				sort.Slice(newFiles, func(i, j int) bool {
					if !newFiles[i].ModTime.Equal(newFiles[j].ModTime) {
						return newFiles[i].ModTime.Before(newFiles[j].ModTime)
					}
					return newFiles[i].Name < newFiles[j].Name
				})
				return s.finalizeDownloads(newFiles)
			}
		} else {
			stable = 0
		}
		if time.Now().After(deadline) {
			return DownloadBatch{}, fmt.Errorf("%w: no completed download after %s (%d in progress)", ErrDownloadTimeout, timeout, inFlight)
		}
		time.Sleep(downloadPollInterval)
	}
}

// unackedCompletedDownloads returns completed files that have not been reported
// yet: the event-tracked downloads (renamed to their final names) plus a
// filesystem fallback for any completed file that has no event state (for
// example a download that finished while events were not delivered). inFlight
// is the number of downloads Chrome currently reports as in progress.
// Callers hold s.downloadMu.
func (s *Session) unackedCompletedDownloads() (files []DownloadFile, inFlight int, err error) {
	seen := map[string]bool{}
	s.dlEventsMu.Lock()
	for _, guid := range s.dlOrder {
		st := s.dlStates[guid]
		if st == nil {
			continue
		}
		if st.state == browser.DownloadProgressStateInProgress {
			inFlight++
			continue
		}
		if st.state != browser.DownloadProgressStateCompleted || st.finalName == "" || seen[st.finalName] {
			continue
		}
		if _, acked := s.downloadAck[st.finalName]; acked {
			continue
		}
		path := filepath.Join(s.downloadDir, st.finalName)
		info, statErr := os.Stat(path)
		if statErr != nil || !info.Mode().IsRegular() {
			continue
		}
		seen[st.finalName] = true
		files = append(files, DownloadFile{Name: st.finalName, Path: path, Size: info.Size(), ModTime: info.ModTime().UTC()})
	}
	s.dlEventsMu.Unlock()

	// Filesystem fallback: any completed file in the directory that was not
	// reported yet and was not captured by an event above.
	scanned, _, _, scanErr := scanDownloads(s.downloadDir)
	if scanErr != nil {
		return nil, inFlight, fmt.Errorf("scan browser downloads: %w", scanErr)
	}
	for _, f := range scanned {
		if seen[f.Name] {
			continue
		}
		if _, acked := s.downloadAck[f.Name]; acked {
			continue
		}
		// A GUID-named leftover from a failed rename is still a real completed
		// file; report it rather than hiding the data.
		seen[f.Name] = true
		files = append(files, f)
	}
	return files, inFlight, nil
}

// ackDownloads records every file currently in the download directory as
// reported, so the next download_wait does not repeat it, and prunes completed
// event states that are now acknowledged. Callers hold s.downloadMu.
func (s *Session) ackDownloads() {
	files, _, _, err := scanDownloads(s.downloadDir)
	if err != nil {
		return
	}
	acked := make(map[string]int64, len(files))
	for _, f := range files {
		acked[f.Name] = f.Size
	}
	s.downloadAck = acked

	s.dlEventsMu.Lock()
	kept := s.dlOrder[:0]
	for _, guid := range s.dlOrder {
		st := s.dlStates[guid]
		if st == nil {
			continue
		}
		if st.state == browser.DownloadProgressStateCompleted && st.finalName != "" {
			if _, ok := acked[st.finalName]; ok {
				delete(s.dlStates, guid)
				continue
			}
		}
		kept = append(kept, guid)
	}
	s.dlOrder = kept
	s.dlEventsMu.Unlock()
}

// downloadsInProgress returns how many downloads Chrome currently reports as
// in progress.
func (s *Session) downloadsInProgress() int {
	if s == nil {
		return 0
	}
	s.dlEventsMu.Lock()
	defer s.dlEventsMu.Unlock()
	n := 0
	for _, st := range s.dlStates {
		if st != nil && st.state == browser.DownloadProgressStateInProgress {
			n++
		}
	}
	return n
}

// handleBrowserEvent records browser-level download lifecycle events. It runs
// on chromedp's browser event goroutine: it only takes dlEventsMu and does a
// quick rename on completion; it never calls chromedp.Run.
func (s *Session) handleBrowserEvent(ev any) {
	if s.closed.Load() {
		return
	}
	switch ev := ev.(type) {
	case *browser.EventDownloadWillBegin:
		s.onDownloadWillBegin(ev)
	case *browser.EventDownloadProgress:
		s.onDownloadProgress(ev)
	}
}

func (s *Session) onDownloadWillBegin(ev *browser.EventDownloadWillBegin) {
	if ev == nil || strings.TrimSpace(ev.GUID) == "" {
		return
	}
	s.dlEventsMu.Lock()
	defer s.dlEventsMu.Unlock()
	if s.dlStates == nil {
		s.dlStates = map[string]*downloadEventState{}
	}
	if st, ok := s.dlStates[ev.GUID]; ok && st != nil {
		if ev.SuggestedFilename != "" {
			st.suggested = ev.SuggestedFilename
		}
		if ev.URL != "" {
			st.url = ev.URL
		}
		return
	}
	// Bound the state map: drop the oldest non-running entry.
	for len(s.dlOrder) >= maxDownloadStates {
		drop := -1
		for i, guid := range s.dlOrder {
			if st := s.dlStates[guid]; st != nil && st.state != browser.DownloadProgressStateInProgress {
				drop = i
				break
			}
		}
		if drop < 0 {
			drop = 0
		}
		delete(s.dlStates, s.dlOrder[drop])
		s.dlOrder = append(s.dlOrder[:drop], s.dlOrder[drop+1:]...)
	}
	st := &downloadEventState{
		guid:      ev.GUID,
		suggested: ev.SuggestedFilename,
		url:       ev.URL,
		state:     browser.DownloadProgressStateInProgress,
		started:   time.Now().UTC(),
	}
	s.dlStates[ev.GUID] = st
	s.dlOrder = append(s.dlOrder, ev.GUID)
}

func (s *Session) onDownloadProgress(ev *browser.EventDownloadProgress) {
	if ev == nil || strings.TrimSpace(ev.GUID) == "" {
		return
	}
	s.dlEventsMu.Lock()
	defer s.dlEventsMu.Unlock()
	if s.dlStates == nil {
		s.dlStates = map[string]*downloadEventState{}
	}
	st := s.dlStates[ev.GUID]
	if st == nil {
		// Progress without a recorded willBegin (for example the listener was
		// installed late): still track it with a GUID-derived name.
		st = &downloadEventState{guid: ev.GUID, started: time.Now().UTC()}
		s.dlStates[ev.GUID] = st
		s.dlOrder = append(s.dlOrder, ev.GUID)
	}
	st.received = ev.ReceivedBytes
	st.total = ev.TotalBytes
	st.state = ev.State
	if ev.State == browser.DownloadProgressStateCompleted {
		st.finished = time.Now().UTC()
		s.renameCompletedDownloadLocked(st, ev.FilePath)
		return
	}
	if ev.State == browser.DownloadProgressStateCanceled {
		st.finished = time.Now().UTC()
		if st.errText == "" {
			st.errText = "download canceled"
		}
	}
}

// sanitizeDownloadFilename derives a safe single-component filename from a
// page-suggested name. Directory components (both separators), control
// characters, leading dots and over-long names are removed; empty or unusable
// names fall back to a GUID-derived name so a download never escapes the
// session download dir or hides itself.
func sanitizeDownloadFilename(suggested, guid string) string {
	name := strings.TrimSpace(suggested)
	name = strings.ReplaceAll(name, "\\", "/")
	if i := strings.LastIndex(name, "/"); i >= 0 {
		name = name[i+1:]
	}
	name = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, name)
	name = strings.TrimSpace(name)
	if name == "" || name == "." || name == ".." {
		name = "download"
	}
	if strings.HasPrefix(name, ".") {
		// Avoid hidden files and "." / ".." style names.
		name = "download" + name
	}
	if len(name) > maxDownloadNameLen {
		ext := filepath.Ext(name)
		if len(ext) > 24 {
			ext = ""
		}
		base := name[:len(name)-len(ext)]
		if len(base) > maxDownloadNameLen-len(ext) {
			base = clipString(base, maxDownloadNameLen-len(ext))
		}
		name = base + ext
	}
	if name == "" || name == "." || name == ".." {
		name = "download"
	}
	if _, ok := isDownloadInProgressName(name); ok {
		// Do not let a suggested name collide with our in-progress marker
		// handling or look like a partial download.
		name += ".bin"
	}
	if name == "" {
		short := strings.TrimSpace(guid)
		if len(short) > 8 {
			short = short[:8]
		}
		if short == "" {
			short = "file"
		}
		name = "download-" + short
	}
	return name
}

// uniqueDownloadPath picks a free filename in dir: name, then "name (1).ext",
// "name (2).ext", ... The returned name is always a single safe path component.
func uniqueDownloadPath(dir, name string) (string, string) {
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	candidate := name
	for i := 1; i <= 500; i++ {
		if !safeDownloadName(candidate) {
			candidate = "download"
			ext = ""
			stem = "download"
		}
		p := filepath.Join(dir, candidate)
		if _, err := os.Lstat(p); os.IsNotExist(err) {
			return p, candidate
		}
		candidate = fmt.Sprintf("%s (%d)%s", stem, i, ext)
	}
	// Extremely unlikely: fall back to a timestamp suffix.
	candidate = fmt.Sprintf("%s-%d%s", stem, time.Now().UnixNano(), ext)
	if !safeDownloadName(candidate) {
		candidate = fmt.Sprintf("download-%d", time.Now().UnixNano())
	}
	return filepath.Join(dir, candidate), candidate
}

// renameCompletedDownloadLocked moves Chrome's <guid> file to the sanitised,
// collision-free final name. Called with dlEventsMu held.
func (s *Session) renameCompletedDownloadLocked(st *downloadEventState, filePath string) {
	if st.finalName != "" {
		return
	}
	src := strings.TrimSpace(filePath)
	if src == "" {
		src = filepath.Join(s.downloadDir, st.guid)
	}
	src = filepath.Clean(src)
	// Chrome may hand back a path outside our directory; never rename from
	// outside the session dir. Fall back to the expected GUID file.
	if !pathWithin(s.downloadDir, src) {
		src = filepath.Join(s.downloadDir, st.guid)
	}
	if info, err := os.Stat(src); err != nil || !info.Mode().IsRegular() {
		alt := filepath.Join(s.downloadDir, st.guid)
		if info2, err2 := os.Stat(alt); err2 == nil && info2.Mode().IsRegular() {
			src = alt
		} else {
			st.errText = "completed download file not found"
			return
		}
	}
	base := sanitizeDownloadFilename(st.suggested, st.guid)
	dst, final := uniqueDownloadPath(s.downloadDir, base)
	if err := os.Rename(src, dst); err != nil {
		st.errText = "rename completed download: " + err.Error()
		return
	}
	st.finalName = final
}

// finalizeDownloads enforces the download directory bounds and returns the
// still-present new files. Oversized new files are removed and reported as an
// error; older files are evicted (oldest first) to keep the directory within
// MaxDownloadFiles and MaxDownloadTotalBytes.
func (s *Session) finalizeDownloads(newFiles []DownloadFile) (DownloadBatch, error) {
	batch := DownloadBatch{Dir: s.downloadDir, Files: make([]DownloadFile, 0, len(newFiles))}
	all, _, markerInProgress, err := scanDownloads(s.downloadDir)
	if err != nil {
		return DownloadBatch{}, fmt.Errorf("scan browser downloads: %w", err)
	}
	batch.InProgress = s.downloadsInProgress()
	if batch.InProgress == 0 {
		batch.InProgress = markerInProgress
	}

	// Per-file bound: remove oversized new files and fail the action.
	var oversized []string
	newSet := make(map[string]bool, len(newFiles))
	for _, f := range newFiles {
		newSet[f.Name] = true
		if f.Size > MaxDownloadFileBytes {
			if rmErr := os.Remove(f.Path); rmErr != nil && !os.IsNotExist(rmErr) {
				return DownloadBatch{}, fmt.Errorf("download %q is %d bytes (limit %d) and could not be removed: %w", f.Name, f.Size, MaxDownloadFileBytes, rmErr)
			}
			delete(newSet, f.Name)
			oversized = append(oversized, fmt.Sprintf("%s (%d bytes)", f.Name, f.Size))
		}
	}
	if len(oversized) > 0 {
		return batch, fmt.Errorf("download exceeded the %d-byte per-file limit and was removed: %s", MaxDownloadFileBytes, strings.Join(oversized, ", "))
	}

	// Count/total bounds: evict oldest completed files. all is newest-first, so
	// walk from the end.
	var total int64
	for _, f := range all {
		total += f.Size
	}
	count := len(all)
	kept := make(map[string]bool, len(all))
	for _, f := range all {
		kept[f.Name] = true
	}
	for i := len(all) - 1; i >= 0 && (count > MaxDownloadFiles || total > MaxDownloadTotalBytes); i-- {
		f := all[i]
		if rmErr := os.Remove(f.Path); rmErr != nil && !os.IsNotExist(rmErr) {
			return DownloadBatch{}, fmt.Errorf("evict old download %q: %w", f.Name, rmErr)
		}
		delete(kept, f.Name)
		count--
		total -= f.Size
		batch.Evicted = append(batch.Evicted, f.Name)
	}

	for _, f := range newFiles {
		if !newSet[f.Name] || !kept[f.Name] {
			continue
		}
		// Re-stat: the file may have been resized/removed above.
		info, statErr := os.Stat(f.Path)
		if statErr != nil || !info.Mode().IsRegular() {
			continue
		}
		f.Size = info.Size()
		f.ModTime = info.ModTime().UTC()
		batch.Files = append(batch.Files, f)
		batch.TotalBytes += f.Size
	}
	batch.Count = len(batch.Files)
	return batch, nil
}

// clearDownloadEvents drops in-memory download event state on session close.
func (s *Session) clearDownloadEvents() {
	if s == nil {
		return
	}
	s.dlEventsMu.Lock()
	s.dlStates = nil
	s.dlOrder = nil
	s.dlEventsMu.Unlock()
}
