package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/storage"
	"github.com/expiol/pwnterm/internal/update"
)

// updateCommand implements the in-session `/update` (alias `/upgrade`) slash
// command for cooked/--repl sessions and unit callers. It has no sub-options:
//
//   - `/update` checks for a newer release (fresh, ignoring dismissal), asks
//     once whether to install it, then downloads, SHA-256-verifies and installs.
//
// The interactive TUI intercepts the bare command before handleSlash and uses
// the same check/apply helpers with a picker, a live progress line and
// Esc/Ctrl+C cancellation. Older `/update check|force` sub-options are gone.
func (a *App) updateCommand(args []string) string {
	if len(args) > 0 {
		return "usage: /update  —  check for and install the latest PwnTerm release"
	}
	if !a.updating.CompareAndSwap(false, true) {
		return "An update is already in progress."
	}
	defer a.updating.Store(false)

	if reason := a.updateBlockedReason(); reason != "" {
		return "✗ Update check failed: " + reason
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	res, err := a.updateCheck(ctx)
	if err != nil {
		return "✗ Update check failed: " + err.Error()
	}
	current := update.NormalizeVersion(a.updateVersion())
	latest := strings.TrimSpace(res.LatestVersion)
	if latest == "" {
		latest = current
	}
	if !res.Available {
		return fmt.Sprintf("✓ PwnTerm v%s is up to date.", latest)
	}
	if installed := strings.TrimSpace(a.installedVersion); installed != "" && update.CompareVersions(latest, installed) <= 0 {
		return fmt.Sprintf("✓ PwnTerm v%s is already installed — restart PwnTerm to use it.", installed)
	}

	answer, _ := a.promptInput(fmt.Sprintf("Update available! v%s → v%s. Update now? [y/N]: ", current, latest))
	if !updateAnswerYes(answer) {
		if derr := a.dismissUpdate(latest); derr != nil {
			return fmt.Sprintf("Update skipped until the next version (v%s). (could not save preference: %v)", latest, derr)
		}
		return fmt.Sprintf("Update skipped until the next version (v%s). Run /update anytime to upgrade.", latest)
	}

	var stages []string
	lastStage := ""
	applied, applyErr := a.updateApply(ctx, func(p update.Progress) {
		line := updateProgressText(p, latest)
		if line == "" || line == lastStage {
			return
		}
		lastStage = line
		stages = append(stages, line)
	})
	if applyErr != nil {
		if errors.Is(applyErr, update.ErrAlreadyLatest) {
			return fmt.Sprintf("✓ PwnTerm v%s is up to date.", latest)
		}
		stages = append(stages, "✗ Update failed: "+updateErrorDetail(applyErr))
		return strings.Join(stages, "\n")
	}
	a.installedVersion = applied.Version
	stages = append(stages, fmt.Sprintf("✓ Updated PwnTerm to v%s. Please restart PwnTerm.", applied.Version))
	return strings.Join(stages, "\n")
}

// updateAnswerYes accepts the affirmative answers to the [y/N] prompt.
func updateAnswerYes(answer string) bool {
	switch strings.ToLower(strings.TrimSpace(answer)) {
	case "y", "yes":
		return true
	default:
		return false
	}
}

// updateProgressText maps one Apply progress stage to a short status line.
// Empty means "nothing new to show" (the check stage was already reported).
func updateProgressText(p update.Progress, fallbackVersion string) string {
	version := strings.TrimSpace(p.Version)
	if version == "" {
		version = fallbackVersion
	}
	switch p.Stage {
	case "checking":
		return ""
	case "downloading_checksums":
		return fmt.Sprintf("Fetching checksums for v%s…", version)
	case "downloading":
		if p.Percent > 0 {
			return fmt.Sprintf("Downloading v%s… %d%%", version, p.Percent)
		}
		return fmt.Sprintf("Downloading v%s…", version)
	case "installing":
		return fmt.Sprintf("Verifying SHA-256 and installing v%s…", version)
	case "installed":
		return ""
	default:
		return strings.TrimSpace(p.Message)
	}
}

// updateErrorDetail adds an actionable hint for the common read-only install
// directory failure (e.g. a Homebrew/system-managed binary) instead of
// surfacing a bare "permission denied".
func updateErrorDetail(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, fs.ErrPermission) || errors.Is(err, os.ErrPermission) {
		return fmt.Sprintf("permission denied replacing the executable — reinstall with your package manager or run `pwnterm update` from a writable install location (%v)", err)
	}
	return err.Error()
}

// updateCheck performs the forced (fresh, dismissal-ignoring) release check
// used by `/update`. It goes through any pinned upstream proxy.
func (a *App) updateCheck(ctx context.Context) (update.Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	opts := update.Options{
		CurrentVersion: a.updateVersion(),
		CacheFile:      storage.Current().UpdateCheckFile,
		APIURL:         strings.TrimSpace(os.Getenv("PWNTERM_UPDATE_CHECK_URL")),
		Timeout:        15 * time.Second,
		ForceRefresh:   true,
		Client:         a.updateHTTPClient(),
	}
	if a.updateCheckFn != nil {
		return a.updateCheckFn(ctx, opts)
	}
	return update.Check(ctx, opts)
}

// updateApply runs the verified self-updater for the in-session flow.
func (a *App) updateApply(ctx context.Context, progress func(update.Progress)) (update.ApplyResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	opts := update.ApplyOptions{
		CurrentVersion: a.updateVersion(),
		CacheFile:      storage.Current().UpdateCheckFile,
		APIURL:         strings.TrimSpace(os.Getenv("PWNTERM_UPDATE_CHECK_URL")),
		ReleaseBaseURL: updateReleaseBaseURL(),
		Client:         a.updateHTTPClient(),
		Progress:       progress,
	}
	if a.updateApplyFn != nil {
		return a.updateApplyFn(ctx, opts)
	}
	return update.Apply(ctx, opts)
}

// dismissUpdate persists the "skip until next version" choice so the startup
// hint stays hidden until a newer release is published.
func (a *App) dismissUpdate(version string) error {
	return update.DismissVersion(storage.Current().UpdateCheckFile, version)
}

const (
	updateChoiceNow  = "update-now"
	updateChoiceSkip = "update-skip"
)

// isBareUpdateSlash reports whether line is exactly `/update` or `/upgrade`
// (no arguments). Lines with arguments keep flowing through handleSlash so
// they receive the usage message.
func isBareUpdateSlash(line string) bool {
	fields := strings.Fields(strings.ToLower(strings.TrimSpace(line)))
	return len(fields) == 1 && (fields[0] == "/update" || fields[0] == "/upgrade")
}

// updateConfirmSpec is the single direct question asked after a newer release
// is found: update now, or skip until the next version. There is no nested
// check|force menu.
func updateConfirmSpec(current, latest, releaseURL string) pickerSpec {
	subtitle := fmt.Sprintf("v%s → v%s", current, latest)
	if u := strings.TrimSpace(releaseURL); u != "" {
		subtitle += " · " + u
	}
	return pickerSpec{
		Title:    "Update available!",
		Subtitle: subtitle,
		Context:  []string{"Install the SHA-256-verified release now, or skip it until a newer version is found."},
		Items: []pickerItem{
			{Value: updateChoiceNow, Label: "Update now", Detail: "download, verify and install · restart afterwards", Execute: updateChoiceNow},
			{Value: updateChoiceSkip, Label: "Skip until next version", Detail: "hide the startup hint until a newer release", Execute: updateChoiceSkip},
		},
		EmptyText: "No matches — press Esc to cancel.",
	}
}

// updateSessionStatus shows a persistent status in the composer footer while
// the TUI blocks its main loop for a check or an apply.
func (s *tuiSession) updateSessionStatus(text string) {
	if s.ed != nil {
		s.ed.setFlash(text, 10*time.Minute)
	}
}

// runInteractiveUpdate drives the TUI `/update` closed loop on the main TUI
// goroutine so keystrokes keep a single consumer: forced check (Esc/Ctrl+C
// cancels), one direct question, then an async Apply with a live progress line
// and Esc/Ctrl+C cancellation.
func (s *tuiSession) runInteractiveUpdate() {
	a := s.app
	if a == nil {
		return
	}
	if !a.updating.CompareAndSwap(false, true) {
		s.printAbove(func() { fmt.Fprintln(s.out, s.u.yellow("An update is already in progress.")) })
		return
	}
	defer a.updating.Store(false)

	if reason := a.updateBlockedReason(); reason != "" {
		s.printAbove(func() { fmt.Fprintln(s.out, s.u.red("✗ Update check failed: "+reason)) })
		return
	}

	ctx, cancel := context.WithCancel(a.ctx)
	defer cancel()

	s.updateSessionStatus("Checking for updates…")
	s.render()

	type checkOutcome struct {
		res update.Result
		err error
	}
	checkCh := make(chan checkOutcome, 1)
	go func() {
		res, err := a.updateCheck(ctx)
		checkCh <- checkOutcome{res: res, err: err}
	}()

	var outcome checkOutcome
	canceled := false
waitCheck:
	for {
		select {
		case outcome = <-checkCh:
			break waitCheck
		case km, ok := <-s.keys:
			if !ok || km.err != nil {
				cancel()
				s.updateSessionStatus("")
				return
			}
			if km.ev.kind == keyEsc || km.ev.kind == keyCtrlC {
				cancel()
				canceled = true
				break waitCheck
			}
		case <-s.resizeCh:
			s.handleTerminalResize()
		}
	}
	s.updateSessionStatus("")
	if canceled {
		s.printAbove(func() { fmt.Fprintln(s.out, s.u.gray("Update check canceled.")) })
		return
	}
	if outcome.err != nil {
		s.printAbove(func() { fmt.Fprintln(s.out, s.u.red("✗ Update check failed: "+outcome.err.Error())) })
		return
	}
	current := update.NormalizeVersion(a.updateVersion())
	latest := strings.TrimSpace(outcome.res.LatestVersion)
	if latest == "" {
		latest = current
	}
	if !outcome.res.Available {
		s.printAbove(func() { fmt.Fprintln(s.out, s.u.green(fmt.Sprintf("✓ PwnTerm v%s is up to date.", latest))) })
		return
	}
	if installed := strings.TrimSpace(a.installedVersion); installed != "" && update.CompareVersions(latest, installed) <= 0 {
		s.printAbove(func() {
			fmt.Fprintln(s.out, s.u.green(fmt.Sprintf("✓ PwnTerm v%s is already installed — restart PwnTerm to use it.", installed)))
		})
		return
	}

	selected, picked := s.pickPageWithSpec(updateConfirmSpec(current, latest, outcome.res.URL))
	s.render()
	if !picked {
		s.printAbove(func() { fmt.Fprintln(s.out, s.u.gray("Update canceled.")) })
		return
	}
	if selected != updateChoiceNow {
		if derr := a.dismissUpdate(latest); derr != nil {
			s.printAbove(func() {
				fmt.Fprintln(s.out, s.u.yellow(fmt.Sprintf("Skip preference could not be saved: %v", derr)))
			})
		}
		s.printAbove(func() {
			fmt.Fprintln(s.out, s.u.gray(fmt.Sprintf("Update skipped until the next version (v%s). Run /update anytime to upgrade.", latest)))
		})
		return
	}
	s.applyUpdateInteractive(ctx, latest)
}

// applyUpdateInteractive runs update.Apply off the TUI goroutine while the
// main loop renders progress, handles resize and honors Esc/Ctrl+C. On cancel
// it waits for the apply goroutine to settle so a completed rename is reported
// truthfully instead of being swallowed.
func (s *tuiSession) applyUpdateInteractive(ctx context.Context, latest string) {
	a := s.app
	applyCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	progressCh := make(chan update.Progress, 32)
	type applyOutcome struct {
		res update.ApplyResult
		err error
	}
	doneCh := make(chan applyOutcome, 1)
	go func() {
		res, err := a.updateApply(applyCtx, func(p update.Progress) {
			select {
			case progressCh <- p:
			default:
			}
		})
		doneCh <- applyOutcome{res: res, err: err}
	}()

	s.updateSessionStatus(fmt.Sprintf("Updating to v%s…", latest))
	s.render()
	canceled := false
	keyCh := s.keys
	for {
		select {
		case p := <-progressCh:
			if line := updateProgressText(p, latest); line != "" {
				s.updateSessionStatus(line)
				s.render()
			}
		case outcome := <-doneCh:
			s.updateSessionStatus("")
			if outcome.err != nil {
				if canceled || errors.Is(outcome.err, context.Canceled) {
					s.printAbove(func() { fmt.Fprintln(s.out, s.u.gray("Update canceled — nothing was changed.")) })
					return
				}
				if errors.Is(outcome.err, update.ErrAlreadyLatest) {
					s.printAbove(func() { fmt.Fprintln(s.out, s.u.green(fmt.Sprintf("✓ PwnTerm v%s is up to date.", latest))) })
					return
				}
				s.printAbove(func() { fmt.Fprintln(s.out, s.u.red("✗ Update failed: "+updateErrorDetail(outcome.err))) })
				return
			}
			a.installedVersion = outcome.res.Version
			s.printAbove(func() {
				fmt.Fprintln(s.out, s.u.green(fmt.Sprintf("✓ Updated PwnTerm to v%s. Please restart PwnTerm.", outcome.res.Version)))
			})
			return
		case km, ok := <-keyCh:
			if !ok || km.err != nil {
				keyCh = nil
				cancel()
				continue
			}
			if km.ev.kind == keyEsc || km.ev.kind == keyCtrlC {
				if !canceled {
					canceled = true
					cancel()
					s.updateSessionStatus("Canceling update…")
					s.render()
				}
			}
		case <-s.resizeCh:
			s.handleTerminalResize()
		}
	}
}
