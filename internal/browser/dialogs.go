package browser

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
)

const (
	// MaxDialogsPerSession bounds the in-memory dialog history kept for the
	// session (the newest entries are retained; open dialogs are never dropped
	// ahead of closed ones).
	MaxDialogsPerSession = 20
	// MaxDialogMessageLen bounds a captured dialog message in bytes.
	MaxDialogMessageLen = 2048
	// MaxDialogPromptLen bounds prompt default/entered text and the prompt_text
	// accepted by the dialog action.
	MaxDialogPromptLen = 4096

	// DialogStatePending means the dialog is open and not yet handled.
	DialogStatePending = "pending"
	// DialogStateHandling means a handler (auto or agent) has claimed it and
	// the CDP handleJavaScriptDialog command is in flight.
	DialogStateHandling = "handling"
	// DialogStateAccepted means an agent accepted it.
	DialogStateAccepted = "accepted"
	// DialogStateDismissed means an agent dismissed it.
	DialogStateDismissed = "dismissed"
	// DialogStateAutoDismissed means the automatic dismiss handler handled it.
	DialogStateAutoDismissed = "auto_dismissed"
	// DialogStateFailed means handling the dialog returned an error.
	DialogStateFailed = "failed"
	// DialogStateClosed means Chrome reported the dialog closed without a
	// recorded handler claim (for example the page navigated away).
	DialogStateClosed = "closed"

	// DialogHandledByAuto and DialogHandledByAgent identify who resolved a
	// dialog in DialogInfo.HandledBy.
	DialogHandledByAuto  = "auto"
	DialogHandledByAgent = "agent"

	// DialogOutcomeHandled and DialogOutcomeArmed are DialogOutcome.Status values.
	DialogOutcomeHandled = "handled"
	DialogOutcomeArmed   = "armed"

	dialogHandleTimeout = 5 * time.Second
)

var (
	// ErrDialogPending is returned by page actions when a JavaScript dialog is
	// open on the active tab and dialog auto-dismiss is disabled. Call
	// HandleDialog (action=dialog) to resolve it.
	ErrDialogPending = errors.New("javascript dialog pending")
	// ErrNoOpenDialog is returned by Session.HandleDialog when no dialog is
	// currently open on the active tab.
	ErrNoOpenDialog = errors.New("no open javascript dialog")
)

var dialogCounter atomic.Uint64

func newDialogID() string {
	return fmt.Sprintf("dlg_%d_%d", time.Now().UnixMilli(), dialogCounter.Add(1))
}

// DialogInfo describes one JavaScript dialog (alert/confirm/prompt/beforeunload)
// observed on a tab and how it was resolved. Message/DefaultPrompt/PromptText
// are page/agent supplied text and must be treated as untrusted data.
type DialogInfo struct {
	ID            string     `json:"id"`
	Type          string     `json:"type"`
	Message       string     `json:"message"`
	DefaultPrompt string     `json:"default_prompt,omitempty"`
	URL           string     `json:"url,omitempty"`
	TabID         string     `json:"tab_id,omitempty"`
	State         string     `json:"state"`
	Accepted      bool       `json:"accepted"`
	PromptText    string     `json:"prompt_text,omitempty"`
	HandledBy     string     `json:"handled_by,omitempty"`
	Error         string     `json:"error,omitempty"`
	OpenedAt      time.Time  `json:"opened_at"`
	ClosedAt      *time.Time `json:"closed_at,omitempty"`

	// tab is the target the dialog belongs to; it is used to send
	// Page.handleJavaScriptDialog directly (without taking Session.mu) so an
	// explicit dialog action can resolve a dialog while a click command is
	// blocked waiting for it. Never serialized.
	tab *Tab
}

// dialogPolicy is the one-shot handling armed by Session.Dialog when no dialog
// is open. The next dialog is handled with accept/promptText instead of the
// default dismiss; the policy is consumed by that dialog.
type dialogPolicy struct {
	accept     bool
	promptText string
}

// DialogOutcome is the result of Session.Dialog: either a dialog was open on
// the active tab and has now been handled, or no dialog was open and the
// one-shot policy for the next dialog has been armed.
type DialogOutcome struct {
	Status        string      `json:"status"` // handled | armed
	Accept        bool        `json:"accept"`
	PromptTextSet bool        `json:"prompt_text_set,omitempty"`
	Dialog        *DialogInfo `json:"dialog,omitempty"`
}

func cloneDialog(d *DialogInfo) *DialogInfo {
	if d == nil {
		return nil
	}
	cp := *d
	if d.ClosedAt != nil {
		t := *d.ClosedAt
		cp.ClosedAt = &t
	}
	return &cp
}

// SetDialogAutoDismiss toggles the default auto-dismiss behaviour for
// JavaScript dialogs. With auto-dismiss enabled (the default) every dialog is
// immediately dismissed (accept=false) as soon as Chrome reports it, so a page
// alert/confirm cannot hang later actions; the dismissed dialog remains in the
// session history and is reported by snapshot. With it disabled, the dialog
// stays open; other page actions then fail fast with ErrDialogPending instead
// of blocking, and the caller resolves it with HandleDialog / Dialog. Existing
// pending dialogs are not retroactively dismissed when the flag is turned back
// on.
func (s *Session) SetDialogAutoDismiss(enabled bool) {
	if s == nil {
		return
	}
	s.obsMu.Lock()
	s.autoDismissDialogs = enabled
	s.obsMu.Unlock()
}

// DialogAutoDismiss reports whether dialogs on this session are auto-dismissed
// by default (true unless disabled).
func (s *Session) DialogAutoDismiss() bool {
	if s == nil {
		return false
	}
	s.obsMu.Lock()
	defer s.obsMu.Unlock()
	return s.autoDismissDialogs
}

// Dialogs returns a copy of the recent dialog history (oldest first), including
// pending and resolved dialogs.
func (s *Session) Dialogs() []DialogInfo {
	out := make([]DialogInfo, 0)
	if s == nil {
		return out
	}
	s.obsMu.Lock()
	defer s.obsMu.Unlock()
	for _, d := range s.dialogs {
		if d != nil {
			out = append(out, *cloneDialog(d))
		}
	}
	return out
}

// PendingDialog returns a copy of the dialog currently open on the active tab,
// or nil when none is pending.
func (s *Session) PendingDialog() *DialogInfo {
	if s == nil {
		return nil
	}
	return s.pendingDialogForTab(s.activeTabIDFromMeta())
}

func (s *Session) pendingDialogForTab(tabID string) *DialogInfo {
	if s == nil {
		return nil
	}
	s.obsMu.Lock()
	defer s.obsMu.Unlock()
	d := s.pendingDialogs[tabID]
	if d == nil {
		return nil
	}
	if d.State != DialogStatePending && d.State != DialogStateHandling {
		return nil
	}
	return cloneDialog(d)
}

func (s *Session) dialogByIDLocked(id string) *DialogInfo {
	for i := len(s.dialogs) - 1; i >= 0; i-- {
		if s.dialogs[i] != nil && s.dialogs[i].ID == id {
			return s.dialogs[i]
		}
	}
	return nil
}

// dialogByID returns a copy of one recorded dialog.
func (s *Session) dialogByID(id string) *DialogInfo {
	s.obsMu.Lock()
	defer s.obsMu.Unlock()
	return cloneDialog(s.dialogByIDLocked(id))
}

func (s *Session) latestOpenDialogLocked(tabID string) *DialogInfo {
	for i := len(s.dialogs) - 1; i >= 0; i-- {
		d := s.dialogs[i]
		if d == nil || d.TabID != tabID {
			continue
		}
		if d.State == DialogStatePending || d.State == DialogStateHandling {
			return d
		}
	}
	return nil
}

// onDialogOpening records a Page.javascriptDialogOpening event and decides how
// it is handled:
//  1. a one-shot policy armed by Session.Dialog (accept/prompt_text) wins;
//  2. otherwise, auto-dismiss (accept=false) when enabled;
//  3. otherwise the dialog is left pending for an explicit dialog action.
//
// It runs on chromedp's target event goroutine and must not block or call
// chromedp.Run; handling happens on a separate goroutine.
func (s *Session) onDialogOpening(tab *Tab, ev *page.EventJavascriptDialogOpening) {
	now := time.Now().UTC()
	d := &DialogInfo{
		ID:            newDialogID(),
		Type:          strings.ToLower(strings.TrimSpace(string(ev.Type))),
		Message:       clipString(ev.Message, MaxDialogMessageLen),
		DefaultPrompt: clipString(ev.DefaultPrompt, MaxDialogPromptLen),
		URL:           clipString(ev.URL, MaxEventURLLen),
		TabID:         tab.ID,
		State:         DialogStatePending,
		OpenedAt:      now,
		tab:           tab,
	}
	if d.Message == "" {
		d.Message = "(empty dialog message)"
	}
	s.obsMu.Lock()
	if s.closed.Load() {
		s.obsMu.Unlock()
		return
	}
	s.dialogs = append(s.dialogs, d)
	if len(s.dialogs) > MaxDialogsPerSession {
		// Drop the oldest non-open dialog until the history fits again. If every
		// entry is open (pathological), drop from the front anyway.
		for len(s.dialogs) > MaxDialogsPerSession {
			drop := 0
			for i, old := range s.dialogs {
				if old == nil || (old.State != DialogStatePending && old.State != DialogStateHandling) {
					drop = i
					break
				}
			}
			s.dialogs = append(s.dialogs[:drop], s.dialogs[drop+1:]...)
		}
	}
	if s.pendingDialogs == nil {
		s.pendingDialogs = map[string]*DialogInfo{}
	}
	s.pendingDialogs[tab.ID] = d
	policy := s.dialogPolicy
	s.dialogPolicy = nil
	auto := s.autoDismissDialogs
	s.obsMu.Unlock()

	switch {
	case policy != nil:
		go s.handleDialogWithPolicy(tab, d.ID, *policy)
	case auto:
		go s.autoDismissDialog(tab, d.ID)
	}
}

// claimDialog atomically moves a pending dialog to the "handling" state for
// the given handler. It returns false when another handler already claimed the
// dialog or it is no longer pending.
func (s *Session) claimDialog(id, by string) bool {
	s.obsMu.Lock()
	defer s.obsMu.Unlock()
	d := s.dialogByIDLocked(id)
	if d == nil || d.State != DialogStatePending {
		return false
	}
	d.State = DialogStateHandling
	d.HandledBy = by
	return true
}

// finishDialog records the outcome of a handleJavaScriptDialog command.
func (s *Session) finishDialog(id string, accepted bool, promptText, by string, handleErr error) {
	s.obsMu.Lock()
	defer s.obsMu.Unlock()
	d := s.dialogByIDLocked(id)
	if d == nil {
		return
	}
	now := time.Now().UTC()
	d.ClosedAt = &now
	d.HandledBy = by
	d.Accepted = accepted
	if accepted {
		d.PromptText = clipString(promptText, MaxDialogPromptLen)
	}
	if handleErr != nil {
		d.State = DialogStateFailed
		d.Error = clipString(handleErr.Error(), 512)
	} else if by == DialogHandledByAuto {
		d.State = DialogStateAutoDismissed
	} else if accepted {
		d.State = DialogStateAccepted
	} else {
		d.State = DialogStateDismissed
	}
	if cur := s.pendingDialogs[d.TabID]; cur == d {
		delete(s.pendingDialogs, d.TabID)
	}
}

func (s *Session) onDialogClosed(tab *Tab, ev *page.EventJavascriptDialogClosed) {
	s.obsMu.Lock()
	defer s.obsMu.Unlock()
	d := s.latestOpenDialogLocked(tab.ID)
	if d == nil {
		return
	}
	now := time.Now().UTC()
	d.ClosedAt = &now
	d.Accepted = ev.Result
	if ev.UserInput != "" {
		d.PromptText = clipString(ev.UserInput, MaxDialogPromptLen)
	}
	if d.State == DialogStatePending {
		// The dialog went away without a recorded handler claim (navigation,
		// another CDP client, or the auto-dismiss goroutine losing the race).
		d.State = DialogStateClosed
		if cur := s.pendingDialogs[tab.ID]; cur == d {
			delete(s.pendingDialogs, tab.ID)
		}
	}
	// When State == handling the handler's finishDialog records the final
	// state; dialogClosed only contributes the close timestamp/result above.
}

// deliverDialog sends Page.handleJavaScriptDialog for a claimed dialog directly
// to the tab's target. It does not take Session.mu, so it works even while a
// click command is blocked on an open dialog. by identifies the handler
// (auto/agent); promptText is only applied when accepting a prompt dialog.
func (s *Session) deliverDialog(tab *Tab, id string, accept bool, promptText, by string) {
	if tab == nil {
		s.finishDialog(id, false, "", by, fmt.Errorf("dialog tab is unavailable"))
		return
	}
	d := s.dialogByID(id)
	if d == nil {
		return
	}
	text := ""
	if accept && d.Type == "prompt" {
		text = promptText
	}
	c := chromedp.FromContext(tab.ctx)
	if c == nil || c.Target == nil {
		s.finishDialog(id, false, "", by, fmt.Errorf("browser target unavailable"))
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), dialogHandleTimeout)
	defer cancel()
	action := page.HandleJavaScriptDialog(accept)
	if text != "" {
		action = action.WithPromptText(text)
	}
	if err := action.Do(cdp.WithExecutor(ctx, c.Target)); err != nil {
		s.finishDialog(id, false, "", by, err)
		return
	}
	s.finishDialog(id, accept, text, by, nil)
}

// autoDismissDialog dismisses an open dialog with accept=false. It runs on its
// own goroutine because chromedp event listeners must not call chromedp.Run
// synchronously.
func (s *Session) autoDismissDialog(tab *Tab, id string) {
	if !s.claimDialog(id, DialogHandledByAuto) {
		return
	}
	s.deliverDialog(tab, id, false, "", DialogHandledByAuto)
}

// handleDialogWithPolicy handles one dialog with the one-shot policy armed by
// Session.Dialog. It counts as agent-handled for the history.
func (s *Session) handleDialogWithPolicy(tab *Tab, id string, policy dialogPolicy) {
	if !s.claimDialog(id, DialogHandledByAgent) {
		return
	}
	s.deliverDialog(tab, id, policy.accept, policy.promptText, DialogHandledByAgent)
}

// HandleDialog explicitly accepts or dismisses the JavaScript dialog currently
// open on the active tab. promptText is only valid for prompt dialogs and is
// used only when accepting; when accept is true and promptText is empty the
// prompt's default value is submitted. It returns the resolved DialogInfo.
//
// Dialogs are auto-dismissed by default (SetDialogAutoDismiss(true)); with that
// default an explicit HandleDialog normally finds nothing to handle and
// returns ErrNoOpenDialog. Either disable auto-dismiss (browser tool open field
// dialog_auto_dismiss=false) before an asynchronously opened dialog, or use
// Dialog to arm handling for the next dialog.
func (s *Session) HandleDialog(accept bool, promptText string) (DialogInfo, error) {
	if len(promptText) > MaxDialogPromptLen {
		return DialogInfo{}, fmt.Errorf("prompt_text must be at most %d bytes", MaxDialogPromptLen)
	}
	if strings.ContainsRune(promptText, 0) {
		return DialogInfo{}, fmt.Errorf("prompt_text contains a NUL byte")
	}
	if s == nil || s.closed.Load() {
		return DialogInfo{}, ErrSessionClosed
	}
	tabID := s.activeTabIDFromMeta()
	s.obsMu.Lock()
	d := s.pendingDialogs[tabID]
	if d == nil || d.State != DialogStatePending {
		s.obsMu.Unlock()
		return DialogInfo{}, ErrNoOpenDialog
	}
	if promptText != "" && d.Type != "prompt" {
		s.obsMu.Unlock()
		return DialogInfo{}, fmt.Errorf("prompt_text is only valid for prompt dialogs (current dialog is %s)", d.Type)
	}
	d.State = DialogStateHandling
	d.HandledBy = DialogHandledByAgent
	tab := d.tab
	id := d.ID
	s.obsMu.Unlock()

	s.deliverDialog(tab, id, accept, promptText, DialogHandledByAgent)
	done := s.dialogByID(id)
	if done == nil {
		return DialogInfo{}, fmt.Errorf("dialog %s disappeared while handling", id)
	}
	if done.State == DialogStateFailed {
		return *done, fmt.Errorf("handle %s dialog: %s", done.Type, done.Error)
	}
	return *done, nil
}

// Dialog implements the browser tool's dialog action. If a dialog is currently
// open on the active tab it is handled with accept/promptText (same as
// HandleDialog). Otherwise the given accept/promptText policy is armed for the
// next dialog only: that dialog is accepted (with promptText for prompt
// dialogs) or dismissed instead of the default dismiss, and the following
// dialogs revert to the auto-dismiss default. promptText must be empty for
// non-prompt dialogs only when a dialog is already open; an armed policy's
// promptText is ignored for non-prompt dialogs.
func (s *Session) Dialog(accept bool, promptText string) (DialogOutcome, error) {
	if len(promptText) > MaxDialogPromptLen {
		return DialogOutcome{}, fmt.Errorf("prompt_text must be at most %d bytes", MaxDialogPromptLen)
	}
	if strings.ContainsRune(promptText, 0) {
		return DialogOutcome{}, fmt.Errorf("prompt_text contains a NUL byte")
	}
	if s == nil || s.closed.Load() {
		return DialogOutcome{}, ErrSessionClosed
	}
	// Decide atomically: handle a pending dialog or arm the next-dialog policy.
	tabID := s.activeTabIDFromMeta()
	s.obsMu.Lock()
	d := s.pendingDialogs[tabID]
	if d != nil && d.State == DialogStatePending {
		if promptText != "" && d.Type != "prompt" {
			s.obsMu.Unlock()
			return DialogOutcome{}, fmt.Errorf("prompt_text is only valid for prompt dialogs (current dialog is %s)", d.Type)
		}
		d.State = DialogStateHandling
		d.HandledBy = DialogHandledByAgent
		tab := d.tab
		id := d.ID
		s.obsMu.Unlock()

		s.deliverDialog(tab, id, accept, promptText, DialogHandledByAgent)
		done := s.dialogByID(id)
		if done == nil {
			return DialogOutcome{}, fmt.Errorf("dialog %s disappeared while handling", id)
		}
		if done.State == DialogStateFailed {
			return DialogOutcome{}, fmt.Errorf("handle %s dialog: %s", done.Type, done.Error)
		}
		return DialogOutcome{Status: DialogOutcomeHandled, Accept: accept, PromptTextSet: promptText != "", Dialog: done}, nil
	}
	if d != nil && d.State == DialogStateHandling {
		s.obsMu.Unlock()
		return DialogOutcome{}, fmt.Errorf("%w: dialog %s is already being handled", ErrNoOpenDialog, d.ID)
	}
	s.dialogPolicy = &dialogPolicy{accept: accept, promptText: promptText}
	s.obsMu.Unlock()
	return DialogOutcome{Status: DialogOutcomeArmed, Accept: accept, PromptTextSet: promptText != ""}, nil
}

// blockingDialogForAction reports a pending JavaScript dialog that should abort
// an in-flight CDP action immediately. It is only used while auto-dismiss is
// disabled and no one-shot policy is armed (armed policies/auto-dismiss handlers
// resolve the dialog on their own). The 200ms grace lets those handlers claim the
// dialog before the action watchdog cancels it.
func (s *Session) blockingDialogForAction(tabID string) *DialogInfo {
	if s == nil {
		return nil
	}
	s.obsMu.Lock()
	defer s.obsMu.Unlock()
	d := s.pendingDialogs[tabID]
	if d == nil || d.State != DialogStatePending {
		return nil
	}
	if s.autoDismissDialogs || s.dialogPolicy != nil {
		return nil
	}
	if time.Since(d.OpenedAt) < 200*time.Millisecond {
		return nil
	}
	return cloneDialog(d)
}

// waitPendingDialogSettled is the page-action guard for JavaScript dialogs.
// A dialog that is being handled (by the auto-dismiss goroutine or a one-shot
// policy) is waited for briefly so actions issued right after the triggering
// click do not observe a transient "handling" state. A dialog left pending
// because auto-dismiss is disabled fails fast with ErrDialogPending so the
// caller can resolve it with action=dialog.
func (s *Session) waitPendingDialogSettled(tabID string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		s.obsMu.Lock()
		d := s.pendingDialogs[tabID]
		auto := s.autoDismissDialogs
		if d == nil || (d.State != DialogStatePending && d.State != DialogStateHandling) {
			s.obsMu.Unlock()
			return nil
		}
		pending := d.State == DialogStatePending
		typ, msg := d.Type, d.Message
		s.obsMu.Unlock()
		if pending && !auto {
			return fmt.Errorf("%w: a JavaScript %s dialog is open (%q); call action=dialog with accept=true or accept=false to handle it",
				ErrDialogPending, typ, clipString(msg, 160))
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%w: a JavaScript %s dialog is open (%q); call action=dialog with accept=true or accept=false to handle it",
				ErrDialogPending, typ, clipString(msg, 160))
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// dropPendingDialogsForTab clears pending-dialog bookkeeping when a tab is
// closed. The dialog history survives and open dialogs on the removed tab are
// marked closed.
func (s *Session) dropPendingDialogsForTab(tabID string) {
	if s == nil {
		return
	}
	s.obsMu.Lock()
	if s.pendingDialogs != nil {
		delete(s.pendingDialogs, tabID)
	}
	now := time.Now().UTC()
	for _, d := range s.dialogs {
		if d != nil && d.TabID == tabID && (d.State == DialogStatePending || d.State == DialogStateHandling) {
			d.State = DialogStateClosed
			d.ClosedAt = &now
		}
	}
	s.obsMu.Unlock()
}
