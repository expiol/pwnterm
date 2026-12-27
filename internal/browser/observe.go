package browser

import (
	"fmt"

	"github.com/chromedp/cdproto/log"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
)

// registerTabObservers attaches one CDP event listener to a tab's chromedp
// context. The listener records dialogs, console entries and network/HAR state
// into bounded session stores. It is installed before the first chromedp.Run
// for new tabs (so no early event is missed) and after the first Run for the
// initial tab. The event handler never blocks: dialogs are handled on a
// separate goroutine and everything else is an in-memory append under obsMu.
func (s *Session) registerTabObservers(tab *Tab) {
	if tab == nil || tab.ctx == nil {
		return
	}
	chromedp.ListenTarget(tab.ctx, func(ev any) {
		s.handleTabEvent(tab, ev)
	})
}

// observerEnableActions enables the CDP domains whose events feed dialog,
// console and HAR capture. Page is needed for javascriptDialogOpening/Closed,
// Runtime for consoleAPICalled/exceptionThrown, Log for browser log entries and
// Network for the HAR request/response events.
func observerEnableActions() []chromedp.Action {
	return []chromedp.Action{
		page.Enable(),
		runtime.Enable(),
		log.Enable(),
		network.Enable(),
	}
}

// setObsSetupError records the first observation-setup error. Console/HAR
// actions report it instead of pretending capture works; Launch/NewTab keep
// working so a browser without these domains is still usable.
func (s *Session) setObsSetupError(err error) {
	if err == nil {
		return
	}
	s.obsMu.Lock()
	if s.obsSetupErr == nil {
		s.obsSetupErr = err
	}
	s.obsMu.Unlock()
}

func (s *Session) observationSetupError() error {
	s.obsMu.Lock()
	defer s.obsMu.Unlock()
	if s.obsSetupErr != nil {
		return fmt.Errorf("browser observation unavailable: %w", s.obsSetupErr)
	}
	return nil
}

// handleTabEvent dispatches a target event. It runs synchronously on the
// chromedp target event loop, so it must stay quick and must never call
// chromedp.Run (which would deadlock waiting for this goroutine).
func (s *Session) handleTabEvent(tab *Tab, ev any) {
	switch ev := ev.(type) {
	case *page.EventJavascriptDialogOpening:
		s.onDialogOpening(tab, ev)
	case *page.EventJavascriptDialogClosed:
		s.onDialogClosed(tab, ev)
	case *page.EventScreencastFrame:
		// Queued/acknowledged off the event loop by recording.go: this handler
		// only does a non-blocking enqueue (or spawns a bounded ack) and never
		// blocks dialogs, actions or teardown.
		s.onScreencastFrame(tab, ev)
	case *runtime.EventConsoleAPICalled:
		s.onConsoleAPICalled(tab, ev)
	case *runtime.EventExceptionThrown:
		s.onExceptionThrown(tab, ev)
	case *log.EventEntryAdded:
		s.onLogEntry(tab, ev)
	case *network.EventRequestWillBeSent:
		s.onRequestWillBeSent(tab, ev)
	case *network.EventRequestWillBeSentExtraInfo:
		s.onRequestWillBeSentExtraInfo(tab, ev)
	case *network.EventResponseReceived:
		s.onResponseReceived(tab, ev)
	case *network.EventResponseReceivedExtraInfo:
		s.onResponseReceivedExtraInfo(tab, ev)
	case *network.EventLoadingFinished:
		s.onLoadingFinished(tab, ev)
	case *network.EventLoadingFailed:
		s.onLoadingFailed(tab, ev)
	}
}

// clearObservationState drops console/HAR/dialog state on session close.
func (s *Session) clearObservationState() {
	if s == nil {
		return
	}
	s.obsMu.Lock()
	s.console = nil
	s.consoleDropped = 0
	s.harEntries = nil
	s.harByReq = nil
	s.harDropped = 0
	s.dialogs = nil
	s.pendingDialogs = nil
	s.dialogPolicy = nil
	s.pendingCaptures = nil
	s.pendingOrder = nil
	s.obsMu.Unlock()
}
