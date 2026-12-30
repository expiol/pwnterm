package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/expiol/pwnterm/internal/daemon"
	"github.com/expiol/pwnterm/internal/egress"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/query"
	"github.com/expiol/pwnterm/internal/tasks"
	"github.com/expiol/pwnterm/internal/types"
)

// crlfWriter translates bare LF to CRLF while the terminal is in raw mode
// (OPOST disabled), so renderer output keeps its left margin.
type crlfWriter struct {
	w io.Writer
}

func (c *crlfWriter) Write(p []byte) (int, error) {
	out := bytes.ReplaceAll(p, []byte("\n"), []byte("\r\n"))
	out = bytes.ReplaceAll(out, []byte("\r\r\n"), []byte("\r\n"))
	if c.w == nil {
		return len(p), nil
	}
	_, err := c.w.Write(out)
	return len(p), err
}

func (a *App) canUseTUI() bool {
	if strings.TrimSpace(os.Getenv("PWNTERM_NO_TUI")) != "" {
		return false
	}
	return term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))
}

type keyMsg struct {
	ev  keyEvent
	err error
}

// tuiSession is the persistent interactive loop: the composer stays live while
// an agent turn runs, Enter queues follow-up messages, Ctrl+C interrupts a
// running turn (empty idle Ctrl+C exits) and agent output is printed above the
// composer like pi/Claude/Codex CLIs.
type tuiSession struct {
	app    *App
	u      *ui
	out    *crlfWriter
	mirror *screenMirror
	ed     *lineEditor

	busy              bool
	exiting           bool
	canceling         bool
	interruptedNotice bool
	autoOnboard       bool
	mouseEnabled      bool
	mouseWheelHinted  bool
	dragActive        bool
	dragMoved         bool
	dragStartCol      int
	dragStartRow      int
	ttyFd             int
	stream            *markdownStream
	streamedTurn      bool
	thinkingChars     int
	thinkingTail      string
	thinkingStart     time.Time
	thoughtPrinted    bool
	cancel            context.CancelFunc
	events            <-chan any
	queue             []string
	keys              <-chan keyMsg
	resizeCh          <-chan os.Signal
	promptReqs        chan promptRequest
	proxyAlerts       chan proxyDisconnectAlert
	remoteInputs      chan remoteInputMsg
	remoteApprovals   chan string
	agentEvents       chan types.AgentRun
	taskNotices       chan tasks.TaskNotification
	liveStreamID      string
	liveThinkID       string
	liveStreamed      bool
	lastResult        *query.ResultMessage
	ready             chan struct{}
}

type proxyDisconnectAlert struct {
	status       egress.UpstreamStatus
	clearedFiles int
}

type promptRequest struct {
	ctx     context.Context
	message string
	label   string
	secret  bool
	reply   chan promptResponse
}

type promptResponse struct {
	text string
	err  error
}

func (a *App) runInteractiveTUI(initialPrompt string) error {
	fd := int(os.Stdin.Fd())
	oldState, err := term.MakeRaw(fd)
	if err != nil {
		u := a.newUI(true)
		u.bannerAnimated(a)
		return a.runCookedInteractive(initialPrompt)
	}
	defer func() { _ = term.Restore(fd, oldState) }()
	fmt.Fprint(os.Stdout, "\x1b[?2004h")
	defer fmt.Fprint(os.Stdout, "\x1b[?2004l")

	physWidth, height, err := term.GetSize(fd)
	if err != nil || physWidth <= 0 {
		physWidth = termWidth()
	}
	if height <= 0 {
		height = 30
	}
	width := physWidth
	if width > 100 {
		width = 100
	}
	if width < 34 {
		width = 34
	}
	mirror := newScreenMirror(os.Stdout, physWidth, height)
	initRow, initCol, leftover, gotPos := queryCursorPos(os.Stdin, os.Stdout, 40*time.Millisecond)
	if gotPos {
		mirror.SetCursor(initRow-1, initCol-1)
	}
	out := &crlfWriter{w: mirror}
	errOut := &crlfWriter{w: os.Stderr}
	defer fmt.Fprint(os.Stdout, ansiDisableMouseSelect)
	u := a.newUI(true)
	u.out = out
	u.err = errOut
	u.color = colorEnabled(os.Stdout)
	u.showUpdateHint = true
	u.bannerAnimated(a)
	// Silent, non-blocking cache refresh (24h TTL) for the next launch.
	a.startUpdateBackgroundRefresh()
	s := &tuiSession{
		app:         a,
		u:           u,
		out:         out,
		mirror:      mirror,
		ttyFd:       fd,
		autoOnboard: strings.TrimSpace(os.Getenv("PWNTERM_NO_ONBOARD")) == "" && strings.TrimSpace(initialPrompt) == "" && a.NeedsSetup(),
	}
	s.ed = &lineEditor{
		app:         a,
		out:         out,
		prompt:      a.composerPrompt(width),
		placeholder: "Type a message or / for commands",
		width:       width,
		height:      height,
		color:       u.color,
	}

	resizeCh, stopResize := notifyResizeSignal()
	defer stopResize()
	keyCh := make(chan keyMsg, 32)
	done := make(chan struct{})
	defer close(done)
	kr := &keyReader{r: os.Stdin, pending: leftover}
	go func() {
		for {
			ev, err := kr.read()
			select {
			case keyCh <- keyMsg{ev: ev, err: err}:
			case <-done:
				return
			}
			if err != nil {
				return
			}
		}
	}()

	s.resizeCh = resizeCh
	return s.run(keyCh, initialPrompt)
}

func (s *tuiSession) run(keyCh <-chan keyMsg, initialPrompt string) error {
	s.keys = keyCh
	s.promptReqs = make(chan promptRequest)
	s.proxyAlerts = make(chan proxyDisconnectAlert, 4)
	s.remoteInputs = make(chan remoteInputMsg, 16)
	s.remoteApprovals = make(chan string, 4)
	s.agentEvents = make(chan types.AgentRun, 32)
	var unsubAgentRuns func()
	if s.app.agentRuns != nil {
		unsubAgentRuns = s.app.agentRuns.Subscribe(func(run types.AgentRun) {
			select {
			case s.agentEvents <- run:
			default:
			}
		})
	}
	s.app.webMu.Lock()
	s.app.remoteInputCh = s.remoteInputs
	s.app.remoteApprovalCh = s.remoteApprovals
	s.app.webMu.Unlock()
	s.app.promptHook = s.readPromptFromKeys
	s.app.pickOptionHook = s.pickOptionFromList
	s.app.asyncPromptHook = s.requestUserPrompt
	s.app.proxyAlertMu.Lock()
	s.app.proxyDisconnectHook = func(st egress.UpstreamStatus, cleared int) {
		select {
		case s.proxyAlerts <- proxyDisconnectAlert{status: st, clearedFiles: cleared}:
		default:
		}
	}
	s.app.proxyAlertMu.Unlock()
	if s.ready != nil {
		close(s.ready)
	}
	if s.mirror == nil && s.out != nil {
		w, h := 100, 30
		if s.ed != nil && s.ed.width > 0 {
			w = s.ed.width
		}
		if s.ed != nil && s.ed.height > 0 {
			h = s.ed.height
		}
		s.mirror = newScreenMirror(s.out.w, w, h)
		s.out.w = s.mirror
	}
	s.syncMouseTracking()
	defer func() {
		if s.mouseEnabled {
			s.mirror.ClearSelection()
			fmt.Fprint(s.out, ansiDisableMouseSelect)
		}
		s.app.promptHook = nil
		s.app.pickOptionHook = nil
		s.app.asyncPromptHook = nil
		s.app.proxyAlertMu.Lock()
		s.app.proxyDisconnectHook = nil
		s.app.proxyAlertMu.Unlock()
		if unsubAgentRuns != nil {
			unsubAgentRuns()
		}
		s.app.webMu.Lock()
		if s.app.remoteInputCh == s.remoteInputs {
			s.app.remoteInputCh = nil
		}
		if s.app.remoteApprovalCh == s.remoteApprovals {
			s.app.remoteApprovalCh = nil
		}
		s.app.webMu.Unlock()
	}()
	ticker := time.NewTicker(80 * time.Millisecond)
	defer ticker.Stop()
	taskNotices := make(chan tasks.TaskNotification, 32)
	s.taskNotices = taskNotices
	taskDone := make(chan struct{})
	defer close(taskDone)
	if s.app.taskManager != nil {
		go func() {
			for {
				select {
				case notice, ok := <-s.app.taskManager.Notifications():
					if !ok {
						return
					}
					// Surface both background-task starts and terminal states above
					// the composer, like Grok/Claude task started/completed chips.
					// Progress-only duplicate notices are not emitted by the manager.
					select {
					case taskNotices <- notice:
					case <-taskDone:
						return
					case <-s.app.ctx.Done():
						return
					}
				case <-taskDone:
					return
				case <-s.app.ctx.Done():
					return
				}
			}
		}()
	}
	if s.autoOnboard && s.app.NeedsSetup() {
		s.autoOnboard = false
		if selected, picked := s.pickPageWithSpec(s.app.onboardingPickerSpec()); picked && selected != "" {
			if s.executeLine(selected) {
				s.shutdown()
				return nil
			}
		} else {
			fmt.Fprintln(s.out, s.u.gray("Setup skipped — type /model anytime to connect a model."))
		}
	}
	s.render()
	if strings.TrimSpace(initialPrompt) != "" {
		if s.executeLine(initialPrompt) {
			s.shutdown()
			return nil
		}
		s.drainQueue()
		if s.exiting {
			return nil
		}
		s.render()
	}

	for {
		events := s.events
		select {
		case km, ok := <-keyCh:
			if !ok || km.err != nil {
				s.shutdown()
				return nil
			}
			if km.ev.kind == keyMouse {
				s.handleMouseEvent(km.ev)
				continue
			}
			action := s.ed.handleKey(km.ev, s.busy)
			if action.exit {
				s.shutdown()
				return nil
			}
			if action.background {
				if s.app.queryEngine != nil && s.app.queryEngine.RequestBackground() {
					s.ed.setFlash("↳ Backgrounding current command (Ctrl+B)…", 3*time.Second)
				} else {
					s.ed.setFlash("No foreground Bash/Agent run to background · Ctrl+B while one runs · /jobs lists bg tasks", 5*time.Second)
				}
				s.render()
				continue
			}
			if action.openLinks {
				links := s.app.recentLinksSnapshot()
				if len(links) <= 1 {
					msg := s.app.openCommand(nil)
					s.printAbove(func() { fmt.Fprintln(s.out, s.u.cyan(msg)) })
				} else if !s.busy {
					s.executeLine("/open")
				}
				s.render()
				continue
			}
			if action.copyLast {
				msg := s.app.copyCommand(nil, s.out)
				s.printAbove(func() { fmt.Fprintln(s.out, s.u.green(msg)) })
				s.render()
				continue
			}
			if action.toggleMouse {
				msg := s.app.toggleMouseMode()
				s.syncMouseTracking()
				s.printAbove(func() { fmt.Fprintln(s.out, s.u.gray(msg)) })
				s.render()
				continue
			}
			if action.interrupt {
				if s.canceling {
					// A repeated Esc must never quit the app; Ctrl+C is the
					// explicit emergency exit while cancellation is in flight.
					if action.forceExit {
						s.shutdown()
						return nil
					}
					s.ed.setFlash("Interrupting…", 2*time.Second)
					s.render()
					continue
				}
				if s.cancel != nil {
					s.cancel()
					s.canceling = true
					s.ed.setFlash("■ Interrupting…", 3*time.Second)
				}
				s.render()
				continue
			}
			if action.dequeue {
				if len(s.queue) > 0 {
					restored := strings.Join(s.queue, " ")
					count := len(s.queue)
					s.queue = nil
					s.ed.setBuffer(restored)
					s.ed.suppress = true
					s.printAbove(func() {
						fmt.Fprintln(s.out, s.u.gray(fmt.Sprintf("↳ Restored %d queued message(s) to editor", count)))
					})
				}
				s.render()
				continue
			}
			if action.submit != "" {
				line := strings.TrimSpace(action.submit)
				if s.busy && !isBusySafeSlash(line) {
					s.queue = append(s.queue, line)
					s.render()
					continue
				}
				if s.executeLine(line) {
					s.shutdown()
					return nil
				}
				s.drainQueue()
				if s.exiting {
					return nil
				}
			}
			s.render()
		case req := <-s.promptReqs:
			s.handlePromptRequest(req)
			s.render()
			continue
		case run := <-s.agentEvents:
			s.handleAgentRunEvent(run)
			s.render()
			continue
		case rmsg := <-s.remoteInputs:
			if s.handleRemoteInput(rmsg) {
				return nil
			}
			continue
		case alert := <-s.proxyAlerts:
			s.handleProxyAlert(alert)
			s.render()
			continue
		case event, ok := <-events:
			if !ok {
				s.events = nil
				s.flushActiveStream()
				turnRes := s.turnResult()
				if s.canceling && !s.interruptedNotice {
					s.ed.clearForOutput()
					fmt.Fprintln(s.out, s.u.gray("■ Interrupted"))
				}
				s.canceling = false
				s.busy = false
				s.app.ensureLiveBuffer().SetBusy(false, len(s.queue))
				s.ed.liveStreamLine = ""
				s.ed.busyStatus = ""
				s.ed.busyDetail = ""
				s.cancel = nil
				s.app.finishTurnRun(turnRes)
				s.lastResult = nil
				if s.ed != nil {
					s.ed.prompt = s.app.composerPrompt(s.ed.width)
				}
				s.drainQueue()
				if s.exiting {
					return nil
				}
				s.render()
				continue
			}
			s.handleEvent(event)
			s.app.mirrorEngineEventToLive(event, &s.liveStreamID, &s.liveThinkID, &s.liveStreamed)
			s.render()
		case notice := <-taskNotices:
			s.showTaskNotice(notice)
			s.render()
			continue
		case <-s.resizeCh:
			s.handleTerminalResize()
			continue
		case <-s.app.ctx.Done():
			s.shutdown()
			return nil
		case <-ticker.C:
			flashExpired := s.ed != nil && s.ed.expireFlashIfDue()
			if s.busy {
				s.ed.busyFrame++
				s.render()
			} else if flashExpired {
				s.render()
			}
		}
	}
}

func (s *tuiSession) render() {
	if !s.ed.suppress {
		s.ed.menu = s.app.slashMenu(string(s.ed.buf))
	} else {
		s.ed.menu = nil
	}
	if s.ed.sel >= len(s.ed.menu) {
		s.ed.sel = len(s.ed.menu) - 1
	}
	if s.ed.sel < 0 {
		s.ed.sel = 0
	}
	s.ed.busy = s.busy
	s.ed.backgroundable = s.busy && s.app.CanBackground()
	s.ed.queued = append([]string(nil), s.queue...)
	if s.busy {
		s.ed.bgStatus = ""
	} else {
		s.ed.bgStatus = s.app.backgroundTasksStatusLine()
	}
	s.ed.render()
}

// printAbove clears the composer, runs fn to print transcript output, and
// leaves the composer undrawn so the caller's render() draws it below.
func (s *tuiSession) printAbove(fn func()) {
	s.ed.clearForOutput()
	fn()
}

func (s *tuiSession) shutdown() {
	if s.exiting {
		return
	}
	s.exiting = true
	if s.cancel != nil {
		s.cancel()
	}
	// Never leave a durable run `running` when the TUI exits mid-turn: finalize
	// with the last structured result, or mark it interrupted.
	if s.app.currentRunID() != "" {
		res := s.turnResult()
		if res == nil {
			res = &query.ResultMessage{Type: "result", Subtype: "interrupted", IsError: true, Result: "interrupted"}
		}
		s.app.finishTurnRun(res)
	}
	s.ed.clearForOutput()
	fmt.Fprintln(s.out, s.u.gray("Bye."))
}

// readPromptFromKeys drives a synchronous prompt for slash commands running on
// the TUI loop goroutine. The persistent loop is blocked while this runs, so
// reading directly from the key channel is safe.
func (s *tuiSession) readPromptFromKeys(label string, secret bool) (string, error) {
	s.ed.clearForOutput()
	return s.readPromptLine(context.Background(), label, secret)
}

// readPromptLine reads one line from the TUI key channel with inline editing
// and optional masking. It is also cancelable by the tool/turn context.
func (s *tuiSession) readPromptLine(ctx context.Context, label string, secret bool) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var buf []rune
	redraw := func() {
		fmt.Fprint(s.out, "\r\x1b[2K", label)
		if secret {
			fmt.Fprint(s.out, strings.Repeat("*", len(buf)))
		} else {
			fmt.Fprint(s.out, string(buf))
		}
	}
	redraw()
	for {
		select {
		case <-ctx.Done():
			fmt.Fprintln(s.out)
			return "", ctx.Err()
		case remoteChoice := <-s.remoteApprovals:
			fmt.Fprintf(s.out, "%s (approved via /remote)\n", remoteChoice)
			return remoteChoice, nil
		case km, ok := <-s.keys:
			if !ok || km.err != nil {
				fmt.Fprintln(s.out)
				return "", io.EOF
			}
			switch km.ev.kind {
			case keyEnter:
				fmt.Fprintln(s.out)
				return strings.TrimSpace(string(buf)), nil
			case keyCtrlC, keyEsc:
				fmt.Fprintln(s.out)
				return "", errPromptCanceled
			case keyBackspace, keyDelete:
				if len(buf) > 0 {
					buf = buf[:len(buf)-1]
					redraw()
				}
			case keyCtrlU:
				buf = nil
				redraw()
			case keyRune:
				buf = append(buf, km.ev.r)
				redraw()
			case keyPaste:
				text := sanitizePaste(km.ev.text)
				buf = append(buf, []rune(text)...)
				redraw()
			}
		}
	}
}

// requestUserPrompt is called from tool/engine goroutines and routes the
// prompt through the main TUI select loop so keystrokes have one consumer.
func (s *tuiSession) requestUserPrompt(ctx context.Context, message, label string, secret bool) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	req := promptRequest{
		ctx:     ctx,
		message: message,
		label:   label,
		secret:  secret,
		reply:   make(chan promptResponse, 1),
	}
	select {
	case s.promptReqs <- req:
	case <-ctx.Done():
		return "", ctx.Err()
	}
	select {
	case resp := <-req.reply:
		return resp.text, resp.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func (s *tuiSession) handlePromptRequest(req promptRequest) {
	s.ed.clearForOutput()
	if strings.TrimSpace(req.message) != "" {
		fmt.Fprintln(s.out, req.message)
	}
	answer, err := s.readPromptLine(req.ctx, req.label, req.secret)
	if errors.Is(err, errPromptCanceled) {
		err = errors.New("user canceled prompt")
	}
	req.reply <- promptResponse{text: answer, err: err}
}

// pickPage opens a dedicated full-screen picker page on the alternate screen.
// The composer stays untouched underneath; on selection the alternate screen is
// restored and the caller executes the chosen slash command.
func (s *tuiSession) pickOptionFromList(title, subtitle string, options []string, allowCustom bool) (string, bool) {
	items := make([]pickerItem, 0, len(options))
	for _, opt := range options {
		items = append(items, pickerItem{
			Value:   opt,
			Label:   opt,
			Detail:  "discovered from remote /models endpoint",
			Execute: opt,
		})
	}
	spec := pickerSpec{
		Title:       title,
		Subtitle:    subtitle,
		Context:     []string{"Select a discovered model or type any custom model ID and press Enter"},
		Items:       items,
		EmptyText:   "No matches; press Enter to use your typed model ID.",
		AllowCustom: allowCustom,
		CustomLabel: func(filter string) string { return "Use custom model \"" + filter + "\"" },
		CustomExec:  func(filter string) string { return filter },
	}
	return s.pickPageWithSpec(spec)
}

func (s *tuiSession) pickPage(cmd string) (string, bool) {
	spec, ok := s.app.pickerSpecFor(cmd)
	if !ok {
		return "", false
	}
	return s.pickPageWithSpec(spec)
}

func (s *tuiSession) pickPageWithSpec(spec pickerSpec) (string, bool) {
	page := newPickerPage(spec, s.ed.width, s.ed.height, s.u.color, s.out)
	fmt.Fprint(s.out, "\x1b[?1049h")
	selected := ""
	picked := false
	for {
		page.render()
		km, ok := <-s.keys
		if !ok || km.err != nil {
			break
		}
		line, done := page.handleKey(km.ev)
		if done {
			if line != "" {
				selected = line
				picked = true
			}
			break
		}
	}
	fmt.Fprint(s.out, "\x1b[?1049l")
	return selected, picked
}

func (s *tuiSession) executeLine(line string) bool {
	line = strings.TrimSpace(line)
	if line == "" {
		return false
	}
	if !s.busy {
		for depth := 0; depth < 3; depth++ {
			cmd, ok := pickableSlashCommand(line)
			if !ok {
				break
			}
			selected, picked := s.pickPage(cmd)
			if !picked {
				return false
			}
			line = selected
		}
	}
	if strings.HasPrefix(line, "/") {
		// `/update` / `/upgrade` run a closed interactive flow (check → ask →
		// apply/cancel) on the TUI loop; arguments stay with handleSlash so
		// `/update check|force` receive the usage error instead of a menu.
		if isBareUpdateSlash(line) {
			if s.busy {
				s.printAbove(func() {
					fmt.Fprintln(s.out, s.u.yellow("An update cannot run while a turn is active — try again when it finishes."))
				})
				return false
			}
			s.runInteractiveUpdate()
			if s.ed != nil {
				s.ed.prompt = s.app.composerPrompt(s.ed.width)
			}
			return false
		}
		output, handled, exit := s.app.handleSlash(line)
		if exit {
			return true
		}
		if output != "" {
			s.printAbove(func() { fmt.Fprintln(s.out, output) })
		}
		if handled {
			s.syncMouseTracking()
			s.ed.prompt = s.app.composerPrompt(s.ed.width)
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "/clear") || strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "/cls") {
				s.ed.drawn = false
			}
			if p := s.app.takePendingPrompt(); p != "" {
				if s.busy {
					s.queue = append(s.queue, p)
				} else {
					s.startTurn(p)
				}
			}
			return false
		}
		cmd := strings.Fields(line)[0]
		s.printAbove(func() {
			fmt.Fprintf(s.out, "Unknown command: %s. Type /help or press / for the command menu.\n", cmd)
		})
		return false
	}
	if s.busy {
		s.queue = append(s.queue, line)
		return false
	}
	s.startTurn(line)
	return false
}

func (s *tuiSession) startTurn(prompt string) {
	prompt = strings.TrimSpace(prompt)
	if prompt == "" {
		return
	}
	if s.app.NeedsSetup() {
		s.printAbove(func() {
			fmt.Fprintln(s.out, s.u.yellow("⚠ No model connected yet — select a model to continue:"))
		})
		selected, picked := s.pickPageWithSpec(s.app.onboardingPickerSpec())
		if !picked || selected == "" {
			s.printAbove(func() {
				fmt.Fprintln(s.out, s.u.gray("Canceled — type /model when ready to connect."))
			})
			return
		}
		if s.executeLine(selected) {
			s.shutdown()
			return
		}
		if s.app.NeedsSetup() {
			return
		}
	}
	s.printAbove(func() {
		fmt.Fprintf(s.out, "%s %s\n", s.u.bold(s.u.cyan("❯")), prompt)
	})
	var tid, ikey string
	s.app.taskMu.RLock()
	if s.app.task != nil {
		tid, ikey = s.app.task.ID, s.app.task.IssueKey
	}
	s.app.taskMu.RUnlock()
	s.liveStreamID = platform.NewID("ast")
	s.liveThinkID = platform.NewID("thk")
	s.liveStreamed = false
	s.lastResult = nil
	s.app.recordConversationUserPrompt(prompt)
	s.app.ensureLiveBuffer().UpsertEntry(daemon.LiveTurnEntry{
		ID:       platform.NewID("usr"),
		Kind:     "user",
		Text:     prompt,
		TaskID:   tid,
		IssueKey: ikey,
	})
	ctx, cancel := context.WithCancel(s.app.ctx)
	output, err := s.app.queryEngine.SubmitMessage(ctx, prompt)
	if err != nil {
		cancel()
		fmt.Fprintln(s.out, s.u.red("✗ Error: ")+err.Error())
		s.busy = false
		s.app.ensureLiveBuffer().SetBusy(false, len(s.queue))
		s.app.finishTurnRun(&query.ResultMessage{Type: "result", Subtype: "error", IsError: true, Result: err.Error()})
		return
	}
	s.cancel = cancel
	s.events = output
	s.busy = true
	s.app.ensureLiveBuffer().SetBusy(true, len(s.queue))
	if s.ed != nil {
		s.ed.prompt = s.app.composerPrompt(s.ed.width)
	}
	s.canceling = false
	s.interruptedNotice = false
	s.stream = newMarkdownStream(s.u)
	s.streamedTurn = false
	s.thinkingChars = 0
	s.thinkingTail = ""
	s.thinkingStart = time.Now()
	s.thoughtPrinted = false
	_, model, _, _ := s.app.activeDisplay()
	s.ed.busyFrame = 0
	s.ed.busyStart = time.Now()
	s.ed.busyStatus = "Thinking…"
	s.ed.busyDetail = model
	s.ed.liveStreamLine = ""
}

func (s *tuiSession) drainQueue() {
	for len(s.queue) > 0 && !s.busy && !s.exiting {
		next := s.queue[0]
		s.queue = s.queue[1:]
		if s.executeLine(next) {
			s.shutdown()
			return
		}
	}
}

func (s *tuiSession) flushActiveStream() {
	if s.stream == nil {
		return
	}
	if rem := s.stream.Flush(); rem != "" {
		s.printAbove(func() { fmt.Fprint(s.out, rem) })
	}
	s.ed.liveStreamLine = ""
}

// turnResult returns the structured result for the turn that just ended so the
// durable run is finalized consistently (completed/failed/interrupted).
func (s *tuiSession) turnResult() *query.ResultMessage {
	if s.lastResult != nil {
		return s.lastResult
	}
	if s.canceling {
		return &query.ResultMessage{Type: "result", Subtype: "interrupted", IsError: true, Result: "interrupted"}
	}
	return nil
}

func appendThinkingTail(prev, delta string, maxRunes int) string {
	cleaned := strings.ReplaceAll(strings.ReplaceAll(delta, "\r", " "), "\n", " ")
	combined := prev + cleaned
	// Collapse repeated spaces slightly for readable 1-line preview.
	for strings.Contains(combined, "  ") {
		combined = strings.ReplaceAll(combined, "  ", " ")
	}
	runes := []rune(strings.TrimLeft(combined, " "))
	if len(runes) > maxRunes {
		runes = runes[len(runes)-maxRunes:]
	}
	return string(runes)
}

func (s *tuiSession) handleStreamEvent(ev map[string]string) {
	switch ev["subtype"] {
	case "turn_start":
		s.flushActiveStream()
		s.stream = newMarkdownStream(s.u)
		s.streamedTurn = false
		s.thinkingChars = 0
		s.thinkingTail = ""
		s.thinkingStart = time.Now()
		s.thoughtPrinted = false
		s.ed.busyStatus = "Thinking…"
		if m := strings.TrimSpace(ev["model"]); m != "" {
			s.ed.busyDetail = m
		}
		s.ed.liveStreamLine = ""
	case "stream_reset":
		s.stream = newMarkdownStream(s.u)
		s.streamedTurn = false
		s.thinkingChars = 0
		s.thinkingTail = ""
		s.thoughtPrinted = false
		s.ed.liveStreamLine = ""
		s.ed.busyStatus = "Retrying…"
	case "thinking_delta":
		delta := ev["text"]
		if delta == "" {
			return
		}
		s.thinkingChars += len([]rune(delta))
		s.thinkingTail = appendThinkingTail(s.thinkingTail, delta, 72)
		s.ed.busyStatus = fmt.Sprintf("Thinking (%d chars)", s.thinkingChars)
		s.ed.busyDetail = s.thinkingTail
	case "text_delta":
		delta := ev["text"]
		if delta == "" {
			return
		}
		if s.thinkingChars > 0 && !s.thoughtPrinted {
			s.thoughtPrinted = true
			dur := time.Since(s.thinkingStart)
			s.printAbove(func() {
				fmt.Fprintln(s.out, s.u.gray(fmt.Sprintf("  ✦ Thought for %.1fs (%d chars)", dur.Seconds(), s.thinkingChars)))
			})
		}
		if s.stream == nil {
			s.stream = newMarkdownStream(s.u)
		}
		s.streamedTurn = true
		s.stream.Feed(delta)
		if committed := s.stream.TakeCommitted(); committed != "" {
			s.printAbove(func() { fmt.Fprint(s.out, committed) })
		}
		s.ed.liveStreamLine = s.stream.PendingPreview(maxInt(20, s.ed.width-6))
		s.ed.busyStatus = "Streaming…"
		s.ed.busyDetail = fmt.Sprintf("%d chars", s.stream.TotalChars())
	case "tool_start":
		s.flushActiveStream()
		if name := strings.TrimSpace(ev["name"]); name != "" {
			s.ed.busyStatus = "Preparing " + name + "…"
			s.ed.busyDetail = ""
		}
	case "tool_running":
		s.flushActiveStream()
		name := strings.TrimSpace(ev["name"])
		if name == "" {
			name = "tool"
		}
		s.ed.busyStatus = "Running " + name + "…"
		s.ed.busyDetail = summarizeToolInput(ev["input"])
	}
}

// handleAgentRunEvent keeps sub-agent progress visible without ever taking
// over the composer. Foreground runs update the existing spinner; background
// runs only flash a non-blocking notice when they reach a terminal state.
func (s *tuiSession) handleAgentRunEvent(run types.AgentRun) {
	if run.Background {
		switch run.Status {
		case types.AgentRunCompleted:
			s.ed.setFlash("🤖 agent finished · "+truncateRunes(run.Title, 42), 6*time.Second)
		case types.AgentRunFailed, types.AgentRunCancelled:
			s.ed.setFlash("🤖 agent "+string(run.Status)+" · "+truncateRunes(run.Title, 38), 6*time.Second)
		}
		return
	}
	if !s.busy || run.Status != types.AgentRunRunning {
		return
	}
	detail := strings.TrimSpace(run.CurrentTool)
	if detail == "" {
		detail = "working"
	}
	if run.ToolUseCount > 0 {
		detail = fmt.Sprintf("%s · %d tools", detail, run.ToolUseCount)
	}
	s.ed.busyStatus = "Agent · " + truncateRunes(run.Title, 32)
	s.ed.busyDetail = detail
}

func (s *tuiSession) handleEvent(event any) {
	switch msg := event.(type) {
	case query.SDKMessage:
		switch msg.Type {
		case "stream_event":
			s.handleStreamEvent(sdkSystemMap(msg.Message))
		case "assistant":
			if text := assistantTextFromAny(msg.Message); text != "" {
				s.app.recordArtifactsFromAssistant(text)
				if s.streamedTurn {
					s.flushActiveStream()
				} else {
					s.printAbove(func() { s.u.assistant(text) })
				}
			} else if s.streamedTurn {
				s.flushActiveStream()
			}
			s.streamedTurn = false
			s.ed.liveStreamLine = ""
		case "tool_result":
			s.flushActiveStream()
			if data, ok := msg.Message.(map[string]any); ok {
				s.printAbove(func() { s.u.toolCard(data, false) })
			}
		case "system":
			ev := sdkSystemMap(msg.Message)
			if ev["subtype"] == "usage" {
				if usage, ok := usageFromSystemEvent(ev); ok {
					s.ed.setUsage(usage)
				}
				return
			}
			s.flushActiveStream()
			if ev["subtype"] == "interrupted" {
				s.interruptedNotice = true
			}
			s.printAbove(func() { s.u.systemEvent(ev, true) })
		}
	case query.ResultMessage:
		s.flushActiveStream()
		copy := msg
		s.lastResult = &copy
		s.ed.setUsage(msg.Usage)
		s.ed.liveStreamLine = ""
		if msg.IsError && msg.Subtype != "interrupted" {
			s.printAbove(func() { s.u.errorText(fmt.Sprintf("%s: %s", msg.Subtype, resultErrorText(msg))) })
		} else if msg.Subtype != "interrupted" {
			s.printAbove(func() {
				s.u.compactTurnFooter(msg.NumTurns, msg.DurationMs, msg.TotalCostUsd, msg.TotalCostCny, msg.CostCurrency, msg.Usage)
			})
		}
	}
}

// applyTermSize updates the mirror/editor geometry. It is separate from the
// ioctl read so resize behaviour is testable without a PTY.
func (s *tuiSession) applyTermSize(pw, ph int) {
	if pw <= 0 || ph <= 0 {
		return
	}
	if s.mirror != nil {
		s.mirror.Resize(pw, ph)
	}
	if s.ed != nil {
		bw := pw
		if bw > 100 {
			bw = 100
		}
		if bw < 34 {
			bw = 34
		}
		if bw != s.ed.width || ph != s.ed.height {
			s.ed.width = bw
			s.ed.height = ph
			s.ed.prompt = s.app.composerPrompt(bw)
		}
	}
}

func (s *tuiSession) refreshTermSize() {
	if s.ttyFd <= 0 {
		return
	}
	pw, ph, err := term.GetSize(s.ttyFd)
	if err != nil || pw <= 0 || ph <= 0 {
		return
	}
	s.applyTermSize(pw, ph)
}

// handleTerminalResize clears the old composer before reflowing to the new
// width, then repaints using the updated geometry.
func (s *tuiSession) handleTerminalResize() {
	if s.ed != nil {
		s.ed.clearForOutput()
	}
	s.refreshTermSize()
	s.render()
}

func (s *tuiSession) syncMouseTracking() {
	want := s.app != nil && s.app.mouseSelectMode
	if want == s.mouseEnabled {
		return
	}
	s.mouseEnabled = want
	s.dragActive = false
	s.dragMoved = false
	if s.mirror != nil {
		s.mirror.ClearSelection()
	}
	target := io.Writer(s.out)
	if s.mirror != nil && s.mirror.RawWriter() != nil {
		target = s.mirror.RawWriter()
	}
	if want {
		fmt.Fprint(target, ansiEnableMouseSelect)
	} else {
		fmt.Fprint(target, ansiDisableMouseSelect)
	}
}

func (s *tuiSession) handleMouseEvent(ev keyEvent) {
	if !s.mouseEnabled || s.mirror == nil {
		return
	}
	s.refreshTermSize()
	btnBase := ev.mouseBtn & 3
	isMotion := (ev.mouseBtn & 32) != 0
	isWheel := (ev.mouseBtn & 64) != 0
	if isWheel {
		if !s.mouseWheelHinted {
			s.mouseWheelHinted = true
			s.ed.setFlash("Mouse capture blocks trackpad scroll · Alt+M restores native scroll", 5*time.Second)
			s.render()
		}
		return
	}
	// Left button press starts selection.
	if btnBase == 0 && !isMotion && !ev.mouseRelease {
		s.mirror.ClearSelection()
		s.dragActive = true
		s.dragMoved = false
		s.dragStartCol = ev.mouseCol
		s.dragStartRow = ev.mouseRow
		return
	}
	// Dragging with left button paints live reverse-video selection highlight.
	if isMotion && btnBase == 0 && !ev.mouseRelease && s.dragActive {
		if ev.mouseCol != s.dragStartCol || ev.mouseRow != s.dragStartRow {
			s.dragMoved = true
			s.mirror.PaintSelection(s.dragStartCol, s.dragStartRow, ev.mouseCol, ev.mouseRow)
		}
		return
	}
	// Releasing finishes selection, clears highlight, and auto-copies immediately.
	if ev.mouseRelease && s.dragActive {
		s.dragActive = false
		s.mirror.ClearSelection()
		if !s.dragMoved && ev.mouseCol == s.dragStartCol && ev.mouseRow == s.dragStartRow {
			return
		}
		selected := s.mirror.extractSelection(s.dragStartCol, s.dragStartRow, ev.mouseCol, ev.mouseRow)
		if selected == "" {
			return
		}
		oscOut := s.mirror.RawWriter()
		if oscOut == nil {
			oscOut = s.out
		}
		if err := copyToClipboard(oscOut, selected); err == nil {
			s.ed.setFlash(fmt.Sprintf("✓ Copied (%d chars)", len([]rune(selected))), 2500*time.Millisecond)
			s.render()
		}
	}
}

// handleProxyAlert applies one egress kill-switch alert: it drops queued
// prompts, interrupts the active turn, prints the alert box and locks the
// footer. It is shared by the main loop and by blocking interactive flows such
// as /update so the alert is never starved behind a long download.
func (s *tuiSession) handleProxyAlert(alert proxyDisconnectAlert) {
	queuedDropped := len(s.queue)
	s.queue = nil
	if s.cancel != nil {
		s.cancel()
		s.canceling = true
	}
	s.flushActiveStream()
	s.printAbove(func() {
		fmt.Fprintln(s.out)
		fmt.Fprintln(s.out, s.u.bold(s.u.red("╭─ 🔒 EGRESS KILL-SWITCH ENGAGED (PROXY DISCONNECTED) ─────────╮")))
		fmt.Fprintf(s.out, "%s Proxy  : %s\n", s.u.red("│"), alert.status.URL)
		fmt.Fprintf(s.out, "%s Reason : %s\n", s.u.red("│"), alert.status.LockReason)
		fmt.Fprintf(s.out, "%s Action : Active run & subprocesses terminated · persistent sessions closed\n", s.u.red("│"))
		fmt.Fprintf(s.out, "%s Cleared: %d queued prompt(s) · %d scratchpad item(s) · egress LOCKED (0 direct leak)\n", s.u.red("│"), queuedDropped, alert.clearedFiles)
		fmt.Fprintf(s.out, "%s Resume : Run `/proxy reconnect` once proxy is back, or `/proxy clear` to disable\n", s.u.red("│"))
		fmt.Fprintln(s.out, s.u.bold(s.u.red("╰──────────────────────────────────────────────────────────────╯")))
	})
	s.ed.setFlash("🔒 PROXY LOCKED — outbound traffic blocked", 6*time.Second)
}

// handleRemoteInput applies one operator instruction relayed from the browser
// dashboard or hub. It returns true when the session should exit. Also used to
// replay remote inputs deferred while a blocking /update flow ran.
func (s *tuiSession) handleRemoteInput(rmsg remoteInputMsg) bool {
	if rmsg.interrupt {
		if s.cancel != nil {
			s.cancel()
			s.canceling = true
		}
		s.render()
		return false
	}
	if rmsg.taskRef != "" {
		_ = s.app.bindTask(rmsg.taskRef)
		s.ed.prompt = s.app.composerPrompt(s.ed.width)
	}
	line := strings.TrimSpace(rmsg.prompt)
	if line != "" {
		if s.busy && !isBusySafeSlash(line) {
			s.queue = append(s.queue, line)
			s.app.ensureLiveBuffer().SetBusy(true, len(s.queue))
			s.ed.setFlash("↳ Queued remote instruction from Web/Hub", 3*time.Second)
			s.render()
			return false
		}
		if s.executeLine(line) {
			s.shutdown()
			return true
		}
		s.drainQueue()
		if s.exiting {
			return true
		}
	}
	s.render()
	return false
}

// showTaskNotice surfaces a completed/failed/killed background task above the
// composer so the operator knows when output is ready.
func (s *tuiSession) showTaskNotice(notice tasks.TaskNotification) {
	if s.exiting {
		return
	}
	desc := strings.TrimSpace(notice.Description)
	if desc == "" {
		desc = notice.TaskID
	}
	if !types.IsTerminalTaskStatus(types.TaskStatus(notice.Status)) {
		s.printAbove(func() {
			fmt.Fprintln(s.out, s.u.cyan(fmt.Sprintf("↳ background %s started: %s · /jobs", notice.TaskID, desc)))
		})
		return
	}
	icon := "✓"
	color := s.u.green
	switch types.TaskStatus(notice.Status) {
	case types.TaskStatusFailed:
		icon, color = "✗", s.u.red
	case types.TaskStatusKilled:
		icon, color = "■", s.u.gray
	}
	line := fmt.Sprintf("↳ background %s %s: %s", notice.TaskID, notice.Status, desc)
	if notice.ExitCode != nil {
		line += fmt.Sprintf(" (exit %d)", *notice.ExitCode)
	}
	if notice.Error != "" && types.TaskStatus(notice.Status) == types.TaskStatusFailed {
		line += " — " + notice.Error
	}
	line += " · /jobs output " + notice.TaskID
	s.printAbove(func() { fmt.Fprintln(s.out, color(icon+" "+line)) })
}

func isBusySafeSlash(line string) bool {
	fields := strings.Fields(strings.ToLower(strings.TrimSpace(line)))
	if len(fields) == 0 {
		return false
	}
	cmd := fields[0]
	switch cmd {
	case "/help", "/?", "/h", "/status", "/stats", "/doctor", "/board", "/copy", "/jobs", "/bg":
		return true
	case "/open", "/remote", "/web", "/proxy":
		return len(fields) >= 2
	case "/model", "/prompt", "/permissions", "/mode", "/profile", "/context":
		return len(fields) == 1
	case "/tools":
		if len(fields) < 2 {
			return true
		}
		return fields[1] == "list" || fields[1] == "search" || fields[1] == "show"
	case "/task":
		return len(fields) >= 1 && (len(fields) == 1 || fields[1] == "list" || fields[1] == "show")
	case "/finding":
		return len(fields) == 1 || fields[1] == "list"
	case "/goal":
		return len(fields) == 2 && fields[1] == "status"
	}
	return false
}
