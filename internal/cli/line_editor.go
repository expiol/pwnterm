package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/term"

	"github.com/expiol/pwnterm/internal/query"
)

var (
	errLineInterrupted = errors.New("interrupted")
	errPromptCanceled  = errors.New("prompt canceled")
)

type keyKind int

const (
	keyRune keyKind = iota
	keyEnter
	keyBackspace
	keyDelete
	keyUp
	keyDown
	keyLeft
	keyRight
	keyHome
	keyEnd
	keyTab
	keyEsc
	keyCtrlC
	keyCtrlD
	keyCtrlL
	keyCtrlR
	keyCtrlU
	keyCtrlW
	keyPaste
	keyAltUp
	keyNewline
	keyCtrlO
	keyCtrlB
	keyCtrlY
	keyAltM
	keyMouse
)

type keyEvent struct {
	kind         keyKind
	r            rune
	text         string
	mouseBtn     int
	mouseCol     int
	mouseRow     int
	mouseRelease bool
}

type keyReader struct {
	r       io.Reader
	pending []byte
}

func (k *keyReader) readByte() (byte, error) {
	if len(k.pending) > 0 {
		b := k.pending[0]
		k.pending = k.pending[1:]
		return b, nil
	}
	var buf [1]byte
	for {
		n, err := k.r.Read(buf[:])
		if n > 0 {
			return buf[0], nil
		}
		if err != nil {
			return 0, err
		}
	}
}

// readByteTimeout waits briefly for a byte to become readable. It is used
// after a lone ESC byte so Escape works immediately instead of blocking until
// the next key press.
func (k *keyReader) readByteTimeout(timeout time.Duration) (byte, bool, error) {
	if len(k.pending) > 0 {
		b := k.pending[0]
		k.pending = k.pending[1:]
		return b, true, nil
	}
	ready, err := waitReadable(k.r, timeout)
	if err != nil || !ready {
		return 0, false, err
	}
	b, err := k.readByte()
	if err != nil {
		return 0, false, err
	}
	return b, true, nil
}

func (k *keyReader) unreadByte(b byte) {
	k.pending = append([]byte{b}, k.pending...)
}

func (k *keyReader) read() (keyEvent, error) {
	b, err := k.readByte()
	if err != nil {
		return keyEvent{}, err
	}
	if b == 0x1b {
		return k.readEscape()
	}
	switch b {
	case '\r':
		return keyEvent{kind: keyEnter}, nil
	case '\n':
		return keyEvent{kind: keyNewline}, nil
	case 127, 8:
		return keyEvent{kind: keyBackspace}, nil
	case 9:
		return keyEvent{kind: keyTab}, nil
	case 3:
		return keyEvent{kind: keyCtrlC}, nil
	case 4:
		return keyEvent{kind: keyCtrlD}, nil
	case 12:
		return keyEvent{kind: keyCtrlL}, nil
	case 15:
		return keyEvent{kind: keyCtrlO}, nil
	case 2:
		return keyEvent{kind: keyCtrlB}, nil
	case 21:
		return keyEvent{kind: keyCtrlU}, nil
	case 18:
		return keyEvent{kind: keyCtrlR}, nil
	case 23:
		return keyEvent{kind: keyCtrlW}, nil
	case 25:
		return keyEvent{kind: keyCtrlY}, nil
	case 1:
		return keyEvent{kind: keyHome}, nil
	case 5:
		return keyEvent{kind: keyEnd}, nil
	}
	if b < 0x20 {
		return keyEvent{kind: keyEsc}, nil
	}
	buf := []byte{b}
	for !utf8.FullRune(buf) && len(buf) < 4 {
		next, err := k.readByte()
		if err != nil {
			break
		}
		buf = append(buf, next)
	}
	r, _ := utf8.DecodeRune(buf)
	return keyEvent{kind: keyRune, r: r}, nil
}

func (k *keyReader) readEscape() (keyEvent, error) {
	next, ok, err := k.readByteTimeout(35 * time.Millisecond)
	if !ok || err != nil {
		return keyEvent{kind: keyEsc}, nil
	}
	if next == '\r' || next == '\n' {
		// Alt+Enter (ESC CR/LF) inserts a newline instead of submitting.
		return keyEvent{kind: keyNewline}, nil
	}
	if next == 'm' || next == 'M' {
		return keyEvent{kind: keyAltM}, nil
	}
	if next != '[' && next != 'O' {
		k.unreadByte(next)
		return keyEvent{kind: keyEsc}, nil
	}
	seq := make([]byte, 0, 8)
	for len(seq) < 24 {
		c, err := k.readByte()
		if err != nil {
			break
		}
		seq = append(seq, c)
		if c >= 0x40 && c <= 0x7e {
			break
		}
	}
	if len(seq) == 0 {
		return keyEvent{kind: keyEsc}, nil
	}
	if seq[0] == '<' {
		final := seq[len(seq)-1]
		if btn, col, row, rel, ok := parseSGRMouse(seq[:len(seq)-1], final); ok {
			return keyEvent{
				kind:         keyMouse,
				mouseBtn:     btn,
				mouseCol:     col,
				mouseRow:     row,
				mouseRelease: rel,
			}, nil
		}
	}
	if string(seq) == "200~" {
		return k.readPaste()
	}
	if len(seq) > 1 && seq[len(seq)-1] == 'u' {
		// Kitty keyboard protocol modified keys: 13;2u (Shift+Enter) and
		// 13;3u (Alt+Enter) insert a newline.
		if strings.HasPrefix(string(seq), "13;2") || strings.HasPrefix(string(seq), "13;3") {
			return keyEvent{kind: keyNewline}, nil
		}
	}
	final := seq[len(seq)-1]
	switch final {
	case 'A':
		params := string(seq[:len(seq)-1])
		if strings.Contains(params, ";3") || strings.Contains(params, ";5") {
			return keyEvent{kind: keyAltUp}, nil
		}
		return keyEvent{kind: keyUp}, nil
	case 'B':
		return keyEvent{kind: keyDown}, nil
	case 'C':
		return keyEvent{kind: keyRight}, nil
	case 'D':
		return keyEvent{kind: keyLeft}, nil
	case 'H':
		return keyEvent{kind: keyHome}, nil
	case 'F':
		return keyEvent{kind: keyEnd}, nil
	case '~':
		if len(seq) >= 2 && seq[0] == '3' {
			return keyEvent{kind: keyDelete}, nil
		}
		if len(seq) >= 2 && (seq[0] == '1' || seq[0] == '7') {
			return keyEvent{kind: keyHome}, nil
		}
		if len(seq) >= 2 && (seq[0] == '4' || seq[0] == '8') {
			return keyEvent{kind: keyEnd}, nil
		}
	}
	return keyEvent{kind: keyEsc}, nil
}

// readPaste consumes a bracketed-paste payload up to the terminal's end
// marker and returns it as one key event, preventing pasted newlines from
// being interpreted as separate submissions.
func (k *keyReader) readPaste() (keyEvent, error) {
	const end = "\x1b[201~"
	buf := make([]byte, 0, 64)
	for {
		b, err := k.readByte()
		if err != nil {
			return keyEvent{kind: keyPaste, text: string(buf)}, nil
		}
		buf = append(buf, b)
		if len(buf) >= len(end) && string(buf[len(buf)-len(end):]) == end {
			buf = buf[:len(buf)-len(end)]
			break
		}
		if len(buf) >= 1<<20 {
			break
		}
	}
	return keyEvent{kind: keyPaste, text: string(buf)}, nil
}

// readInteractiveLine reads one line. On a real terminal it enables a minimal
// Claude/Codex-style inline editor (framed composer + live slash palette);
// otherwise it uses the buffered reader so pipes and scripted `--repl`
// sessions keep working.
func (a *App) readInteractiveLine() (string, error) {
	prompt := a.promptString()
	if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) || os.Getenv("PWNTERM_NO_TUI") != "" {
		fmt.Print(prompt)
		line, err := a.reader.ReadString('\n')
		if err != nil {
			if err == io.EOF {
				fmt.Println()
				return "", io.EOF
			}
			return "", err
		}
		return strings.TrimSpace(line), nil
	}
	fd := int(os.Stdin.Fd())
	oldState, err := term.MakeRaw(fd)
	if err != nil {
		fmt.Print(prompt)
		line, readErr := a.reader.ReadString('\n')
		if readErr != nil {
			return "", readErr
		}
		return strings.TrimSpace(line), nil
	}
	defer func() { _ = term.Restore(fd, oldState) }()
	width, height, err := term.GetSize(fd)
	if err != nil || width <= 0 {
		width = termWidth()
	}
	if height <= 0 {
		height = 30
	}
	if width > 100 {
		width = 100
	}
	if width < 34 {
		width = 34
	}
	ed := &lineEditor{
		app:         a,
		out:         os.Stdout,
		prompt:      a.composerPrompt(width),
		placeholder: "Type a message or / for commands",
		width:       width,
		height:      height,
		color:       colorEnabled(os.Stdout),
		keys:        &keyReader{r: os.Stdin},
	}
	return ed.run()
}

type lineEditor struct {
	app            *App
	out            io.Writer
	prompt         string
	placeholder    string
	width          int
	height         int
	color          bool
	keys           *keyReader
	buf            []rune
	cursor         int
	sel            int
	menu           []slashMenuItem
	suppress       bool
	historyIdx     int
	historyText    string
	searchTerm     string
	searchIdx      int
	searching      bool
	drawn          bool
	drawnCursorRow int
	busy           bool
	busyFrame      int
	busyStart      time.Time
	busyStatus     string
	busyDetail     string
	liveStreamLine string
	// backgroundable is true while a foreground Bash command or sub-agent is
	// armed for Ctrl+B detach, so the UI can show a contextual hint next to the
	// running operation (Claude Code-style) instead of advertising Ctrl+B for
	// non-backgroundable work.
	backgroundable bool
	queued         []string
	flashNotice    string
	flashUntil     time.Time
	// usage holds cumulative session token/cache usage for the DSH-style
	// bgStatus is the idle "still running" cue shown above the composer while
	// background tasks are active (set by the TUI on render/notification).
	bgStatus string
	// footer metrics. hasUsage becomes true after the first provider response.
	usage    query.Usage
	hasUsage bool
}

// setUsage updates the live footer metrics from cumulative engine usage.
func (e *lineEditor) setUsage(usage query.Usage) {
	if usage.PromptTokenCount() <= 0 && usage.OutputTokens <= 0 {
		return
	}
	e.usage = usage
	e.hasUsage = true
}

type editorAction struct {
	submit      string
	exit        bool
	interrupt   bool
	forceExit   bool
	background  bool
	dequeue     bool
	openLinks   bool
	copyLast    bool
	toggleMouse bool
}

func (e *lineEditor) run() (string, error) {
	e.historyIdx = len(e.app.lineHistory)
	for {
		e.menu = nil
		if !e.suppress {
			e.menu = e.app.slashMenu(string(e.buf))
		}
		if e.sel >= len(e.menu) {
			e.sel = len(e.menu) - 1
		}
		if e.sel < 0 {
			e.sel = 0
		}
		e.render()
		ev, err := e.keys.read()
		if err != nil {
			e.finish(true)
			return "", err
		}
		action := e.handleKey(ev, false)
		if action.exit {
			e.finish(true)
			return "", io.EOF
		}
		if action.interrupt {
			e.finish(false)
			return "", errLineInterrupted
		}
		if action.submit != "" {
			e.setBuffer(action.submit)
			e.finish(true)
			e.setBuffer("")
			return action.submit, nil
		}
	}
}

func (e *lineEditor) rememberText(line string) {
	line = strings.TrimSpace(line)
	if line == "" {
		return
	}
	if n := len(e.app.lineHistory); n == 0 || e.app.lineHistory[n-1] != line {
		e.app.lineHistory = append(e.app.lineHistory, line)
		if len(e.app.lineHistory) > promptHistoryLimit {
			e.app.lineHistory = e.app.lineHistory[len(e.app.lineHistory)-promptHistoryLimit:]
		}
	}
	e.app.recordPromptHistory(line)
	e.sel = 0
	e.historyIdx = len(e.app.lineHistory)
}

// handleKey applies one key to the editor state. It returns a submit action
// with the completed line, an exit request (Ctrl+C on empty idle input or
// Ctrl+D), or an interrupt request (Ctrl+C while busy).
func (e *lineEditor) handleKey(ev keyEvent, busy bool) editorAction {
	if ev.kind != keyCtrlR {
		e.searching = false
	}
	switch ev.kind {
	case keyEnter:
		if len(e.menu) > 0 && e.sel >= 0 && e.sel < len(e.menu) {
			item := e.menu[e.sel]
			if item.Submit {
				line := strings.TrimSpace(item.Insert)
				e.setBuffer("")
				e.suppress = false
				e.rememberText(line)
				return editorAction{submit: line}
			}
			e.setBuffer(item.Insert)
			e.suppress = false
			return editorAction{}
		}
		line := strings.TrimSpace(string(e.buf))
		e.setBuffer("")
		e.suppress = false
		if line != "" {
			e.rememberText(line)
		}
		return editorAction{submit: line}
	case keyTab:
		if len(e.menu) > 0 && e.sel >= 0 && e.sel < len(e.menu) {
			e.setBuffer(e.menu[e.sel].Insert)
			e.suppress = false
		}
	case keyUp:
		if len(e.menu) > 0 {
			if e.sel > 0 {
				e.sel--
			}
		} else {
			e.historyPrev()
		}
	case keyDown:
		if len(e.menu) > 0 {
			if e.sel < len(e.menu)-1 {
				e.sel++
			}
		} else {
			e.historyNext()
		}
	case keyLeft:
		if e.cursor > 0 {
			e.cursor--
		}
	case keyRight:
		if e.cursor < len(e.buf) {
			e.cursor++
		}
	case keyHome:
		e.cursor = 0
	case keyEnd:
		e.cursor = len(e.buf)
	case keyBackspace:
		if e.cursor > 0 {
			e.buf = append(e.buf[:e.cursor-1], e.buf[e.cursor:]...)
			e.cursor--
			e.suppress = false
			e.sel = 0
		}
	case keyDelete:
		if e.cursor < len(e.buf) {
			e.buf = append(e.buf[:e.cursor], e.buf[e.cursor+1:]...)
			e.suppress = false
			e.sel = 0
		}
	case keyCtrlR:
		e.reverseHistorySearch()
	case keyCtrlO:
		// Claude Code uses Ctrl+O for the transcript viewer; PwnTerm keeps its
		// existing /open shortcut here. Backgrounding is Ctrl+B.
		return editorAction{openLinks: true}
	case keyCtrlB:
		if busy {
			return editorAction{background: true}
		}
	case keyCtrlY:
		return editorAction{copyLast: true}
	case keyAltM:
		return editorAction{toggleMouse: true}
	case keyCtrlU:
		e.setBuffer("")
		e.suppress = false
	case keyCtrlW:
		e.deleteWord()
	case keyCtrlL:
		fmt.Fprint(e.out, "\x1b[H\x1b[2J")
		e.drawn = false
	case keyEsc:
		if len(e.menu) > 0 || e.suppress {
			e.suppress = true
			e.sel = 0
			return editorAction{}
		}
		if busy {
			return editorAction{interrupt: true}
		}
		e.suppress = true
		e.sel = 0
	case keyAltUp:
		return editorAction{dequeue: true}
	case keyNewline:
		e.insert('\n')
	case keyPaste:
		e.insertText(sanitizePaste(ev.text))
	case keyCtrlC:
		if len(e.buf) > 0 {
			e.setBuffer("")
			e.suppress = false
			return editorAction{}
		}
		if busy {
			return editorAction{interrupt: true, forceExit: true}
		}
		return editorAction{exit: true}
	case keyCtrlD:
		if len(e.buf) == 0 && !busy {
			return editorAction{exit: true}
		}
		if e.cursor < len(e.buf) {
			e.buf = append(e.buf[:e.cursor], e.buf[e.cursor+1:]...)
			e.suppress = false
		}
	case keyRune:
		e.insert(ev.r)
	}
	return editorAction{}
}

func (e *lineEditor) insert(r rune) {
	if r == '\r' {
		r = '\n'
	}
	e.buf = append(e.buf, 0)
	copy(e.buf[e.cursor+1:], e.buf[e.cursor:])
	e.buf[e.cursor] = r
	e.cursor++
	e.suppress = false
	e.sel = 0
	e.historyIdx = len(e.app.lineHistory)
}

func (e *lineEditor) insertText(text string) {
	if text == "" {
		return
	}
	runes := []rune(text)
	if len(runes) == 0 {
		return
	}
	e.buf = append(e.buf, make([]rune, len(runes))...)
	copy(e.buf[e.cursor+len(runes):], e.buf[e.cursor:])
	copy(e.buf[e.cursor:], runes)
	e.cursor += len(runes)
	e.suppress = false
	e.sel = 0
	e.historyIdx = len(e.app.lineHistory)
}

func sanitizePaste(text string) string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	text = strings.ReplaceAll(text, "\t", " ")
	var b strings.Builder
	prevNewline := false
	for _, r := range text {
		if r == '\n' {
			if prevNewline {
				continue
			}
			b.WriteRune('\n')
			prevNewline = true
			continue
		}
		if r >= 0x20 && r != 0x7f {
			b.WriteRune(r)
			prevNewline = false
		}
	}
	return strings.TrimSpace(b.String())
}

func (e *lineEditor) deleteWord() {
	i := e.cursor
	for i > 0 && e.buf[i-1] == ' ' {
		i--
	}
	for i > 0 && e.buf[i-1] != ' ' {
		i--
	}
	e.buf = append(e.buf[:i], e.buf[e.cursor:]...)
	e.cursor = i
	e.suppress = false
	e.sel = 0
}

func (e *lineEditor) setBuffer(text string) {
	e.buf = []rune(text)
	e.cursor = len(e.buf)
	e.sel = 0
}

func (e *lineEditor) finish(final bool) {
	e.moveToPromptStart()
	fmt.Fprint(e.out, "\r\x1b[J")
	fmt.Fprint(e.out, e.prompt)
	rows, _, _ := e.layoutBuffer()
	fmt.Fprint(e.out, rows[0])
	cont := strings.Repeat(" ", e.inputPrefixWidth())
	for i := 1; i < len(rows); i++ {
		fmt.Fprint(e.out, "\r\n", cont, rows[i])
	}
	if final {
		fmt.Fprint(e.out, "\r\n")
	}
	e.drawn = false
	e.drawnCursorRow = 0
}

// clearForOutput removes the composer block so normal output can be printed at
// its start line; the next render() redraws the composer below that output.
func (e *lineEditor) clearForOutput() {
	if e.drawn {
		e.moveToPromptStart()
	}
	fmt.Fprint(e.out, "\r\x1b[J")
	e.drawn = false
	e.drawnCursorRow = 0
}

// composerPrompt builds the framed input area: a top rule plus the ❯ prompt.
// The bottom rule, hint footer and optional slash palette are drawn by render.
func (a *App) composerPrompt(width int) string {
	if width < 34 {
		width = 34
	}
	if width > 100 {
		width = 100
	}
	rule := strings.Repeat("─", width-1)
	prefix := "❯ "
	status := a.promptContextLine(width - 1)
	statusLine := status + "\r\n"
	if colorEnabled(os.Stdout) {
		rule = ansiGray + rule + ansiReset
		prefix = ansiCyan + ansiBold + "❯" + ansiReset + " "
		statusLine = ansiGray + status + ansiReset + "\r\n"
	}
	// The line editor runs with OPOST disabled (raw mode), so a bare "\n"
	// would only move down without returning to column 0.
	return statusLine + rule + "\r\n" + prefix
}

// reverseHistorySearch implements Ctrl+R: the current buffer is used as a
// case-insensitive filter and repeated Ctrl+R presses walk backwards through
// matching persistent history entries.
func (e *lineEditor) reverseHistorySearch() {
	history := e.app.lineHistory
	if len(history) == 0 {
		return
	}
	term := strings.TrimSpace(string(e.buf))
	if !e.searching {
		e.searching = true
		e.searchTerm = term
		e.searchIdx = len(history) - 1
	} else {
		term = e.searchTerm
	}
	lowerTerm := strings.ToLower(term)
	for i := e.searchIdx; i >= 0; i-- {
		entry := history[i]
		if lowerTerm == "" || strings.Contains(strings.ToLower(entry), lowerTerm) {
			e.suppress = false
			e.setBuffer(entry)
			e.historyIdx = len(history)
			e.searchIdx = i - 1
			return
		}
	}
}

func (e *lineEditor) historyPrev() {
	if e.historyIdx <= 0 || len(e.app.lineHistory) == 0 {
		return
	}
	if e.historyIdx == len(e.app.lineHistory) {
		e.historyText = string(e.buf)
	}
	e.historyIdx--
	e.setBuffer(e.app.lineHistory[e.historyIdx])
}

func (e *lineEditor) historyNext() {
	if e.historyIdx >= len(e.app.lineHistory) {
		return
	}
	e.historyIdx++
	if e.historyIdx == len(e.app.lineHistory) {
		e.setBuffer(e.historyText)
		return
	}
	e.setBuffer(e.app.lineHistory[e.historyIdx])
}

func (e *lineEditor) lastPromptWidth() int {
	lines := strings.Split(e.prompt, "\n")
	last := lines[len(lines)-1]
	return utf8.RuneCountInString(stripANSI(last))
}

func stripANSI(s string) string {
	var b strings.Builder
	inEsc := false
	for i := 0; i < len(s); i++ {
		switch {
		case inEsc:
			if (s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z') {
				inEsc = false
			}
		case s[i] == 0x1b:
			inEsc = true
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func (e *lineEditor) style(code, text string) string {
	if !e.color || code == "" || text == "" {
		return text
	}
	return code + text + ansiReset
}

func (e *lineEditor) promptLineCount() int {
	return strings.Count(e.prompt, "\n") + 1
}

func (e *lineEditor) moveToPromptStart() {
	if !e.drawn {
		return
	}
	if e.drawnCursorRow > 0 {
		fmt.Fprintf(e.out, "\x1b[%dA", e.drawnCursorRow)
	}
}

func (e *lineEditor) moveToPromptStartBuf(b *strings.Builder) {
	if !e.drawn {
		return
	}
	if e.drawnCursorRow > 0 {
		fmt.Fprintf(b, "\x1b[%dA", e.drawnCursorRow)
	}
}

func runeCellWidth(r rune) int {
	switch {
	case r >= 0x1100 && (r <= 0x115f ||
		r == 0x2329 || r == 0x232a ||
		(r >= 0x2e80 && r <= 0xa4cf) ||
		(r >= 0xac00 && r <= 0xd7a3) ||
		(r >= 0xf900 && r <= 0xfaff) ||
		(r >= 0xfe10 && r <= 0xfe19) ||
		(r >= 0xfe30 && r <= 0xfe6f) ||
		(r >= 0xff00 && r <= 0xff60) ||
		(r >= 0xffe0 && r <= 0xffe6) ||
		(r >= 0x1f300 && r <= 0x1faff) ||
		(r >= 0x20000 && r <= 0x3fffd)):
		return 2
	default:
		return 1
	}
}

// layoutBuffer wraps the input buffer across continuation lines and returns
// the rendered rows plus the cursor's visual row and column relative to the
// composer's left edge.
func (e *lineEditor) inputPrefixWidth() int {
	w := e.lastPromptWidth()
	if w < 1 {
		w = 1
	}
	return w
}

func (e *lineEditor) setFlash(msg string, dur time.Duration) {
	e.flashNotice = msg
	e.flashUntil = time.Now().Add(dur)
}

func (e *lineEditor) expireFlashIfDue() bool {
	if e.flashNotice == "" {
		return false
	}
	if time.Now().After(e.flashUntil) {
		e.flashNotice = ""
		return true
	}
	return false
}

func (e *lineEditor) layoutBuffer() (rows []string, cursorRow, cursorCol int) {
	avail := e.width - e.inputPrefixWidth()
	if avail < 8 {
		avail = 8
	}
	rows = []string{""}
	row, col := 0, 0
	cursorSet := false
	for i, r := range e.buf {
		if i == e.cursor {
			cursorRow, cursorCol = row, col
			cursorSet = true
		}
		if r == '\n' {
			rows = append(rows, "")
			row++
			col = 0
			continue
		}
		w := runeCellWidth(r)
		if col > 0 && col+w > avail {
			rows = append(rows, "")
			row++
			col = 0
		}
		rows[row] += string(r)
		col += w
	}
	if !cursorSet {
		if col >= avail && len(e.buf) > 0 && e.buf[len(e.buf)-1] != '\n' {
			rows = append(rows, "")
			row++
			cursorRow, cursorCol = row, 0
		} else {
			cursorRow, cursorCol = row, col
		}
	}
	if cursorRow < 0 || cursorRow >= len(rows) {
		cursorRow = len(rows) - 1
		cursorCol = 0
	}
	return rows, cursorRow, cursorCol
}

func (e *lineEditor) formatBusyBanner() string {
	frame := spinnerFrames[e.busyFrame%len(spinnerFrames)]
	wave := pulseWaves[e.busyFrame%len(pulseWaves)]
	status := strings.TrimSpace(e.busyStatus)
	if status == "" {
		status = "Thinking…"
	}
	elapsedStr := ""
	if !e.busyStart.IsZero() {
		elapsedStr = fmt.Sprintf("%.1fs", time.Since(e.busyStart).Seconds())
	}
	detail := strings.TrimSpace(oneLine(e.busyDetail))
	maxDetail := e.width - displayWidth(status) - 24
	if maxDetail < 12 {
		detail = ""
	} else if displayWidth(detail) > maxDetail {
		detail = fitDisplay(detail, maxDetail)
	}

	if !e.color {
		line := fmt.Sprintf("  %s %s %s", frame, status, wave)
		if elapsedStr != "" {
			line += " · " + elapsedStr
		}
		if detail != "" {
			line += " · " + detail
		}
		return truncateRunes(line, maxInt(16, e.width-2))
	}

	spinColor := ansiCyan
	if (e.busyFrame/3)%2 == 1 {
		spinColor = ansiMagenta
	}
	var b strings.Builder
	b.WriteString("  ")
	b.WriteString(e.style(spinColor+ansiBold, frame))
	b.WriteString(" ")
	b.WriteString(e.style(ansiBold+ansiCyan, status))
	b.WriteString(" ")
	b.WriteString(e.style(spinColor, wave))
	if elapsedStr != "" {
		b.WriteString(e.style(ansiGray, " · "+elapsedStr))
	}
	if detail != "" {
		b.WriteString(e.style(ansiGray, " — "+detail))
	}
	return b.String()
}

func (e *lineEditor) render() {
	var b strings.Builder
	e.moveToPromptStartBuf(&b)
	b.WriteString("\r\x1b[J")
	e.drawn = true

	headerLines := 0
	if e.busy {
		if strings.TrimSpace(e.liveStreamLine) != "" {
			cursorGlyph := "▍"
			if e.color {
				if (e.busyFrame/4)%2 == 0 {
					cursorGlyph = e.style(ansiCyan+ansiBold, "▍")
				} else {
					cursorGlyph = e.style(ansiGray, "▍")
				}
			}
			b.WriteString(e.liveStreamLine + cursorGlyph + "\r\n")
			headerLines++
		}
		b.WriteString(e.formatBusyBanner() + "\r\n")
		headerLines++
		if e.backgroundable {
			// Claude Code-style contextual hint directly under the running
			// command/sub-agent: only shown while Ctrl+B would actually detach it.
			hint := "  ↳ Ctrl+B to run in background · Esc to interrupt"
			if e.width > 4 {
				hint = truncateRunes(hint, e.width-2)
			}
			b.WriteString(e.style(ansiCyan+ansiBold, hint) + "\r\n")
			headerLines++
		}
	}

	if !e.busy && strings.TrimSpace(e.bgStatus) != "" {
		b.WriteString(e.style(ansiCyan, e.bgStatus) + "\r\n")
		headerLines++
	}

	b.WriteString(e.prompt)
	rows, cursorRow, cursorCol := e.layoutBuffer()
	if len(e.buf) == 0 {
		placeholder := e.placeholder
		if placeholder == "" {
			placeholder = "Type a message or / for commands"
		}
		if e.busy {
			placeholder = "Type a follow-up message (queued) or / for commands"
		}
		maxPlaceholder := e.width - 4
		if maxPlaceholder < 8 {
			maxPlaceholder = 8
		}
		b.WriteString(e.style(ansiDim+ansiGray, truncateRunes(placeholder, maxPlaceholder)))
	} else {
		b.WriteString(rows[0])
		cont := strings.Repeat(" ", e.inputPrefixWidth())
		for i := 1; i < len(rows); i++ {
			b.WriteString("\r\n" + cont + rows[i])
		}
	}
	lines := 0
	menuFooter := ""
	if len(e.menu) > 0 {
		maxRows := 7
		if e.height > 0 && e.height-8 < maxRows {
			maxRows = e.height - 8
		}
		if maxRows < 1 {
			maxRows = 1
		}
		start := 0
		if e.sel >= maxRows {
			start = e.sel - maxRows + 1
		}
		end := start + maxRows
		if end > len(e.menu) {
			end = len(e.menu)
		}
		for i := start; i < end; i++ {
			item := e.menu[i]
			label := item.Label
			if item.Detail != "" {
				label += "  " + item.Detail
			}
			label = truncateRunes(label, e.width-8)
			prefix := "  "
			if i == e.sel {
				prefix = "❯ "
				label = e.style(ansiCyan+ansiBold, label)
			} else {
				label = e.style(ansiGray, label)
			}
			b.WriteString("\r\n\x1b[2K" + prefix + label)
			lines++
		}
		verb := "Enter run"
		if e.busy {
			verb = "Enter queue"
		}
		menuFooter = fmt.Sprintf("↑↓ select · Tab complete · %s · Esc close · %d/%d", verb, e.sel+1, len(e.menu))
	}
	if len(e.queued) > 0 {
		maxQueued := 3
		for i, queued := range e.queued {
			if i >= maxQueued {
				b.WriteString("\r\n\x1b[2K" + e.style(ansiGray, fmt.Sprintf("  … +%d more queued", len(e.queued)-maxQueued)))
				lines++
				break
			}
			text := "  ↳ queued: " + oneLine(queued)
			b.WriteString("\r\n\x1b[2K" + e.style(ansiGray, truncateRunes(text, e.width-2)))
			lines++
		}
	}
	ruleWidth := e.width - 1
	if ruleWidth > 100 {
		ruleWidth = 100
	}
	if ruleWidth < 10 {
		ruleWidth = 10
	}
	b.WriteString("\r\n\x1b[2K" + e.style(ansiGray, strings.Repeat("─", ruleWidth)))
	lines++
	footer := menuFooter
	flashPrefix := ""
	flashWidth := 0
	if e.flashNotice != "" && time.Now().Before(e.flashUntil) {
		flashPrefix = e.style(ansiGreen+ansiBold, e.flashNotice) + e.style(ansiGray, " · ")
		flashWidth = utf8.RuneCountInString(e.flashNotice) + 3
	} else if e.flashNotice != "" {
		e.flashNotice = ""
	}
	footerStyled := ""
	if footer == "" {
		if e.busy {
			frame := spinnerFrames[e.busyFrame%len(spinnerFrames)]
			footer = fmt.Sprintf("%s Working… · Enter queue · Esc interrupt", frame)
			if e.backgroundable {
				footer += " · Ctrl+B background"
			}
			if len(e.queued) > 0 {
				footer += fmt.Sprintf(" · %d queued · Alt+Up restore", len(e.queued))
			}
			if bg := e.app.backgroundTasksLabel(); bg != "" {
				footer += " · " + bg
			}
		} else if e.app.NeedsSetup() {
			footer = "not connected — type /model to set up · / commands · Ctrl+C exit"
		} else {
			footer = "/ commands · /help"
			if px := e.app.proxyActiveLabel(); px != "" {
				footer += " · " + px
			}
			if rem := e.app.remoteActiveLabel(); rem != "" {
				footer += " · " + rem
			}
			if bg := e.app.backgroundTasksLabel(); bg != "" {
				footer += " · " + bg
			}
		}
		maxFooter := e.width - 2 - flashWidth
		if maxFooter < 12 {
			maxFooter = 12
		}
		metricsPlain := ""
		metricsStyled := ""
		if e.hasUsage {
			metricsPlain = usageMetricsPlain(e.usage)
			metricsStyled = usageMetricsStyled(e.usage, e.style)
		}
		combined := footer
		if metricsPlain != "" {
			combined = metricsPlain + " · " + footer
		}
		switch {
		case metricsPlain != "" && utf8.RuneCountInString(combined) <= maxFooter:
			footerStyled = metricsStyled + e.style(ansiGray, " · "+footer)
		case utf8.RuneCountInString(footer) <= maxFooter:
			footerStyled = e.style(ansiGray, footer)
		case metricsPlain != "" && utf8.RuneCountInString(metricsPlain) <= maxFooter:
			footerStyled = metricsStyled
		default:
			footerStyled = e.style(ansiGray, truncateRunes(combined, maxFooter))
		}
	} else {
		maxFooter := e.width - 2 - flashWidth
		if maxFooter < 12 {
			maxFooter = 12
		}
		footerStyled = e.style(ansiGray, truncateRunes(footer, maxFooter))
	}
	b.WriteString("\r\n\x1b[2K" + flashPrefix + footerStyled)
	lines++
	if lines > 0 {
		fmt.Fprintf(&b, "\x1b[%dA", lines)
	}
	if extra := len(rows) - 1 - cursorRow; extra > 0 {
		fmt.Fprintf(&b, "\x1b[%dA", extra)
	}
	b.WriteString("\r")
	col := e.inputPrefixWidth() + cursorCol
	if col > 0 {
		fmt.Fprintf(&b, "\x1b[%dC", col)
	}
	e.drawnCursorRow = headerLines + (e.promptLineCount() - 1) + cursorRow
	fmt.Fprint(e.out, b.String())
}
