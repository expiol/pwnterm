package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"golang.org/x/term"
)

var errLineInterrupted = errors.New("interrupted")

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
	keyCtrlU
	keyCtrlW
)

type keyEvent struct {
	kind keyKind
	r    rune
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
	case '\r', '\n':
		return keyEvent{kind: keyEnter}, nil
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
	case 21:
		return keyEvent{kind: keyCtrlU}, nil
	case 23:
		return keyEvent{kind: keyCtrlW}, nil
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
	next, err := k.readByte()
	if err != nil {
		return keyEvent{kind: keyEsc}, nil
	}
	if next != '[' && next != 'O' {
		k.unreadByte(next)
		return keyEvent{kind: keyEsc}, nil
	}
	seq := make([]byte, 0, 4)
	for len(seq) < 6 {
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
	final := seq[len(seq)-1]
	switch final {
	case 'A':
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

// readInteractiveLine reads one line. On a real terminal it enables a minimal
// inline editor with a live slash palette; otherwise it uses the buffered
// reader so pipes and scripted `--repl` sessions keep working.
func (a *App) readInteractiveLine() (string, error) {
	prompt := a.promptString()
	if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) || os.Getenv("AUTOPENTEST_NO_TUI") != "" {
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
		width = 100
	}
	if height <= 0 {
		height = 30
	}
	ed := &lineEditor{
		app:    a,
		out:    os.Stdout,
		prompt: prompt,
		width:  width,
		height: height,
		color:  colorEnabled(os.Stdout),
		keys:   &keyReader{r: os.Stdin},
	}
	return ed.run()
}

type lineEditor struct {
	app         *App
	out         io.Writer
	prompt      string
	width       int
	height      int
	color       bool
	keys        *keyReader
	buf         []rune
	cursor      int
	sel         int
	menu        []slashMenuItem
	suppress    bool
	historyIdx  int
	historyText string
	drawn       bool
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
		switch ev.kind {
		case keyEnter:
			if len(e.menu) > 0 && e.sel < len(e.menu) {
				item := e.menu[e.sel]
				if item.Submit {
					e.setBuffer(item.Insert)
					e.finish(true)
					e.remember()
					return string(e.buf), nil
				}
				e.setBuffer(item.Insert)
				e.suppress = false
				continue
			}
			e.finish(true)
			line := strings.TrimSpace(string(e.buf))
			e.remember()
			return line, nil
		case keyTab:
			if len(e.menu) > 0 && e.sel < len(e.menu) {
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
		case keyCtrlU:
			e.setBuffer("")
			e.suppress = false
		case keyCtrlW:
			e.deleteWord()
		case keyCtrlL:
			fmt.Fprint(e.out, "\x1b[H\x1b[2J")
			e.drawn = false
		case keyEsc:
			e.suppress = true
			e.sel = 0
		case keyCtrlC:
			if len(e.buf) > 0 {
				e.setBuffer("")
				e.suppress = false
			} else {
				e.finish(false)
				return "", errLineInterrupted
			}
		case keyCtrlD:
			if len(e.buf) == 0 {
				e.finish(true)
				return "", io.EOF
			}
			if e.cursor < len(e.buf) {
				e.buf = append(e.buf[:e.cursor], e.buf[e.cursor+1:]...)
				e.suppress = false
			}
		case keyRune:
			e.insert(ev.r)
		}
	}
}

func (e *lineEditor) insert(r rune) {
	if r == '\r' || r == '\n' {
		return
	}
	e.buf = append(e.buf, 0)
	copy(e.buf[e.cursor+1:], e.buf[e.cursor:])
	e.buf[e.cursor] = r
	e.cursor++
	e.suppress = false
	e.sel = 0
	e.historyIdx = len(e.app.lineHistory)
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
	fmt.Fprint(e.out, e.prompt, string(e.buf))
	if final {
		fmt.Fprintln(e.out)
	}
	e.drawn = false
}

func (e *lineEditor) remember() {
	line := strings.TrimSpace(string(e.buf))
	if line == "" {
		return
	}
	if n := len(e.app.lineHistory); n == 0 || e.app.lineHistory[n-1] != line {
		e.app.lineHistory = append(e.app.lineHistory, line)
	}
	e.sel = 0
	e.historyIdx = len(e.app.lineHistory)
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
	if n := e.promptLineCount() - 1; n > 0 {
		fmt.Fprintf(e.out, "\x1b[%dA", n)
	}
}

func (e *lineEditor) render() {
	e.moveToPromptStart()
	fmt.Fprint(e.out, "\r\x1b[J")
	e.drawn = true
	fmt.Fprint(e.out, e.prompt, string(e.buf))
	if len(e.menu) == 0 {
		e.position()
		return
	}
	maxRows := 7
	if e.height > 0 && e.height-6 < maxRows {
		maxRows = e.height - 6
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
	lines := 0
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
		fmt.Fprint(e.out, "\r\n\x1b[2K", prefix, label)
		lines++
	}
	footer := fmt.Sprintf("↑↓ select · Tab complete · Enter run · Esc close · %d/%d", e.sel+1, len(e.menu))
	fmt.Fprint(e.out, "\r\n\x1b[2K", e.style(ansiGray, truncateRunes(footer, e.width-2)))
	lines++
	if lines > 0 {
		fmt.Fprintf(e.out, "\x1b[%dA", lines)
	}
	e.position()
}

func (e *lineEditor) position() {
	col := e.lastPromptWidth() + e.cursor
	fmt.Fprint(e.out, "\r")
	if col > 0 {
		fmt.Fprintf(e.out, "\x1b[%dC", col)
	}
}
