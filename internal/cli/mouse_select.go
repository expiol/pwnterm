package cli

import (
	"bytes"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	ansiEnableMouseSelect  = "\x1b[?1002h\x1b[?1006h"
	ansiDisableMouseSelect = "\x1b[?1002l\x1b[?1006l"
)

type mirrorCell struct {
	ch  rune
	sgr string
}

// screenMirror maintains a 2D cell grid (rune + SGR color attributes) of the
// physical terminal screen by mirroring ANSI/CRLF bytes written to the TUI
// output writer. Dragging with the left mouse button paints a live reverse-video
// selection overlay directly on the underlying writer and copies the selected
// region to the clipboard immediately on button release.
type screenMirror struct {
	mu      sync.Mutex
	w       io.Writer
	cols    int
	rows    int
	curRow  int
	curCol  int
	saveRow int
	saveCol int
	curSGR  string
	grid    [][]mirrorCell
	escBuf  []byte
	inEsc   bool
	inOSC   bool

	hlActive bool
	hlR1     int
	hlR2     int
}

func clampMirrorDims(cols, rows int) (int, int) {
	if cols < 40 {
		cols = 100
	}
	if cols > 500 {
		cols = 500
	}
	if rows < 12 {
		rows = 30
	}
	if rows > 300 {
		rows = 300
	}
	return cols, rows
}

func newScreenMirror(w io.Writer, cols, rows int) *screenMirror {
	cols, rows = clampMirrorDims(cols, rows)
	m := &screenMirror{
		w:    w,
		cols: cols,
		rows: rows,
		grid: make([][]mirrorCell, rows),
	}
	for r := 0; r < rows; r++ {
		m.grid[r] = makeBlankRow(cols)
	}
	return m
}

func makeBlankRow(cols int) []mirrorCell {
	row := make([]mirrorCell, cols)
	for i := range row {
		row[i] = mirrorCell{ch: ' '}
	}
	return row
}

// RawWriter returns the underlying terminal writer bypassing grid mirroring
// (used for OSC 52 clipboard sequences and selection highlight overlays).
func (m *screenMirror) RawWriter() io.Writer {
	if m == nil {
		return nil
	}
	return m.w
}

// SetCursor aligns the mirror's initial cursor with the physical terminal
// cursor queried via DSR (\x1b[6n) at TUI startup (0-based row, col).
func (m *screenMirror) SetCursor(row, col int) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.curRow = min(maxInt(0, row), m.rows-1)
	m.curCol = min(maxInt(0, col), m.cols-1)
}

// Resize adapts the mirror grid when the physical terminal size changes.
func (m *screenMirror) Resize(cols, rows int) {
	if m == nil {
		return
	}
	cols, rows = clampMirrorDims(cols, rows)
	m.mu.Lock()
	defer m.mu.Unlock()
	if cols == m.cols && rows == m.rows {
		return
	}
	next := make([][]mirrorCell, rows)
	for r := 0; r < rows; r++ {
		next[r] = makeBlankRow(cols)
		if r < m.rows {
			copy(next[r], m.grid[r][:min(cols, m.cols)])
		}
	}
	m.grid = next
	m.cols = cols
	m.rows = rows
	m.curRow = min(maxInt(0, m.curRow), m.rows-1)
	m.curCol = min(maxInt(0, m.curCol), m.cols-1)
	m.hlActive = false
}

func (m *screenMirror) Write(p []byte) (int, error) {
	m.mu.Lock()
	if m.hlActive && m.w != nil {
		m.clearHighlightLocked()
	}
	m.feedLocked(string(p))
	w := m.w
	m.mu.Unlock()
	if w == nil {
		return len(p), nil
	}
	return w.Write(p)
}

func (m *screenMirror) feedLocked(s string) {
	for _, r := range s {
		if m.inOSC {
			if r == '\x07' {
				m.inOSC = false
				m.escBuf = nil
				continue
			}
			if r == '\\' && len(m.escBuf) > 0 && m.escBuf[len(m.escBuf)-1] == 0x1b {
				m.inOSC = false
				m.escBuf = nil
				continue
			}
			m.escBuf = append(m.escBuf, byte(r))
			continue
		}
		if m.inEsc {
			if len(m.escBuf) == 0 {
				switch r {
				case ']':
					m.inEsc = false
					m.inOSC = true
					m.escBuf = nil
					continue
				case '7': // DECSC save cursor
					m.saveRow, m.saveCol = m.curRow, m.curCol
					m.inEsc = false
					continue
				case '8': // DECRC restore cursor
					m.curRow = min(maxInt(0, m.saveRow), m.rows-1)
					m.curCol = min(maxInt(0, m.saveCol), m.cols-1)
					m.inEsc = false
					continue
				}
			}
			m.escBuf = append(m.escBuf, byte(r))
			if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || r == '~' || r == '`' {
				m.applyCSI(string(m.escBuf))
				m.inEsc = false
				m.escBuf = nil
			}
			continue
		}
		switch r {
		case 0x1b:
			m.inEsc = true
			m.escBuf = nil
		case '\r':
			m.curCol = 0
		case '\n':
			m.lineFeed()
		case '\b':
			if m.curCol > 0 {
				m.curCol--
			}
		default:
			if r < 0x20 {
				continue
			}
			w := runeCellWidth(r)
			if m.curCol+w > m.cols {
				m.curCol = 0
				m.lineFeed()
			}
			if m.curRow >= 0 && m.curRow < m.rows && m.curCol >= 0 && m.curCol < m.cols {
				m.grid[m.curRow][m.curCol] = mirrorCell{ch: r, sgr: m.curSGR}
				if w == 2 && m.curCol+1 < m.cols {
					m.grid[m.curRow][m.curCol+1] = mirrorCell{ch: 0, sgr: m.curSGR}
				}
				m.curCol += w
			}
		}
	}
}

func (m *screenMirror) lineFeed() {
	m.curRow++
	if m.curRow >= m.rows {
		copy(m.grid[0:], m.grid[1:])
		m.grid[m.rows-1] = makeBlankRow(m.cols)
		m.curRow = m.rows - 1
	}
}

func (m *screenMirror) applyCSI(seq string) {
	if !strings.HasPrefix(seq, "[") || len(seq) < 2 {
		return
	}
	final := seq[len(seq)-1]
	params := seq[1 : len(seq)-1]
	parseFirst := func(def int) int {
		if params == "" {
			return def
		}
		parts := strings.Split(params, ";")
		if n, err := strconv.Atoi(parts[0]); err == nil && n > 0 {
			return n
		}
		return def
	}
	switch final {
	case 'm': // SGR color/style attributes
		if strings.HasPrefix(params, "?") {
			return
		}
		if params == "" || params == "0" {
			m.curSGR = ""
			return
		}
		parts := strings.Split(params, ";")
		for _, p := range parts {
			if p == "0" || p == "" {
				m.curSGR = ""
			} else {
				m.curSGR += "\x1b[" + p + "m"
			}
		}
		if len(m.curSGR) > 64 {
			m.curSGR = "\x1b[" + params + "m"
		}
	case 'A': // Cursor Up
		m.curRow = maxInt(0, m.curRow-parseFirst(1))
	case 'B': // Cursor Down
		m.curRow = min(m.rows-1, m.curRow+parseFirst(1))
	case 'C': // Cursor Forward
		m.curCol = min(m.cols-1, m.curCol+parseFirst(1))
	case 'D': // Cursor Back
		m.curCol = maxInt(0, m.curCol-parseFirst(1))
	case 'G', '`': // Cursor Horizontal Absolute (1-based)
		m.curCol = min(maxInt(0, parseFirst(1)-1), m.cols-1)
	case 'd': // Line Position Absolute (1-based)
		m.curRow = min(maxInt(0, parseFirst(1)-1), m.rows-1)
	case 's': // Save cursor
		m.saveRow, m.saveCol = m.curRow, m.curCol
	case 'u': // Restore cursor
		m.curRow = min(maxInt(0, m.saveRow), m.rows-1)
		m.curCol = min(maxInt(0, m.saveCol), m.cols-1)
	case 'H', 'f': // Cursor Position row;col (1-based)
		row, col := 1, 1
		if params != "" {
			parts := strings.Split(params, ";")
			if n, err := strconv.Atoi(parts[0]); err == nil && n > 0 {
				row = n
			}
			if len(parts) > 1 {
				if n, err := strconv.Atoi(parts[1]); err == nil && n > 0 {
					col = n
				}
			}
		}
		m.curRow = min(maxInt(0, row-1), m.rows-1)
		m.curCol = min(maxInt(0, col-1), m.cols-1)
	case 'K': // Erase in Line
		if m.curRow >= 0 && m.curRow < m.rows {
			switch params {
			case "2":
				m.grid[m.curRow] = makeBlankRow(m.cols)
			case "1":
				for c := 0; c <= min(m.curCol, m.cols-1); c++ {
					m.grid[m.curRow][c] = mirrorCell{ch: ' '}
				}
			default:
				for c := maxInt(0, m.curCol); c < m.cols; c++ {
					m.grid[m.curRow][c] = mirrorCell{ch: ' '}
				}
			}
		}
	case 'J': // Erase in Display
		if params == "2" {
			for r := 0; r < m.rows; r++ {
				m.grid[r] = makeBlankRow(m.cols)
			}
			m.curRow, m.curCol = 0, 0
		} else {
			for c := maxInt(0, m.curCol); c < m.cols; c++ {
				m.grid[m.curRow][c] = mirrorCell{ch: ' '}
			}
			for r := m.curRow + 1; r < m.rows; r++ {
				m.grid[r] = makeBlankRow(m.cols)
			}
		}
	}
}

func (m *screenMirror) normalizeCoordsLocked(startCol, startRow, endCol, endRow int) (r1, c1, r2, c2 int) {
	r1, c1 = startRow-1, startCol-1
	r2, c2 = endRow-1, endCol-1
	if r1 > r2 || (r1 == r2 && c1 > c2) {
		r1, c1, r2, c2 = r2, c2, r1, c1
	}
	r1 = min(maxInt(0, r1), m.rows-1)
	r2 = min(maxInt(0, r2), m.rows-1)
	c1 = min(maxInt(0, c1), m.cols-1)
	c2 = min(maxInt(0, c2), m.cols-1)
	return r1, c1, r2, c2
}

// PaintSelection renders a live reverse-video selection highlight across the
// selected region directly onto the underlying terminal writer without mutating
// the mirrored cell buffer.
func (m *screenMirror) PaintSelection(startCol, startRow, endCol, endRow int) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.w == nil {
		return
	}
	r1, c1, r2, c2 := m.normalizeCoordsLocked(startCol, startRow, endCol, endRow)
	drawStart, drawEnd := r1, r2
	if m.hlActive {
		if m.hlR1 < drawStart {
			drawStart = m.hlR1
		}
		if m.hlR2 > drawEnd {
			drawEnd = m.hlR2
		}
	}
	m.hlActive = true
	m.hlR1, m.hlR2 = r1, r2

	var b bytes.Buffer
	b.WriteString("\x1b7") // save physical cursor
	for r := drawStart; r <= drawEnd; r++ {
		m.writeRowOverlayLocked(&b, r, true, r1, c1, r2, c2)
	}
	b.WriteString("\x1b[0m\x1b8") // reset SGR & restore physical cursor
	_, _ = m.w.Write(b.Bytes())
}

// ClearSelection restores all highlighted rows back to their original cell
// styles and runes.
func (m *screenMirror) ClearSelection() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.clearHighlightLocked()
}

func (m *screenMirror) clearHighlightLocked() {
	if !m.hlActive {
		return
	}
	m.hlActive = false
	if m.w == nil {
		return
	}
	var b bytes.Buffer
	b.WriteString("\x1b7")
	for r := m.hlR1; r <= m.hlR2 && r < m.rows; r++ {
		m.writeRowOverlayLocked(&b, r, false, 0, 0, 0, 0)
	}
	b.WriteString("\x1b[0m\x1b8")
	_, _ = m.w.Write(b.Bytes())
}

func (m *screenMirror) writeRowOverlayLocked(b *bytes.Buffer, r int, withSel bool, r1, c1, r2, c2 int) {
	if r < 0 || r >= m.rows {
		return
	}
	row := m.grid[r]
	lastNonBlank := -1
	for c := m.cols - 1; c >= 0; c-- {
		if row[c].ch != ' ' && row[c].ch != 0 {
			lastNonBlank = c
			if row[c].ch != 0 && runeCellWidth(row[c].ch) == 2 && c+1 < m.cols {
				lastNonBlank = c + 1
			}
			break
		}
	}
	if withSel && r >= r1 && r <= r2 {
		selEnd := m.cols - 1
		if r == r2 {
			selEnd = c2
		}
		if selEnd > lastNonBlank {
			lastNonBlank = min(selEnd, m.cols-1)
		}
	}
	fmt.Fprintf(b, "\x1b[%d;1H\x1b[0m", r+1)
	if lastNonBlank < 0 {
		b.WriteString("\x1b[K")
		return
	}
	curStyle := ""
	for c := 0; c <= lastNonBlank && c < m.cols; c++ {
		cell := row[c]
		if cell.ch == 0 {
			continue // wide-rune continuation cell
		}
		inSel := false
		if withSel && r >= r1 && r <= r2 {
			sc, ec := 0, m.cols-1
			if r == r1 {
				sc = c1
			}
			if r == r2 {
				ec = c2
			}
			inSel = c >= sc && c <= ec
		}
		wantStyle := cell.sgr
		if inSel {
			// Crisp high-contrast reverse video highlight for selected cells
			wantStyle = "\x1b[0;7m"
		}
		if wantStyle != curStyle {
			b.WriteString("\x1b[0m")
			if wantStyle != "" {
				b.WriteString(wantStyle)
			}
			curStyle = wantStyle
		}
		ch := cell.ch
		if ch == 0 {
			ch = ' '
		}
		b.WriteRune(ch)
	}
	b.WriteString("\x1b[0m\x1b[K")
}

// extractSelection returns the text between 1-based terminal coordinates
// (startCol, startRow) and (endCol, endRow).
func (m *screenMirror) extractSelection(startCol, startRow, endCol, endRow int) string {
	m.mu.Lock()
	defer m.mu.Unlock()

	r1, c1, r2, c2 := m.normalizeCoordsLocked(startCol, startRow, endCol, endRow)
	// If start or end landed on the right half of a wide CJK rune (ch == 0),
	// snap left by 1 column so the wide character is included cleanly.
	if c1 > 0 && m.grid[r1][c1].ch == 0 {
		c1--
	}

	var lines []string
	for r := r1; r <= r2; r++ {
		sc := 0
		ec := m.cols - 1
		if r == r1 {
			sc = c1
		}
		if r == r2 {
			ec = c2
		}
		var sb strings.Builder
		for c := sc; c <= ec && c < m.cols; c++ {
			ch := m.grid[r][c].ch
			if ch == 0 {
				continue // wide-char continuation cell
			}
			sb.WriteRune(ch)
		}
		lines = append(lines, strings.TrimRight(sb.String(), " "))
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
}

// queryCursorPos sends ANSI DSR (\x1b[6n) while the terminal is in raw mode and
// parses the \x1b[<row>;<col>R response (1-based). Any unrelated bytes read
// before the response are returned in leftover so keyReader never drops input.
func queryCursorPos(in io.Reader, out io.Writer, timeout time.Duration) (row, col int, leftover []byte, ok bool) {
	if in == nil || out == nil {
		return 1, 1, nil, false
	}
	if _, err := out.Write([]byte("\x1b[6n")); err != nil {
		return 1, 1, nil, false
	}
	deadline := time.Now().Add(timeout)
	var raw []byte
	var one [1]byte
	for len(raw) < 64 {
		rem := time.Until(deadline)
		if rem <= 0 {
			break
		}
		ready, err := waitReadable(in, rem)
		if err != nil || !ready {
			break
		}
		n, rerr := in.Read(one[:])
		if n > 0 {
			raw = append(raw, one[0])
			if one[0] == 'R' {
				if escIdx := bytes.LastIndex(raw, []byte("\x1b[")); escIdx >= 0 {
					body := string(raw[escIdx+2 : len(raw)-1])
					parts := strings.Split(body, ";")
					if len(parts) == 2 {
						r, e1 := strconv.Atoi(parts[0])
						c, e2 := strconv.Atoi(parts[1])
						if e1 == nil && e2 == nil && r > 0 && c > 0 {
							left := append([]byte(nil), raw[:escIdx]...)
							return r, c, left, true
						}
					}
				}
			}
		}
		if rerr != nil {
			break
		}
	}
	return 1, 1, raw, false
}

// parseSGRMouse parses an SGR mouse sequence payload "<btn;col;row" + final ('M' or 'm').
func parseSGRMouse(seq []byte, final byte) (btn, col, row int, release bool, ok bool) {
	if len(seq) < 5 || seq[0] != '<' || (final != 'M' && final != 'm') {
		return 0, 0, 0, false, false
	}
	parts := strings.Split(string(seq[1:]), ";")
	if len(parts) != 3 {
		return 0, 0, 0, false, false
	}
	b, err1 := strconv.Atoi(parts[0])
	x, err2 := strconv.Atoi(parts[1])
	y, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return 0, 0, 0, false, false
	}
	return b, x, y, final == 'm', true
}
