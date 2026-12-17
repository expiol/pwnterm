package cli

import (
	"io"
	"strconv"
	"strings"
	"sync"
)

const (
	ansiEnableMouseSelect  = "\x1b[?1002h\x1b[?1006h"
	ansiDisableMouseSelect = "\x1b[?1002l\x1b[?1006l"
)

// screenMirror maintains a lightweight 2D rune grid of the visible terminal
// viewport by mirroring ANSI/CRLF bytes written to the TUI output writer. When
// mouse drag-to-copy mode (/mouse or Alt+M) is enabled, releasing a drag
// extracts the selected region from this mirror and copies it via OSC 52 +
// native clipboard.
type screenMirror struct {
	mu     sync.Mutex
	w      io.Writer
	cols   int
	rows   int
	curRow int
	curCol int
	grid   [][]rune
	escBuf []byte
	inEsc  bool
	inOSC  bool
}

func newScreenMirror(w io.Writer, cols, rows int) *screenMirror {
	if cols < 40 {
		cols = 100
	}
	if cols > 220 {
		cols = 220
	}
	if rows < 12 {
		rows = 30
	}
	if rows > 120 {
		rows = 120
	}
	m := &screenMirror{
		w:    w,
		cols: cols,
		rows: rows,
		grid: make([][]rune, rows),
	}
	for r := 0; r < rows; r++ {
		m.grid[r] = makeBlankRow(cols)
	}
	return m
}

func makeBlankRow(cols int) []rune {
	row := make([]rune, cols)
	for i := range row {
		row[i] = ' '
	}
	return row
}

func (m *screenMirror) Write(p []byte) (int, error) {
	m.feed(string(p))
	if m.w == nil {
		return len(p), nil
	}
	return m.w.Write(p)
}

func (m *screenMirror) feed(s string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	for _, r := range s {
		if m.inOSC {
			// OSC sequences end on BEL (\x07) or ST (\x1b\\)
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
			m.escBuf = append(m.escBuf, byte(r))
			if len(m.escBuf) == 1 && r == ']' {
				m.inEsc = false
				m.inOSC = true
				m.escBuf = nil
				continue
			}
			if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || r == '~' {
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
			if m.curCol >= m.cols {
				m.curCol = 0
				m.lineFeed()
			}
			if m.curRow >= 0 && m.curRow < m.rows && m.curCol >= 0 && m.curCol < m.cols {
				m.grid[m.curRow][m.curCol] = r
				w := runeCellWidth(r)
				if w == 2 && m.curCol+1 < m.cols {
					m.grid[m.curRow][m.curCol+1] = 0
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
	case 'A': // Cursor Up
		m.curRow -= parseFirst(1)
		if m.curRow < 0 {
			m.curRow = 0
		}
	case 'B': // Cursor Down
		m.curRow += parseFirst(1)
		if m.curRow >= m.rows {
			m.curRow = m.rows - 1
		}
	case 'C': // Cursor Forward
		m.curCol += parseFirst(1)
		if m.curCol >= m.cols {
			m.curCol = m.cols - 1
		}
	case 'D': // Cursor Back
		m.curCol -= parseFirst(1)
		if m.curCol < 0 {
			m.curCol = 0
		}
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
			if params == "2" {
				for c := 0; c < m.cols; c++ {
					m.grid[m.curRow][c] = ' '
				}
			} else {
				for c := maxInt(0, m.curCol); c < m.cols; c++ {
					m.grid[m.curRow][c] = ' '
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
				m.grid[m.curRow][c] = ' '
			}
			for r := m.curRow + 1; r < m.rows; r++ {
				m.grid[r] = makeBlankRow(m.cols)
			}
		}
	}
}

// extractSelection returns the text between 1-based terminal coordinates
// (startCol, startRow) and (endCol, endRow).
func (m *screenMirror) extractSelection(startCol, startRow, endCol, endRow int) string {
	m.mu.Lock()
	defer m.mu.Unlock()

	r1, c1 := startRow-1, startCol-1
	r2, c2 := endRow-1, endCol-1
	if r1 > r2 || (r1 == r2 && c1 > c2) {
		r1, c1, r2, c2 = r2, c2, r1, c1
	}
	r1 = min(maxInt(0, r1), m.rows-1)
	r2 = min(maxInt(0, r2), m.rows-1)
	c1 = min(maxInt(0, c1), m.cols-1)
	c2 = min(maxInt(0, c2), m.cols-1)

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
			ch := m.grid[r][c]
			if ch == 0 {
				continue // wide-char continuation cell
			}
			sb.WriteRune(ch)
		}
		lines = append(lines, strings.TrimRight(sb.String(), " "))
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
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
