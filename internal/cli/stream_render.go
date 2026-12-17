package cli

import (
	"bytes"
	"strings"
	"unicode/utf8"
)

// markdownStream incrementally formats streaming Markdown text line-by-line
// using the same rich terminal renderer as completed messages, while exposing
// the unfinished trailing line for live token-by-token preview.
type markdownStream struct {
	u            *ui
	width        int
	color        bool
	started      bool
	inFence      bool
	diffFence    bool
	tableBuf     []string
	pending      strings.Builder
	committedBuf bytes.Buffer
	totalChars   int
}

func newMarkdownStream(u *ui) *markdownStream {
	w := termWidth()
	if w < 40 {
		w = 40
	}
	if w > 96 {
		w = 96
	}
	color := false
	if u != nil {
		color = u.color
	}
	return &markdownStream{
		u:     u,
		width: w,
		color: color,
	}
}

func (m *markdownStream) TotalChars() int {
	return m.totalChars
}

// Feed ingests an incremental text delta. Completed lines (ending in '\n') are
// formatted into the committed buffer; any trailing partial line remains in
// pending for live preview until completed or flushed.
func (m *markdownStream) Feed(delta string) {
	if delta == "" {
		return
	}
	delta = strings.ReplaceAll(delta, "\r\n", "\n")
	m.totalChars += utf8.RuneCountInString(delta)

	for len(delta) > 0 {
		nl := strings.IndexByte(delta, '\n')
		if nl < 0 {
			m.pending.WriteString(delta)
			return
		}
		m.pending.WriteString(delta[:nl])
		line := m.pending.String()
		m.pending.Reset()
		m.commitLine(line)
		delta = delta[nl+1:]
	}
}

func (m *markdownStream) commitLine(line string) {
	if !m.started {
		// Skip leading empty blank lines before real content starts, then emit
		// one clean leading newline before the assistant turn block.
		if strings.TrimSpace(line) == "" && !m.inFence {
			return
		}
		m.started = true
		m.committedBuf.WriteByte('\n')
	}
	if !m.color || m.u == nil {
		m.committedBuf.WriteString(line)
		m.committedBuf.WriteByte('\n')
		return
	}

	subUI := &ui{
		out:         &m.committedBuf,
		color:       m.u.color,
		interactive: m.u.interactive,
	}
	subUI.formatMarkdownLine(line, m.width, &m.inFence, &m.diffFence, &m.tableBuf)
}

// TakeCommitted drains formatted output ready to be permanently printed into
// terminal scrollback.
func (m *markdownStream) TakeCommitted() string {
	if m.committedBuf.Len() == 0 {
		return ""
	}
	s := m.committedBuf.String()
	m.committedBuf.Reset()
	return s
}

// PendingPreview returns a single-line styled preview of the active unfinished
// line so operators see tokens appear word-by-word before '\n' arrives.
func (m *markdownStream) PendingPreview(maxCols int) string {
	raw := m.pending.String()
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	if maxCols < 16 {
		maxCols = 16
	}
	trimmed := strings.ReplaceAll(raw, "\t", "  ")
	if displayWidth(trimmed) > maxCols {
		// Show the active tail of very long lines so the streaming cursor stays visible.
		runes := []rune(trimmed)
		w := 0
		start := len(runes)
		for start > 0 {
			rw := runeCellWidth(runes[start-1])
			if w+rw > maxCols-1 {
				break
			}
			w += rw
			start--
		}
		trimmed = "…" + string(runes[start:])
	}
	if !m.color || m.u == nil {
		return trimmed
	}
	if m.inFence {
		return m.u.gray("│ ") + m.u.cyan(trimmed)
	}
	return m.u.cyan(trimmed)
}

// Flush finalizes any trailing partial line, open Markdown table, or unclosed
// code fence and returns the remaining formatted scrollback text.
func (m *markdownStream) Flush() string {
	if m.pending.Len() > 0 {
		line := m.pending.String()
		m.pending.Reset()
		m.commitLine(line)
	}
	if m.color && m.u != nil {
		subUI := &ui{
			out:         &m.committedBuf,
			color:       m.u.color,
			interactive: m.u.interactive,
		}
		if len(m.tableBuf) > 0 {
			subUI.renderMarkdownTable(m.tableBuf, m.width)
			m.tableBuf = nil
		}
		if m.inFence {
			m.inFence = false
			m.diffFence = false
			m.committedBuf.WriteString(subUI.gray("╰"+strings.Repeat("─", maxInt(8, m.width-3))) + "\n")
		}
	}
	return m.TakeCommitted()
}
