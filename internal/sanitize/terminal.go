// Package sanitize contains shared, dependency-free sanitizers for untrusted
// target data before it enters the model context or a terminal renderer.
package sanitize

import (
	"strings"
	"unicode/utf8"
)

const (
	// maxOSCSequenceBytes is a hard cap for a single OSC sequence. Terminal
	// escape sequences are tiny in legitimate use; an unterminated multi-
	// kilobyte OSC is either a broken stream or a memory-exhaustion attempt.
	maxOSCSequenceBytes = 8 * 1024
	// maxControlStringBytes caps DCS/SOS/PM/APC strings (we never buffer their
	// payload, but the cap ensures recovery from an unterminated string).
	maxControlStringBytes  = 64 * 1024
	maxCSISequenceBytes    = 256
	maxEscapeIntermediates = 16
)

type scanState uint8

const (
	stateGround scanState = iota
	stateEscape
	stateEscapeIntermediate
	stateOSC
	stateOSCStringEscape
	stateControlString
	stateControlStringEscape
	stateCSI
)

// StreamSanitizer is a stateful terminal byte stream filter. It correctly
// handles escape sequences, OSC/DCS/PM/APC strings and UTF-8 runes split across
// arbitrary chunk boundaries (including one byte per call). It strips:
//
//   - OSC sequences (ESC ] ... BEL / ST), including OSC 52 clipboard
//     read/write, OSC 0/1/2 title spoofing and OSC 8 disguised hyperlinks;
//   - DCS / SOS / PM / APC control strings;
//   - CSI color/cursor/erase sequences and single-character escapes;
//   - dangerous C0/C1 controls (newlines and tabs are preserved);
//   - bidi override / isolate characters used for display spoofing.
//
// Carriage returns are normalized to "\n" and CRLF is collapsed to a single
// newline so model/terminal output stays readable across chunks.
type StreamSanitizer struct {
	state            scanState
	seqLen           int
	escIntermediates int

	utf8Buf  [utf8.UTFMax]byte
	utf8Len  int
	utf8Need int

	lastWasCR bool
}

// NewStreamSanitizer returns a sanitizer positioned at ground state.
func NewStreamSanitizer() *StreamSanitizer {
	return &StreamSanitizer{}
}

// Reset returns the sanitizer to its initial ground state.
func (s *StreamSanitizer) Reset() {
	*s = StreamSanitizer{}
}

// Feed consumes a chunk of raw terminal bytes and returns the safe text
// produced by this chunk. Stateful sequence/UTF-8 parsing carries over to the
// next call. Incomplete UTF-8 bytes or escape sequences at chunk boundaries
// are held until completed (or dropped by Flush).
func (s *StreamSanitizer) Feed(p []byte) string {
	var out strings.Builder
	out.Grow(len(p))
	for _, b := range p {
		s.feedByte(b, &out)
	}
	return out.String()
}

// WriteString is a convenience wrapper around Feed for string input.
func (s *StreamSanitizer) WriteString(text string) string {
	return s.Feed([]byte(text))
}

// Sanitize is an alias for Feed.
func (s *StreamSanitizer) Sanitize(p []byte) string {
	return s.Feed(p)
}

// Process is an alias for Feed.
func (s *StreamSanitizer) Process(p []byte) string {
	return s.Feed(p)
}

// Flush discards any incomplete trailing escape/UTF-8 state. It returns an
// empty string: complete text was already emitted by Feed, and unfinished
// control sequences must never be surfaced.
func (s *StreamSanitizer) Flush() string {
	s.state = stateGround
	s.seqLen = 0
	s.escIntermediates = 0
	s.utf8Len = 0
	s.utf8Need = 0
	s.lastWasCR = false
	return ""
}

// StripTerminalControls sanitizes a complete byte slice in one call.
func StripTerminalControls(b []byte) string {
	s := NewStreamSanitizer()
	return s.Feed(b) + s.Flush()
}

// StripTerminalControlsString sanitizes a string in one call.
func StripTerminalControlsString(text string) string {
	return StripTerminalControls([]byte(text))
}

func (s *StreamSanitizer) feedByte(b byte, out *strings.Builder) {
	switch s.state {
	case stateGround:
		s.feedGroundByte(b, out)
	case stateEscape:
		s.feedEscapeByte(b, out)
	case stateEscapeIntermediate:
		s.feedEscapeIntermediateByte(b, out)
	case stateCSI:
		s.feedCSIByte(b, out)
	case stateOSC:
		s.feedOSCByte(b)
	case stateOSCStringEscape:
		s.feedOSCStringEscapeByte(b)
	case stateControlString:
		s.feedControlStringByte(b)
	case stateControlStringEscape:
		s.feedControlStringEscapeByte(b)
	default:
		s.state = stateGround
	}
}

func (s *StreamSanitizer) feedGroundByte(b byte, out *strings.Builder) {
	if s.lastWasCR {
		s.lastWasCR = false
		if b == '\n' {
			// CRLF -> single LF (the LF was already emitted for CR).
			return
		}
	}

	if b == '\r' {
		s.utf8Len = 0
		s.utf8Need = 0
		out.WriteByte('\n')
		s.lastWasCR = true
		return
	}

	if b < 0x80 {
		if s.utf8Len != 0 {
			// Invalid UTF-8 sequence interrupted by an ASCII byte.
			s.utf8Len = 0
			s.utf8Need = 0
		}
		switch b {
		case '\n', '\t':
			out.WriteByte(b)
		case 0x1b:
			s.state = stateEscape
			s.seqLen = 0
			s.escIntermediates = 0
		case 0x7f:
			// DEL is a control character; drop it.
		default:
			if b < 0x20 {
				// Dangerous C0 control (BEL, BS, VT, FF, etc.). Drop.
				return
			}
			out.WriteByte(b)
		}
		return
	}

	// Non-ASCII byte: decode UTF-8 incrementally so multibyte runes (e.g.
	// Chinese text) survive chunk splits and C1 controls are stripped as runes
	// rather than corrupting valid UTF-8 continuation bytes.
	if s.utf8Len == 0 {
		need := utf8SequenceLen(b)
		if need == 0 {
			s.handleRawC1OrInvalid(b)
			return
		}
		s.utf8Buf[0] = b
		s.utf8Len = 1
		s.utf8Need = need
		return
	}

	if b >= 0x80 && b <= 0xbf {
		s.utf8Buf[s.utf8Len] = b
		s.utf8Len++
		if s.utf8Len < s.utf8Need {
			return
		}
		r, size := utf8.DecodeRune(s.utf8Buf[:s.utf8Len])
		s.utf8Len = 0
		s.utf8Need = 0
		if r == utf8.RuneError && size <= 1 {
			return
		}
		s.emitRune(r, out)
		return
	}

	// Current byte is not a continuation byte; discard the incomplete rune and
	// reprocess this byte in ground state.
	s.utf8Len = 0
	s.utf8Need = 0
	s.feedGroundByte(b, out)
}

func utf8SequenceLen(b byte) int {
	switch {
	case b >= 0xc2 && b <= 0xdf:
		return 2
	case b >= 0xe0 && b <= 0xef:
		return 3
	case b >= 0xf0 && b <= 0xf4:
		return 4
	default:
		return 0
	}
}

func (s *StreamSanitizer) handleRawC1OrInvalid(b byte) {
	switch b {
	case 0x9b: // 8-bit CSI
		s.state = stateCSI
		s.seqLen = 0
	case 0x9d: // 8-bit OSC
		s.state = stateOSC
		s.seqLen = 0
	case 0x90, 0x98, 0x9e, 0x9f: // 8-bit DCS/SOS/PM/APC
		s.state = stateControlString
		s.seqLen = 0
	default:
		// Other raw C1 bytes (including ST) or invalid UTF-8 bytes are dropped.
	}
}

func (s *StreamSanitizer) emitRune(r rune, out *strings.Builder) {
	switch {
	case r == 0x9b: // UTF-8 encoded C1 CSI (U+009B)
		s.state = stateCSI
		s.seqLen = 0
	case r == 0x9d: // C1 OSC
		s.state = stateOSC
		s.seqLen = 0
	case r == 0x90 || r == 0x98 || r == 0x9e || r == 0x9f:
		s.state = stateControlString
		s.seqLen = 0
	case r == 0x9c:
		// C1 ST outside a string has no visible output.
	case r >= 0x80 && r <= 0x9f:
		// Other C1 control characters are dropped.
	case isDangerousBidi(r):
		// Bidi overrides/isolates allow visual spoofing of commands/URLs.
	default:
		out.WriteRune(r)
	}
}

func isDangerousBidi(r rune) bool {
	if r >= 0x202a && r <= 0x202e { // LRE, RLE, PDF, LRO, RLO
		return true
	}
	if r >= 0x2066 && r <= 0x2069 { // LRI, RLI, FSI, PDI
		return true
	}
	switch r {
	case 0x200e, 0x200f, 0x061c: // LRM, RLM, ALM
		return true
	}
	return false
}

func (s *StreamSanitizer) feedEscapeByte(b byte, out *strings.Builder) {
	switch b {
	case '[':
		s.state = stateCSI
		s.seqLen = 0
	case ']':
		s.state = stateOSC
		s.seqLen = 0
	case 'P', 'X', '^', '_':
		s.state = stateControlString
		s.seqLen = 0
	case 0x1b:
		// Consecutive ESC: stay in escape state.
	case '\\':
		// ST at ground has no effect.
		s.state = stateGround
	default:
		switch {
		case b >= 0x20 && b <= 0x2f:
			s.escIntermediates = 1
			s.state = stateEscapeIntermediate
		case b == '\n' || b == '\r' || b == '\t':
			s.state = stateGround
			s.feedGroundByte(b, out)
		case b >= 0x80:
			s.state = stateGround
			s.feedGroundByte(b, out)
		default:
			// Single-character escape (e.g. ESC c, ESC 7, ESC 8): consume both.
			s.state = stateGround
		}
	}
}

func (s *StreamSanitizer) feedEscapeIntermediateByte(b byte, out *strings.Builder) {
	switch {
	case b == 0x1b:
		s.state = stateEscape
		s.escIntermediates = 0
	case b >= 0x20 && b <= 0x2f:
		s.escIntermediates++
		if s.escIntermediates > maxEscapeIntermediates {
			s.state = stateGround
			s.escIntermediates = 0
		}
	case b >= 0x30 && b <= 0x7e:
		s.state = stateGround
		s.escIntermediates = 0
	case b == '\n' || b == '\r' || b == '\t':
		s.state = stateGround
		s.escIntermediates = 0
		s.feedGroundByte(b, out)
	case b >= 0x80:
		s.state = stateGround
		s.escIntermediates = 0
		s.feedGroundByte(b, out)
	default:
		s.state = stateGround
		s.escIntermediates = 0
	}
}

func (s *StreamSanitizer) feedCSIByte(b byte, out *strings.Builder) {
	if b == 0x1b {
		s.state = stateEscape
		s.seqLen = 0
		return
	}
	if b >= 0x40 && b <= 0x7e {
		// Final byte: complete CSI sequence, strip it.
		s.state = stateGround
		s.seqLen = 0
		return
	}
	if b == '\n' || b == '\r' || b == '\t' {
		// Malformed/truncated CSI: recover and preserve whitespace.
		s.state = stateGround
		s.seqLen = 0
		s.feedGroundByte(b, out)
		return
	}
	s.seqLen++
	if s.seqLen > maxCSISequenceBytes {
		// Abort runaway/malformed CSI and recover to ground.
		s.state = stateGround
		s.seqLen = 0
	}
}

func (s *StreamSanitizer) feedOSCByte(b byte) {
	switch b {
	case 0x07: // BEL terminates OSC
		s.state = stateGround
		s.seqLen = 0
		return
	case 0x1b:
		s.state = stateOSCStringEscape
		return
	}
	s.seqLen++
	if s.seqLen > maxOSCSequenceBytes {
		// Hard cap reached: drop the oversized unterminated OSC and recover.
		s.state = stateGround
		s.seqLen = 0
	}
}

func (s *StreamSanitizer) feedOSCStringEscapeByte(b byte) {
	switch b {
	case '\\': // ESC \ (ST) terminates OSC
		s.state = stateGround
		s.seqLen = 0
	case 0x1b:
		// Another ESC; remain expecting ST.
	case 0x07:
		s.state = stateGround
		s.seqLen = 0
	default:
		// ESC was part of the payload (not ST). Continue OSC accounting.
		s.state = stateOSC
		s.seqLen += 2
		if s.seqLen > maxOSCSequenceBytes {
			s.state = stateGround
			s.seqLen = 0
		}
	}
}

func (s *StreamSanitizer) feedControlStringByte(b byte) {
	if b == 0x1b {
		s.state = stateControlStringEscape
		return
	}
	s.seqLen++
	if s.seqLen > maxControlStringBytes {
		s.state = stateGround
		s.seqLen = 0
	}
}

func (s *StreamSanitizer) feedControlStringEscapeByte(b byte) {
	switch b {
	case '\\':
		s.state = stateGround
		s.seqLen = 0
	case 0x1b:
		// Stay expecting ST.
	default:
		s.state = stateControlString
		s.seqLen += 2
		if s.seqLen > maxControlStringBytes {
			s.state = stateGround
			s.seqLen = 0
		}
	}
}
