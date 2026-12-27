package sanitize

import (
	"fmt"
	"strings"
	"unicode"
)

const (
	repetitiveRunThreshold = 10
	repetitiveKeepHead     = 5
	repetitiveKeepTail     = 5
	repetitivePrefixRunes  = 20
)

// FoldRepetitiveLines collapses runs of >10 consecutive lines that share the
// same normalized 20-rune prefix signature (ignoring digits and ANSI/terminal
// control sequences) into the first 5 lines, `[... N similar lines omitted ...]`,
// and the last 5 lines. Inputs without such runs are returned unchanged.
func FoldRepetitiveLines(text string) string {
	if strings.Count(text, "\n") < repetitiveRunThreshold {
		return text
	}

	lines := strings.Split(text, "\n")
	if len(lines) <= repetitiveRunThreshold {
		return text
	}

	sigs := make([]string, len(lines))
	for i, line := range lines {
		sigs[i] = linePrefixSignature(line)
	}

	hasFold := false
	for i := 0; i < len(lines); {
		if sigs[i] == "" {
			i++
			continue
		}
		j := i + 1
		for j < len(lines) && sigs[j] == sigs[i] {
			j++
		}
		if j-i > repetitiveRunThreshold {
			hasFold = true
			break
		}
		i = j
	}
	if !hasFold {
		return text
	}

	out := make([]string, 0, len(lines))
	for i := 0; i < len(lines); {
		if sigs[i] == "" {
			out = append(out, lines[i])
			i++
			continue
		}
		j := i + 1
		for j < len(lines) && sigs[j] == sigs[i] {
			j++
		}
		runLen := j - i
		if runLen > repetitiveRunThreshold {
			omitted := runLen - (repetitiveKeepHead + repetitiveKeepTail)
			out = append(out, lines[i:i+repetitiveKeepHead]...)
			out = append(out, fmt.Sprintf("[... %d similar lines omitted ...]", omitted))
			out = append(out, lines[j-repetitiveKeepTail:j]...)
		} else {
			out = append(out, lines[i:j]...)
		}
		i = j
	}
	return strings.Join(out, "\n")
}

func linePrefixSignature(line string) string {
	clean := strings.ReplaceAll(line, "\r", "")
	if strings.IndexByte(clean, 0x1b) >= 0 || hasNonPrintableOrBidi(clean) {
		clean = StripTerminalControlsString(clean)
	}
	clean = strings.TrimSpace(clean)
	if clean == "" {
		return ""
	}

	var sig [repetitivePrefixRunes]rune
	n := 0
	prevSpace := false
	hasNonDigit := false
	for _, r := range clean {
		if unicode.IsDigit(r) {
			continue
		}
		if unicode.IsSpace(r) {
			if n > 0 && !prevSpace {
				sig[n] = ' '
				n++
				prevSpace = true
				if n >= repetitivePrefixRunes {
					break
				}
			}
			continue
		}
		hasNonDigit = true
		prevSpace = false
		sig[n] = r
		n++
		if n >= repetitivePrefixRunes {
			break
		}
	}
	if !hasNonDigit && n == 0 {
		return "\x00digits"
	}
	return string(sig[:n])
}

func hasNonPrintableOrBidi(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x20 && b != '\t' {
			return true
		}
		if b >= 0x7f {
			return true
		}
	}
	return false
}
