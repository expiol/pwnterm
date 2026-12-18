package cli

import (
	"fmt"
	"regexp"
	"strings"
)

var (
	mdLinkRe   = regexp.MustCompile(`\[([^\]]+)\]\((https?://[^\s)]+|file://[^\s)]+)\)`)
	bareURLRe  = regexp.MustCompile(`https?://[^\s<>()"\x60\]]+`)
	inlineCode = regexp.MustCompile("`([^`]+)`")
	boldStarRe = regexp.MustCompile(`\*\*([^*]+)\*\*`)
)

const ansiUnderline = "\x1b[4m"

// osc8Link wraps visible text in an OSC 8 terminal hyperlink escape sequence
// supported by iTerm2, Ghostty, WezTerm, Kitty, VS Code and macOS Terminal
// (Cmd+Click / Ctrl+Click to open).
func osc8Link(targetURL, label string, enable bool) string {
	if !enable || strings.TrimSpace(targetURL) == "" {
		return label
	}
	return "\x1b]8;;" + targetURL + "\x1b\\" + ansiBlue + ansiUnderline + label + ansiReset + "\x1b]8;;\x1b\\"
}

// extractMarkdownSnippetsAndLinks scans assistant text for fenced code blocks
// and HTTP(S) URLs so Ctrl+Y (/copy) and Ctrl+O (/open) work immediately.
func extractMarkdownSnippetsAndLinks(text string) (codeBlocks []string, links []recordedLink) {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	inFence := false
	var curBlock []string
	seenURL := map[string]bool{}
	addURL := func(u, label string) {
		u = strings.TrimRight(strings.TrimSpace(u), ".,;:!?)")
		if u == "" || seenURL[u] {
			return
		}
		seenURL[u] = true
		links = append(links, recordedLink{URL: u, Label: label})
	}

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			if inFence {
				if block := strings.TrimSpace(strings.Join(curBlock, "\n")); block != "" {
					codeBlocks = append(codeBlocks, block)
				}
				curBlock = nil
				inFence = false
			} else {
				inFence = true
				curBlock = nil
			}
			continue
		}
		if inFence {
			curBlock = append(curBlock, line)
		}
		for _, m := range mdLinkRe.FindAllStringSubmatch(line, -1) {
			if len(m) == 3 {
				addURL(m[2], m[1])
			}
		}
		for _, u := range bareURLRe.FindAllString(line, -1) {
			addURL(u, "")
		}
	}
	return codeBlocks, links
}

// renderRichMarkdown styles GitHub-flavored Markdown into a structured terminal
// layout (headings with visual hierarchy, bordered code cards, aligned tables,
// blockquotes, severity badges, inline code & OSC 8 clickable hyperlinks).
func (u *ui) renderRichMarkdown(text string) {
	width := termWidth()
	if width < 40 {
		width = 40
	}
	if width > 96 {
		width = 96
	}

	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	inFence := false
	diffFence := false
	var tableBuf []string

	for _, line := range lines {
		u.formatMarkdownLine(line, width, &inFence, &diffFence, &tableBuf)
	}
	if len(tableBuf) > 0 {
		u.renderMarkdownTable(tableBuf, width)
	}
	if inFence {
		fmt.Fprintln(u.out, u.gray("╰"+strings.Repeat("─", maxInt(8, width-3))))
	}
}

func (u *ui) formatMarkdownLine(line string, width int, inFence, diffFence *bool, tableBuf *[]string) {
	flushTable := func() {
		if len(*tableBuf) == 0 {
			return
		}
		u.renderMarkdownTable(*tableBuf, width)
		*tableBuf = nil
	}

	trimmed := strings.TrimSpace(line)

	if strings.HasPrefix(trimmed, "```") {
		flushTable()
		if !*inFence {
			fenceLang := strings.TrimSpace(strings.TrimPrefix(trimmed, "```"))
			lowerLang := strings.ToLower(fenceLang)
			*diffFence = lowerLang == "diff" || lowerLang == "patch"
			*inFence = true
			badge := fenceLang
			if badge == "" {
				badge = "code"
			}
			ruleLen := width - 7 - displayWidth(badge)
			if ruleLen < 4 {
				ruleLen = 4
			}
			fmt.Fprintf(u.out, "%s%s%s\n",
				u.gray("╭─ "),
				u.bold(u.magenta(badge)),
				u.gray(" "+strings.Repeat("─", ruleLen)),
			)
		} else {
			*inFence = false
			*diffFence = false
			fmt.Fprintln(u.out, u.gray("╰"+strings.Repeat("─", maxInt(8, width-3))))
		}
		return
	}

	if *inFence {
		if *diffFence {
			fmt.Fprintln(u.out, u.gray("│ ")+colorDiffLine(u, line))
		} else {
			fmt.Fprintln(u.out, u.gray("│ ")+u.cyan(line))
		}
		return
	}

	// Markdown pipe table row buffering
	if strings.HasPrefix(trimmed, "|") && strings.HasSuffix(trimmed, "|") && strings.Count(trimmed, "|") >= 2 {
		*tableBuf = append(*tableBuf, trimmed)
		return
	}
	flushTable()

	// Horizontal rule
	if trimmed == "---" || trimmed == "***" || trimmed == "___" {
		fmt.Fprintln(u.out, u.gray(strings.Repeat("─", maxInt(12, width-4))))
		return
	}

	// Headings: visual hierarchy without raw '#' clutter
	if strings.HasPrefix(trimmed, "#") {
		level := 0
		for level < len(trimmed) && trimmed[level] == '#' {
			level++
		}
		if level <= 6 && len(trimmed) > level && trimmed[level] == ' ' {
			headingText := u.renderInlineMarkdown(strings.TrimSpace(trimmed[level+1:]))
			switch level {
			case 1:
				plainW := displayWidth(stripANSI(headingText))
				barW := maxInt(plainW+2, min(width-4, 48))
				fmt.Fprintf(u.out, "\n%s %s\n%s\n",
					u.cyan("▌"),
					u.bold(u.cyan(headingText)),
					u.gray(strings.Repeat("━", barW)),
				)
			case 2:
				fmt.Fprintf(u.out, "\n%s %s\n", u.cyan("▎"), u.bold(u.cyan(headingText)))
			case 3:
				fmt.Fprintf(u.out, "%s %s\n", u.magenta("▸"), u.bold(headingText))
			default:
				fmt.Fprintf(u.out, "  %s\n", u.bold(headingText))
			}
			return
		}
	}

	// Blockquote
	if strings.HasPrefix(trimmed, "> ") || trimmed == ">" {
		quoteBody := strings.TrimSpace(strings.TrimPrefix(trimmed, ">"))
		fmt.Fprintf(u.out, "  %s %s\n", u.cyan("┃"), u.gray(u.renderInlineMarkdown(quoteBody)))
		return
	}

	// Checkboxes & Bullet Lists
	indentLen := len(line) - len(strings.TrimLeft(line, " \t"))
	indent := strings.Repeat(" ", min(indentLen, 12))
	switch {
	case strings.HasPrefix(trimmed, "- [x] "), strings.HasPrefix(trimmed, "- [X] "):
		body := u.renderInlineMarkdown(trimmed[6:])
		fmt.Fprintf(u.out, "%s  %s %s\n", indent, u.green("✓"), body)
	case strings.HasPrefix(trimmed, "- [ ] "):
		body := u.renderInlineMarkdown(trimmed[6:])
		fmt.Fprintf(u.out, "%s  %s %s\n", indent, u.gray("☐"), body)
	case strings.HasPrefix(trimmed, "- "), strings.HasPrefix(trimmed, "* "):
		body := u.renderInlineMarkdown(trimmed[2:])
		fmt.Fprintf(u.out, "%s  %s %s\n", indent, u.cyan("•"), body)
	default:
		fmt.Fprintln(u.out, u.renderInlineMarkdown(line))
	}
}

func isTableSeparatorRow(cells []string) bool {
	if len(cells) == 0 {
		return false
	}
	for _, c := range cells {
		clean := strings.Trim(strings.TrimSpace(c), ":-")
		if clean != "" {
			return false
		}
	}
	return true
}

func splitTableRow(row string) []string {
	row = strings.TrimSpace(row)
	row = strings.TrimPrefix(row, "|")
	row = strings.TrimSuffix(row, "|")
	raw := strings.Split(row, "|")
	out := make([]string, len(raw))
	for i, cell := range raw {
		out[i] = strings.TrimSpace(cell)
	}
	return out
}

func (u *ui) renderMarkdownTable(rawRows []string, maxWidth int) {
	var rows [][]string
	hasHeader := false
	for idx, raw := range rawRows {
		cells := splitTableRow(raw)
		if isTableSeparatorRow(cells) {
			if idx == 1 {
				hasHeader = true
			}
			continue
		}
		rows = append(rows, cells)
	}
	if len(rows) == 0 {
		return
	}
	cols := 0
	for _, r := range rows {
		if len(r) > cols {
			cols = len(r)
		}
	}
	if cols == 0 {
		return
	}

	natWidths := make([]int, cols)
	for _, r := range rows {
		for cIdx := 0; cIdx < cols && cIdx < len(r); cIdx++ {
			w := displayWidth(stripMarkdownSyntax(r[cIdx]))
			if w > natWidths[cIdx] {
				natWidths[cIdx] = w
			}
		}
	}

	colCaps := make([]int, cols)
	totalContent := 0
	for cIdx, w := range natWidths {
		if w < 1 {
			w = 1
		}
		colCaps[cIdx] = w
		totalContent += w
	}
	contentBudget := maxWidth - (3*cols + 1) - 1
	minColFloor := 6
	if contentBudget < cols*minColFloor {
		minColFloor = maxInt(3, contentBudget/maxInt(1, cols))
	}
	for totalContent > contentBudget {
		widestIdx := -1
		widestVal := minColFloor
		for cIdx, w := range colCaps {
			if w > widestVal {
				widestVal = w
				widestIdx = cIdx
			}
		}
		if widestIdx < 0 {
			break
		}
		colCaps[widestIdx]--
		totalContent--
	}

	colWidths := make([]int, cols)
	rendered := make([][]string, len(rows))
	plainWidths := make([][]int, len(rows))

	for rIdx, r := range rows {
		rendered[rIdx] = make([]string, cols)
		plainWidths[rIdx] = make([]int, cols)
		for cIdx := 0; cIdx < cols; cIdx++ {
			cell := ""
			if cIdx < len(r) {
				cell = r[cIdx]
			}
			cellCap := colCaps[cIdx]
			cleanPlain := stripMarkdownSyntax(cell)
			plain := fitDisplay(cleanPlain, cellCap)
			var styled string
			if displayWidth(cleanPlain) > cellCap {
				styled = plain
			} else {
				styled = u.renderInlineMarkdown(cell)
			}
			if rIdx == 0 && hasHeader {
				styled = u.bold(u.cyan(plain))
			}
			w := displayWidth(stripANSI(styled))
			if w > cellCap {
				styled = fitDisplay(stripANSI(styled), cellCap)
				if rIdx == 0 && hasHeader {
					styled = u.bold(u.cyan(styled))
				}
				w = displayWidth(stripANSI(styled))
			}
			rendered[rIdx][cIdx] = styled
			plainWidths[rIdx][cIdx] = w
			if w > colWidths[cIdx] {
				colWidths[cIdx] = w
			}
		}
	}

	buildBorder := func(left, mid, right string) string {
		parts := make([]string, cols)
		for i, w := range colWidths {
			parts[i] = strings.Repeat("─", w+2)
		}
		return u.gray(left + strings.Join(parts, mid) + right)
	}

	fmt.Fprintln(u.out, buildBorder("┌", "┬", "┐"))
	for rIdx, r := range rendered {
		var line strings.Builder
		line.WriteString(u.gray("│"))
		for cIdx := 0; cIdx < cols; cIdx++ {
			pad := colWidths[cIdx] - plainWidths[rIdx][cIdx]
			if pad < 0 {
				pad = 0
			}
			line.WriteString(" " + r[cIdx] + strings.Repeat(" ", pad) + " " + u.gray("│"))
		}
		fmt.Fprintln(u.out, line.String())
		if rIdx == 0 && hasHeader && len(rendered) > 1 {
			fmt.Fprintln(u.out, buildBorder("├", "┼", "┤"))
		}
	}
	fmt.Fprintln(u.out, buildBorder("└", "┴", "┘"))
}

func stripMarkdownSyntax(s string) string {
	s = mdLinkRe.ReplaceAllString(s, "$1")
	s = strings.ReplaceAll(s, "**", "")
	s = strings.ReplaceAll(s, "`", "")
	return s
}

func (u *ui) renderInlineMarkdown(line string) string {
	if !u.color || line == "" {
		return line
	}
	// 1. Protect inline code spans with placeholders first so URLs/stars inside
	// backticks stay literal.
	var codeSpans []string
	out := inlineCode.ReplaceAllStringFunc(line, func(m string) string {
		inner := strings.Trim(m, "`")
		idx := len(codeSpans)
		codeSpans = append(codeSpans, u.cyan(u.bold(inner)))
		return fmt.Sprintf("\x00CODE%d\x00", idx)
	})

	// 2. Markdown [label](url) -> OSC 8 clickable hyperlink
	var linkSpans []string
	out = mdLinkRe.ReplaceAllStringFunc(out, func(m string) string {
		parts := mdLinkRe.FindStringSubmatch(m)
		if len(parts) != 3 {
			return m
		}
		idx := len(linkSpans)
		linkSpans = append(linkSpans, osc8Link(parts[2], parts[1], u.color))
		return fmt.Sprintf("\x00LINK%d\x00", idx)
	})

	// 3. Bare http(s):// URLs -> OSC 8 clickable hyperlink
	out = bareURLRe.ReplaceAllStringFunc(out, func(raw string) string {
		clean := strings.TrimRight(raw, ".,;:!?)")
		suffix := raw[len(clean):]
		idx := len(linkSpans)
		linkSpans = append(linkSpans, osc8Link(clean, clean, u.color))
		return fmt.Sprintf("\x00LINK%d\x00%s", idx, suffix)
	})

	// 4. Bold **text**
	out = boldStarRe.ReplaceAllStringFunc(out, func(m string) string {
		inner := strings.TrimSuffix(strings.TrimPrefix(m, "**"), "**")
		return u.bold(inner)
	})

	// 5. Severity badges ([CRITICAL], [HIGH], [MEDIUM], [LOW])
	out = colorSeverityBadges(u, out)

	// Restore placeholders
	for i, span := range linkSpans {
		out = strings.ReplaceAll(out, fmt.Sprintf("\x00LINK%d\x00", i), span)
	}
	for i, span := range codeSpans {
		out = strings.ReplaceAll(out, fmt.Sprintf("\x00CODE%d\x00", i), span)
	}
	return out
}

func colorSeverityBadges(u *ui, s string) string {
	replacements := []struct {
		token string
		style string
	}{
		{"[CRITICAL]", ansiRed + ansiBold + "[CRITICAL]" + ansiReset},
		{"[critical]", ansiRed + ansiBold + "[CRITICAL]" + ansiReset},
		{"[HIGH]", ansiRed + ansiBold + "[HIGH]" + ansiReset},
		{"[high]", ansiRed + ansiBold + "[HIGH]" + ansiReset},
		{"[MEDIUM]", ansiYellow + ansiBold + "[MEDIUM]" + ansiReset},
		{"[medium]", ansiYellow + ansiBold + "[MEDIUM]" + ansiReset},
		{"[LOW]", ansiCyan + "[LOW]" + ansiReset},
		{"[low]", ansiCyan + "[LOW]" + ansiReset},
	}
	for _, r := range replacements {
		if strings.Contains(s, r.token) {
			s = strings.ReplaceAll(s, r.token, r.style)
		}
	}
	return s
}
