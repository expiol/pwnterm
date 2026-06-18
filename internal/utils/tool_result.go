package utils

import (
	"fmt"
	"unicode/utf8"

	"claude-code-go/internal/constants"
)

const toolResultTruncationNotice = "\n\n[... tool result truncated: original length %d characters. Re-run with a more specific command or narrower range if you need the omitted details.]"

// TruncateToolResultContent stringifies and caps tool output before it enters
// conversation history or model context.
func TruncateToolResultContent(content interface{}, maxChars int) string {
	if content == nil {
		return ""
	}
	text := fmt.Sprint(content)
	limit := normalizedToolResultLimit(maxChars)
	if utf8.RuneCountInString(text) <= limit {
		return text
	}

	notice := fmt.Sprintf(toolResultTruncationNotice, utf8.RuneCountInString(text))
	noticeLen := utf8.RuneCountInString(notice)
	if noticeLen >= limit {
		return truncateRunesForToolResult(notice, limit)
	}
	return truncateRunesForToolResult(text, limit-noticeLen) + notice
}

func normalizedToolResultLimit(maxChars int) int {
	if maxChars <= 0 {
		return constants.DefaultMaxResultSizeChars
	}
	if maxChars > constants.DefaultMaxResultSizeChars {
		return constants.DefaultMaxResultSizeChars
	}
	return maxChars
}

func truncateRunesForToolResult(value string, limit int) string {
	if limit <= 0 {
		return ""
	}
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	return string(runes[:limit])
}
