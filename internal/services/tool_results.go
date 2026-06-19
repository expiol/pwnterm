package services

import (
	"fmt"
	"unicode/utf8"

	"autopentest-go/internal/constants"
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

// ToolResultPerBlockLimit returns the per-block tool_result limit after applying
// the per-message aggregate cap.
func ToolResultPerBlockLimit(toolResultCount int) int {
	perBlockLimit := constants.DefaultMaxResultSizeChars
	if toolResultCount > 0 && toolResultCount*perBlockLimit > constants.MaxToolResultsPerMessageChars {
		perBlockLimit = constants.MaxToolResultsPerMessageChars / toolResultCount
		if perBlockLimit <= 0 {
			perBlockLimit = 1
		}
	}
	return perBlockLimit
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
