package services

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/expiol/pwnterm/internal/constants"
)

const toolResultTruncationNotice = "\n\n[... tool result truncated: original length %d characters. Re-run with a more specific command or narrower range if you need the omitted details.]"
const failedToolResultTruncationNotice = "\n\n[... tool result truncated: original length %d characters ...]\n\n"

// TruncateToolResultContent stringifies and caps tool output before it enters
// conversation history or model context.
func TruncateToolResultContent(content any, maxChars int) string {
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

// FormatFailedToolResultContent combines a tool's captured output with its
// compact failure reason. When truncation is required it preserves both ends of
// the output because command diagnostics and tracebacks commonly appear last.
func FormatFailedToolResultContent(output any, failure error, maxChars int) string {
	errorText := ""
	if failure != nil {
		errorText = strings.TrimSpace(failure.Error())
	}
	outputText := ""
	if output != nil {
		outputText = strings.TrimSpace(fmt.Sprint(output))
	}
	if outputText == "" {
		return TruncateToolResultContent(errorText, maxChars)
	}
	if errorText == "" {
		return TruncateToolResultContent(outputText, maxChars)
	}

	errorSuffix := "\n\n[tool error] " + errorText
	full := outputText + errorSuffix
	limit := normalizedToolResultLimit(maxChars)
	if utf8.RuneCountInString(full) <= limit {
		return full
	}

	notice := fmt.Sprintf(failedToolResultTruncationNotice, utf8.RuneCountInString(full))
	reserved := utf8.RuneCountInString(notice) + utf8.RuneCountInString(errorSuffix)
	if reserved >= limit {
		return TruncateToolResultContent("[tool error] "+errorText, limit)
	}
	available := limit - reserved
	headLength := available / 2
	tailLength := available - headLength
	outputRunes := []rune(outputText)
	if headLength+tailLength > len(outputRunes) {
		return full
	}
	return string(outputRunes[:headLength]) +
		notice +
		string(outputRunes[len(outputRunes)-tailLength:]) +
		errorSuffix
}

// IsStructuredToolResultContent reports whether content is a structured
// content-block array (for example, a tool_result carrying image blocks) rather
// than a plain string. Such content must be preserved as-is for provider
// serialization instead of being flattened to a string.
func IsStructuredToolResultContent(content any) bool {
	switch content.(type) {
	case nil, string, []byte:
		return false
	case []map[string]any, []any, []ContentBlockLike:
		return true
	default:
		return false
	}
}

// ContentBlockLike is an interface marker so callers in other packages can pass
// their own block slices through structured-content detection if needed. It is
// intentionally empty; detection above primarily keys on []map[string]any.
type ContentBlockLike interface{}

// TruncateToolResultContentPreservingStructure caps string content but leaves
// structured content-block arrays untouched, returning the original value.
func TruncateToolResultContentPreservingStructure(content any, maxChars int) any {
	if IsStructuredToolResultContent(content) {
		return content
	}
	return TruncateToolResultContent(content, maxChars)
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
