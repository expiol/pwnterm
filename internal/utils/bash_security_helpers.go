package utils

import (
	"regexp"
	"strings"
)

// This file holds the leaf helpers used by the bash security validators in
// bash_security.go: low-level command inspection, redirection stripping, base
// command extraction, read-only classification, and quote-aware tokenization.

// hasUnescapedChar checks if a string contains an unescaped character.
func hasUnescapedChar(content string, char byte) bool {
	i := 0
	for i < len(content) {
		if content[i] == '\\' && i+1 < len(content) {
			i += 2 // Skip backslash and escaped character
			continue
		}
		if content[i] == char {
			return true
		}
		i++
	}
	return false
}

// Safe-redirection patterns. Go's regexp (RE2) does not support lookahead, so
// the trailing word boundary is captured and re-emitted via ReplaceAllString
// instead of using a zero-width assertion.
var (
	safeRedirectStderrRE    = regexp.MustCompile(`\s+2\s*>&\s*1(\s|$)`)
	safeRedirectDevNullRE   = regexp.MustCompile(`[012]?\s*>\s*/dev/null(\s|$)`)
	safeRedirectDevNullInRE = regexp.MustCompile(`\s*<\s*/dev/null(\s|$)`)
)

// StripSafeRedirections removes safe redirection patterns from a command.
func StripSafeRedirections(content string) string {
	content = safeRedirectStderrRE.ReplaceAllString(content, "$1")
	content = safeRedirectDevNullRE.ReplaceAllString(content, "$1")
	content = safeRedirectDevNullInRE.ReplaceAllString(content, "$1")
	return content
}

// GetBaseCommand extracts the base command from a command string.
func GetBaseCommand(command string) string {
	// Remove leading whitespace
	command = strings.TrimSpace(command)

	// Split by whitespace
	parts := strings.Fields(command)
	if len(parts) == 0 {
		return ""
	}

	baseCommand := parts[0]

	// Remove path prefix
	if idx := strings.LastIndex(baseCommand, "/"); idx != -1 {
		baseCommand = baseCommand[idx+1:]
	}

	return baseCommand
}

// IsCommandReadOnly checks if a command is read-only (non-destructive).
func IsCommandReadOnly(command string) bool {
	baseCommand := GetBaseCommand(command)
	readOnlyCommands := map[string]bool{
		"cat":    true,
		"ls":     true,
		"head":   true,
		"tail":   true,
		"grep":   true,
		"find":   true,
		"wc":     true,
		"sort":   true,
		"uniq":   true,
		"cut":    true,
		"awk":    true,
		"sed":    true, // sed without -i
		"echo":   true,
		"printf": true,
		"pwd":    true,
		"whoami": true,
		"date":   true,
		"uname":  true,
		"which":  true,
		"type":   true,
		"file":   true,
		"stat":   true,
		"diff":   true,
		"tree":   true,
		"git":    false, // Git can be destructive
	}

	// Check for write operations
	destructivePatterns := []string{
		">", ">>", ">|",
		"rm ", "rmdir ",
		"mv ", "cp ",
		"mkdir ", "touch ",
		"chmod ", "chown ",
		"dd ",
		"truncate ",
		"git push",
		"git reset",
		"git checkout",
	}

	for _, pattern := range destructivePatterns {
		if strings.Contains(command, pattern) {
			return false
		}
	}

	return readOnlyCommands[baseCommand]
}

// ParseCommandForAnalysis parses a command into components for security analysis.
func ParseCommandForAnalysis(command string) []string {
	var components []string
	var current strings.Builder
	inSingleQuote := false
	inDoubleQuote := false
	escaped := false

	for i := 0; i < len(command); i++ {
		char := command[i]

		if escaped {
			escaped = false
			current.WriteByte(char)
			continue
		}

		if char == '\\' && !inSingleQuote {
			escaped = true
			current.WriteByte(char)
			continue
		}

		if char == '\'' && !inDoubleQuote {
			inSingleQuote = !inSingleQuote
			current.WriteByte(char)
			continue
		}

		if char == '"' && !inSingleQuote {
			inDoubleQuote = !inDoubleQuote
			current.WriteByte(char)
			continue
		}

		if char == ' ' && !inSingleQuote && !inDoubleQuote {
			if current.Len() > 0 {
				components = append(components, current.String())
				current.Reset()
			}
			continue
		}

		current.WriteByte(char)
	}

	if current.Len() > 0 {
		components = append(components, current.String())
	}

	return components
}
