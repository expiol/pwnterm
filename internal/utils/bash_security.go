package utils

import (
	"fmt"
	"regexp"
	"strings"
)

// =============================================================================
// Bash Security Types
// =============================================================================

// BashSecurityCheckResult represents the result of a security check.
type BashSecurityCheckResult struct {
	Behavior       string          `json:"behavior"` // "allow", "deny", "ask", "passthrough"
	Message        string          `json:"message,omitempty"`
	DecisionReason *SecurityReason `json:"decisionReason,omitempty"`
}

// SecurityReason explains why a security decision was made.
type SecurityReason struct {
	Type    string `json:"type"`
	Message string `json:"message,omitempty"`
}

// =============================================================================
// Command Substitution Patterns
// =============================================================================

// CommandSubstitutionPatterns contains patterns that indicate command substitution.
//
// ExpandsInDoubleQuotes marks patterns that bash still expands when they appear
// inside double quotes (command substitution, parameter/arithmetic expansion).
// Those are scanned against the double-quote-exposed view of the command so that
// `echo "$(id)"` is caught, not just the bare `echo $(id)`. Process substitution
// (`<()`, `>()`, `=()`) and the Zsh/PowerShell forms are literal inside double
// quotes, so they stay on the fully-unquoted view to avoid false positives.
var CommandSubstitutionPatterns = []struct {
	Pattern               string
	Message               string
	ExpandsInDoubleQuotes bool
}{
	{`<\(`, "process substitution <()", false},
	{`>\(`, "process substitution >()", false},
	{`=\(`, "Zsh process substitution =()", false},
	{`(?:^|[\s;&|])=[a-zA-Z_]`, "Zsh equals expansion (=cmd)", false},
	{`\$\(`, "$() command substitution", true},
	{`\$\{`, "${} parameter substitution", false},
	{`\$\[`, "$[] legacy arithmetic expansion", false},
	{`~\[`, "Zsh-style parameter expansion", false},
	{`\(e:`, "Zsh-style glob qualifiers", false},
	{`\(\+`, "Zsh glob qualifier with command execution", false},
	{`\}\s*always\s*\{`, "Zsh always block (try/always construct)", false},
	{`<#`, "PowerShell comment syntax", false},
}

// ZshDangerousCommands contains Zsh-specific dangerous commands.
var ZshDangerousCommands = map[string]bool{
	"zmodload":  true,
	"emulate":   true,
	"sysopen":   true,
	"sysread":   true,
	"syswrite":  true,
	"sysseek":   true,
	"zpty":      true,
	"ztcp":      true,
	"zsocket":   true,
	"mapfile":   true,
	"readarray": true,
	"zf_rm":     true,
	"zf_mv":     true,
	"zf_ln":     true,
	"zf_chmod":  true,
	"zf_chown":  true,
	"zf_mkdir":  true,
	"zf_rmdir":  true,
	"zf_chgrp":  true,
}

// Note: evalLikeBuiltins, subscriptEvalFlags, testArithCmpOps, bareSubscriptNameBuiltins, readDataFlags, arithLeafRE
// are defined in shell_ast.go to avoid duplication.

// Precompiled patterns for eval-like builtin flag detection (compiled once
// rather than per-argument inside the validators).
var (
	fcEvalFlagRE      = regexp.MustCompile(`^-[^-]*[es]`)
	compgenEvalFlagRE = regexp.MustCompile(`^-[^-]*[CFW]`)
)

// varAssignRE matches a leading VAR=value environment assignment so wrapper
// detection can look past it to the real command (e.g. `FOO=bar sh`).
var varAssignRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*\+?=`)

// interpreterStdinExec lists shell/scripting interpreters that execute code fed
// on stdin. Piping into one of these is the classic `curl … | sh` remote code
// execution pattern.
var interpreterStdinExec = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true,
	"ash": true, "csh": true, "tcsh": true, "fish": true,
	"python": true, "python2": true, "python3": true,
	"perl": true, "ruby": true, "node": true, "nodejs": true, "php": true,
}

// interpreterInlineFlags lists flags that make an interpreter execute an inline
// code string instead of a script file (e.g. `sh -c`, `python -c`, `perl -e`).
var interpreterInlineFlags = map[string]bool{
	"-c": true, "-e": true, "-E": true,
}

// =============================================================================
// Quote Extraction
// =============================================================================

// QuoteExtraction contains extracted quoted content.
type QuoteExtraction struct {
	WithDoubleQuotes      string
	FullyUnquoted         string
	UnquotedKeepQuoteChar string
}

// ExtractQuotedContent extracts quoted content from a command string.
func ExtractQuotedContent(command string) QuoteExtraction {
	var withDoubleQuotes, fullyUnquoted, unquotedKeepQuoteChar strings.Builder
	inSingleQuote := false
	inDoubleQuote := false
	escaped := false

	for i := 0; i < len(command); i++ {
		char := command[i]

		if escaped {
			escaped = false
			if !inSingleQuote {
				withDoubleQuotes.WriteByte(char)
			}
			if !inSingleQuote && !inDoubleQuote {
				fullyUnquoted.WriteByte(char)
				unquotedKeepQuoteChar.WriteByte(char)
			}
			continue
		}

		if char == '\\' && !inSingleQuote {
			escaped = true
			if !inSingleQuote {
				withDoubleQuotes.WriteByte(char)
			}
			if !inSingleQuote && !inDoubleQuote {
				fullyUnquoted.WriteByte(char)
				unquotedKeepQuoteChar.WriteByte(char)
			}
			continue
		}

		if char == '\'' && !inDoubleQuote {
			inSingleQuote = !inSingleQuote
			unquotedKeepQuoteChar.WriteByte(char)
			continue
		}

		if char == '"' && !inSingleQuote {
			inDoubleQuote = !inDoubleQuote
			unquotedKeepQuoteChar.WriteByte(char)
			continue
		}

		if !inSingleQuote {
			withDoubleQuotes.WriteByte(char)
		}
		if !inSingleQuote && !inDoubleQuote {
			fullyUnquoted.WriteByte(char)
			unquotedKeepQuoteChar.WriteByte(char)
		}
	}

	return QuoteExtraction{
		WithDoubleQuotes:      withDoubleQuotes.String(),
		FullyUnquoted:         fullyUnquoted.String(),
		UnquotedKeepQuoteChar: unquotedKeepQuoteChar.String(),
	}
}

// =============================================================================
// Security Validation Functions
// =============================================================================

// ValidateIncompleteCommands checks for incomplete command patterns.
func ValidateIncompleteCommands(command string) BashSecurityCheckResult {
	trimmed := strings.TrimSpace(command)

	// Check for tab at start
	if strings.HasPrefix(command, "\t") {
		return BashSecurityCheckResult{
			Behavior: "ask",
			Message:  "Command appears to be an incomplete fragment (starts with tab)",
		}
	}

	// Check for flag at start
	if strings.HasPrefix(trimmed, "-") {
		return BashSecurityCheckResult{
			Behavior: "ask",
			Message:  "Command appears to be an incomplete fragment (starts with flags)",
		}
	}

	// Check for operators at start
	if matched, _ := regexp.MatchString(`^\s*(&&|\|\||;|>>?|<)`, command); matched {
		return BashSecurityCheckResult{
			Behavior: "ask",
			Message:  "Command appears to be a continuation line (starts with operator)",
		}
	}

	return BashSecurityCheckResult{Behavior: "passthrough", Message: "Command appears complete"}
}

// ValidateDangerousPatterns checks for dangerous command patterns.
func ValidateDangerousPatterns(command string) BashSecurityCheckResult {
	extraction := ExtractQuotedContent(command)
	fullyUnquoted := extraction.FullyUnquoted
	// withDoubleQuotes keeps content inside double quotes (dropping only
	// single-quoted spans), so bash-expandable forms such as $() and backticks
	// hidden inside "…" are still visible to the pattern scan.
	withDoubleQuotes := extraction.WithDoubleQuotes

	// Check command substitution patterns
	for _, pattern := range CommandSubstitutionPatterns {
		scan := fullyUnquoted
		if pattern.ExpandsInDoubleQuotes {
			scan = withDoubleQuotes
		}
		matched, err := regexp.MatchString(pattern.Pattern, scan)
		if err == nil && matched {
			return BashSecurityCheckResult{
				Behavior: "ask",
				Message:  fmt.Sprintf("Command contains %s", pattern.Message),
			}
		}
	}

	// Check for unescaped backticks — bash runs `…` inside double quotes too, so
	// scan the double-quote-exposed view rather than the fully-unquoted one.
	if hasUnescapedChar(withDoubleQuotes, '`') {
		return BashSecurityCheckResult{
			Behavior: "ask",
			Message:  "Command contains backtick command substitution",
		}
	}

	return BashSecurityCheckResult{Behavior: "passthrough", Message: "No dangerous patterns detected"}
}

// ValidateZshDangerousCommands checks for Zsh-specific dangerous commands in any
// command segment (not only argv[0] of the whole line).
func ValidateZshDangerousCommands(command string) BashSecurityCheckResult {
	for _, segment := range splitIntoCommandSegments(command) {
		baseCommand, _ := segmentBaseCommand(segment)
		if baseCommand != "" && ZshDangerousCommands[baseCommand] {
			return BashSecurityCheckResult{
				Behavior: "deny",
				Message:  fmt.Sprintf("Dangerous Zsh command detected: %s", baseCommand),
			}
		}
	}

	return BashSecurityCheckResult{Behavior: "passthrough", Message: "No Zsh dangerous commands detected"}
}

// ValidateShellMetacharacters checks for dangerous shell metacharacters.
func ValidateShellMetacharacters(command string) BashSecurityCheckResult {
	extraction := ExtractQuotedContent(command)
	fullyUnquoted := extraction.FullyUnquoted

	// Check for IFS injection
	if strings.Contains(fullyUnquoted, "IFS=") {
		return BashSecurityCheckResult{
			Behavior: "ask",
			Message:  "Command attempts IFS injection",
		}
	}

	// Shell commands legitimately use tabs and line endings as whitespace.
	// Reject the remaining ASCII control bytes, which have no normal role in a
	// command string and can be used to obscure what the shell will execute.
	controlPattern := regexp.MustCompile(`[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]`)
	if controlPattern.MatchString(fullyUnquoted) {
		return BashSecurityCheckResult{
			Behavior: "ask",
			Message:  "Command contains control characters",
		}
	}

	return BashSecurityCheckResult{Behavior: "passthrough", Message: "No dangerous metacharacters detected"}
}

// ValidateObfuscatedFlags checks for obfuscated command flags.
func ValidateObfuscatedFlags(command string) BashSecurityCheckResult {
	extraction := ExtractQuotedContent(command)
	fullyUnquoted := extraction.FullyUnquoted

	// Check for backslash-escaped whitespace at word boundaries
	escapedSpacePattern := regexp.MustCompile(`\\[ \t]`)
	if escapedSpacePattern.MatchString(fullyUnquoted) {
		return BashSecurityCheckResult{
			Behavior: "ask",
			Message:  "Command contains escaped whitespace (possible obfuscation)",
		}
	}

	// Check for Unicode whitespace
	unicodeWhitespace := regexp.MustCompile(`[\x{00a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}]`)
	if unicodeWhitespace.MatchString(command) {
		return BashSecurityCheckResult{
			Behavior: "ask",
			Message:  "Command contains Unicode whitespace (possible obfuscation)",
		}
	}

	return BashSecurityCheckResult{Behavior: "passthrough", Message: "No obfuscated flags detected"}
}

// ValidateBraceExpansion checks for dangerous brace expansion.
func ValidateBraceExpansion(command string) BashSecurityCheckResult {
	extraction := ExtractQuotedContent(command)
	fullyUnquoted := extraction.FullyUnquoted

	// Check for brace expansion that could be used for obfuscation
	bracePattern := regexp.MustCompile(`\{[^}]*,.*\}`)
	if bracePattern.MatchString(fullyUnquoted) {
		// Check if it's in a safe context
		if strings.Contains(fullyUnquoted, "echo {") || strings.Contains(fullyUnquoted, "printf {") {
			return BashSecurityCheckResult{
				Behavior: "passthrough",
				Message:  "Brace expansion appears safe",
			}
		}
		return BashSecurityCheckResult{
			Behavior: "ask",
			Message:  "Command contains brace expansion",
		}
	}

	return BashSecurityCheckResult{Behavior: "passthrough", Message: "No dangerous brace expansion detected"}
}

// ValidateJqSystemFunction checks for dangerous jq system functions.
func ValidateJqSystemFunction(command string) BashSecurityCheckResult {
	// Check if this is a jq command
	if !strings.Contains(command, "jq ") {
		return BashSecurityCheckResult{Behavior: "passthrough", Message: "Not a jq command"}
	}

	// Check for system function in jq
	if strings.Contains(command, "system(") || strings.Contains(command, "exec(") {
		return BashSecurityCheckResult{
			Behavior: "deny",
			Message:  "jq command contains system/exec function",
		}
	}

	// Check for input/output file arguments
	jqPatterns := []string{"-f ", "--from-file ", "-o ", "--output-file "}
	for _, pattern := range jqPatterns {
		if strings.Contains(command, pattern) {
			return BashSecurityCheckResult{
				Behavior: "ask",
				Message:  "jq command uses file I/O",
			}
		}
	}

	return BashSecurityCheckResult{Behavior: "passthrough", Message: "jq command appears safe"}
}

// ValidateProcEnvironAccess checks for /proc/environ access patterns.
func ValidateProcEnvironAccess(command string) BashSecurityCheckResult {
	// Check for /proc environ access
	environPatterns := []string{
		"/proc/self/environ",
		"/proc/*/environ",
		"/proc/self/cmdline",
		"/proc/*/cmdline",
	}

	for _, pattern := range environPatterns {
		if strings.Contains(command, pattern) {
			return BashSecurityCheckResult{
				Behavior: "ask",
				Message:  fmt.Sprintf("Command accesses %s", pattern),
			}
		}
	}

	return BashSecurityCheckResult{Behavior: "passthrough", Message: "No /proc access detected"}
}

// ValidateGitCommitSubstitution checks for git commit message substitution.
func ValidateGitCommitSubstitution(command string) BashSecurityCheckResult {
	// Check if this is a git commit command
	if !strings.Contains(command, "git commit") {
		return BashSecurityCheckResult{Behavior: "passthrough", Message: "Not a git commit command"}
	}

	// Check for substitution in commit message
	extraction := ExtractQuotedContent(command)
	fullyUnquoted := extraction.FullyUnquoted

	if strings.Contains(fullyUnquoted, "$(") || strings.Contains(fullyUnquoted, "`") {
		return BashSecurityCheckResult{
			Behavior: "ask",
			Message:  "git commit message contains command substitution",
		}
	}

	return BashSecurityCheckResult{Behavior: "passthrough", Message: "git commit appears safe"}
}

// ValidateCommentQuoteDesync checks for comment/quote desynchronization attacks.
func ValidateCommentQuoteDesync(command string) BashSecurityCheckResult {
	// Track quote state and look for # after unclosed quotes
	inSingleQuote := false
	inDoubleQuote := false
	escaped := false

	for i := 0; i < len(command); i++ {
		char := command[i]

		if escaped {
			escaped = false
			continue
		}

		if char == '\\' && !inSingleQuote {
			escaped = true
			continue
		}

		if char == '\'' && !inDoubleQuote {
			inSingleQuote = !inSingleQuote
			continue
		}

		if char == '"' && !inSingleQuote {
			inDoubleQuote = !inDoubleQuote
			continue
		}

		// Check for # in unclosed quote context
		if char == '#' && (inSingleQuote || inDoubleQuote) {
			return BashSecurityCheckResult{
				Behavior: "ask",
				Message:  "Potential comment/quote desynchronization detected",
			}
		}
	}

	return BashSecurityCheckResult{Behavior: "passthrough", Message: "No quote desync detected"}
}

// =============================================================================
// Main Security Check Function
// =============================================================================

// BashCommandIsSafe performs comprehensive security checks on a bash command.
// Returns true if the command is considered safe, false otherwise.
func BashCommandIsSafe(command string) BashSecurityCheckResult {
	// Empty command is safe
	if strings.TrimSpace(command) == "" {
		return BashSecurityCheckResult{
			Behavior: "allow",
			Message:  "Empty command is safe",
		}
	}

	// Run all validators in sequence
	validators := []func(string) BashSecurityCheckResult{
		ValidateIncompleteCommands,
		ValidateDangerousPatterns,
		ValidateEgressBypass,
		ValidateZshDangerousCommands,
		ValidateShellMetacharacters,
		ValidateObfuscatedFlags,
		ValidateBraceExpansion,
		ValidateJqSystemFunction,
		ValidateProcEnvironAccess,
		ValidateGitCommitSubstitution,
		ValidateCommentQuoteDesync,
		ValidateEvalLikeBuiltins,
		ValidateSubscriptEvaluation,
		ValidateArithmeticExpansion,
		ValidateVariableAssignment,
		ValidateHeredocSafety,
		ValidateWrapperCommands,
		ValidateInterpreterExecution,
	}

	for _, validator := range validators {
		result := validator(command)
		if result.Behavior != "passthrough" {
			return result
		}
	}

	// All checks passed
	return BashSecurityCheckResult{
		Behavior: "allow",
		Message:  "Command passed all security checks",
	}
}

// ValidateInterpreterExecution flags commands that hand arbitrary input to a
// shell/scripting interpreter across a chain operator — the `curl … | sh`
// remote-code-execution pattern — or invoke an interpreter with an inline code
// flag (`sh -c`, `python -c`, `perl -e`). The existing validators only inspect
// argv[0] of the whole string, so a benign first stage (`curl`, `echo`) hides a
// dangerous later stage. Splitting on operators here closes that gap.
func ValidateInterpreterExecution(command string) BashSecurityCheckResult {
	parts := SplitCommandWithOperators(command)
	pipedIntoNext := false
	for _, part := range parts {
		if separatorTypes[part] {
			// A pipe feeds the previous stage's output into the next command.
			pipedIntoNext = part == "|" || part == "|&"
			continue
		}

		base, args := interpreterSegment(part)
		if base == "" {
			pipedIntoNext = false
			continue
		}

		if interpreterStdinExec[base] {
			if pipedIntoNext {
				return BashSecurityCheckResult{
					Behavior: "ask",
					Message:  fmt.Sprintf("piping data into '%s' executes it as code (curl|sh pattern)", base),
				}
			}
			for _, arg := range args {
				if interpreterInlineFlags[arg] {
					return BashSecurityCheckResult{
						Behavior: "ask",
						Message:  fmt.Sprintf("'%s %s' runs an inline code string", base, arg),
					}
				}
			}
		}
		pipedIntoNext = false
	}
	return BashSecurityCheckResult{Behavior: "passthrough"}
}

// splitIntoCommandSegments returns each command segment of a shell line with
// control operators (&&, ||, ;, |, &, newline) and I/O redirection targets
// removed. Validators that only inspected argv[0] of the whole string missed
// dangerous later stages (`ls && eval "$x"`, `true; source payload`); iterating
// the returned segments and re-checking argv[0] of each closes that gap.
func splitIntoCommandSegments(command string) []string {
	parts := SplitCommandWithOperators(command)
	segments := make([]string, 0, len(parts))
	skipRedirectTarget := false
	for _, part := range parts {
		switch {
		case isRedirection(part):
			// The token after a redirection is a file/fd target, not a command.
			skipRedirectTarget = true
		case separatorTypes[part]:
			skipRedirectTarget = false
		case skipRedirectTarget:
			skipRedirectTarget = false
		case strings.TrimSpace(part) != "":
			segments = append(segments, part)
		}
	}
	return segments
}

// segmentBaseCommand returns the path-stripped base command of a single segment,
// looking past leading VAR=value assignments, and the remaining argument words.
func segmentBaseCommand(segment string) (string, []string) {
	words := strings.Fields(ExtractQuotedContent(segment).FullyUnquoted)
	for len(words) > 0 && varAssignRE.MatchString(words[0]) {
		words = words[1:]
	}
	if len(words) == 0 {
		return "", nil
	}
	base := words[0]
	if idx := strings.LastIndex(base, "/"); idx != -1 {
		base = base[idx+1:]
	}
	return base, words[1:]
}

// interpreterSegment returns the base command (path-stripped) and remaining
// arguments for one command segment, skipping any leading VAR=value env
// assignments and safe wrappers so `FOO=bar timeout 5 sh` still resolves to sh.
func interpreterSegment(segment string) (string, []string) {
	words := strings.Fields(segment)
	for len(words) > 0 && varAssignRE.MatchString(words[0]) {
		words = words[1:]
	}
	words = stripSafeWrappers(words)
	if len(words) == 0 {
		return "", nil
	}
	base := words[0]
	if idx := strings.LastIndex(base, "/"); idx != -1 {
		base = base[idx+1:]
	}
	return base, words[1:]
}

// ValidateEvalLikeBuiltins checks for eval-like builtins that execute code,
// inspecting every command segment so a dangerous later stage
// (`echo hi && eval "$x"`) is caught, not just argv[0] of the whole line.
func ValidateEvalLikeBuiltins(command string) BashSecurityCheckResult {
	for _, segment := range splitIntoCommandSegments(command) {
		if result := validateEvalLikeSegment(segment); result.Behavior != "passthrough" {
			return result
		}
	}
	return BashSecurityCheckResult{Behavior: "passthrough"}
}

func validateEvalLikeSegment(segment string) BashSecurityCheckResult {
	baseCmd, args := segmentBaseCommand(segment)
	if baseCmd == "" || !evalLikeBuiltins[baseCmd] {
		return BashSecurityCheckResult{Behavior: "passthrough"}
	}

	// command -v/-V are safe
	if baseCmd == "command" && len(args) > 0 && (args[0] == "-v" || args[0] == "-V") {
		return BashSecurityCheckResult{Behavior: "passthrough"}
	}

	// fc without -e/-s is safe
	if baseCmd == "fc" {
		for _, arg := range args {
			if fcEvalFlagRE.MatchString(arg) {
				return BashSecurityCheckResult{
					Behavior: "ask",
					Message:  "'fc -e/-s' evaluates arguments as shell code",
				}
			}
		}
		return BashSecurityCheckResult{Behavior: "passthrough"}
	}

	// compgen without -C/-F/-W is safe
	if baseCmd == "compgen" {
		for _, arg := range args {
			if compgenEvalFlagRE.MatchString(arg) {
				return BashSecurityCheckResult{
					Behavior: "ask",
					Message:  "'compgen -C/-F/-W' evaluates arguments as shell code",
				}
			}
		}
		return BashSecurityCheckResult{Behavior: "passthrough"}
	}

	return BashSecurityCheckResult{
		Behavior: "ask",
		Message:  fmt.Sprintf("'%s' evaluates arguments as shell code", baseCmd),
	}
}

// ValidateSubscriptEvaluation checks for subscript evaluation vulnerabilities
// across every command segment.
func ValidateSubscriptEvaluation(command string) BashSecurityCheckResult {
	for _, segment := range splitIntoCommandSegments(command) {
		words := strings.Fields(ExtractQuotedContent(segment).FullyUnquoted)
		if result := validateSubscriptEvaluationWords(words); result.Behavior != "passthrough" {
			return result
		}
	}
	return BashSecurityCheckResult{Behavior: "passthrough"}
}

func validateSubscriptEvaluationWords(words []string) BashSecurityCheckResult {
	if len(words) == 0 {
		return BashSecurityCheckResult{Behavior: "passthrough"}
	}

	baseCmd := words[0]

	// Check for flags that take NAME argument
	dangerFlags, hasDangerFlags := subscriptEvalFlags[baseCmd]
	if hasDangerFlags {
		for i := 1; i < len(words); i++ {
			arg := words[i]

			// Separate form: -v then NAME in next arg
			if dangerFlags[arg] && i+1 < len(words) && strings.Contains(words[i+1], "[") {
				return BashSecurityCheckResult{
					Behavior: "ask",
					Message:  fmt.Sprintf("'%s %s' operand contains array subscript — bash evaluates $(cmd) in subscripts", baseCmd, arg),
				}
			}

			// Fused form: -vNAME in one arg
			for flag := range dangerFlags {
				if len(flag) == 2 && strings.HasPrefix(arg, flag) && len(arg) > 2 && strings.Contains(arg, "[") {
					return BashSecurityCheckResult{
						Behavior: "ask",
						Message:  fmt.Sprintf("'%s %s' (fused) operand contains array subscript — bash evaluates $(cmd) in subscripts", baseCmd, flag),
					}
				}
			}
		}
	}

	// Check for [[ ]] arithmetic comparison
	if baseCmd == "[[" {
		for i := 2; i < len(words); i++ {
			if testArithCmpOps[words[i]] {
				if i > 0 && strings.Contains(words[i-1], "[") {
					return BashSecurityCheckResult{
						Behavior: "ask",
						Message:  fmt.Sprintf("'[[ ... %s ... ]]' operand contains array subscript", words[i]),
					}
				}
				if i+1 < len(words) && strings.Contains(words[i+1], "[") {
					return BashSecurityCheckResult{
						Behavior: "ask",
						Message:  fmt.Sprintf("'[[ ... %s ... ]]' operand contains array subscript", words[i]),
					}
				}
			}
		}
	}

	// Check for read/unset positional NAME args
	if bareSubscriptNameBuiltins[baseCmd] {
		skipNext := false
		for i := 1; i < len(words); i++ {
			arg := words[i]

			if skipNext {
				skipNext = false
				continue
			}

			if strings.HasPrefix(arg, "-") {
				if baseCmd == "read" && readDataFlags[arg] {
					skipNext = true
				}
				continue
			}

			if strings.Contains(arg, "[") {
				return BashSecurityCheckResult{
					Behavior: "ask",
					Message:  fmt.Sprintf("'%s' positional NAME '%s' contains array subscript", baseCmd, arg),
				}
			}
		}
	}

	return BashSecurityCheckResult{Behavior: "passthrough"}
}

// ValidateArithmeticExpansion checks for dangerous arithmetic expansion.
func ValidateArithmeticExpansion(command string) BashSecurityCheckResult {
	// Check for $(( )) with variable references
	arithPattern := regexp.MustCompile(`\$\(\([^)]*[A-Za-z_][A-Za-z0-9_]*[^)]*\)\)`)
	if arithPattern.MatchString(command) {
		// Check if it contains only safe numeric literals
		extracted := arithPattern.FindString(command)
		if !arithLeafRE.MatchString(extracted) {
			return BashSecurityCheckResult{
				Behavior: "ask",
				Message:  "Arithmetic expansion references variable — potential code execution",
			}
		}
	}

	// Check for let command with variables
	letPattern := regexp.MustCompile(`\blet\s+[^;]*[A-Za-z_]`)
	if letPattern.MatchString(command) {
		return BashSecurityCheckResult{
			Behavior: "ask",
			Message:  "'let' command with variable reference — potential code execution",
		}
	}

	return BashSecurityCheckResult{Behavior: "passthrough"}
}

// ValidateVariableAssignment checks for dangerous variable assignments.
func ValidateVariableAssignment(command string) BashSecurityCheckResult {
	// Check for IFS assignment
	ifsPattern := regexp.MustCompile(`(?:^|[\s;|&])IFS=`)
	if ifsPattern.MatchString(command) {
		return BashSecurityCheckResult{
			Behavior: "ask",
			Message:  "IFS assignment changes word-splitting — cannot model statically",
		}
	}

	// Check for PS4 assignment (trace-time RCE)
	ps4Pattern := regexp.MustCompile(`(?:^|[\s;|&])PS4=`)
	if ps4Pattern.MatchString(command) {
		return BashSecurityCheckResult{
			Behavior: "ask",
			Message:  "PS4 assignment — potential trace-time code execution",
		}
	}

	// Check for tilde in variable value
	tildePattern := regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*=~[^/]*`)
	if tildePattern.MatchString(command) {
		return BashSecurityCheckResult{
			Behavior: "ask",
			Message:  "Tilde in assignment value — bash may expand at assignment time",
		}
	}

	// Check for invalid variable names (bash treats as command)
	invalidVarPattern := regexp.MustCompile(`\b[0-9][A-Za-z0-9_]*=`)
	if invalidVarPattern.MatchString(command) {
		return BashSecurityCheckResult{
			Behavior: "ask",
			Message:  "Invalid variable name (bash treats as command)",
		}
	}

	return BashSecurityCheckResult{Behavior: "passthrough"}
}

// ValidateHeredocSafety checks for heredoc safety issues.
func ValidateHeredocSafety(command string) BashSecurityCheckResult {
	// Check for unquoted heredoc delimiter
	unquotedHeredocPattern := regexp.MustCompile(`<<[ \t]*[^ \t\n'"\\]`)
	if unquotedHeredocPattern.MatchString(command) {
		return BashSecurityCheckResult{
			Behavior: "ask",
			Message:  "Heredoc with unquoted delimiter undergoes shell expansion",
		}
	}

	// Check for here-string with expansion
	hereStringPattern := regexp.MustCompile(`<<<[^'"].*[$\x60]`)
	if hereStringPattern.MatchString(command) {
		return BashSecurityCheckResult{
			Behavior: "ask",
			Message:  "Here-string with variable/expansion — dynamic content",
		}
	}

	return BashSecurityCheckResult{Behavior: "passthrough"}
}

// ValidateWrapperCommands validates wrapper commands (timeout, nice, env,
// stdbuf, time, nohup) in every command segment.
func ValidateWrapperCommands(command string) BashSecurityCheckResult {
	for _, segment := range splitIntoCommandSegments(command) {
		words := strings.Fields(ExtractQuotedContent(segment).FullyUnquoted)
		if result := validateWrapperCommandWords(words); result.Behavior != "passthrough" {
			return result
		}
	}
	return BashSecurityCheckResult{Behavior: "passthrough"}
}

func validateWrapperCommandWords(words []string) BashSecurityCheckResult {
	for len(words) > 0 {
		for len(words) > 0 && varAssignRE.MatchString(words[0]) {
			words = words[1:]
		}
		if len(words) == 0 {
			return BashSecurityCheckResult{Behavior: "passthrough"}
		}

		baseCmd := words[0]
		if idx := strings.LastIndex(baseCmd, "/"); idx != -1 {
			baseCmd = baseCmd[idx+1:]
		}

		switch baseCmd {
		case "timeout":
			knownShortPattern := regexp.MustCompile(`^-[vks]`)
			i := 1
			for i < len(words) {
				arg := words[i]
				if arg == "--" {
					i++
					break
				}
				if strings.HasPrefix(arg, "--") {
					switch {
					case arg == "--foreground" || arg == "--preserve-status" || arg == "--verbose":
						i++
						continue
					case arg == "--kill-after" || arg == "--signal":
						i += 2
						continue
					case strings.HasPrefix(arg, "--kill-after=") || strings.HasPrefix(arg, "--signal="):
						i++
						continue
					default:
						return BashSecurityCheckResult{
							Behavior: "ask",
							Message:  fmt.Sprintf("timeout with %s flag cannot be statically analyzed", arg),
						}
					}
				}
				if strings.HasPrefix(arg, "-") && len(arg) > 1 {
					if !knownShortPattern.MatchString(arg) {
						return BashSecurityCheckResult{
							Behavior: "ask",
							Message:  fmt.Sprintf("timeout with %s flag cannot be statically analyzed", arg),
						}
					}
					if arg == "-k" || arg == "-s" {
						i += 2
					} else {
						i++
					}
					continue
				}
				// First non-option word is timeout's DURATION; the wrapped
				// command starts immediately after it.
				i++
				break
			}
			if i >= len(words) {
				return BashSecurityCheckResult{Behavior: "passthrough"}
			}
			words = words[i:]
			continue

		case "nice":
			if len(words) > 1 {
				arg := words[1]
				if strings.Contains(arg, "$") || strings.Contains(arg, "`") {
					return BashSecurityCheckResult{
						Behavior: "ask",
						Message:  "nice argument contains expansion — cannot statically determine wrapped command",
					}
				}
				if arg == "-n" && len(words) > 2 {
					if strings.Contains(words[2], "$") || strings.Contains(words[2], "`") {
						return BashSecurityCheckResult{
							Behavior: "ask",
							Message:  "nice argument contains expansion — cannot statically determine wrapped command",
						}
					}
					words = words[3:]
					continue
				}
				if strings.HasPrefix(arg, "-") {
					words = words[2:]
					continue
				}
			}
			words = words[1:]
			continue

		case "env":
			i := 1
			for i < len(words) {
				arg := words[i]
				if arg == "--" {
					i++
					break
				}
				if varAssignRE.MatchString(arg) {
					i++
					continue
				}
				if arg == "-S" || arg == "-C" || arg == "-P" ||
					strings.HasPrefix(arg, "-S") || strings.HasPrefix(arg, "-C") || strings.HasPrefix(arg, "-P") ||
					strings.HasPrefix(arg, "--split-string") || strings.HasPrefix(arg, "--chdir") {
					return BashSecurityCheckResult{
						Behavior: "ask",
						Message:  fmt.Sprintf("env with %s flag cannot be statically analyzed", arg),
					}
				}
				if arg == "-u" || arg == "--unset" {
					i += 2
					continue
				}
				if strings.HasPrefix(arg, "--unset=") || arg == "-i" || arg == "--ignore-environment" || arg == "-0" || arg == "-v" {
					i++
					continue
				}
				if strings.HasPrefix(arg, "-") && len(arg) > 1 {
					return BashSecurityCheckResult{
						Behavior: "ask",
						Message:  fmt.Sprintf("env with %s flag cannot be statically analyzed", arg),
					}
				}
				// Reached the wrapped command.
				break
			}
			if i >= len(words) {
				return BashSecurityCheckResult{Behavior: "passthrough"}
			}
			words = words[i:]
			continue

		case "stdbuf":
			stdbufShortPattern := regexp.MustCompile(`^-[ioe]`)
			stdbufLongPattern := regexp.MustCompile(`^--(input|output|error)=`)
			i := 1
			for i < len(words) {
				arg := words[i]
				if arg == "--" {
					i++
					break
				}
				if strings.HasPrefix(arg, "-") {
					if !stdbufShortPattern.MatchString(arg) && !stdbufLongPattern.MatchString(arg) {
						return BashSecurityCheckResult{
							Behavior: "ask",
							Message:  fmt.Sprintf("stdbuf with %s flag cannot be statically analyzed", arg),
						}
					}
					if arg == "-i" || arg == "-o" || arg == "-e" {
						i += 2
					} else {
						i++
					}
					continue
				}
				// Reached the wrapped command.
				break
			}
			if i >= len(words) {
				return BashSecurityCheckResult{Behavior: "passthrough"}
			}
			words = words[i:]
			continue

		case "time", "nohup":
			words = words[1:]
			continue
		}

		return BashSecurityCheckResult{Behavior: "passthrough"}
	}

	return BashSecurityCheckResult{Behavior: "passthrough"}
}

// =============================================================================
// Egress proxy bypass validation (H2)
// =============================================================================

// rawEgressTools are commands that open raw sockets/DNS/TLS or otherwise do
// not honor HTTP(S)_PROXY/ALL_PROXY. They can bypass the managed Egress Scope
// Proxy even when proxy environment variables are present, so they require
// explicit operator approval instead of running silently.
var rawEgressTools = map[string]bool{
	"nmap":        true,
	"masscan":     true,
	"nc":          true,
	"ncat":        true,
	"netcat":      true,
	"socat":       true,
	"ssh":         true,
	"scp":         true,
	"sftp":        true,
	"telnet":      true,
	"ping":        true,
	"ping6":       true,
	"traceroute":  true,
	"traceroute6": true,
	"mtr":         true,
	"dig":         true,
	"nslookup":    true,
	"host":        true,
	"sslscan":     true,
	"sslyze":      true,
	"testssl.sh":  true,
	"openssl":     true, // only s_client/s_server
}

func isProxyEnvName(name string) bool {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "FTP_PROXY",
		"PWNTERM_EGRESS_PROXY":
		return true
	default:
		return false
	}
}

func isProxyEnvAssignment(word string) bool {
	key, _, ok := strings.Cut(word, "=")
	if !ok {
		return false
	}
	key = strings.TrimSuffix(key, "+")
	return isProxyEnvName(key)
}

func egressCommandName(token string) string {
	token = strings.TrimSpace(token)
	if idx := strings.LastIndex(token, "/"); idx != -1 {
		token = token[idx+1:]
	}
	return token
}

// ValidateEgressBypass blocks or confirms commands that can bypass the managed
// Egress Scope Proxy:
//   - explicit proxy bypass flags (curl --noproxy, curl -x/--proxy/--socks*,
//     wget --no-proxy)
//   - proxy environment manipulation (leading/export/env assignments,
//     `env -u`, `env -i`, `unset HTTP_PROXY ...`)
//   - raw-socket/network tools that ignore proxy environment variables
//     (nmap, masscan, nc, socat, ssh, telnet, dig, ...)
//
// Unambiguous bypass attempts are denied even with --yes. Raw tools return ask
// so the operator must explicitly accept that the command is not proxied.
func ValidateEgressBypass(command string) BashSecurityCheckResult {
	for _, segment := range splitIntoCommandSegments(command) {
		words := strings.Fields(ExtractQuotedContent(segment).FullyUnquoted)
		if len(words) == 0 {
			continue
		}
		// Ignore pure output commands: `echo HTTP_PROXY=x` prints text and does
		// not mutate the environment or connect anywhere.
		first := egressCommandName(words[0])
		pureOutput := first == "echo" || first == "printf"
		if !pureOutput {
			// Leading VAR=value assignments can clear or override the proxy env.
			for idx := 0; idx < len(words) && varAssignRE.MatchString(words[idx]); idx++ {
				if isProxyEnvAssignment(words[idx]) {
					return BashSecurityCheckResult{
						Behavior: "deny",
						Message:  "overriding proxy environment variables is blocked by the managed egress policy",
					}
				}
			}
		}
		hasCurl := false
		hasWget := false
		opensslRemote := false
		for _, word := range words {
			name := egressCommandName(word)
			switch name {
			case "curl":
				hasCurl = true
			case "wget":
				hasWget = true
			case "openssl":
				opensslRemote = true
			}
			if strings.HasPrefix(word, "http.proxy=") || strings.HasPrefix(word, "https.proxy=") ||
				strings.HasPrefix(word, "HTTP_PROXY=") || strings.HasPrefix(word, "HTTPS_PROXY=") {
				if !pureOutput {
					return BashSecurityCheckResult{
						Behavior: "deny",
						Message:  "overriding proxy settings is blocked by the managed egress policy",
					}
				}
			}
		}
		for i, word := range words {
			if pureOutput {
				break
			}
			name := egressCommandName(word)
			// Proxy-bypass flags.
			if word == "--noproxy" || strings.HasPrefix(word, "--noproxy=") {
				return BashSecurityCheckResult{
					Behavior: "deny",
					Message:  "'--noproxy' bypasses the managed egress proxy and is blocked",
				}
			}
			if (hasCurl || hasWget) && (word == "--no-proxy" || strings.HasPrefix(word, "--no-proxy=")) {
				return BashSecurityCheckResult{
					Behavior: "deny",
					Message:  "'--no-proxy' bypasses the managed egress proxy and is blocked",
				}
			}
			if hasCurl {
				switch {
				case word == "-x", strings.HasPrefix(word, "-x") && !strings.HasPrefix(word, "-X"):
					// `-x proxy` / `-xhttp://...` overrides the managed proxy.
					return BashSecurityCheckResult{
						Behavior: "deny",
						Message:  "explicit curl -x proxy overrides the managed egress proxy and is blocked",
					}
				case word == "--proxy", strings.HasPrefix(word, "--proxy="),
					word == "--preproxy", strings.HasPrefix(word, "--preproxy="),
					word == "--socks4", strings.HasPrefix(word, "--socks4="),
					word == "--socks4a", strings.HasPrefix(word, "--socks4a="),
					word == "--socks5", strings.HasPrefix(word, "--socks5="),
					word == "--socks5-hostname", strings.HasPrefix(word, "--socks5-hostname="):
					return BashSecurityCheckResult{
						Behavior: "deny",
						Message:  "explicit curl proxy/socks flags override the managed egress proxy and are blocked",
					}
				}
			}
			// Environment-clearing wrappers.
			if name == "env" {
				for j := i + 1; j < len(words); j++ {
					arg := words[j]
					switch {
					case arg == "-i", arg == "-", arg == "--ignore-environment":
						return BashSecurityCheckResult{
							Behavior: "deny",
							Message:  "clearing the process environment with env -i/- bypasses the managed egress proxy",
						}
					case arg == "-u" || arg == "--unset":
						if j+1 < len(words) && isProxyEnvName(words[j+1]) {
							return BashSecurityCheckResult{
								Behavior: "deny",
								Message:  "unsetting proxy environment variables bypasses the managed egress proxy",
							}
						}
						j++
					case strings.HasPrefix(arg, "--unset="):
						if isProxyEnvName(strings.TrimPrefix(arg, "--unset=")) {
							return BashSecurityCheckResult{
								Behavior: "deny",
								Message:  "unsetting proxy environment variables bypasses the managed egress proxy",
							}
						}
					case strings.HasPrefix(arg, "-u") && len(arg) > 2:
						if isProxyEnvName(arg[2:]) {
							return BashSecurityCheckResult{
								Behavior: "deny",
								Message:  "unsetting proxy environment variables bypasses the managed egress proxy",
							}
						}
					case isProxyEnvAssignment(arg):
						return BashSecurityCheckResult{
							Behavior: "deny",
							Message:  "overriding proxy environment variables via env is blocked by the managed egress policy",
						}
					case strings.HasPrefix(arg, "-"):
						// Other env flags; continue scanning.
					case varAssignRE.MatchString(arg):
						// Non-proxy assignment; continue.
					default:
						j = len(words) // wrapped command reached
					}
				}
			}
			// unset/export/declare proxy env manipulation anywhere in a segment
			// (covers `sudo unset HTTP_PROXY` and `env ... unset ...` wrappers).
			if name == "unset" {
				for _, arg := range words[i+1:] {
					if strings.HasPrefix(arg, "-") {
						continue
					}
					if isProxyEnvName(arg) || isProxyEnvAssignment(arg) {
						return BashSecurityCheckResult{
							Behavior: "deny",
							Message:  "unsetting proxy environment variables bypasses the managed egress proxy",
						}
					}
				}
			}
			if name == "export" || name == "declare" || name == "typeset" {
				for _, arg := range words[i+1:] {
					arg = strings.TrimPrefix(arg, "-x")
					arg = strings.TrimPrefix(arg, "-")
					if isProxyEnvName(arg) || isProxyEnvAssignment(arg) {
						return BashSecurityCheckResult{
							Behavior: "deny",
							Message:  "overriding proxy environment variables is blocked by the managed egress policy",
						}
					}
				}
			}
		}

		// Raw-socket tools that ignore proxy env vars require explicit approval.
		for _, word := range words {
			name := egressCommandName(word)
			if !rawEgressTools[name] {
				continue
			}
			if name == "openssl" && !opensslRemote {
				continue
			}
			if name == "openssl" {
				// Only s_client/s_server speak to a remote endpoint.
				remote := false
				for _, arg := range words {
					if arg == "s_client" || arg == "s_server" {
						remote = true
						break
					}
				}
				if !remote {
					continue
				}
			}
			return BashSecurityCheckResult{
				Behavior: "ask",
				Message:  fmt.Sprintf("'%s' can open raw network connections and does not honor the managed egress proxy; confirm the target is inside the authorized scope", name),
			}
		}
	}
	return BashSecurityCheckResult{Behavior: "passthrough"}
}
