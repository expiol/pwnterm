package desktop

import (
	"autopentest-go/internal/constants"
	"autopentest-go/internal/query"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

type toolRepositoryCommandVerification struct {
	mu               sync.Mutex
	resolved         bool
	resolutionOutput string
	executable       string
	executableDrift  bool
	identity         bool
	help             bool
	parser           bool
	probes           [][]string
	identityProofs   []toolRepositoryIdentityProof
}

type toolRepositoryIdentityProof struct {
	executable string
	output     string
}

func (v *toolRepositoryCommandVerification) Observe(event query.ToolCallEvent, commandName string) {
	if v == nil || strings.TrimSpace(commandName) == "" || strings.TrimSpace(event.Error) != "" {
		return
	}
	if event.ToolName != constants.ToolBash && event.ToolName != constants.ToolPowerShell {
		return
	}
	var input struct {
		Command string `json:"command"`
	}
	if err := json.Unmarshal([]byte(event.ToolInput), &input); err != nil {
		return
	}

	segments := toolRepositoryCommandSegments(input.Command)
	if len(segments) != 1 {
		return
	}
	tokens := toolRepositoryCommandTokens(segments[0])
	executableIndex := toolRepositoryExecutableIndex(tokens, commandName)
	if executableIndex < 0 {
		return
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	if toolRepositoryResolutionCommand(tokens, executableIndex) {
		v.resolved = true
		v.resolutionOutput += "\n" + strings.TrimSpace(event.Output)
		return
	}

	executable := tokens[executableIndex]
	if !filepath.IsAbs(executable) {
		return
	}
	args := tokens[executableIndex+1:]
	hasIdentity := toolRepositoryHasArgument(args, "-version", "--version", "-v", "version") &&
		strings.Contains(strings.ToLower(event.Output), strings.ToLower(commandName))
	hasHelp := toolRepositoryHasArgument(args, "-h", "--help", "help")
	hasParser := hasHelp && toolRepositoryHasParserProbeArgument(args)
	v.identityProofs = append(v.identityProofs, toolRepositoryIdentityProof{
		executable: filepath.Clean(executable),
		output:     event.Output,
	})
	if !hasIdentity && !hasHelp {
		return
	}
	if v.executable == "" {
		v.executable = filepath.Clean(executable)
	} else if v.executable != filepath.Clean(executable) {
		v.executableDrift = true
		return
	}
	v.identity = v.identity || hasIdentity
	v.help = v.help || hasHelp
	v.parser = v.parser || hasParser
	if hasIdentity || hasHelp {
		v.probes = append(v.probes, append([]string(nil), args...))
	}
}

func (v *toolRepositoryCommandVerification) Validate(commandName string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	var missing []string
	if !v.resolved {
		missing = append(missing, "PATH resolution")
	}
	if v.executable == "" {
		missing = append(missing, "absolute executable selection")
	} else if !strings.Contains(v.resolutionOutput, v.executable) {
		missing = append(missing, "selected executable in PATH resolution output")
	}
	if v.executableDrift {
		missing = append(missing, "same executable across checks")
	}
	if !v.identity {
		missing = append(missing, "identity/version output")
	}
	if !v.help {
		missing = append(missing, "help check")
	}
	if !v.parser {
		missing = append(missing, "harmless parser probe")
	}
	if len(missing) > 0 {
		return fmt.Errorf("tool repository agent did not successfully verify %q: missing %s", commandName, strings.Join(missing, ", "))
	}
	return nil
}

func (v *toolRepositoryCommandVerification) ValidateRepositoryIdentity(repo ToolRepository, commandName string) error {
	v.mu.Lock()
	executable := v.executable
	proofs := append([]toolRepositoryIdentityProof(nil), v.identityProofs...)
	v.mu.Unlock()

	if executable == "" {
		return fmt.Errorf("tool repository agent did not select an executable for %q", commandName)
	}
	if strings.TrimSpace(repo.RepositoryPath) != "" && pathInsideDir(executable, repo.RepositoryPath) {
		return nil
	}

	identityTokens := toolRepositoryIdentityTokens(repo, commandName)
	for _, proof := range proofs {
		if filepath.Clean(proof.executable) != executable {
			continue
		}
		output := strings.ToLower(proof.output)
		for _, token := range identityTokens {
			if strings.Contains(output, token) {
				return nil
			}
		}
	}
	return fmt.Errorf(
		"tool repository agent did not prove that %q belongs to %s; inspect binary/package metadata from the selected executable",
		executable,
		repo.Repository,
	)
}

func toolRepositoryIdentityTokens(repo ToolRepository, commandName string) []string {
	repository := strings.ToLower(strings.TrimSpace(repo.Repository))
	repository = strings.TrimSuffix(repository, ".git")
	repository = strings.TrimSuffix(repository, "/")
	repository = strings.Replace(repository, "git@", "", 1)
	repository = strings.Replace(repository, ":", "/", 1)

	parts := strings.FieldsFunc(repository, func(r rune) bool {
		return r == '/' || r == '\\'
	})
	var tokens []string
	if len(parts) >= 2 {
		owner := parts[len(parts)-2]
		name := parts[len(parts)-1]
		tokens = append(tokens, owner+"/"+name)
		if owner != strings.ToLower(commandName) && owner != "github.com" && owner != "gitlab.com" {
			tokens = append(tokens, owner)
		}
	}
	displayName := strings.ToLower(strings.TrimSpace(repo.Name))
	if displayName != "" && displayName != strings.ToLower(commandName) {
		tokens = append(tokens, displayName)
	}
	return tokens
}

func (v *toolRepositoryCommandVerification) ValidateSkillExamples(skillPath, commandName string) error {
	data, err := os.ReadFile(skillPath)
	if err != nil {
		return fmt.Errorf("read generated Skill examples: %w", err)
	}
	examples := toolRepositorySkillExamples(string(data), commandName)
	if len(examples) == 0 {
		return fmt.Errorf("generated SKILL.md contains no shell-fenced %s examples", commandName)
	}

	v.mu.Lock()
	probes := make([][]string, len(v.probes))
	for i := range v.probes {
		probes[i] = append([]string(nil), v.probes[i]...)
	}
	v.mu.Unlock()

	for _, example := range examples {
		signature := toolRepositoryCommandSignature(example.args)
		verified := false
		for _, probe := range probes {
			if toolRepositorySignaturesMatch(signature, toolRepositoryCommandSignature(probe)) {
				verified = true
				break
			}
		}
		if !verified {
			return fmt.Errorf("generated SKILL.md command example was not successfully parser-verified: %s", example.command)
		}
	}
	return nil
}

type toolRepositorySkillExample struct {
	command string
	args    []string
}

func toolRepositorySkillExamples(content, commandName string) []toolRepositorySkillExample {
	var examples []toolRepositorySkillExample
	for _, command := range toolRepositoryShellFenceCommands(content) {
		for _, segment := range toolRepositoryExampleCommandSegments(command) {
			tokens := toolRepositoryCommandTokens(segment)
			executableIndex := toolRepositoryExecutableIndex(tokens, commandName)
			if executableIndex < 0 {
				continue
			}
			examples = append(examples, toolRepositorySkillExample{
				command: strings.TrimSpace(segment),
				args:    append([]string(nil), tokens[executableIndex+1:]...),
			})
		}
	}
	return examples
}

func toolRepositoryShellFenceCommands(content string) []string {
	var commands []string
	var current strings.Builder
	inShellFence := false
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			if inShellFence && current.Len() > 0 {
				commands = append(commands, strings.TrimSpace(current.String()))
				current.Reset()
			}
			if inShellFence {
				inShellFence = false
				continue
			}
			language := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(trimmed, "```")))
			switch language {
			case "bash", "sh", "shell", "zsh", "powershell", "ps1":
				inShellFence = true
			}
			continue
		}
		if !inShellFence || trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		continued := strings.HasSuffix(trimmed, `\`) || strings.HasSuffix(trimmed, "`")
		if continued {
			trimmed = strings.TrimSpace(trimmed[:len(trimmed)-1])
		}
		if current.Len() > 0 {
			current.WriteByte(' ')
		}
		current.WriteString(trimmed)
		if !continued {
			commands = append(commands, strings.TrimSpace(current.String()))
			current.Reset()
		}
	}
	if inShellFence && current.Len() > 0 {
		commands = append(commands, strings.TrimSpace(current.String()))
	}
	return commands
}

func toolRepositoryExampleCommandSegments(command string) []string {
	command = strings.ReplaceAll(command, "||", ";")
	command = strings.ReplaceAll(command, "&&", ";")
	command = strings.ReplaceAll(command, "|", ";")
	return strings.FieldsFunc(command, func(r rune) bool {
		return r == ';' || r == '\n' || r == '\r'
	})
}

func toolRepositoryCommandSignature(args []string) []string {
	signature := make([]string, 0, len(args))
	for _, arg := range args {
		arg = strings.TrimSpace(arg)
		if arg == "" || strings.HasPrefix(arg, "#") {
			break
		}
		if toolRepositoryHasArgument([]string{arg}, "-h", "--help", "help") {
			continue
		}
		if toolRepositoryArgumentIsPlaceholder(arg) {
			signature = append(signature, "*")
			continue
		}
		if strings.Contains(arg, ">&") || strings.HasPrefix(arg, ">") || strings.HasPrefix(arg, "<") {
			continue
		}
		signature = append(signature, arg)
	}
	return signature
}

func toolRepositoryArgumentIsPlaceholder(arg string) bool {
	return strings.Contains(arg, "<") ||
		strings.Contains(arg, ">") ||
		strings.Contains(arg, "{{") ||
		strings.HasPrefix(arg, "$") ||
		(strings.HasPrefix(arg, "[") && strings.HasSuffix(arg, "]"))
}

func toolRepositorySignaturesMatch(example, probe []string) bool {
	if len(example) != len(probe) {
		return false
	}
	for i := range example {
		if example[i] != "*" && example[i] != probe[i] {
			return false
		}
	}
	return true
}

func toolRepositoryCommandSegments(command string) []string {
	command = strings.ReplaceAll(command, "&&", ";")
	command = strings.ReplaceAll(command, "||", ";")
	return strings.FieldsFunc(command, func(r rune) bool {
		return r == ';' || r == '\n' || r == '\r'
	})
}

func toolRepositoryCommandTokens(command string) []string {
	fields := strings.Fields(command)
	tokens := make([]string, 0, len(fields))
	for _, field := range fields {
		token := strings.Trim(field, "\"'`()[]{}|&,")
		if token != "" {
			tokens = append(tokens, token)
		}
	}
	return tokens
}

func toolRepositoryExecutableIndex(tokens []string, commandName string) int {
	for i, token := range tokens {
		base := strings.TrimSuffix(filepath.Base(token), ".exe")
		if strings.EqualFold(base, commandName) {
			return i
		}
	}
	return -1
}

func toolRepositoryResolutionCommand(tokens []string, executableIndex int) bool {
	if executableIndex >= 2 &&
		strings.EqualFold(tokens[executableIndex-2], "command") &&
		strings.EqualFold(tokens[executableIndex-1], "-v") {
		return true
	}
	if executableIndex >= 2 &&
		strings.EqualFold(tokens[executableIndex-2], "type") &&
		strings.EqualFold(tokens[executableIndex-1], "-a") {
		return true
	}
	if executableIndex >= 1 && strings.EqualFold(tokens[executableIndex-1], "which") {
		return true
	}
	return executableIndex >= 1 && strings.EqualFold(tokens[executableIndex-1], "Get-Command")
}

func toolRepositoryHasArgument(tokens []string, candidates ...string) bool {
	for _, token := range tokens {
		for _, candidate := range candidates {
			if strings.EqualFold(token, candidate) {
				return true
			}
		}
	}
	return false
}

func toolRepositoryHasParserProbeArgument(tokens []string) bool {
	for _, token := range tokens {
		if !strings.HasPrefix(token, "-") {
			continue
		}
		if toolRepositoryHasArgument([]string{token}, "-h", "--help", "-version", "--version", "-v") {
			continue
		}
		return true
	}
	return false
}
