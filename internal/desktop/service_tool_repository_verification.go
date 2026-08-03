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
	probes           []toolRepositoryCommandProbe
	identityProofs   []toolRepositoryIdentityProof
}

type toolRepositoryCommandProbe struct {
	args     []string
	output   string
	identity bool
	help     bool
	parser   bool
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
	hasHelp := toolRepositoryHasArgument(args, "-h", "--help", "help") &&
		strings.TrimSpace(event.Output) != ""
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
		v.probes = append(v.probes, toolRepositoryCommandProbe{
			args:     append([]string(nil), args...),
			output:   event.Output,
			identity: hasIdentity,
			help:     hasHelp,
			parser:   hasParser,
		})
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
	if !toolRepositoryIsRemote(repo.Repository) &&
		strings.TrimSpace(repo.RepositoryPath) != "" &&
		pathInsideDir(executable, repo.RepositoryPath) {
		return nil
	}

	identityTokens := toolRepositoryIdentityTokens(repo)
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

func toolRepositoryIdentityTokens(repo ToolRepository) []string {
	repository := strings.ToLower(strings.TrimSpace(repo.Repository))
	repository = strings.TrimSuffix(repository, ".git")
	repository = strings.TrimSuffix(repository, "/")
	repository = strings.Replace(repository, "git@", "", 1)
	repository = strings.Replace(repository, ":", "/", 1)

	parts := strings.FieldsFunc(repository, func(r rune) bool {
		return r == '/' || r == '\\'
	})
	if len(parts) >= 2 {
		owner := parts[len(parts)-2]
		name := parts[len(parts)-1]
		return []string{owner + "/" + name}
	}
	return nil
}

func toolRepositoryIsRemote(repository string) bool {
	repository = strings.ToLower(strings.TrimSpace(repository))
	for _, prefix := range []string{"https://", "http://", "ssh://", "git://", "git@"} {
		if strings.HasPrefix(repository, prefix) {
			return true
		}
	}
	return false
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
	if unfenced := toolRepositoryUnfencedCommandExamples(string(data), commandName); len(unfenced) > 0 {
		return fmt.Errorf(
			"generated SKILL.md contains a command example outside a language-labelled shell fence: %s",
			unfenced[0],
		)
	}

	v.mu.Lock()
	probes := make([]toolRepositoryCommandProbe, len(v.probes))
	for i := range v.probes {
		probes[i] = v.probes[i]
		probes[i].args = append([]string(nil), v.probes[i].args...)
	}
	v.mu.Unlock()

	usedProbes := make([]bool, len(probes))
	seenExamples := make(map[string]bool)
	for _, example := range examples {
		signature := toolRepositoryCommandSignature(example.args)
		key := strings.Join(signature, "\x00")
		if seenExamples[key] {
			continue
		}
		seenExamples[key] = true
		verified := false
		for i, probe := range probes {
			if usedProbes[i] || !toolRepositoryProbeKindMatchesExample(probe, example.args) {
				continue
			}
			if toolRepositorySignaturesMatch(signature, toolRepositoryCommandSignature(probe.args)) &&
				toolRepositoryProbeDocumentsExampleFlags(probe, example.args) {
				verified = true
				usedProbes[i] = true
				break
			}
		}
		if !verified {
			return fmt.Errorf("generated SKILL.md command example was not successfully parser-verified: %s", example.command)
		}
	}
	return nil
}

func toolRepositoryProbeKindMatchesExample(probe toolRepositoryCommandProbe, args []string) bool {
	if toolRepositoryHasArgument(args, "-version", "--version", "-v", "version") {
		return probe.identity
	}
	if len(args) == 0 || toolRepositoryHasArgument(args, "-h", "--help", "help") {
		return probe.help
	}
	return probe.parser
}

func toolRepositoryProbeDocumentsExampleFlags(probe toolRepositoryCommandProbe, args []string) bool {
	if !probe.help {
		return true
	}
	for _, arg := range args {
		flag := arg
		if before, _, ok := strings.Cut(flag, "="); ok {
			flag = before
		}
		if !strings.HasPrefix(flag, "-") ||
			toolRepositoryHasArgument([]string{flag}, "-h", "--help", "-version", "--version", "-v") {
			continue
		}
		if !toolRepositoryOutputContainsOption(probe.output, flag) {
			return false
		}
	}
	return true
}

func toolRepositoryOutputContainsOption(output, option string) bool {
	for offset := 0; offset <= len(output)-len(option); {
		index := strings.Index(output[offset:], option)
		if index < 0 {
			return false
		}
		index += offset
		beforeOK := index == 0 || !toolRepositoryOptionCharacter(output[index-1])
		after := index + len(option)
		afterOK := after == len(output) || !toolRepositoryOptionCharacter(output[after])
		if beforeOK && afterOK {
			return true
		}
		offset = index + 1
	}
	return false
}

func toolRepositoryOptionCharacter(char byte) bool {
	return (char >= 'a' && char <= 'z') ||
		(char >= 'A' && char <= 'Z') ||
		(char >= '0' && char <= '9') ||
		char == '-' ||
		char == '_'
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

func toolRepositoryUnfencedCommandExamples(content, commandName string) []string {
	var examples []string
	inFence := false
	shellFence := false
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			if inFence {
				inFence = false
				shellFence = false
				continue
			}
			inFence = true
			language := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(trimmed, "```")))
			switch language {
			case "bash", "sh", "shell", "zsh", "powershell", "ps1":
				shellFence = true
			}
			continue
		}
		if shellFence || trimmed == "" {
			continue
		}
		if toolRepositoryLineContainsCommandExample(trimmed, commandName) {
			examples = append(examples, trimmed)
		}
	}
	return examples
}

func toolRepositoryLineContainsCommandExample(line, commandName string) bool {
	for _, segment := range toolRepositoryExampleCommandSegments(line) {
		tokens := toolRepositoryCommandTokens(segment)
		executableIndex := toolRepositoryExecutableIndex(tokens, commandName)
		if executableIndex < 0 {
			continue
		}
		args := tokens[executableIndex+1:]
		if toolRepositoryHasArgument(args, "-h", "--help", "help", "-version", "--version", "-v", "version") {
			return true
		}
		for _, arg := range args {
			if strings.HasPrefix(arg, "-") {
				return true
			}
		}
		if len(args) > 0 &&
			(strings.Contains(line, "`") ||
				executableIndex == 0 ||
				toolRepositoryArgumentLooksConcrete(args[0])) {
			return true
		}
	}
	return false
}

func toolRepositoryArgumentLooksConcrete(arg string) bool {
	return toolRepositoryArgumentIsPlaceholder(arg) ||
		strings.Contains(arg, "://") ||
		strings.HasPrefix(arg, "/") ||
		strings.HasPrefix(arg, "./") ||
		strings.HasPrefix(arg, "../")
}

func toolRepositoryExampleCommandSegments(command string) []string {
	return toolRepositorySplitCommand(command, true)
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
	return toolRepositorySplitCommand(command, false)
}

func toolRepositorySplitCommand(command string, splitPipes bool) []string {
	command = strings.ReplaceAll(command, "&&", ";")
	command = strings.ReplaceAll(command, "||", ";")
	if splitPipes {
		command = strings.ReplaceAll(command, "|", ";")
	}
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
