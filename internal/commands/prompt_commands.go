package commands

import (
	"context"
	"fmt"
)

// =============================================================================
// Prompt-based Commands
// These commands generate prompts for the AI to execute specific tasks.
// =============================================================================

// SecurityReviewCommand performs security analysis.
type SecurityReviewCommand struct{}

func NewSecurityReviewCommand() *SecurityReviewCommand { return &SecurityReviewCommand{} }

func (c *SecurityReviewCommand) Name() string        { return "security-review" }
func (c *SecurityReviewCommand) Description() string { return "Perform a security review" }
func (c *SecurityReviewCommand) IsEnabled() bool     { return true }
func (c *SecurityReviewCommand) IsHidden() bool      { return false }

func (c *SecurityReviewCommand) Execute(ctx context.Context, args string, context *CommandContext) (*CommandResult, error) {
	prompt := `Perform a comprehensive security review of the codebase:

1. **Input Validation**: Check for unvalidated user inputs
2. **Authentication & Authorization**: Review access control mechanisms
3. **Data Protection**: Analyze how sensitive data is handled
4. **Injection Vulnerabilities**: Look for SQL injection, XSS, command injection
5. **Dependencies**: Check for known vulnerable dependencies
6. **Secrets Management**: Identify hardcoded credentials or API keys
7. **Encryption**: Verify proper use of cryptographic functions
8. **Error Handling**: Check for information disclosure in errors

Provide specific findings with severity levels and remediation recommendations.`

	return &CommandResult{
		Type:  "text",
		Value: prompt,
	}, nil
}

// =============================================================================
// VersionCommand shows version information.
type VersionCommand struct {
	version string
}

func NewVersionCommand(version string) *VersionCommand {
	return &VersionCommand{version: version}
}

func (c *VersionCommand) Name() string        { return "version" }
func (c *VersionCommand) Description() string { return "Show version information" }
func (c *VersionCommand) IsEnabled() bool     { return true }
func (c *VersionCommand) IsHidden() bool      { return false }

func (c *VersionCommand) Execute(ctx context.Context, args string, context *CommandContext) (*CommandResult, error) {
	return &CommandResult{
		Type:  "text",
		Value: fmt.Sprintf("AutoPentest Go version: %s", c.version),
	}, nil
}
