package constants

import (
	"strings"
	"testing"
)

func TestCommandExecutionGuidanceIsSharedByGeneralAndBashPrompts(t *testing.T) {
	for name, prompt := range map[string]string{
		"general": GetUsingYourToolsSection(),
		"bash":    DescBash,
	} {
		if !strings.Contains(prompt, CommandExecutionGuidance) {
			t.Fatalf("%s prompt does not contain shared command execution guidance", name)
		}
	}
}
