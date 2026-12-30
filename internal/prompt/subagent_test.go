package prompt

import (
	"strings"
	"testing"
)

func TestBuildSubAgentUsesDedicatedPrompt(t *testing.T) {
	prompt := BuildSubAgent(SubAgentOptions{
		Cwd:        "/work",
		TaskID:     "tsk_1",
		IssueKey:   "PWN-7",
		TaskName:   "Auth review",
		Goal:       "Review the login flow",
		Scope:      []string{"api.example.com", "!api.example.com/admin"},
		Tools:      []string{"Read", "Grep", "Bash", "mcp__srv__scan"},
		Background: true,
		Workflow:   "audit",
	})
	for _, want := range []string{
		"general-purpose delegated sub-agent",
		"PWN-7",
		"Auth review",
		"Review the login flow",
		"api.example.com",
		"mcp__srv__scan",
		"background",
		"Tradecraft red-lines",
		"1-65535",
		"pentest*",
		"LIMIT 1-3",
		"measured impact (numbers/denominator plus evidence)",
		"reproduction steps, root cause and a repeat-check",
		"label insufficient evidence honestly",
	} {
		if !strings.Contains(prompt, want) {
			t.Fatalf("sub-agent prompt missing %q:\n%s", want, prompt)
		}
	}
	for _, unwanted := range []string{
		"configure_runtime",
		"configure_engagement",
		"AskUserQuestion",
		"ExitPlanMode",
		"Agent type:",
		"PWN-N Kanban",
	} {
		if strings.Contains(prompt, unwanted) {
			t.Fatalf("sub-agent prompt should not mention unmounted/main-session tool %q:\n%s", unwanted, prompt)
		}
	}
}

func TestBuildSubAgentDoesNotAdvertiseUnmountedFileTools(t *testing.T) {
	prompt := BuildSubAgent(SubAgentOptions{Tools: []string{"Bash"}})
	if strings.Contains(prompt, "mounted file/search/edit tools") {
		t.Fatalf("prompt advertised file tools that are not mounted:\n%s", prompt)
	}
	if !strings.Contains(prompt, "Bash") {
		t.Fatalf("prompt should list mounted Bash tool:\n%s", prompt)
	}
}
