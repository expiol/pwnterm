package cli

import (
	"testing"

	"github.com/expiol/pwnterm/internal/settings"
)

func TestMaxTurnsForSubAgentDefaultsToUnlimited(t *testing.T) {
	t.Setenv("PWNTERM_SUBAGENT_MAX_TURNS", "")
	app := &App{settings: settings.Default()}
	app.settings.MaxTurns = 0
	if got := app.maxTurnsForSubAgent(); got != 0 {
		t.Fatalf("default sub-agent max turns = %d, want 0 (unlimited)", got)
	}
	app.settings.MaxTurns = 7
	if got := app.maxTurnsForSubAgent(); got != 7 {
		t.Fatalf("configured sub-agent max turns = %d, want 7", got)
	}
	t.Setenv("PWNTERM_SUBAGENT_MAX_TURNS", "9")
	if got := app.maxTurnsForSubAgent(); got != 9 {
		t.Fatalf("env sub-agent max turns = %d, want 9", got)
	}
}
