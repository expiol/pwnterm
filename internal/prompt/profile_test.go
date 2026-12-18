package prompt

import (
	"strings"
	"testing"
)

func TestResolveProfileAndL1RoESection(t *testing.T) {
	ds := ResolveProfile("auto", "deepseek", "https://api.deepseek.com", "deepseek-flash")
	if ds.ID != ProfileDeepSeek || ds.BaseStyle != StyleRelaxed {
		t.Fatalf("DeepSeek profile = %+v", ds)
	}
	cl := ResolveProfile("auto", "anthropic", "", "claude-sonnet-4-20250514")
	if cl.ID != ProfileClaude || cl.BaseStyle != StyleGuarded {
		t.Fatalf("Claude profile = %+v", cl)
	}
	loc := ResolveProfile("local", "openai", "http://127.0.0.1:8080/v1", "llama3")
	if loc.ID != ProfileLocal || loc.BaseStyle != StyleAggressive {
		t.Fatalf("Local profile = %+v", loc)
	}

	l1 := RenderL1RoESection(RoEPromptSummary{
		EngagementID:     "PWN-1",
		Version:          2,
		Hash:             "abcdef1234567890",
		AuthorizedBy:     "ciso@acme.test",
		IncludeTargets:   []string{"*.acme.test"},
		ForbiddenSystems: []string{"pay.acme.test"},
		AllowTechniques:  []string{"recon", "auth_testing"},
		DenyTechniques:   []string{"dos", "destructive"},
		ExfilLimit:       "poc_metadata_only",
	})
	for _, needle := range []string{"v2", "abcdef123456", "PWN-1", "*.acme.test", "pay.acme.test", "<untrusted_target_data>"} {
		if !strings.Contains(l1, needle) {
			t.Fatalf("L1 section missing %q:\n%s", needle, l1)
		}
	}

	// Verify unbound default prompt stays under the pwnterm-eval 10,200-char budget!
	base := Build(Options{
		Cwd:   "/tmp/eval",
		Style: StyleRelaxed,
	})
	if len(base) >= 10200 {
		t.Fatalf("unbound base system prompt len = %d, must remain < 10200 chars for footprint gate", len(base))
	}
}
