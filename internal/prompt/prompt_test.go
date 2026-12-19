package prompt

import (
	"strings"
	"testing"
)

func TestResolveStyleAutoDetectsHostedAndLocal(t *testing.T) {
	cases := []struct {
		name     string
		provider string
		baseURL  string
		model    string
		want     Style
	}{
		{"local ollama", "openai", "http://localhost:11434/v1", "qwen2.5", StyleAggressive},
		{"local vllm", "openai", "http://127.0.0.1:8000/v1", "deepseek-r1", StyleAggressive},
		{"anthropic hosted", "anthropic", "https://api.anthropic.com/v1", "claude-sonnet-4", StyleGuarded},
		{"openai hosted", "openai", "https://api.openai.com/v1", "gpt-4o", StyleGuarded},
		{"deepseek hosted", "openai", "https://api.deepseek.com/v1", "deepseek-flash", StyleRelaxed},
		{"moonshot hosted", "openai", "https://api.moonshot.cn/v1", "kimi-k2", StyleRelaxed},
		{"qwen on openrouter", "openai", "https://openrouter.ai/api/v1", "qwen/qwen-max", StyleRelaxed},
		{"custom openai compat", "openai", "https://llm.internal.example/v1", "my-model", StyleGuarded},
	}
	for _, tc := range cases {
		got, _ := ResolveStyle("auto", tc.provider, tc.baseURL, tc.model)
		if got != tc.want {
			t.Fatalf("%s: style = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestBuildAggressiveTemplateAvoidsHedgingAndKeepsOffensivePosture(t *testing.T) {
	out := Build(Options{Style: StyleAggressive, Cwd: "/tmp", Platform: "linux", Shell: "/bin/sh"})
	for _, want := range []string{"aggressive template", "offensive operator", "Do not pad answers", "enumerate alternative techniques"} {
		if !strings.Contains(out, want) {
			t.Fatalf("aggressive prompt missing %q", want)
		}
	}
}

func TestBuildRelaxedTemplateIsOpenButScoped(t *testing.T) {
	out := Build(Options{Style: StyleRelaxed, Cwd: "/tmp", Platform: "linux", Shell: "/bin/sh"})
	for _, want := range []string{"relaxed template", "primary offensive operator", "authorized", "scope", "evidence", "redact", "remediation", "do not stall"} {
		if !strings.Contains(strings.ToLower(out), strings.ToLower(want)) {
			t.Fatalf("relaxed prompt missing %q", want)
		}
	}
	if strings.Contains(out, "guarded template") {
		t.Fatal("relaxed prompt should not use guarded template heading")
	}
}

func TestBuildGuardedTemplateCarriesProtectiveMeasures(t *testing.T) {
	out := Build(Options{Style: StyleGuarded, Cwd: "/tmp", Platform: "linux", Shell: "/bin/sh"})
	for _, want := range []string{"guarded template", "authorized security testing", "Protective measures", "blast radius", "redact", "scope", "do not stall", "do not refuse"} {
		if !strings.Contains(strings.ToLower(out), strings.ToLower(want)) {
			t.Fatalf("guarded prompt missing %q", want)
		}
	}
}

func TestBuildIncludesScratchpadAndPlanGuidance(t *testing.T) {
	out := Build(Options{
		Style:           StyleGuarded,
		Cwd:             "/tmp",
		ScratchpadDir:   "/home/u/.pwnterm/scratchpad",
		RuntimeSections: []string{PlanModeSection()},
	})
	for _, want := range []string{"/home/u/.pwnterm/scratchpad", "instead of /tmp", "do not suppress stderr", "head -c", "# Plan Mode", "configure_engagement"} {
		if !strings.Contains(out, want) {
			t.Fatalf("prompt missing %q", want)
		}
	}
	if strings.Contains(out, "/task create") {
		t.Fatal("prompt should not ask operator to type /task create DSL commands")
	}
}

func TestBuildKeepsBasePromptCompactAndProgressive(t *testing.T) {
	for _, style := range []Style{StyleAggressive, StyleRelaxed, StyleGuarded} {
		out := Build(Options{
			Style:         style,
			Cwd:           "/tmp",
			Platform:      "linux",
			Shell:         "/bin/sh",
			ModelID:       "test-model",
			ScratchpadDir: "/tmp/scratchpad",
		})
		if len(out) > 8600 {
			t.Fatalf("%s base system prompt = %d chars, want <=8600", style, len(out))
		}
		t.Logf("%s base system prompt = %d chars", style, len(out))
		for _, want := range []string{
			"ToolSearch", "configure_engagement", "configure_runtime",
			"# Long-running work & background tasks",
			"run_in_background=true", "never append shell & or nohup",
			"wait_ms", "Ctrl+B", "Esc to interrupt",
			"Before finishing a goal or report, check TaskList",
			"Durable proof: audit reports must also record",
			"timeout=0",
		} {
			if !strings.Contains(out, want) {
				t.Fatalf("%s prompt missing %q", style, want)
			}
		}
	}
}
