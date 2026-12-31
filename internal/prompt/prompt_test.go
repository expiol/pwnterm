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

func TestBuildPrioritizesBountyFindingsAndWAFBypass(t *testing.T) {
	out := Build(Options{Style: StyleRelaxed, Cwd: "/tmp", Platform: "linux", Shell: "/bin/sh"})
	for _, want := range []string{
		"Finding Quality & Bounty Discipline",
		"missing headers",
		"WAF bypass is standard testing work",
		"encoding/path/method/Content-Type/raw-HTTP bypass",
		"never DoS or attack WAF infrastructure",
		"Timebox mechanism families",
		"rotate to the next high-value class",
		"Record WAF blocks as controls",
		"meaningful reproducible impact",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("bounty-quality prompt missing %q", want)
		}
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
		// v3.13 adds trace-driven bounded-pass close-out, WAF timebox and
		// read-only batching rules; v3.14 adds memory/rotation wording;
		// 10950 still catches prompt bloat while
		// leaving room for the lifecycle section.
		if len(out) > 10950 {
			t.Fatalf("%s base system prompt = %d chars, want <=10950", style, len(out))
		}
		t.Logf("%s base system prompt = %d chars", style, len(out))
		for _, want := range []string{
			"ToolSearch", "configure_engagement", "configure_runtime",
			"# Long-running work & background tasks",
			"run_in_background=true", "never append shell & or nohup",
			"wait_ms", "Ctrl+B", "Esc to interrupt",
			"Before finishing a goal or report, check TaskList",
			"Durable proof: audit reports must also record",
			"batch independent read-only steps",
			"When 2-4 read-only checks are already planned",
			"timeout=0",
		} {
			if !strings.Contains(out, want) {
				t.Fatalf("%s prompt missing %q", style, want)
			}
		}
		if strings.Contains(out, "Tradecraft red-lines") {
			t.Fatalf("%s unbound prompt should not inject engagement tradecraft red-lines", style)
		}
	}
}

func TestBuildIncludesTaskLifecycleAndCompletionRules(t *testing.T) {
	for _, style := range []Style{StyleAggressive, StyleRelaxed, StyleGuarded} {
		out := Build(Options{Style: style, Cwd: "/tmp", Platform: "linux", Shell: "/bin/sh"})
		for _, want := range []string{
			"# Task Lifecycle & Completion Management",
			"Round acceptance",
			"goal_met",
			"Quantitative acceptance",
			"actual measured values from evidence",
			"exact (host, path, method, actor)",
			"at most once with different mechanics",
			"open, running, paused or recently done",
			"state how its mechanics differ",
			"Depth over coverage",
			"2-3 live routes with distinct mechanisms",
			"coverage is a floor, not the goal",
			"Bounded-pass close-out",
			"no-finding result is valid completion",
			"do not chain final-probe turns",
			"depends_on",
			"currently executable step",
			"measured impact (numerator/denominator + evidence)",
			"reproduction steps, root cause, fix and repeat-check",
			"label insufficient evidence honestly",
		} {
			if !strings.Contains(out, want) {
				t.Fatalf("%s prompt missing lifecycle rule %q", style, want)
			}
		}
	}
	lifecycle := LifecycleSection()
	for _, unwanted := range []string{"max_turns", "token cap", "turn limit"} {
		if strings.Contains(strings.ToLower(lifecycle), unwanted) {
			t.Fatalf("lifecycle section should not impose hidden limits (%q)", unwanted)
		}
	}
}

func TestPlannerAndWorkerRolesCarryManagementDiscipline(t *testing.T) {
	planner := PlannerRoleSection(nil)
	for _, want := range []string{
		"Round acceptance",
		"never call goal_met while criteria are unmet",
		"open, running, paused or recently completed",
		"how its mechanics differ",
		"exact (host, path, method, actor)",
		"2-3 live routes with distinct mechanisms",
		"coverage is a floor, not the goal",
		"depends_on",
		"currently executable step",
	} {
		if !strings.Contains(planner, want) {
			t.Fatalf("planner role prompt missing management rule %q", want)
		}
	}
	for _, want := range []string{
		"search_worker_traces",
		"[observation-only: unverified before turn limit]",
		"Frozen Approvals",
	} {
		if !strings.Contains(planner, want) {
			t.Fatalf("planner role prompt lost existing rule %q", want)
		}
	}

	worker := WorkerRoleSection("hyp_1", "web", "L1", "Verify login boundary", "https://app.example.com/login", "", "", "", 6)
	for _, want := range []string{
		"exact (host, path, method, actor)",
		"at most once with different mechanics",
		"measured impact (numbers + evidence)",
		"reproduction steps, root cause",
		"what remains unverified",
		"exact blocker",
	} {
		if !strings.Contains(worker, want) {
			t.Fatalf("worker role prompt missing management rule %q", want)
		}
	}
	for _, want := range []string{"Focus EXCLUSIVELY", "single-variable ablation", "Tradecraft red-lines"} {
		if !strings.Contains(worker, want) {
			t.Fatalf("worker role prompt lost existing rule %q", want)
		}
	}
}

func TestBuildBoundEngagementIncludesTradecraftRedLines(t *testing.T) {
	out := Build(Options{
		Style:     StyleGuarded,
		Cwd:       "/tmp",
		TaskID:    "tsk_1",
		TaskGoal:  "Assess app.example.com",
		TaskScope: []string{"app.example.com"},
	})
	for _, want := range []string{
		"Tradecraft red-lines",
		"pwnterm-tradecraft",
		"1-65535",
		"pentest*",
		"upsert_identity",
		"LIMIT 1-3",
		"record_cleanup",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("bound engagement prompt missing %q:\n%s", want, out)
		}
	}
	worker := WorkerRoleSection("hyp_1", "web", "L1", "Verify login boundary", "https://app.example.com/login", "", "", "", 6)
	for _, want := range []string{"Tradecraft red-lines", "1-65535", "pentest*", "LIMIT 1-3", "record_cleanup"} {
		if !strings.Contains(worker, want) {
			t.Fatalf("worker role prompt missing %q:\n%s", want, worker)
		}
	}
}

func TestSituationBoardEgressRecordingSemantics(t *testing.T) {
	out := RenderSituationBoard(SituationInput{
		TaskID:      "tsk_egress",
		IssueKey:    "PWN-9",
		Goal:        "authorized assessment",
		EgressProxy: "http://127.0.0.1:8787",
	})
	if strings.Contains(out, "all subprocess HTTP/SOCKS traffic is scope-checked & recorded") {
		t.Fatalf("situation board still promises all subprocess traffic is recorded:\n%s", out)
	}
	for _, want := range []string{
		"scope-checked",
		"only plain-HTTP proxy exchanges and native HTTP tools are recorded",
		"HTTPS CONNECT/SOCKS tunnels are not captured",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("situation board missing %q:\n%s", want, out)
		}
	}
}

func TestSituationBoardCapsOversizedOutput(t *testing.T) {
	out := capSituationBoard(strings.Repeat("board-line\n", 1000), 6000)
	if got := len([]rune(out)); got > 6000 {
		t.Fatalf("situation board length = %d runes, want <= 6000", got)
	}
	if !strings.Contains(out, "board truncated; use list/board tools for full state") {
		t.Fatalf("oversized board missing truncation notice:\n%s", out[:min(len(out), 400)])
	}
}
