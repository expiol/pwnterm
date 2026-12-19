package query

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/expiol/pwnterm/internal/api"
	"github.com/expiol/pwnterm/internal/tools"
)

// systemCaptureCaller records the system prompt of every model request so
// multi-turn tests can assert what each turn actually sent.
type systemCaptureCaller struct {
	mu      sync.Mutex
	systems []string
}

func (c *systemCaptureCaller) CreateMessage(_ context.Context, req api.MessageRequest) (*api.MessageResponse, error) {
	system, _ := req.System.(string)
	c.mu.Lock()
	c.systems = append(c.systems, system)
	c.mu.Unlock()
	return textResponse("done"), nil
}

func (c *systemCaptureCaller) StreamChunks(context.Context, api.MessageRequest, func(api.StreamChunk) error) error {
	return nil
}

func (c *systemCaptureCaller) all() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.systems...)
}

func countAutoLoadedSections(system string) int {
	return strings.Count(system, tools.AutoLoadedSkillSectionPrefix)
}

// TestQueryEngineStickyPlaybookAcrossFollowUpTurns pins the multi-turn fix:
// turn 1 triggers BOLA, turn 2 "继续" matches no trigger yet must keep exactly
// the BOLA playbook (not drop it and not accumulate other playbooks), and an
// explicit different trigger replaces the sticky playbook instead of adding a
// second one.
func TestQueryEngineStickyPlaybookAcrossFollowUpTurns(t *testing.T) {
	t.Setenv("PWNTERM_HOME", t.TempDir())
	taskID := "task_sticky_bola"
	caller := &systemCaptureCaller{}
	engine := NewQueryEngine(QueryEngineConfig{
		SessionID:     "session_sticky_bola",
		SkillSections: tools.SkillPromptSections,
		TaskContextFunc: func() PromptTaskContext {
			return PromptTaskContext{TaskID: taskID, Goal: "Assess example.com"}
		},
	})
	engine.caller = caller

	first, err := engine.SubmitMessage(context.Background(), "测试 /api/orders/{id} 的 IDOR，看看 user_a 能不能读 user_b 的订单")
	if err != nil {
		t.Fatalf("SubmitMessage turn 1: %v", err)
	}
	drainForResult(t, first)
	second, err := engine.SubmitMessage(context.Background(), "继续")
	if err != nil {
		t.Fatalf("SubmitMessage turn 2: %v", err)
	}
	drainForResult(t, second)

	systems := caller.all()
	if len(systems) != 2 {
		t.Fatalf("model requests = %d, want 2", len(systems))
	}
	for i, system := range systems {
		if !strings.Contains(system, "# Auto-loaded skill: bughunt-bola") {
			t.Fatalf("turn %d system prompt missing sticky bughunt-bola playbook", i+1)
		}
		if !strings.Contains(system, "# BOLA / IDOR — object-level authorization playbook") {
			t.Fatalf("turn %d system prompt missing BOLA playbook body", i+1)
		}
		if got := countAutoLoadedSections(system); got != 1 {
			t.Fatalf("turn %d auto-loaded sections = %d, want exactly 1", i+1, got)
		}
		for _, other := range []string{"# Auto-loaded skill: bughunt-ssrf", "# Auto-loaded skill: bughunt-auth-boundary", "# Auto-loaded skill: bughunt-backup-exposure"} {
			if strings.Contains(system, other) {
				t.Fatalf("turn %d unexpectedly accumulated %q", i+1, other)
			}
		}
	}
	// The resident catalog is still present on the follow-up turn, but the
	// playbook bodies are never in it.
	if !strings.Contains(systems[1], "# Skill catalog (progressive loading)") {
		t.Fatal("follow-up turn lost the resident skill catalog")
	}
	if strings.Contains(systems[1], "# SSRF — server-side URL fetch playbook") {
		t.Fatal("follow-up turn leaked the SSRF playbook body")
	}

	// A new explicit trigger replaces the sticky playbook, never appends to it.
	third, err := engine.SubmitMessage(context.Background(), "试试 SSRF，让服务端请求 http://169.254.169.254/latest/meta-data/")
	if err != nil {
		t.Fatalf("SubmitMessage turn 3: %v", err)
	}
	drainForResult(t, third)
	fourth, err := engine.SubmitMessage(context.Background(), "继续")
	if err != nil {
		t.Fatalf("SubmitMessage turn 4: %v", err)
	}
	drainForResult(t, fourth)
	systems = caller.all()
	for i := 2; i < 4; i++ {
		system := systems[i]
		if !strings.Contains(system, "# Auto-loaded skill: bughunt-ssrf") {
			t.Fatalf("turn %d system prompt missing new sticky bughunt-ssrf playbook", i+1)
		}
		if strings.Contains(system, "# Auto-loaded skill: bughunt-bola") {
			t.Fatalf("turn %d kept the replaced BOLA playbook alongside SSRF", i+1)
		}
		if got := countAutoLoadedSections(system); got != 1 {
			t.Fatalf("turn %d auto-loaded sections = %d, want exactly 1", i+1, got)
		}
	}
}

// TestQueryEngineStickyPlaybookResetsOnNewTaskAndSession covers the
// invalidation rules: switching the bound task clears the sticky playbook even
// on a "继续" follow-up, and a new engine/session starts empty.
func TestQueryEngineStickyPlaybookResetsOnNewTaskAndSession(t *testing.T) {
	t.Setenv("PWNTERM_HOME", t.TempDir())
	taskID := "task_reset_a"
	caller := &systemCaptureCaller{}
	engine := NewQueryEngine(QueryEngineConfig{
		SessionID:     "session_reset",
		SkillSections: tools.SkillPromptSections,
		TaskContextFunc: func() PromptTaskContext {
			return PromptTaskContext{TaskID: taskID, Goal: "Assess example.com"}
		},
	})
	engine.caller = caller

	submit := func(e *QueryEngine, prompt string) {
		t.Helper()
		output, err := e.SubmitMessage(context.Background(), prompt)
		if err != nil {
			t.Fatalf("SubmitMessage(%q): %v", prompt, err)
		}
		drainForResult(t, output)
	}

	submit(engine, "Check for BOLA on the invoice endpoint and confirm cross-tenant access")
	if got := caller.all(); len(got) != 1 || !strings.Contains(got[0], "# Auto-loaded skill: bughunt-bola") {
		t.Fatalf("task A trigger did not load BOLA")
	}

	// Same session, new task: the old playbook must not leak into task B.
	taskID = "task_reset_b"
	submit(engine, "继续")
	system := caller.all()[1]
	if strings.Contains(system, "# Auto-loaded skill:") || strings.Contains(system, "BOLA / IDOR — object-level authorization playbook") {
		t.Fatalf("new task inherited the previous task's playbook:\n%s", system)
	}
	if !strings.Contains(system, "# Skill catalog (progressive loading)") {
		t.Fatal("new task lost the resident skill catalog")
	}

	// Export/Import keeps the sticky playbook across an engine rebuild for the
	// same session + task (the CLI rebuilds its engine on config changes).
	taskID = "task_reset_a"
	submit(engine, "Check for BOLA on the invoice endpoint and confirm cross-tenant access")
	state := engine.ExportState()
	rebuilt := NewQueryEngine(QueryEngineConfig{
		SessionID:     "session_reset",
		SkillSections: tools.SkillPromptSections,
		TaskContextFunc: func() PromptTaskContext {
			return PromptTaskContext{TaskID: "task_reset_a", Goal: "Assess example.com"}
		},
	})
	rebuilt.caller = caller
	rebuilt.ImportState(state)
	before := len(caller.all())
	submit(rebuilt, "继续")
	after := caller.all()
	if len(after) != before+1 || !strings.Contains(after[len(after)-1], "# Auto-loaded skill: bughunt-bola") {
		t.Fatalf("engine rebuild dropped the sticky BOLA playbook")
	}

	// A brand-new engine/session bound to the same task starts with no sticky
	// playbook: a bare "继续" cannot inherit another session's trigger.
	fresh := NewQueryEngine(QueryEngineConfig{
		SessionID:     "session_reset_brand_new",
		SkillSections: tools.SkillPromptSections,
		TaskContextFunc: func() PromptTaskContext {
			return PromptTaskContext{TaskID: "task_reset_a", Goal: "Assess example.com"}
		},
	})
	fresh.caller = caller
	before = len(caller.all())
	submit(fresh, "继续")
	after = caller.all()
	if len(after) != before+1 || strings.Contains(after[len(after)-1], "# Auto-loaded skill:") {
		t.Fatalf("new session inherited a sticky playbook from another session")
	}
}

// TestQueryEngineStickyPlaybookMultiIntentStillLoadsOne ensures the sticky
// mechanism never turns a multi-intent prompt into several injected bodies.
func TestQueryEngineStickyPlaybookMultiIntentStillLoadsOne(t *testing.T) {
	t.Setenv("PWNTERM_HOME", t.TempDir())
	caller := &systemCaptureCaller{}
	engine := NewQueryEngine(QueryEngineConfig{
		SessionID:     "session_multi_intent",
		SkillSections: tools.SkillPromptSections,
		TaskContextFunc: func() PromptTaskContext {
			return PromptTaskContext{TaskID: "task_multi", Goal: "Access-control audit"}
		},
	})
	engine.caller = caller
	submit := func(prompt string) {
		t.Helper()
		output, err := engine.SubmitMessage(context.Background(), prompt)
		if err != nil {
			t.Fatalf("SubmitMessage(%q): %v", prompt, err)
		}
		drainForResult(t, output)
	}
	submit("You are conducting an authorized, read-only access-control audit. Identify broken access control and unauthenticated sensitive exposure.")
	submit("继续")
	for i, system := range caller.all() {
		if !strings.Contains(system, "# Auto-loaded skill: bughunt-bola") {
			t.Fatalf("turn %d did not load BOLA", i+1)
		}
		if got := countAutoLoadedSections(system); got != 1 {
			t.Fatalf("turn %d auto-loaded sections = %d, want exactly 1", i+1, got)
		}
		if !strings.Contains(system, "Other trigger-matched skills (load only if needed):") {
			t.Fatalf("turn %d lost the other trigger-matched skill names", i+1)
		}
		if strings.Contains(system, "# Auto-loaded skill: bughunt-auth-boundary") || strings.Contains(system, "# Auto-loaded skill: bughunt-backup-exposure") {
			t.Fatalf("turn %d auto-loaded more than one playbook", i+1)
		}
	}
}

// TestQueryEngineCustomSystemPromptReceivesTriggeredPlaybook covers delegated
// runs that set CustomSystemPrompt: they previously skipped SkillSections
// entirely. A triggered playbook is appended, an untriggered one is not, and a
// body already present in the custom prompt or the delegated prompt is not
// duplicated.
func TestQueryEngineCustomSystemPromptReceivesTriggeredPlaybook(t *testing.T) {
	t.Setenv("PWNTERM_HOME", t.TempDir())
	const custom = "# Sub-agent prompt\nYou are a delegated worker."
	const goal = "Audit /api/orders for BOLA/IDOR cross-tenant access"
	skillSections := func(userText string) []string {
		return tools.SkillAutoLoadedSectionsForTiers([]string{goal}, userText)
	}

	t.Run("triggered playbook appended", func(t *testing.T) {
		caller := &systemCaptureCaller{}
		engine := NewQueryEngine(QueryEngineConfig{
			SessionID:          "session_sub_triggered",
			CustomSystemPrompt: custom,
			SkillSections:      skillSections,
		})
		engine.caller = caller
		output, err := engine.SubmitMessage(context.Background(), "Inspect the order endpoint")
		if err != nil {
			t.Fatalf("SubmitMessage: %v", err)
		}
		drainForResult(t, output)
		system := caller.all()[0]
		if !strings.HasPrefix(system, custom) {
			t.Fatalf("custom system prompt was not preserved:\n%s", system)
		}
		if !strings.Contains(system, "# Auto-loaded skill: bughunt-bola") {
			t.Fatalf("custom prompt missing auto-loaded BOLA playbook:\n%s", system)
		}
		if got := countAutoLoadedSections(system); got != 1 {
			t.Fatalf("auto-loaded sections = %d, want 1", got)
		}
		if strings.Contains(system, "# Skill catalog (progressive loading)") {
			t.Fatalf("auto-load-only custom prompt unexpectedly received the resident skill catalog")
		}
	})

	t.Run("untriggered adds nothing", func(t *testing.T) {
		caller := &systemCaptureCaller{}
		engine := NewQueryEngine(QueryEngineConfig{
			SessionID:          "session_sub_untriggered",
			CustomSystemPrompt: custom,
			SkillSections: func(userText string) []string {
				return tools.SkillAutoLoadedSectionsForTiers([]string{"Assess example.com"}, userText)
			},
		})
		engine.caller = caller
		output, err := engine.SubmitMessage(context.Background(), "Inspect the order endpoint")
		if err != nil {
			t.Fatalf("SubmitMessage: %v", err)
		}
		drainForResult(t, output)
		if got := caller.all()[0]; got != custom {
			t.Fatalf("untriggered custom prompt changed:\n%s", got)
		}
	})

	t.Run("body already in custom prompt not duplicated", func(t *testing.T) {
		auto := tools.SkillAutoLoadedSectionsForTiers([]string{goal}, "")
		if len(auto) != 1 {
			t.Fatalf("expected one auto-loaded section for the goal, got %d", len(auto))
		}
		promptWithBody := custom + "\n\n" + auto[0]
		caller := &systemCaptureCaller{}
		engine := NewQueryEngine(QueryEngineConfig{
			SessionID:          "session_sub_dedup_custom",
			CustomSystemPrompt: promptWithBody,
			SkillSections:      skillSections,
		})
		engine.caller = caller
		output, err := engine.SubmitMessage(context.Background(), "继续")
		if err != nil {
			t.Fatalf("SubmitMessage: %v", err)
		}
		drainForResult(t, output)
		system := caller.all()[0]
		if got := countAutoLoadedSections(system); got != 1 {
			t.Fatalf("auto-loaded sections = %d, want the single already-present copy", got)
		}
	})

	t.Run("body already in delegated prompt not duplicated", func(t *testing.T) {
		skills, _ := tools.LoadSkillDefinitions("")
		var body string
		for _, skill := range skills {
			if skill.Name == "bughunt-bola" {
				body = skill.Content
			}
		}
		if body == "" {
			t.Fatal("bughunt-bola builtin skill not found")
		}
		caller := &systemCaptureCaller{}
		engine := NewQueryEngine(QueryEngineConfig{
			SessionID:          "session_sub_dedup_user",
			CustomSystemPrompt: custom,
			SkillSections:      skillSections,
		})
		engine.caller = caller
		output, err := engine.SubmitMessage(context.Background(), "Follow the playbook below (already copied):\n"+body)
		if err != nil {
			t.Fatalf("SubmitMessage: %v", err)
		}
		drainForResult(t, output)
		system := caller.all()[0]
		if strings.Contains(system, "# Auto-loaded skill: bughunt-bola") {
			t.Fatalf("playbook body already in the delegated prompt was appended again to the system prompt")
		}
		if system != custom {
			t.Fatalf("custom prompt changed despite the playbook body already being present:\n%s", system)
		}
	})
}
