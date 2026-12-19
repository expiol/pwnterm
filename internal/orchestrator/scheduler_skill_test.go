package orchestrator

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/api"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin"
	"github.com/expiol/pwnterm/internal/query"
	"github.com/expiol/pwnterm/internal/tools"
)

const schedulerPlannerTemplate = "Inspect the Live Situation Board and queue the highest-value bounded investigation hypotheses with propose_hypothesis. If all in-scope goals are verified or exhausted, call goal_met."

// TestSchedulerPlannerAndWorkerAutoLoadPlaybookFromTaskGoal drives the real
// runPlannerPass and runBranchWorker wiring with a fake model and asserts the
// system prompt of both contains the trigger-only playbook selected from
// task.Goal, even though the planner template and hypothesis title are generic.
func TestSchedulerPlannerAndWorkerAutoLoadPlaybookFromTaskGoal(t *testing.T) {
	t.Setenv("PWNTERM_HOME", t.TempDir())
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	svc := platform.NewService(store)

	task, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Name:  "Order access review",
		Goal:  "Audit /api/orders for IDOR/BOLA cross-tenant object access",
		Scope: []string{"127.0.0.1"},
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	// The hypothesis title/target/rationale are deliberately trigger-free: the
	// playbook can only load from task.Goal.
	hyp, err := store.CreateHypothesis(ctx, platform.Hypothesis{
		TaskID:      task.ID,
		Domain:      "web",
		TargetValue: "/api/orders/1001",
		Title:       "Inspect order endpoint behavior",
		Rationale:   "Check the documented endpoint",
		Priority:    50,
		RiskLevel:   platform.RiskL1LowActive,
	})
	if err != nil {
		t.Fatalf("create hypothesis: %v", err)
	}

	var mu sync.Mutex
	var systems []string
	caller := &fakeCaller{fn: func(req api.MessageRequest) (*api.MessageResponse, error) {
		system, _ := req.System.(string)
		mu.Lock()
		systems = append(systems, system)
		mu.Unlock()
		return &api.MessageResponse{
			StopReason: "end_turn",
			Content:    []api.ContentBlock{{Type: "text", Text: "No further action."}},
		}, nil
	}}
	sched := New(Config{
		Cwd:            t.TempDir(),
		Platform:       svc,
		PluginRegistry: plugin.NewRegistry(""),
		ModelTargets: func() []query.ModelTarget {
			return []query.ModelTarget{{
				ProfileName: "test",
				Provider:    "openai",
				Model:       "test-model",
				Caller:      caller,
			}}
		},
	})
	rt := &runningTask{taskID: task.ID, wakeCh: make(chan struct{}), done: make(chan struct{})}

	if err := sched.runPlannerPass(ctx, rt, task, nil); err != nil {
		t.Fatalf("runPlannerPass: %v", err)
	}
	sched.runBranchWorker(ctx, rt, task, hyp, 0)

	mu.Lock()
	got := append([]string(nil), systems...)
	mu.Unlock()
	if len(got) != 2 {
		t.Fatalf("model requests = %d, want planner + worker", len(got))
	}
	for i, name := range []string{"planner", "worker"} {
		system := got[i]
		if !strings.Contains(system, "# Auto-loaded skill: bughunt-bola") || !strings.Contains(system, "# BOLA / IDOR — object-level authorization playbook") {
			t.Fatalf("%s system prompt missing task-goal-triggered BOLA playbook (len=%d)", name, len(system))
		}
		if strings.Count(system, tools.AutoLoadedSkillSectionPrefix) != 1 {
			t.Fatalf("%s system prompt auto-loaded %d playbooks, want exactly 1", name, strings.Count(system, tools.AutoLoadedSkillSectionPrefix))
		}
		for _, other := range []string{"# Auto-loaded skill: bughunt-ssrf", "# Auto-loaded skill: bughunt-auth-boundary", "# Auto-loaded skill: bughunt-backup-exposure"} {
			if strings.Contains(system, other) {
				t.Fatalf("%s system prompt accumulated %q", name, other)
			}
		}
	}
}

// TestSchedulerSkillIntentOnlyLoadsWhenTriggered covers the negative and
// multi-intent cases for the scheduler intent join: a generic goal injects no
// playbook, a generic goal with an SSRF hypothesis still loads SSRF (existing
// hypothesis-title behavior), and a multi-intent goal still loads only one.
func TestSchedulerSkillIntentOnlyLoadsWhenTriggered(t *testing.T) {
	t.Setenv("PWNTERM_HOME", t.TempDir())

	generic := platform.Task{ID: "task_generic", Goal: "Assess example.com externally"}
	genericHyp := platform.Hypothesis{ID: "hyp_generic", Title: "Inspect response headers", TargetValue: "https://example.com", Rationale: "baseline"}
	workerPrompt := func(h platform.Hypothesis) string {
		return fmt.Sprintf("Execute hypothesis %s (%s). Verify or falsify within authorized scope and record outcome with update_hypothesis.", h.ID, h.Title)
	}
	planner := strings.Join(schedulerSkillSections(plannerSkillIntent(generic, nil))(schedulerPlannerTemplate), "\n")
	if strings.Contains(planner, "# Auto-loaded skill: bughunt-") || strings.Contains(planner, "bughunt-") {
		t.Fatalf("generic planner intent loaded a bughunt playbook:\n%s", planner)
	}
	worker := strings.Join(schedulerSkillSections(workerSkillIntent(generic, genericHyp, ""))(workerPrompt(genericHyp)), "\n")
	if strings.Contains(worker, "# Auto-loaded skill: bughunt-") {
		t.Fatalf("generic worker intent loaded a bughunt playbook:\n%s", worker)
	}
	if !strings.Contains(worker, "# Skill catalog (progressive loading)") {
		t.Fatal("generic worker lost the resident skill catalog")
	}

	// Existing behavior: a hypothesis title trigger still loads even when the
	// task goal is generic.
	ssrfHyp := platform.Hypothesis{ID: "hyp_ssrf", Title: "Check SSRF in the image_url fetch parameter", TargetValue: "/api/fetch"}
	ssrfWorker := strings.Join(schedulerSkillSections(workerSkillIntent(generic, ssrfHyp, ""))(workerPrompt(ssrfHyp)), "\n")
	if !strings.Contains(ssrfWorker, "# Auto-loaded skill: bughunt-ssrf") {
		t.Fatalf("hypothesis-title SSRF trigger did not load bughunt-ssrf:\n%s", ssrfWorker)
	}

	// A multi-intent goal still loads only the highest-priority playbook.
	multi := platform.Task{ID: "task_multi", Goal: "Audit BOLA/IDOR and SSRF on /api/orders"}
	multiPlanner := strings.Join(schedulerSkillSections(plannerSkillIntent(multi, []string{"继续", "重点看 SSRF"}))(schedulerPlannerTemplate), "\n")
	if got := strings.Count(multiPlanner, tools.AutoLoadedSkillSectionPrefix); got != 1 {
		t.Fatalf("multi-intent planner auto-loaded %d playbooks, want exactly 1", got)
	}
	if !strings.Contains(multiPlanner, "# Auto-loaded skill: bughunt-bola") {
		t.Fatalf("multi-intent planner did not load top-priority BOLA:\n%s", multiPlanner)
	}
	if strings.Contains(multiPlanner, "# Auto-loaded skill: bughunt-ssrf") {
		t.Fatalf("multi-intent planner loaded a second playbook body:\n%s", multiPlanner)
	}
	if !strings.Contains(multiPlanner, "Other trigger-matched skills (load only if needed):") {
		t.Fatal("multi-intent planner lost the other trigger-matched skill names")
	}
}
