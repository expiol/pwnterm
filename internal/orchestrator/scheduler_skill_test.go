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

func workerPromptFor(h platform.Hypothesis) string {
	return fmt.Sprintf("Execute hypothesis %s (%s). Verify or falsify within authorized scope and record outcome with update_hypothesis.", h.ID, h.Title)
}

// TestSchedulerPlannerAndWorkerAutoLoadPlaybookFromTaskGoal drives the real
// runPlannerPass and runBranchWorker wiring with a fake model. It covers:
//   - a generic hypothesis/planner template still loads the task.Goal playbook
//     as a fallback (existing behavior);
//   - a worker hypothesis explicitly about SSRF under a BOLA-goal parent loads
//     SSRF, never the higher-priority parent BOLA playbook;
//   - operator steering about SSRF on a planner pass beats the broad BOLA goal.
func TestSchedulerPlannerAndWorkerAutoLoadPlaybookFromTaskGoal(t *testing.T) {
	t.Setenv("PWNTERM_HOME", t.TempDir())
	ctx, cancel := context.WithTimeout(context.Background(), scaledTestTimeout(10*time.Second))
	defer cancel()

	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	svc := platform.NewService(store)

	// Task 1: BOLA goal with a generic hypothesis. The playbook can only come
	// from task.Goal (fallback tier).
	taskBOLA, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Name:  "Order access review",
		Goal:  "Audit /api/orders for IDOR/BOLA cross-tenant object access",
		Scope: []string{"127.0.0.1"},
	})
	if err != nil {
		t.Fatalf("create task 1: %v", err)
	}
	genericHyp, err := store.CreateHypothesis(ctx, platform.Hypothesis{
		TaskID:      taskBOLA.ID,
		Domain:      "web",
		TargetValue: "/api/orders/1001",
		Title:       "Inspect order endpoint behavior",
		Rationale:   "Check the documented endpoint",
		Priority:    50,
		RiskLevel:   platform.RiskL1LowActive,
	})
	if err != nil {
		t.Fatalf("create generic hypothesis: %v", err)
	}

	// Task 2: same broad BOLA goal, but this branch is explicitly about SSRF.
	// Its worker system prompt must load SSRF rather than the parent BOLA
	// playbook (BOLA has the higher static priority).
	taskSSRFBranch, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Name:  "Order access review",
		Goal:  "Audit /api/orders for IDOR/BOLA cross-tenant object access",
		Scope: []string{"127.0.0.1"},
	})
	if err != nil {
		t.Fatalf("create task 2: %v", err)
	}
	ssrfHyp, err := store.CreateHypothesis(ctx, platform.Hypothesis{
		TaskID:      taskSSRFBranch.ID,
		Domain:      "web",
		TargetValue: "/api/orders/1001",
		Title:       "Check SSRF in the image_url fetch parameter",
		Rationale:   "The image URL fetch handler may reach internal metadata",
		Priority:    50,
		RiskLevel:   platform.RiskL1LowActive,
	})
	if err != nil {
		t.Fatalf("create SSRF hypothesis: %v", err)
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
	rt := &runningTask{taskID: taskBOLA.ID, wakeCh: make(chan struct{}), done: make(chan struct{})}

	// 0: planner task 1 (fallback goal -> BOLA); 1: worker task 1 (fallback -> BOLA).
	if err := sched.runPlannerPass(ctx, rt, taskBOLA, nil); err != nil {
		t.Fatalf("runPlannerPass task 1: %v", err)
	}
	sched.runBranchWorker(ctx, rt, taskBOLA, genericHyp, 0)
	// 2: planner task 2 (no steering: goal fallback -> BOLA);
	// 3: worker task 2 (hypothesis title -> SSRF, not BOLA).
	if err := sched.runPlannerPass(ctx, rt, taskSSRFBranch, nil); err != nil {
		t.Fatalf("runPlannerPass task 2: %v", err)
	}
	sched.runBranchWorker(ctx, rt, taskSSRFBranch, ssrfHyp, 0)
	// 4: planner task 2 with explicit SSRF steering (steering beats goal).
	if err := sched.runPlannerPass(ctx, rt, taskSSRFBranch, []string{"重点看 SSRF 和内网探测"}); err != nil {
		t.Fatalf("runPlannerPass task 2 steering: %v", err)
	}

	mu.Lock()
	got := append([]string(nil), systems...)
	mu.Unlock()
	if len(got) != 5 {
		t.Fatalf("model requests = %d, want 5 (planner/worker pairs + steered planner)", len(got))
	}
	cases := []struct {
		name   string
		want   string
		forbid string
	}{
		{"planner task1 goal fallback", "bughunt-bola", "bughunt-ssrf"},
		{"worker task1 goal fallback", "bughunt-bola", "bughunt-ssrf"},
		{"planner task2 goal fallback", "bughunt-bola", "bughunt-ssrf"},
		{"worker task2 SSRF hypothesis under BOLA goal", "bughunt-ssrf", "bughunt-bola"},
		{"planner task2 SSRF steering under BOLA goal", "bughunt-ssrf", "bughunt-bola"},
	}
	for i, tc := range cases {
		system := got[i]
		if !strings.Contains(system, "# Auto-loaded skill: "+tc.want) {
			t.Fatalf("%s: system prompt missing %s (len=%d)", tc.name, tc.want, len(system))
		}
		if strings.Contains(system, "# Auto-loaded skill: "+tc.forbid) {
			t.Fatalf("%s: system prompt loaded forbidden %s", tc.name, tc.forbid)
		}
		if gotCount := strings.Count(system, tools.AutoLoadedSkillSectionPrefix); gotCount != 1 {
			t.Fatalf("%s: auto-loaded %d playbooks, want exactly 1", tc.name, gotCount)
		}
		for _, other := range []string{"bughunt-auth-boundary", "bughunt-backup-exposure"} {
			if strings.Contains(system, "# Auto-loaded skill: "+other) {
				t.Fatalf("%s: system prompt accumulated %s", tc.name, other)
			}
		}
	}
}

// TestSchedulerSkillIntentOnlyLoadsWhenTriggered covers the negative, fallback
// and multi-intent cases for the scheduler's tiered intent matching: a generic
// goal injects no playbook; a hypothesis title/steering playbook beats a
// broad parent goal; raw target values never steer the worker; and a
// multi-intent goal in a single tier still loads only the top-priority body.
func TestSchedulerSkillIntentOnlyLoadsWhenTriggered(t *testing.T) {
	t.Setenv("PWNTERM_HOME", t.TempDir())

	generic := platform.Task{ID: "task_generic", Goal: "Assess example.com externally"}
	bolaTask := platform.Task{ID: "task_bola", Goal: "Audit /api/orders for IDOR/BOLA cross-tenant object access"}
	genericHyp := platform.Hypothesis{ID: "hyp_generic", Title: "Inspect response headers", TargetValue: "https://example.com", Rationale: "baseline"}

	planner := strings.Join(schedulerSkillSections(plannerSkillTiers(generic, nil))(schedulerPlannerTemplate), "\n")
	if strings.Contains(planner, "bughunt-") {
		t.Fatalf("generic planner intent loaded a bughunt playbook:\n%s", planner)
	}
	worker := strings.Join(schedulerSkillSections(workerSkillTiers(generic, genericHyp, ""))(workerPromptFor(genericHyp)), "\n")
	if strings.Contains(worker, "bughunt-") {
		t.Fatalf("generic worker intent loaded a bughunt playbook:\n%s", worker)
	}
	if !strings.Contains(worker, "# Skill catalog (progressive loading)") {
		t.Fatal("generic worker lost the resident skill catalog")
	}

	// A title trigger still loads when the task goal is generic.
	ssrfHyp := platform.Hypothesis{ID: "hyp_ssrf", Title: "Check SSRF in the image_url fetch parameter", TargetValue: "/api/fetch"}
	ssrfWorker := strings.Join(schedulerSkillSections(workerSkillTiers(generic, ssrfHyp, ""))(workerPromptFor(ssrfHyp)), "\n")
	if !strings.Contains(ssrfWorker, "# Auto-loaded skill: bughunt-ssrf") {
		t.Fatalf("hypothesis-title SSRF trigger did not load bughunt-ssrf:\n%s", ssrfWorker)
	}

	// SSRF hypothesis under a BOLA-goal parent loads SSRF, never BOLA.
	ssrfUnderBOLA := strings.Join(schedulerSkillSections(workerSkillTiers(bolaTask, ssrfHyp, ""))(workerPromptFor(ssrfHyp)), "\n")
	if !strings.Contains(ssrfUnderBOLA, "# Auto-loaded skill: bughunt-ssrf") {
		t.Fatalf("SSRF hypothesis under BOLA goal did not load bughunt-ssrf:\n%s", ssrfUnderBOLA)
	}
	if strings.Contains(ssrfUnderBOLA, "# Auto-loaded skill: bughunt-bola") {
		t.Fatalf("SSRF hypothesis under BOLA goal was shadowed by the parent BOLA playbook:\n%s", ssrfUnderBOLA)
	}

	// Auth-boundary hypothesis under a BOLA-goal parent loads auth-boundary.
	authHyp := platform.Hypothesis{ID: "hyp_auth", Title: "Check whether a low-privilege user can access the admin-only endpoint", TargetValue: "/api/admin/users"}
	authUnderBOLA := strings.Join(schedulerSkillSections(workerSkillTiers(bolaTask, authHyp, ""))(workerPromptFor(authHyp)), "\n")
	if !strings.Contains(authUnderBOLA, "# Auto-loaded skill: bughunt-auth-boundary") || strings.Contains(authUnderBOLA, "# Auto-loaded skill: bughunt-bola") {
		t.Fatalf("auth-boundary hypothesis under BOLA goal resolved to the wrong playbook:\n%s", authUnderBOLA)
	}

	// Raw TargetValue is untrusted target-scraped text and must not steer the
	// worker's system playbook; only the title/rationale/operator note do.
	untrustedTargetHyp := platform.Hypothesis{
		ID:          "hyp_target",
		Title:       "Inspect the redirect parameter",
		TargetValue: "http://169.254.169.254/latest/meta-data/",
		Rationale:   "Check the redirect behavior",
	}
	untrustedTargetWorker := strings.Join(schedulerSkillSections(workerSkillTiers(generic, untrustedTargetHyp, ""))(workerPromptFor(untrustedTargetHyp)), "\n")
	if strings.Contains(untrustedTargetWorker, "bughunt-") || strings.Contains(untrustedTargetWorker, "# Auto-loaded skill:") {
		t.Fatalf("raw TargetValue steered the worker playbook:\n%s", untrustedTargetWorker)
	}

	// Operator note and rationale are hypothesis-specific tiers: an explicit
	// operator SSRF note under a BOLA goal loads SSRF, and a trigger in the
	// rationale alone is used when title/note/goal are generic.
	noteHyp := platform.Hypothesis{ID: "hyp_note", Title: "Inspect the redirect parameter", TargetValue: "/redirect", Rationale: "Check redirect behavior"}
	noted := strings.Join(schedulerSkillSections(workerSkillTiers(bolaTask, noteHyp, "重点看 SSRF 和内网探测"))(workerPromptFor(noteHyp)), "\n")
	if !strings.Contains(noted, "# Auto-loaded skill: bughunt-ssrf") || strings.Contains(noted, "# Auto-loaded skill: bughunt-bola") {
		t.Fatalf("operator SSRF note under BOLA goal resolved to the wrong playbook:\n%s", noted)
	}
	rationaleHyp := platform.Hypothesis{ID: "hyp_rationale", Title: "Inspect the redirect parameter", TargetValue: "/redirect", Rationale: "The handler performs a URL fetch to user-supplied input"}
	rationale := strings.Join(schedulerSkillSections(workerSkillTiers(generic, rationaleHyp, ""))(workerPromptFor(rationaleHyp)), "\n")
	if !strings.Contains(rationale, "# Auto-loaded skill: bughunt-ssrf") {
		t.Fatalf("rationale SSRF trigger was not used for a generic goal/hypothesis:\n%s", rationale)
	}

	// Parent goal fallback: a generic hypothesis under a BOLA goal still loads
	// BOLA.
	fallbackWorker := strings.Join(schedulerSkillSections(workerSkillTiers(bolaTask, genericHyp, ""))(workerPromptFor(genericHyp)), "\n")
	if !strings.Contains(fallbackWorker, "# Auto-loaded skill: bughunt-bola") {
		t.Fatalf("generic hypothesis under BOLA goal did not fall back to the task goal playbook:\n%s", fallbackWorker)
	}

	// Planner steering is the specific tier: SSRF steering under a BOLA goal
	// loads SSRF, while no steering falls back to the goal's BOLA.
	steered := strings.Join(schedulerSkillSections(plannerSkillTiers(bolaTask, []string{"重点看 SSRF"}))(schedulerPlannerTemplate), "\n")
	if !strings.Contains(steered, "# Auto-loaded skill: bughunt-ssrf") || strings.Contains(steered, "# Auto-loaded skill: bughunt-bola") {
		t.Fatalf("planner SSRF steering under BOLA goal resolved to the wrong playbook:\n%s", steered)
	}
	fallbackPlanner := strings.Join(schedulerSkillSections(plannerSkillTiers(bolaTask, nil))(schedulerPlannerTemplate), "\n")
	if !strings.Contains(fallbackPlanner, "# Auto-loaded skill: bughunt-bola") {
		t.Fatalf("planner without steering did not fall back to the task goal playbook:\n%s", fallbackPlanner)
	}

	// Multi-intent text in a single tier still loads only the top-priority
	// playbook and lists the other matched names.
	multi := platform.Task{ID: "task_multi", Goal: "Audit BOLA/IDOR and SSRF on /api/orders"}
	multiPlanner := strings.Join(schedulerSkillSections(plannerSkillTiers(multi, nil))(schedulerPlannerTemplate), "\n")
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
