// Package orchestrator runs unattended, scope-bounded security assessments as an
// asynchronous Hypothesis DAG rather than a single blocking chat loop.
//
// Features:
//   - Strategic Planner seeds and reprioritizes hypotheses from the Live Situation Board
//     and real-time operator Steering Inbox messages.
//   - Bounded parallel Scoped Workers execute individual hypotheses in isolated contexts.
//   - Non-blocking L3 Approval Freeze: risky actions freeze ONLY the triggering branch,
//     emit an approval notification (Web / Telegram / Webhook), and immediately free the
//     worker slot to continue exploring low-risk branches.
//   - Three-dimensional Stagnation & Budget Guard: aborts dead-end loops that fail to
//     produce new World Graph progress within MaxStagnantTurns.
package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/expiol/pwnterm/internal/egress"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin"
	"github.com/expiol/pwnterm/internal/prompt"
	"github.com/expiol/pwnterm/internal/query"
	"github.com/expiol/pwnterm/internal/runtime"
	"github.com/expiol/pwnterm/internal/tools"
	"github.com/expiol/pwnterm/internal/types"
	"github.com/expiol/pwnterm/internal/utils"
)

// Event kinds broadcast to Daemon WebSockets, Web UI, and IM bots.
const (
	EventTaskStarted       = "task_started"
	EventPlannerPass       = "planner_pass"
	EventChallengerPass    = "challenger_pass"
	EventVerifierPass      = "verifier_pass"
	EventSteeringApplied   = "steering_applied"
	EventBranchStarted     = "branch_started"
	EventBranchCompleted   = "branch_completed"
	EventBranchStalled     = "branch_stalled"
	EventApprovalRequested = "approval_requested"
	EventApprovalResolved  = "approval_resolved"
	EventTaskCompleted     = "task_completed"
	EventTaskPausedWaiting = "task_waiting_approvals"
	EventTaskError         = "task_error"

	// ObservationOnlyConclusionPrefix marks auto-generated conclusions on
	// branches that hit the stagnation breaker or turn limit without calling
	// update_hypothesis so downstream Planner/Challenger passes never treat an
	// unfinished narrative as a verified fact.
	ObservationOnlyConclusionPrefix = "[observation-only: unverified before turn limit] "

	// Role identifiers passed to Config.ModelTargetsForRole.
	RolePlanner    = "planner"
	RoleChallenger = "challenger"
	RoleWorker     = "worker"
	// RoleVerifier is an independent, read-only verification pass over candidate
	// findings. It is opt-in (PWNTERM_SCHEDULER_VERIFIER=1) and never promotes a
	// finding by itself: only deterministic oracles or operator authority can.
	RoleVerifier = "verifier"

	challengerFruitlessThreshold = 6
)

var errBranchFrozen = errors.New("branch frozen awaiting operator approval")
var errBranchStagnant = errors.New("branch aborted by stagnation guard")

// Event is one real-time lifecycle update from the orchestrator.
type Event struct {
	Kind         string             `json:"kind"`
	TaskID       string             `json:"taskId"`
	HypothesisID string             `json:"hypothesisId,omitempty"`
	Title        string             `json:"title"`
	Detail       string             `json:"detail,omitempty"`
	Approval     *platform.Approval `json:"approval,omitempty"`
	Timestamp    time.Time          `json:"timestamp"`
}

// Config wires dependencies for the autonomous Scheduler.
type Config struct {
	Cwd            string
	Platform       *platform.Service
	PluginRegistry *plugin.Registry
	SessionManager *runtime.SessionManager
	Egress         *egress.Gateway
	ModelTargets   func() []query.ModelTarget
	// ModelTargetsForRole optionally resolves role-specific model target chains
	// ("planner", "challenger", "worker"), falling back to ModelTargets().
	ModelTargetsForRole func(role string) []query.ModelTarget
	// PerAgentMaxCostUSD optionally supplies a per-run USD spend ceiling for
	// planner, challenger, and worker runs (soft warning at 70%, hard stop at 100%).
	PerAgentMaxCostUSD func() float64
	RetryPolicy        func() query.RetryPolicy
	ExtraTools         func() []types.Tool // e.g. MCP tools
	// ProxyPrecheck is the host's proxy-profile + sensitive-path permission
	// gate (the same precheck the interactive canUseTool runs before any
	// auto-allow/bypass fast path). Autonomous workers must run it too so task
	// proxy allowlists, the global /proxy lock and ~/.pwnterm read/write blocks
	// cannot be bypassed by the scheduler-owned canUse callback.
	ProxyPrecheck func(ctx context.Context, toolName string, input json.RawMessage) (*types.PermissionDecision, error)
	// OnTrace optionally forwards model request/response TraceEvents to the host
	// trace log; when nil, Scheduler falls back to PWNTERM_TRACE_FILE if set.
	OnTrace func(query.TraceEvent)
}

type runningTask struct {
	taskID     string
	cancel     context.CancelFunc
	wakeCh     chan struct{}
	totalTurns atomic.Int32
	done       chan struct{}
	budget     *taskBudgetLedger

	rootMu    sync.Mutex
	rootRunID string

	challengerMu                sync.Mutex
	fruitlessBranches           int
	completedBranches           int
	lastChallengerAtBranchCount int
	lastKnownFindings           int
	findingsBaselineInit        bool

	// verifierPassRan makes the opt-in verifier pass run at most once per
	// scheduler loop invocation (a restart starts a fresh runningTask).
	verifierPassRan atomic.Bool
}

func (rt *runningTask) getRootRunID() string {
	if rt == nil {
		return ""
	}
	rt.rootMu.Lock()
	defer rt.rootMu.Unlock()
	return rt.rootRunID
}

func (rt *runningTask) setRootRunID(id string) {
	if rt == nil || strings.TrimSpace(id) == "" {
		return
	}
	rt.rootMu.Lock()
	if rt.rootRunID == "" {
		rt.rootRunID = strings.TrimSpace(id)
	}
	rt.rootMu.Unlock()
}

func (rt *runningTask) initFindingsBaseline(findings int) {
	if rt == nil {
		return
	}
	rt.challengerMu.Lock()
	defer rt.challengerMu.Unlock()
	if !rt.findingsBaselineInit {
		rt.lastKnownFindings = findings
		rt.findingsBaselineInit = true
	}
}

func (rt *runningTask) observeTaskFindings(findings int) {
	if rt == nil {
		return
	}
	rt.challengerMu.Lock()
	defer rt.challengerMu.Unlock()
	if !rt.findingsBaselineInit {
		rt.lastKnownFindings = findings
		rt.findingsBaselineInit = true
		return
	}
	if findings > rt.lastKnownFindings {
		rt.lastKnownFindings = findings
		rt.fruitlessBranches = 0
	}
}

func (rt *runningTask) recordBranchOutcome(status string, currentFindings int) {
	if rt == nil {
		return
	}
	rt.challengerMu.Lock()
	defer rt.challengerMu.Unlock()
	if !rt.findingsBaselineInit {
		rt.lastKnownFindings = currentFindings
		rt.findingsBaselineInit = true
	}
	rt.completedBranches++
	if currentFindings > rt.lastKnownFindings {
		rt.lastKnownFindings = currentFindings
		rt.fruitlessBranches = 0
		return
	}
	switch status {
	case platform.HypothesisVerified:
		rt.fruitlessBranches = 0
	case platform.HypothesisFalsified, platform.HypothesisStalled:
		rt.fruitlessBranches++
	}
}

func (rt *runningTask) shouldRunChallenger() bool {
	if rt == nil {
		return false
	}
	rt.challengerMu.Lock()
	defer rt.challengerMu.Unlock()
	if rt.fruitlessBranches < challengerFruitlessThreshold {
		return false
	}
	total := rt.completedBranches
	if rt.fruitlessBranches > total {
		total = rt.fruitlessBranches
	}
	return (total - rt.lastChallengerAtBranchCount) >= challengerFruitlessThreshold
}

func (rt *runningTask) markChallengerRan() {
	if rt == nil {
		return
	}
	rt.challengerMu.Lock()
	defer rt.challengerMu.Unlock()
	if rt.fruitlessBranches > rt.completedBranches {
		rt.completedBranches = rt.fruitlessBranches
	}
	rt.lastChallengerAtBranchCount = rt.completedBranches
}

func (rt *runningTask) currentFruitlessBranches() int {
	if rt == nil {
		return 0
	}
	rt.challengerMu.Lock()
	defer rt.challengerMu.Unlock()
	return rt.fruitlessBranches
}

// Scheduler manages concurrent autonomous task executions.
type Scheduler struct {
	cfg Config

	mu          sync.RWMutex
	activeTasks map[string]*runningTask
	subscribers map[int]func(Event)
	nextSubID   int
}

// New constructs an autonomous Hypothesis DAG Scheduler.
func New(cfg Config) *Scheduler {
	if cfg.PluginRegistry == nil {
		cfg.PluginRegistry = plugin.NewRegistry("")
	}
	return &Scheduler{
		cfg:         cfg,
		activeTasks: make(map[string]*runningTask),
		subscribers: make(map[int]func(Event)),
	}
}

// Subscribe registers a real-time event listener and returns an unsubscribe function.
func (s *Scheduler) Subscribe(fn func(Event)) func() {
	s.mu.Lock()
	s.nextSubID++
	id := s.nextSubID
	s.subscribers[id] = fn
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		delete(s.subscribers, id)
		s.mu.Unlock()
	}
}

func (s *Scheduler) emit(ev Event) {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now()
	}
	if s.cfg.Platform != nil && ev.TaskID != "" {
		_, _ = s.cfg.Platform.RecordActivity(context.Background(), platform.Activity{
			TaskID:  ev.TaskID,
			Kind:    platform.ActivityTask,
			Title:   ev.Title,
			Detail:  ev.Detail,
			Payload: map[string]any{"event": ev.Kind, "hypothesisId": ev.HypothesisID},
		})
	}
	s.mu.RLock()
	subs := make([]func(Event), 0, len(s.subscribers))
	for _, fn := range s.subscribers {
		subs = append(subs, fn)
	}
	s.mu.RUnlock()
	for _, fn := range subs {
		fn(ev)
	}
}

// StartTask launches (or wakes) unattended execution for taskID in the background.
func (s *Scheduler) StartTask(parentCtx context.Context, taskID string) error {
	if s.cfg.Platform == nil {
		return fmt.Errorf("platform workspace is not configured")
	}
	taskID = strings.TrimSpace(taskID)
	task, err := s.cfg.Platform.Store().GetTask(parentCtx, taskID)
	if err != nil {
		return err
	}
	if len(task.ScopePolicy.Include) == 0 {
		return fmt.Errorf("task %s has no authorized scope; configure scope before autonomous run", taskID)
	}

	s.mu.Lock()
	if existing, ok := s.activeTasks[taskID]; ok {
		s.mu.Unlock()
		s.nudge(existing)
		return nil
	}
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	runCtx, cancel := context.WithCancel(parentCtx)
	// Bind the task on the run context: every planner/worker tool call and the
	// permission precheck derive from it, so profile/default-heuristic egress
	// (and the CLI resolver) enforce this task's ScopePolicy/RoE even when a
	// different task (or none) is active in the UI.
	runCtx = withTaskProxyScope(runCtx, task.ID)
	rt := &runningTask{
		taskID: taskID,
		cancel: cancel,
		wakeCh: make(chan struct{}, 1),
		done:   make(chan struct{}),
	}
	s.activeTasks[taskID] = rt
	s.mu.Unlock()

	_, _ = s.cfg.Platform.Store().SetTaskStatus(runCtx, taskID, platform.TaskRunning)
	_ = s.cfg.Platform.Store().SetTaskAutoRun(runCtx, taskID, true)
	// Restart recovery (P1-A): a previous process may have died while hypotheses
	// were "running" with no live worker. Requeue them to pending before the
	// loop starts so the claim gate can dispatch them again; dependency and
	// target-gate rules still apply.
	_, _ = s.cfg.Platform.Store().RequeueRunningHypotheses(runCtx, taskID)

	go func() {
		defer func() {
			s.mu.Lock()
			delete(s.activeTasks, taskID)
			s.mu.Unlock()
			close(rt.done)
		}()
		s.runTaskLoop(runCtx, rt)
	}()
	return nil
}

// StopTask gracefully cancels an active autonomous task run.
func (s *Scheduler) StopTask(taskID string) bool {
	s.mu.RLock()
	rt, ok := s.activeTasks[strings.TrimSpace(taskID)]
	s.mu.RUnlock()
	if !ok {
		return false
	}
	rt.cancel()
	<-rt.done
	if s.cfg.Platform != nil {
		_, _ = s.cfg.Platform.Store().SetTaskStatus(context.Background(), taskID, platform.TaskPaused)
	}
	return true
}

// IsRunning reports whether taskID currently has an active scheduler loop.
func (s *Scheduler) IsRunning(taskID string) bool {
	s.mu.RLock()
	_, ok := s.activeTasks[strings.TrimSpace(taskID)]
	s.mu.RUnlock()
	return ok
}

// ActiveTaskIDs returns all currently running task IDs.
func (s *Scheduler) ActiveTaskIDs() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.activeTasks))
	for id := range s.activeTasks {
		out = append(out, id)
	}
	return out
}

// Steer pushes a mid-flight operator instruction into the task's Steering Inbox
// and immediately nudges the running orchestrator loop.
func (s *Scheduler) Steer(ctx context.Context, taskID, source, author, instruction string) (platform.SteeringMessage, error) {
	if s.cfg.Platform == nil {
		return platform.SteeringMessage{}, fmt.Errorf("platform unavailable")
	}
	msg, err := s.cfg.Platform.Store().PushSteering(ctx, taskID, source, author, instruction)
	if err != nil {
		return platform.SteeringMessage{}, err
	}
	s.mu.RLock()
	rt := s.activeTasks[strings.TrimSpace(taskID)]
	s.mu.RUnlock()
	if rt != nil {
		s.nudge(rt)
	}
	return msg, nil
}

// ResolveApproval records an operator's approve/deny decision, unfreezes any
// waiting hypothesis branch, and wakes the task scheduler immediately.
func (s *Scheduler) ResolveApproval(ctx context.Context, approvalID, decision, by, feedback string) (platform.Approval, *platform.Hypothesis, error) {
	if s.cfg.Platform == nil {
		return platform.Approval{}, nil, fmt.Errorf("platform unavailable")
	}
	app, hyp, err := s.cfg.Platform.Store().ResolveHypothesisApproval(ctx, approvalID, decision, by, feedback)
	if err != nil {
		return platform.Approval{}, nil, err
	}
	title := fmt.Sprintf("审批已处理 (%s): %s", decision, app.ToolName)
	hypID := ""
	if hyp != nil {
		hypID = hyp.ID
	}
	s.emit(Event{
		Kind:         EventApprovalResolved,
		TaskID:       app.TaskID,
		HypothesisID: hypID,
		Title:        title,
		Detail:       feedback,
		Approval:     &app,
	})
	if app.TaskID != "" && decision == platform.ApprovalApproved {
		s.mu.RLock()
		rt := s.activeTasks[app.TaskID]
		s.mu.RUnlock()
		if rt != nil {
			s.nudge(rt)
		}
	}
	return app, hyp, nil
}

// NudgeTask wakes an active scheduler loop (for example after an operator
// approves a target or a dependency becomes verified through another process).
// It is a no-op when the task is not currently running.
func (s *Scheduler) NudgeTask(taskID string) {
	s.mu.RLock()
	rt := s.activeTasks[strings.TrimSpace(taskID)]
	s.mu.RUnlock()
	if rt != nil {
		s.nudge(rt)
	}
}

func (s *Scheduler) nudge(rt *runningTask) {
	select {
	case rt.wakeCh <- struct{}{}:
	default:
	}
}

func (s *Scheduler) runTaskLoop(ctx context.Context, rt *runningTask) {
	store := s.cfg.Platform.Store()
	task, err := store.GetTask(ctx, rt.taskID)
	if err != nil {
		return
	}
	rt.initFindingsBaseline(task.Stats.Findings)
	rt.budget = newTaskBudgetLedger(task.Budget)

	maxTotalTurns := task.Budget.MaxTotalTurns
	maxParallel := task.Budget.MaxParallelWorkers
	if maxParallel <= 0 {
		// Multi-agent assessments benefit from a wider default worker pool;
		// task.Budget.MaxParallelWorkers remains the explicit per-task override.
		maxParallel = 4
	}
	maxBranchTurns := task.Budget.MaxBranchTurns
	maxStagnant := task.Budget.MaxStagnantTurns

	detail := fmt.Sprintf("并发分支=%d · 出口网关=%s", maxParallel, s.egressAddr())
	if maxTotalTurns > 0 {
		detail = fmt.Sprintf("并发分支=%d · 轮数上限=%d · 出口网关=%s", maxParallel, maxTotalTurns, s.egressAddr())
	}
	s.emit(Event{
		Kind:   EventTaskStarted,
		TaskID: rt.taskID,
		Title:  "自治红队调度启动：" + task.Name,
		Detail: detail,
	})

	for ctx.Err() == nil {
		freshTask, gerr := store.GetTask(ctx, rt.taskID)
		if gerr != nil || freshTask.Status == platform.TaskDone || freshTask.Status == platform.TaskStopped {
			s.emit(Event{Kind: EventTaskCompleted, TaskID: rt.taskID, Title: "任务结束", Detail: freshTask.Status})
			return
		}
		rt.observeTaskFindings(freshTask.Stats.Findings)
		if exhausted, reason := rt.budget.exhausted(); exhausted {
			_, _ = store.SetTaskStatus(ctx, rt.taskID, platform.TaskPaused)
			s.emit(Event{Kind: EventTaskCompleted, TaskID: rt.taskID, Title: "预算耗尽，已暂停等待收尾", Detail: reason})
			return
		}
		if maxTotalTurns > 0 && int(rt.totalTurns.Load()) >= maxTotalTurns {
			_, _ = store.SetTaskStatus(ctx, rt.taskID, platform.TaskPaused)
			s.emit(Event{Kind: EventTaskCompleted, TaskID: rt.taskID, Title: "达到用户设定的轮数上限，已暂停", Detail: fmt.Sprintf("turns=%d", rt.totalTurns.Load())})
			return
		}

		// 1. Consume mid-flight operator steering instructions
		steerings, _ := store.ConsumePendingSteering(ctx, rt.taskID)
		var directives []string
		for _, m := range steerings {
			directives = append(directives, fmt.Sprintf("[%s] %s", m.Source, m.Instruction))
		}
		if len(directives) > 0 {
			s.emit(Event{
				Kind:   EventSteeringApplied,
				TaskID: rt.taskID,
				Title:  fmt.Sprintf("已接收 %d 条人工实时控盘指令", len(directives)),
				Detail: strings.Join(directives, " | "),
			})
			if err := s.runPlannerPass(ctx, rt, freshTask, directives); err != nil && ctx.Err() == nil {
				s.emit(Event{Kind: EventTaskError, TaskID: rt.taskID, Title: "主控重规划异常", Detail: err.Error()})
			}
		}

		// 2. Cascade terminal prerequisites (P1-A): when a dependency is
		// falsified/stalled, a pending dependent can never become ready. Mark it
		// falsified with an explanatory conclusion (transitively) so it neither
		// blocks the task forever nor gets dispatched.
		if cascaded, cErr := store.CascadeTerminalDependents(ctx, rt.taskID); cErr == nil && len(cascaded) > 0 {
			for _, h := range cascaded {
				s.emit(Event{
					Kind:         EventBranchCompleted,
					TaskID:       rt.taskID,
					HypothesisID: h.ID,
					Title:        "前置依赖失败，级联证伪: " + h.Title,
					Detail:       h.Conclusion,
				})
			}
		}

		// 2b. Automatic read-only blindspot Challenger pass after >=6 fruitless
		// branches (and >=6 branches since last Challenger pass) before the next wave.
		if rt.shouldRunChallenger() {
			rt.markChallengerRan()
			if err := s.runChallengerPass(ctx, rt, freshTask); err != nil && ctx.Err() == nil {
				s.emit(Event{Kind: EventTaskError, TaskID: rt.taskID, Title: "盲点挑战者复盘异常", Detail: err.Error()})
			}
		}

		// 2c. Opt-in independent Verifier pass (PWNTERM_SCHEDULER_VERIFIER=1):
		// run at most once per task when candidate findings exist. This never
		// changes the default scheduler behaviour and never promotes a finding.
		s.maybeRunVerifierPass(ctx, rt, freshTask)

		// 3. Check pending hypotheses; if none exist, run a Planner pass to seed or conclude
		pending, _ := store.ListHypotheses(ctx, rt.taskID, platform.HypothesisPending, 500)
		if len(pending) == 0 {
			waiting, _ := store.ListHypotheses(ctx, rt.taskID, platform.HypothesisWaitingApproval, 10)
			if len(waiting) == 0 {
				// Close the approval-requeue race: ResolveHypothesisApproval
				// moves a hypothesis from waiting_approval to pending, and that
				// transition can land between the two reads above. Re-read in
				// waiting -> pending order (a waiting->pending transition can
				// never be missed by that order) and loop to dispatch instead of
				// letting a planner pass conclude the task while a freshly
				// approved branch is still pending.
				waitingNow, _ := store.ListHypotheses(ctx, rt.taskID, platform.HypothesisWaitingApproval, 10)
				pendingNow, _ := store.ListHypotheses(ctx, rt.taskID, platform.HypothesisPending, 500)
				if len(waitingNow) > 0 || len(pendingNow) > 0 {
					continue
				}
				planErr := s.runPlannerPass(ctx, rt, freshTask, nil)
				afterTask, _ := store.GetTask(ctx, rt.taskID)
				if afterTask.Status == platform.TaskDone {
					s.emit(Event{Kind: EventTaskCompleted, TaskID: rt.taskID, Title: "评估目标已达成", Detail: afterTask.Goal})
					return
				}
				if planErr != nil && ctx.Err() == nil {
					s.emit(Event{Kind: EventTaskError, TaskID: rt.taskID, Title: "主控规划异常", Detail: planErr.Error()})
					return
				}
				pending, _ = store.ListHypotheses(ctx, rt.taskID, platform.HypothesisPending, 500)
			}

			if len(pending) == 0 {
				waiting, _ = store.ListHypotheses(ctx, rt.taskID, platform.HypothesisWaitingApproval, 10)
				if len(waiting) > 0 {
					// Non-blocking sleep waiting for human approval or new steering message!
					s.emit(Event{
						Kind:   EventTaskPausedWaiting,
						TaskID: rt.taskID,
						Title:  fmt.Sprintf("低风险分支已跑完，当前 %d 个高危分支挂起等待人工审批", len(waiting)),
					})
					select {
					case <-ctx.Done():
						return
					case <-rt.wakeCh:
						continue
					case <-time.After(15 * time.Second):
						continue
					}
				}
				// Re-read pending before concluding: an approval resolved while
				// we were reading waiting_approval requeues its hypothesis as
				// pending (waiting_approval -> pending), so the waiting list can
				// be empty even though fresh work is ready. Loop to dispatch it
				// rather than marking the task done.
				if pendingNow, _ := store.ListHypotheses(ctx, rt.taskID, platform.HypothesisPending, 500); len(pendingNow) > 0 {
					continue
				}
				// Nothing pending and nothing waiting -> assessment wave complete
				_, _ = store.SetTaskStatus(ctx, rt.taskID, platform.TaskDone)
				s.emit(Event{Kind: EventTaskCompleted, TaskID: rt.taskID, Title: "所有假设分支已探索完毕", Detail: freshTask.Name})
				return
			}
		}

		// 4. Dispatch bounded parallel workers across READY pending hypotheses.
		// ClaimNextHypothesis is the only dispatch gate: it skips hypotheses with
		// unmet prerequisites or a pending/denied target host.
		var wg sync.WaitGroup
		sem := make(chan struct{}, maxParallel)
		claimedAny := false
		for ctx.Err() == nil {
			hyp, claimed, cerr := store.ClaimNextHypothesis(ctx, rt.taskID)
			if cerr != nil || !claimed {
				break
			}
			claimedAny = true
			if maxBranchTurns > 0 && (hyp.MaxTurns <= 0 || hyp.MaxTurns > maxBranchTurns) {
				hyp.MaxTurns = maxBranchTurns
			}
			wg.Add(1)
			sem <- struct{}{}
			go func(branch platform.Hypothesis) {
				defer wg.Done()
				defer func() { <-sem }()
				s.runBranchWorker(ctx, rt, freshTask, branch, maxStagnant)
			}(hyp)

			// Break wave early if new operator steering arrived so planner can re-prioritize
			if b, berr := store.BuildSituationBoard(ctx, rt.taskID); berr == nil && b.PendingSteering > 0 {
				break
			}
		}
		wg.Wait()

		if claimedAny {
			// A worker ran; re-evaluate dependencies and cascades from fresh state.
			continue
		}

		// 5. Pending hypotheses exist but none is claimable. Two cases, both must
		// WAIT (never dispatch, never mark the task done):
		//   - a dependency is running / waiting_approval, or is "verified" but
		//     only a model claim without trusted evidence;
		//   - the target host is pending/denied by the target gate.
		// Wake on steering, operator approval nudge, or the 15s poll; operator
		// approval in another process is picked up by the poll.
		if len(pending) > 0 {
			details := waitingBlockers(ctx, store, rt.taskID)
			if len(details) == 0 {
				details = []string{fmt.Sprintf("%d pending hypothesis(es) are not claimable yet", len(pending))}
			}
			s.emit(Event{
				Kind:   EventTaskPausedWaiting,
				TaskID: rt.taskID,
				Title:  fmt.Sprintf("等待前置条件或目标审批：%d 个待处理假设暂不可派发", len(pending)),
				Detail: strings.Join(details, " | "),
			})
			select {
			case <-ctx.Done():
				return
			case <-rt.wakeCh:
				continue
			case <-time.After(15 * time.Second):
				continue
			}
		}
	}
}

// waitingBlockers summarizes why pending hypotheses cannot be claimed yet
// (unmet prerequisites, model-only "verified" dependencies, target gate
// pending/denied). It is only used for operator-visible wait events.
func waitingBlockers(ctx context.Context, store *platform.Store, taskID string) []string {
	views, err := store.ListHypothesisViews(ctx, taskID, platform.HypothesisPending, 500)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, view := range views {
		for _, blocker := range view.Blockers {
			if seen[blocker] {
				continue
			}
			seen[blocker] = true
			out = append(out, fmt.Sprintf("%s: %s", view.ID, blocker))
		}
	}
	return out
}

// schedulerSkillSections returns the SkillSections hook used by the scheduler
// planner and worker engines. The fixed planner/worker prompt templates carry
// no task intent, so intent tiers (the current subtask/hypothesis first, the
// broad task goal last) are matched together with the turn prompt: the first
// tier with a trigger wins, so a specific hypothesis playbook is never shadowed
// by a higher-priority parent goal keyword, and only one playbook is injected.
func schedulerSkillSections(tiers []string) func(string) []string {
	return func(userText string) []string {
		return tools.SkillPromptSectionsForTiers(tiers, userText)
	}
}

// plannerSkillTiers orders planner intent from most specific to broadest:
// current operator steering first, then the persistent task goal fallback. The
// fixed planner prompt itself only asks to inspect the situation board.
func plannerSkillTiers(task platform.Task, directives []string) []string {
	tiers := make([]string, 0, 2)
	if steering := strings.TrimSpace(strings.Join(directives, "\n")); steering != "" {
		tiers = append(tiers, steering)
	}
	tiers = append(tiers, strings.TrimSpace(task.Goal))
	return tiers
}

// workerSkillTiers orders branch-worker intent from the current hypothesis to
// the parent task fallback: the hypothesis title first, then an explicit
// operator note, then the hypothesis rationale, and finally task.Goal. Each
// tier is tried only when every more specific tier has no trigger, so a broad
// parent keyword cannot shadow the hypothesis playbook. hyp.TargetValue is
// deliberately excluded: it can contain untrusted, target-scraped text and must
// not steer the worker's system playbook.
func workerSkillTiers(task platform.Task, hyp platform.Hypothesis, operatorNote string) []string {
	tiers := make([]string, 0, 4)
	if title := strings.TrimSpace(hyp.Title); title != "" {
		tiers = append(tiers, title)
	}
	if note := strings.TrimSpace(operatorNote); note != "" {
		tiers = append(tiers, note)
	}
	if rationale := strings.TrimSpace(hyp.Rationale); rationale != "" {
		tiers = append(tiers, rationale)
	}
	tiers = append(tiers, strings.TrimSpace(task.Goal))
	return tiers
}

func (s *Scheduler) runPlannerPass(ctx context.Context, rt *runningTask, task platform.Task, directives []string) error {
	sessionID := fmt.Sprintf("planner_%s_%d", task.ID, time.Now().UnixNano())
	passState := newPlannerPassInspectionState()
	plannerTools := s.buildPlannerToolsWithState(sessionID, task.ID, passState)
	s.emit(Event{
		Kind:   EventPlannerPass,
		TaskID: task.ID,
		Title:  "主控 Planner 正在分析态势并编排假设分支",
	})
	plannerTiers := plannerSkillTiers(task, directives)
	plannerTargets := s.targetsForRole(RolePlanner)
	plannerRunID, parentRunID, recorder := s.startChildRun(
		ctx, rt, task.ID, platform.RunKindPlanner, RolePlanner,
		primaryTargetModel(plannerTargets), sessionID, "",
	)

	cfg := query.QueryEngineConfig{
		Cwd:             s.cfg.Cwd,
		Tools:           plannerTools,
		MaxTurns:        0,
		PerRunBudgetUSD: s.perAgentBudgetUSD(),
		SessionID:       sessionID,
		RunID:           plannerRunID,
		ParentRunID:     parentRunID,
		AgentRole:       RolePlanner,
		Recorder:        recorder,
		OnTrace:         s.emitTraceEvent,
		WorkflowMode:    "analysis",
		// The planner never had a permission callback (allow-all). Wire the
		// host precheck here too so its Read/Glob/Grep cannot read the PwnTerm
		// home or bypass proxy-profile policy; all other planner tools keep the
		// previous allow behaviour.
		CanUseTool: s.plannerCanUse,
		TaskContext: query.PromptTaskContext{
			TaskID: task.ID,
			Goal:   task.Goal,
			Scope:  task.Scope,
		},
		ModelTargets: plannerTargets,
		RetryPolicy:  s.retryPolicy(),
		// The planner prompt is a fixed template; match current operator steering
		// first and fall back to the task goal, so a specific subtask playbook is
		// not shadowed by a higher-priority parent keyword.
		SkillSections: schedulerSkillSections(plannerTiers),
		DynamicSections: func() []string {
			return []string{prompt.PlannerRoleSection(directives)}
		},
		ContextSections: func() []string {
			return []string{s.renderLiveSituation(ctx, task.ID)}
		},
		OnToolCall: func(ev query.ToolCallEvent) {
			rt.totalTurns.Add(1)
			s.recordWorkerToolTrace(task.ID, platform.WorkerKindPlanner, sessionID, "planner", "", ev)
		},
	}
	s.applyTaskBudget(rt, task, &cfg)
	engine := query.NewQueryEngine(cfg)

	userMsg := "Inspect the Live Situation Board and queue the highest-value bounded investigation hypotheses with propose_hypothesis. If all in-scope goals are verified or exhausted, call goal_met."
	if len(directives) > 0 {
		userMsg = "Operator steering received:\n" + strings.Join(directives, "\n") + "\n\nUpdate and queue hypotheses accordingly."
	}
	_, resMsg, err := engine.RunToCompletionResult(ctx, userMsg)
	s.finalizeChildRun(plannerRunID, RolePlanner, "", "", "", engine, resMsg, err)
	return err
}

func (s *Scheduler) runChallengerPass(ctx context.Context, rt *runningTask, task platform.Task) error {
	sessionID := fmt.Sprintf("challenger_%s_%d", task.ID, time.Now().UnixNano())
	challengerTools := s.buildChallengerTools(sessionID, task.ID)
	fruitless := rt.currentFruitlessBranches()
	if fruitless < challengerFruitlessThreshold {
		fruitless = challengerFruitlessThreshold
	}
	s.emit(Event{
		Kind:   EventChallengerPass,
		TaskID: task.ID,
		Title:  fmt.Sprintf("盲点挑战者 Challenger 正在审计 %d 个无果分支的因果盲区", fruitless),
	})
	challengerTiers := plannerSkillTiers(task, nil)
	challengerTargets := s.targetsForRole(RoleChallenger)
	challengerRunID, parentRunID, recorder := s.startChildRun(
		ctx, rt, task.ID, platform.RunKindChallenger, RoleChallenger,
		primaryTargetModel(challengerTargets), sessionID, "",
	)

	cfg := query.QueryEngineConfig{
		Cwd:             s.cfg.Cwd,
		Tools:           challengerTools,
		MaxTurns:        0,
		PerRunBudgetUSD: s.perAgentBudgetUSD(),
		SessionID:       sessionID,
		RunID:           challengerRunID,
		ParentRunID:     parentRunID,
		AgentRole:       RoleChallenger,
		Recorder:        recorder,
		OnTrace:         s.emitTraceEvent,
		WorkflowMode:    "analysis",
		CanUseTool:      s.challengerCanUse,
		TaskContext: query.PromptTaskContext{
			TaskID: task.ID,
			Goal:   task.Goal,
			Scope:  task.Scope,
		},
		ModelTargets:  challengerTargets,
		RetryPolicy:   s.retryPolicy(),
		SkillSections: schedulerSkillSections(challengerTiers),
		DynamicSections: func() []string {
			return []string{prompt.ChallengerRoleSection(fruitless)}
		},
		ContextSections: func() []string {
			return []string{s.renderLiveSituation(ctx, task.ID)}
		},
		OnToolCall: func(ev query.ToolCallEvent) {
			if rt != nil {
				rt.totalTurns.Add(1)
			}
			s.recordWorkerToolTrace(task.ID, platform.WorkerKindPlanner, sessionID, "challenger", "", ev)
		},
	}
	s.applyTaskBudget(rt, task, &cfg)
	engine := query.NewQueryEngine(cfg)

	userMsg := "Audit search_worker_traces and the Live Situation Board's Falsified / Stalled Dead-Ends for: (1) unverified assumptions about backend tech or filters without source/header proof, (2) contradictions between raw worker tool traces and recorded conclusions, and (3) over-generalized negative tests (testing one parameter/route and ruling out the whole surface). If a concrete blindspot exists, queue 1-2 orthogonal counter-hypotheses with propose_hypothesis (and record key constraints with memory_note if helpful); otherwise do not queue duplicate hypotheses."
	_, resMsg, err := engine.RunToCompletionResult(ctx, userMsg)
	s.finalizeChildRun(challengerRunID, RoleChallenger, "", "", "", engine, resMsg, err)
	return err
}

func (s *Scheduler) challengerCanUse(callCtx context.Context, toolName string, input json.RawMessage) (*types.PermissionDecision, error) {
	if decision, err := s.authorizeWorkerTool(callCtx, toolName, input); err != nil || decision != nil {
		return decision, err
	}
	if !challengerAllowedTools[toolName] {
		return &types.PermissionDecision{
			Behavior: types.PermissionBehaviorDeny,
			Message:  fmt.Sprintf("tool %q is not permitted in read-only Challenger pass", toolName),
		}, nil
	}
	return &types.PermissionDecision{Behavior: types.PermissionBehaviorAllow}, nil
}

// plannerCanUse runs the host proxy/sensitive-path precheck for planner tool
// calls (the planner previously ran with no permission callback); it otherwise
// allows the read-oriented planner toolset as before.
func (s *Scheduler) plannerCanUse(callCtx context.Context, toolName string, input json.RawMessage) (*types.PermissionDecision, error) {
	if decision, err := s.authorizeWorkerTool(callCtx, toolName, input); err != nil || decision != nil {
		return decision, err
	}
	return &types.PermissionDecision{Behavior: types.PermissionBehaviorAllow}, nil
}

// recordWorkerToolTrace persists a best-effort, redacted summary of one tool
// call made by a scheduler worker or planner pass. Errors are deliberately
// swallowed (with a short write timeout) so a busy or unavailable platform DB
// can never stall a worker branch, and the trace search tool itself is skipped
// to keep searching from generating recursive noise. The raw tool input/output
// are scrubbed and bounded inside Store.AddWorkerTrace before persistence.
func (s *Scheduler) recordWorkerToolTrace(taskID, workerKind, workerRef, workerLabel, hypothesisID string, ev query.ToolCallEvent) {
	if s == nil || s.cfg.Platform == nil {
		return
	}
	store := s.cfg.Platform.Store()
	if store == nil || strings.TrimSpace(taskID) == "" || ev.ToolName == platform.WorkerTraceSearchToolName {
		return
	}
	traceCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _ = store.AddWorkerTrace(traceCtx, platform.WorkerTraceInput{
		TaskID:       taskID,
		WorkerKind:   workerKind,
		WorkerRef:    workerRef,
		WorkerLabel:  workerLabel,
		HypothesisID: hypothesisID,
		ToolUseID:    ev.ToolUseID,
		ToolName:     ev.ToolName,
		ToolInput:    ev.ToolInput,
		ToolOutput:   ev.Output,
		Decision:     ev.Decision,
		Error:        ev.Error,
		IsError:      ev.IsError,
		DurationMs:   ev.DurationMs,
	})
}

// withTaskProxyScope attaches taskID as the proxy-profile/egress run scope so
// listener and direct-dial enforcement use this task's ScopePolicy/RoE rather
// than the UI-active task. Delegated is always set: planner/worker runs are
// never the live interactive main session, so operator-approval-only tools such
// as plugin_install are denied even when a task is bound (or absent).
func withTaskProxyScope(ctx context.Context, taskID string) context.Context {
	return tools.WithProxyRunScope(ctx, tools.ProxyRunScope{TaskID: strings.TrimSpace(taskID), Delegated: true})
}

// authorizeWorkerTool runs the host proxy-profile + sensitive-path precheck
// before the scheduler's own risk classification. The host injects the same
// precheck used by canUseTool so autonomous workers cannot bypass task proxy
// allowlists, the global /proxy kill-switch lock or the ~/.pwnterm guard.
func (s *Scheduler) authorizeWorkerTool(callCtx context.Context, toolName string, input json.RawMessage) (*types.PermissionDecision, error) {
	if s.cfg.ProxyPrecheck == nil {
		return nil, nil
	}
	return s.cfg.ProxyPrecheck(callCtx, toolName, input)
}

func (s *Scheduler) runBranchWorker(parentCtx context.Context, rt *runningTask, task platform.Task, hyp platform.Hypothesis, maxStagnant int) {
	store := s.cfg.Platform.Store()
	workerCtx, cancelWorker := context.WithCancel(parentCtx)
	defer cancelWorker()

	sessionID := fmt.Sprintf("worker_%s", hyp.ID)

	s.emit(Event{
		Kind:         EventBranchStarted,
		TaskID:       task.ID,
		HypothesisID: hyp.ID,
		Title:        fmt.Sprintf("分支启动 [%s/%s] %s", hyp.Domain, hyp.RiskLevel, hyp.Title),
		Detail:       hyp.TargetValue,
	})

	operatorApproved := false
	operatorNote := ""
	approvedToolName := ""
	approvedToolInput := ""
	modifiedToolInput := ""
	if hyp.Checkpoint != nil {
		if v, ok := hyp.Checkpoint["operator_approved"].(bool); ok && v {
			operatorApproved = true
		}
		if note, ok := hyp.Checkpoint["operator_feedback"].(string); ok {
			operatorNote = note
		}
		if tn, ok := hyp.Checkpoint["approved_tool_name"].(string); ok {
			approvedToolName = strings.TrimSpace(tn)
		}
		if ti, ok := hyp.Checkpoint["approved_tool_input"].(string); ok {
			approvedToolInput = strings.TrimSpace(ti)
		}
		if mi, ok := hyp.Checkpoint["modified_input"].(string); ok {
			modifiedToolInput = strings.TrimSpace(mi)
		}
	}
	var consumedApprovedL3 atomic.Bool

	var abortReason error
	var abortMu sync.Mutex
	setAbort := func(err error) {
		abortMu.Lock()
		if abortReason == nil {
			abortReason = err
		}
		abortMu.Unlock()
		cancelWorker()
	}

	// Track graph progress across turns for Stagnation Guard
	lastSig := s.graphProgressSignature(workerCtx, task.ID)
	stagnantCount := 0

	workerTools := s.buildWorkerTools(sessionID, task.ID)
	workerTiers := workerSkillTiers(task, hyp, operatorNote)

	canUse := func(callCtx context.Context, toolName string, input json.RawMessage) (*types.PermissionDecision, error) {
		if decision, err := s.authorizeWorkerTool(callCtx, toolName, input); err != nil || decision != nil {
			return decision, err
		}
		risk, reason := s.classifyToolRisk(hyp, toolName, input)
		if risk == platform.RiskL3HighImpact {
			if operatorApproved && (approvedToolName == "" || toolName == approvedToolName) {
				if modifiedToolInput != "" {
					if !consumedApprovedL3.Load() {
						var modMap map[string]any
						if uerr := json.Unmarshal([]byte(modifiedToolInput), &modMap); uerr == nil && modMap != nil {
							if modDec, merr := s.authorizeWorkerTool(callCtx, toolName, json.RawMessage(modifiedToolInput)); merr != nil || modDec != nil {
								return modDec, merr
							}
							return &types.PermissionDecision{
								Behavior:     types.PermissionBehaviorAllow,
								UpdatedInput: modMap,
								UserModified: true,
							}, nil
						}
					} else if canonicalJSONMatches(string(input), modifiedToolInput) {
						return &types.PermissionDecision{Behavior: types.PermissionBehaviorAllow}, nil
					}
				} else if approvedToolInput == "" || canonicalJSONMatches(string(input), approvedToolInput) {
					return &types.PermissionDecision{Behavior: types.PermissionBehaviorAllow}, nil
				}
			}
			cp := map[string]any{
				"pending_tool":  toolName,
				"pending_input": string(input),
				"frozen_at":     time.Now().Format(time.RFC3339),
			}
			frozenHyp, app, ferr := store.FreezeHypothesisForApproval(context.Background(), hyp.ID, cp, platform.Approval{
				SessionID:  sessionID,
				ToolUseID:  utils.GeneratePrefixedID("tu_"),
				ToolName:   toolName,
				ToolInput:  string(input),
				RiskLevel:  platform.RiskL3HighImpact,
				RiskReason: reason,
			})
			if ferr == nil {
				s.emit(Event{
					Kind:         EventApprovalRequested,
					TaskID:       task.ID,
					HypothesisID: frozenHyp.ID,
					Title:        fmt.Sprintf("高危分支挂起待批 [%s]: %s", toolName, hyp.Title),
					Detail:       reason,
					Approval:     &app,
				})
				if s.cfg.Platform != nil {
					s.cfg.Platform.NotifyApprovalRequested(app, frozenHyp)
					blocked := platform.BoardBlocked
					_, _ = store.UpdateTask(context.Background(), task.ID, platform.UpdateTaskInput{BoardStatus: &blocked})
					_, _ = s.cfg.Platform.PostTaskComment(context.Background(), platform.TaskComment{
						TaskID:     task.ID,
						AuthorType: "agent",
						AuthorName: "pwnterm",
						Kind:       "blocker",
						Milestone:  "approval_needed",
						Body:       fmt.Sprintf("### Approval Required (`%s`)\n- **Hypothesis**: %s\n- **Tool**: `%s`\n- **Reason**: %s", app.RiskLevel, frozenHyp.Title, toolName, reason),
						Metadata:   map[string]any{"approvalId": app.ID, "hypothesisId": frozenHyp.ID},
					})
				}
			}
			setAbort(errBranchFrozen)
			return &types.PermissionDecision{
				Behavior: types.PermissionBehaviorDeny,
				Message:  "branch frozen awaiting operator approval",
			}, nil
		}
		return &types.PermissionDecision{Behavior: types.PermissionBehaviorAllow}, nil
	}

	workerTargets := s.targetsForRole(RoleWorker)
	workerRunID, parentRunID, recorder := s.startChildRun(
		parentCtx, rt, task.ID, platform.RunKindWorker, RoleWorker,
		primaryTargetModel(workerTargets), sessionID, hyp.ID,
	)

	cfg := query.QueryEngineConfig{
		Cwd:                s.cfg.Cwd,
		Tools:              workerTools,
		MaxTurns:           hyp.MaxTurns,
		ConcludeOnMaxTurns: true,
		PerRunBudgetUSD:    s.perAgentBudgetUSD(),
		SessionID:          sessionID,
		RunID:              workerRunID,
		ParentRunID:        parentRunID,
		AgentRole:          RoleWorker,
		HypothesisID:       hyp.ID,
		Recorder:           recorder,
		OnTrace:            s.emitTraceEvent,
		CanUseTool:         canUse,
		TaskContext: query.PromptTaskContext{
			TaskID: task.ID,
			Goal:   task.Goal,
			Scope:  task.Scope,
		},
		ModelTargets: workerTargets,
		RetryPolicy:  s.retryPolicy(),
		// Workers execute a hypothesis title template; match the hypothesis
		// title, operator note and rationale first and fall back to the task
		// goal, so the playbook fits the branch rather than a broad parent keyword.
		SkillSections: schedulerSkillSections(workerTiers),
		DynamicSections: func() []string {
			return []string{prompt.WorkerRoleSection(hyp.ID, hyp.Domain, hyp.RiskLevel, hyp.Title, hyp.TargetValue, hyp.Rationale, hyp.SourceLoc, operatorNote, hyp.MaxTurns)}
		},
		ContextSections: func() []string {
			sections := []string{s.renderLiveSituation(workerCtx, task.ID)}
			if board, berr := store.BuildSituationBoard(workerCtx, task.ID); berr == nil {
				for _, pack := range s.cfg.PluginRegistry.SelectActivePacks(hyp.Domain, board) {
					if strings.TrimSpace(pack.Playbook) != "" {
						sections = append(sections, pack.Playbook)
					}
				}
			}
			return sections
		},
		OnToolCall: func(ev query.ToolCallEvent) {
			if operatorApproved && !ev.IsError && (approvedToolName == "" || ev.ToolName == approvedToolName) {
				consumedApprovedL3.Store(true)
			}
			s.recordWorkerToolTrace(task.ID, platform.WorkerKindSchedulerWorker, hyp.ID, hyp.Title, hyp.ID, ev)
			rt.totalTurns.Add(1)
			if maxStagnant <= 0 {
				return
			}
			sig := s.graphProgressSignature(context.Background(), task.ID)
			if sig == lastSig && ev.ToolName != "update_hypothesis" && ev.ToolName != "report_finding" {
				stagnantCount++
				if stagnantCount >= maxStagnant {
					setAbort(errBranchStagnant)
				}
			} else {
				lastSig = sig
				stagnantCount = 0
			}
		},
	}
	s.applyTaskBudget(rt, task, &cfg)
	engine := query.NewQueryEngine(cfg)

	workerPrompt := fmt.Sprintf("Execute hypothesis %s (%s). Verify or falsify within authorized scope and record outcome with update_hypothesis.", hyp.ID, hyp.Title)
	summary, resMsg, runErr := engine.RunToCompletionResult(workerCtx, workerPrompt)

	abortMu.Lock()
	abortedWhy := abortReason
	abortMu.Unlock()

	if errors.Is(abortedWhy, errBranchFrozen) {
		s.finalizeChildRun(workerRunID, RoleWorker, hyp.ID, platform.RunStatusWaitingApproval, platform.ResultSubtypeNeedsOperator, engine, resMsg, abortedWhy)
		// Frozen cleanly in WAITING_APPROVAL; worker slot is now free!
		return
	}

	latest, gerr := store.GetHypothesis(context.Background(), hyp.ID)
	if gerr != nil {
		s.finalizeChildRun(workerRunID, RoleWorker, hyp.ID, "", "", engine, resMsg, runErr)
		return
	}
	if errors.Is(abortedWhy, errBranchStagnant) {
		latest.Status = platform.HypothesisStalled
		latest.StagnantTurns = stagnantCount
		if latest.Conclusion == "" {
			latest.Conclusion = fmt.Sprintf("stagnation breaker stopped branch after %d turns without new World Graph evidence", stagnantCount)
		}
		latest.Conclusion = prefixObservationOnlyConclusion(latest.Conclusion)
		_, _ = store.UpdateHypothesis(context.Background(), latest)
		s.recordBranchCompletion(rt, task.ID, latest.Status)
		s.finalizeChildRun(workerRunID, RoleWorker, hyp.ID, platform.RunStatusPartial, "stalled", engine, resMsg, abortedWhy)
		s.emit(Event{
			Kind:         EventBranchStalled,
			TaskID:       task.ID,
			HypothesisID: hyp.ID,
			Title:        "无进展熔断停止死磕分支：" + hyp.Title,
			Detail:       latest.Conclusion,
		})
		return
	}

	// If worker finished without calling update_hypothesis explicitly, close it out deterministically.
	if latest.Status == platform.HypothesisRunning {
		if runErr != nil && parentCtx.Err() != nil {
			latest.Status = platform.HypothesisPending
		} else {
			latest.Status = platform.HypothesisFalsified
			if latest.Conclusion == "" {
				latest.Conclusion = truncateConclusion(summary, runErr)
			}
			latest.Conclusion = prefixObservationOnlyConclusion(latest.Conclusion)
		}
		_, _ = store.UpdateHypothesis(context.Background(), latest)
	}
	s.finalizeChildRun(workerRunID, RoleWorker, hyp.ID, "", string(latest.Status), engine, resMsg, runErr)
	if latest.Status == platform.HypothesisVerified || latest.Status == platform.HypothesisFalsified || latest.Status == platform.HypothesisStalled {
		s.recordBranchCompletion(rt, task.ID, latest.Status)
	}
	s.emit(Event{
		Kind:         EventBranchCompleted,
		TaskID:       task.ID,
		HypothesisID: hyp.ID,
		Title:        fmt.Sprintf("分支完成 [%s]: %s", latest.Status, latest.Title),
		Detail:       latest.Conclusion,
	})
}

func (s *Scheduler) classifyToolRisk(hyp platform.Hypothesis, toolName string, input json.RawMessage) (string, string) {
	switch toolName {
	case "add_task_scope":
		return platform.RiskL3HighImpact, "requesting expansion of authorized engagement scope"
	case "tool_catalog":
		var payload struct {
			Action string `json:"action"`
			Run    bool   `json:"run"`
		}
		_ = json.Unmarshal(input, &payload)
		if strings.EqualFold(strings.TrimSpace(payload.Action), "install") && payload.Run {
			return platform.RiskL3HighImpact, "installing host packages via package manager"
		}
	case "Bash":
		var payload struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(input, &payload)
		if safety := utils.BashCommandIsSafe(payload.Command); safety.Behavior == "ask" || safety.Behavior == "deny" {
			return platform.RiskL3HighImpact, "high-risk shell construct: " + safety.Message
		}
		if hyp.RiskLevel == platform.RiskL3HighImpact {
			return platform.RiskL3HighImpact, "executing shell command on L3 high-impact hypothesis branch"
		}
	}
	if pol, ok := s.cfg.PluginRegistry.PolicyForTool(toolName); ok && pol.RiskLevel == platform.RiskL3HighImpact {
		return platform.RiskL3HighImpact, "tool policy marked L3 high-impact"
	}
	if hyp.RiskLevel == platform.RiskL3HighImpact && (toolName == "http_request" || toolName == "traffic_replay_matrix" || toolName == "session_open" || toolName == "session_send") {
		return platform.RiskL3HighImpact, "active target interaction on L3 high-impact hypothesis: " + hyp.Title
	}
	return platform.RiskL1LowActive, ""
}

func prefixObservationOnlyConclusion(conclusion string) string {
	trimmed := strings.TrimSpace(conclusion)
	marker := strings.TrimSpace(ObservationOnlyConclusionPrefix)
	if strings.HasPrefix(trimmed, marker) {
		return trimmed
	}
	if trimmed == "" {
		return ObservationOnlyConclusionPrefix + "completed turn budget without positive verification"
	}
	return ObservationOnlyConclusionPrefix + trimmed
}

func (s *Scheduler) recordBranchCompletion(rt *runningTask, taskID, status string) {
	if rt == nil {
		return
	}
	currentFindings := 0
	if s != nil && s.cfg.Platform != nil && s.cfg.Platform.Store() != nil && strings.TrimSpace(taskID) != "" {
		if fresh, err := s.cfg.Platform.Store().GetTask(context.Background(), taskID); err == nil {
			currentFindings = fresh.Stats.Findings
		}
	}
	rt.recordBranchOutcome(status, currentFindings)
}

var listHypothesesIDRe = regexp.MustCompile(`\(id=([^)\s]+)\)`)

// plannerPassInspectionState tracks hypotheses inspected during a single
// Planner session so running branches cannot be cancelled/falsified/stalled
// blindly without inspecting their worker traces first.
type plannerPassInspectionState struct {
	mu                     sync.Mutex
	inspectedBranches      map[string]bool
	traceInspectedBranches map[string]bool
	allTracesInspected     bool
}

func newPlannerPassInspectionState() *plannerPassInspectionState {
	return &plannerPassInspectionState{
		inspectedBranches:      make(map[string]bool),
		traceInspectedBranches: make(map[string]bool),
	}
}

func (st *plannerPassInspectionState) markListed(ids ...string) {
	if st == nil {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	for _, id := range ids {
		if id = strings.TrimSpace(id); id != "" {
			st.inspectedBranches[id] = true
		}
	}
}

func (st *plannerPassInspectionState) markTraceInspected(ids ...string) {
	if st == nil {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	for _, id := range ids {
		if id = strings.TrimSpace(id); id != "" {
			st.inspectedBranches[id] = true
			st.traceInspectedBranches[id] = true
		}
	}
}

func (st *plannerPassInspectionState) markAllTracesInspected() {
	if st == nil {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	st.allTracesInspected = true
}

func (st *plannerPassInspectionState) hasInspectedWorkerTraces(hypothesisID string) bool {
	if st == nil {
		return false
	}
	hypothesisID = strings.TrimSpace(hypothesisID)
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.allTracesInspected || st.traceInspectedBranches[hypothesisID]
}

type plannerToolWrapper struct {
	types.Tool
	onCall func(ctx context.Context, inner types.Tool, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(any)) (*types.ToolResult, error)
}

func (w *plannerToolWrapper) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(any)) (*types.ToolResult, error) {
	if w.onCall == nil {
		return w.Tool.Call(ctx, args, toolCtx, canUseTool, parentMessage, onProgress)
	}
	return w.onCall(ctx, w.Tool, args, toolCtx, canUseTool, parentMessage, onProgress)
}

var challengerAllowedTools = map[string]bool{
	"Read":                 true,
	"Glob":                 true,
	"Grep":                 true,
	"list_assets":          true,
	"list_untested_assets": true,
	"list_findings":        true,
	"list_identities":      true,
	"list_hypotheses":      true,
	"search_worker_traces": true,
	"traffic_search":       true,
	"read_artifact_slice":  true,
	"attack_paths":         true,
	"propose_hypothesis":   true,
	"memory_note":          true,
}

func (s *Scheduler) buildChallengerTools(sessionID, taskID string) []types.Tool {
	reg := tools.NewToolRegistry()
	tools.RegisterHostTools(reg, tools.HostTools{
		Platform:       s.cfg.Platform,
		SessionID:      sessionID,
		TaskID:         taskID,
		SessionManager: s.cfg.SessionManager,
	})
	var out []types.Tool
	for _, t := range reg.List() {
		if challengerAllowedTools[t.Name()] {
			out = append(out, t)
		}
	}
	return out
}

func (s *Scheduler) buildPlannerTools(sessionID, taskID string) []types.Tool {
	return s.buildPlannerToolsWithState(sessionID, taskID, newPlannerPassInspectionState())
}

func (s *Scheduler) buildPlannerToolsWithState(sessionID, taskID string, state *plannerPassInspectionState) []types.Tool {
	reg := tools.NewToolRegistry()
	tools.RegisterHostTools(reg, tools.HostTools{
		Platform:       s.cfg.Platform,
		SessionID:      sessionID,
		TaskID:         taskID,
		SessionManager: s.cfg.SessionManager,
	})
	// Note: unbounded Read is intentionally excluded from Planner tools so the
	// Planner inspects bounded slices (read_artifact_slice) and worker traces
	// (search_worker_traces) rather than loading multi-megabyte files into its
	// strategic context.
	allowed := map[string]bool{
		"Glob":                 true,
		"Grep":                 true,
		"list_assets":          true,
		"list_untested_assets": true,
		"list_findings":        true,
		"list_identities":      true,
		"list_hypotheses":      true,
		"search_worker_traces": true,
		"propose_hypothesis":   true,
		"update_hypothesis":    true,
		"traffic_search":       true,
		"read_artifact_slice":  true,
		"record_fact":          true,
		"goal_met":             true,
		"manage_criteria":      true,
		"attack_paths":         true,
		"memory_note":          true,
	}
	var out []types.Tool
	for _, t := range reg.List() {
		if !allowed[t.Name()] {
			continue
		}
		out = append(out, s.wrapPlannerTool(t, state))
	}
	return out
}

func (s *Scheduler) wrapPlannerTool(tool types.Tool, state *plannerPassInspectionState) types.Tool {
	if tool == nil || state == nil {
		return tool
	}
	switch tool.Name() {
	case "search_worker_traces":
		return &plannerToolWrapper{
			Tool: tool,
			onCall: func(ctx context.Context, inner types.Tool, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(any)) (*types.ToolResult, error) {
				var in struct {
					WorkerKind   string `json:"worker_kind"`
					ToolName     string `json:"tool_name"`
					Query        string `json:"query"`
					WorkerRef    string `json:"worker_ref"`
					HypothesisID string `json:"hypothesis_id"`
				}
				_ = json.Unmarshal(args, &in)
				res, err := inner.Call(ctx, args, toolCtx, canUseTool, parentMessage, onProgress)
				if err != nil || (res != nil && res.Error != nil) {
					return res, err
				}
				state.markTraceInspected(in.HypothesisID, in.WorkerRef)
				if res != nil {
					var parsed struct {
						Traces []struct {
							HypothesisID string `json:"hypothesis_id"`
							WorkerRef    string `json:"worker_ref"`
						} `json:"traces"`
					}
					if raw, ok := res.Output.(string); ok && json.Unmarshal([]byte(raw), &parsed) == nil {
						for _, tr := range parsed.Traces {
							state.markTraceInspected(tr.HypothesisID, tr.WorkerRef)
						}
					}
				}
				kind := strings.ToLower(strings.TrimSpace(in.WorkerKind))
				if strings.TrimSpace(in.HypothesisID) == "" &&
					strings.TrimSpace(in.WorkerRef) == "" &&
					strings.TrimSpace(in.Query) == "" &&
					strings.TrimSpace(in.ToolName) == "" &&
					(kind == "" || kind == platform.WorkerKindSchedulerWorker) {
					state.markAllTracesInspected()
				}
				return res, nil
			},
		}
	case "list_hypotheses":
		return &plannerToolWrapper{
			Tool: tool,
			onCall: func(ctx context.Context, inner types.Tool, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(any)) (*types.ToolResult, error) {
				res, err := inner.Call(ctx, args, toolCtx, canUseTool, parentMessage, onProgress)
				if err == nil && res != nil && res.Error == nil {
					if raw, ok := res.Output.(string); ok {
						for _, m := range listHypothesesIDRe.FindAllStringSubmatch(raw, -1) {
							if len(m) > 1 {
								state.markListed(m[1])
							}
						}
					}
				}
				return res, err
			},
		}
	case "update_hypothesis":
		return &plannerToolWrapper{
			Tool: tool,
			onCall: func(ctx context.Context, inner types.Tool, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(any)) (*types.ToolResult, error) {
				var in struct {
					HypothesisID string `json:"hypothesis_id"`
					Status       string `json:"status"`
				}
				if json.Unmarshal(args, &in) == nil && s != nil && s.cfg.Platform != nil && s.cfg.Platform.Store() != nil {
					hypID := strings.TrimSpace(in.HypothesisID)
					nextStatus := strings.ToLower(strings.TrimSpace(in.Status))
					if hypID != "" && (nextStatus == platform.HypothesisFalsified || nextStatus == platform.HypothesisStalled) {
						if current, gerr := s.cfg.Platform.Store().GetHypothesis(ctx, hypID); gerr == nil && current.Status == platform.HypothesisRunning {
							if !state.hasInspectedWorkerTraces(current.ID) {
								return nil, fmt.Errorf(
									"cannot mark currently running hypothesis %s as %s without inspecting its worker traces first; call search_worker_traces with hypothesis_id=%q in this planner pass before cancelling or demoting a running branch",
									current.ID, nextStatus, current.ID,
								)
							}
						}
					}
				}
				return inner.Call(ctx, args, toolCtx, canUseTool, parentMessage, onProgress)
			},
		}
	default:
		return tool
	}
}

func (s *Scheduler) buildWorkerTools(sessionID, taskID string) []types.Tool {
	reg := tools.NewToolRegistry()
	tools.RegisterHostTools(reg, tools.HostTools{
		Platform:       s.cfg.Platform,
		SessionID:      sessionID,
		TaskID:         taskID,
		SessionManager: s.cfg.SessionManager,
	})
	if s.cfg.ExtraTools != nil {
		for _, extra := range s.cfg.ExtraTools() {
			reg.Register(extra)
		}
	}
	return reg.FilterToolsForAgent()
}

func (s *Scheduler) renderLiveSituation(ctx context.Context, taskID string) string {
	if s.cfg.Platform == nil {
		return ""
	}
	board, err := s.cfg.Platform.Store().BuildSituationBoard(ctx, taskID)
	if err != nil {
		return ""
	}
	return RenderBoardForPromptWithContext(ctx, s.cfg.Platform.Store(), s.cfg.SessionManager, board, s.egressAddr())
}

func situationInputFromBoard(board platform.SituationBoard, egressAddr string) prompt.SituationInput {
	in := prompt.SituationInput{
		TaskID:           board.TaskID,
		IssueKey:         board.IssueKey,
		BoardStatus:      board.BoardStatus,
		Goal:             board.Goal,
		IncludeScope:     board.IncludeScope,
		ExcludeScope:     board.ExcludeScope,
		TotalAssets:      board.TotalAssets,
		TestedAssets:     board.TestedAssets,
		IdentityRoles:    board.IdentityRoles,
		HypothesisCounts: board.HypothesisCounts,
		EgressProxy:      egressAddr,
	}
	for _, a := range board.UntestedTop {
		val := a.URL
		if val == "" {
			val = a.Value
		}
		in.UntestedSurfaces = append(in.UntestedSurfaces, fmt.Sprintf("[%s] %s (%s)", a.Type, val, a.Title))
	}
	for _, w := range board.WaitingApprovals {
		in.WaitingApprovals = append(in.WaitingApprovals, fmt.Sprintf("%s: %s (approval=%s)", w.ID, w.Title, w.ApprovalID))
	}
	for _, d := range board.FalsifiedDeadEnd {
		in.DeadEnds = append(in.DeadEnds, fmt.Sprintf("[%s] %s — %s", d.Status, d.Title, d.Conclusion))
	}
	for _, f := range board.FindingsSummary {
		entry := fmt.Sprintf("[%s] %s @ %s (id=%s, status=%s", f.Severity, f.Title, f.Target, f.ID, f.Status)
		if len(f.EvidenceIDs) > 0 {
			entry += ", evidence=" + strings.Join(f.EvidenceIDs, ",")
		}
		if len(f.ControlEvidenceIDs) > 0 {
			entry += ", control=" + strings.Join(f.ControlEvidenceIDs, ",")
		}
		entry += ")"
		in.RecentFindings = append(in.RecentFindings, entry)
	}
	in.EvidenceCount = board.EvidenceCount
	for _, e := range board.RecentEvidence {
		cat := e.Category
		if cat == "" {
			cat = "proof"
		}
		binding := "task-wide/unbound"
		if strings.TrimSpace(e.FindingID) != "" {
			binding = "finding=" + e.FindingID
		}
		in.RecentEvidence = append(in.RecentEvidence, fmt.Sprintf("[%s] %s (%s): %s — %s", cat, e.ID, binding, e.Title, e.Claim))
	}
	return in
}

// RenderBoardForPrompt converts a platform.SituationBoard into a prompt.SituationInput
// and renders the Live Situation Board section.
func RenderBoardForPrompt(board platform.SituationBoard, egressAddr string) string {
	return prompt.RenderSituationBoard(situationInputFromBoard(board, egressAddr))
}

// RenderBoardForPromptWithContext renders the Live Situation Board and enriches
// it with 2.0 world-model state: active RoE, objective/criteria gap, attack
// paths, live interactive sessions, and recent failed attempts.
func RenderBoardForPromptWithContext(ctx context.Context, store *platform.Store, sessions *runtime.SessionManager, board platform.SituationBoard, egressAddr string) string {
	in := situationInputFromBoard(board, egressAddr)
	taskID := strings.TrimSpace(board.TaskID)
	if ctx == nil {
		ctx = context.Background()
	}
	if store != nil && taskID != "" {
		if roe, err := store.GetActiveRoE(ctx, taskID); err == nil {
			include := strings.Join(roe.RoE.Targets.Include, ", ")
			exclude := strings.Join(roe.RoE.Targets.Exclude, ", ")
			in.ActiveRoESummary = fmt.Sprintf("v%d [%s] include=[%s] exclude=[%s] max_rps=%.1f",
				roe.Version, roe.Status, include, exclude, roe.RoE.Targets.MaxRPS)
		}
		if obj, err := store.GetObjective(ctx, taskID); err == nil && strings.TrimSpace(obj.Statement) != "" {
			in.ObjectiveSummary = strings.TrimSpace(obj.Statement)
		} else if strings.TrimSpace(board.ObjectiveText) != "" {
			in.ObjectiveSummary = strings.TrimSpace(board.ObjectiveText)
		}
		if gate, err := store.EvaluateGoalGate(ctx, taskID); err == nil {
			for _, c := range gate.Remaining {
				if len(in.UnmetCriteria) >= 4 {
					break
				}
				entry := fmt.Sprintf("[%s] %s: %s", c.Status, c.ID, c.Statement)
				if blocker := strings.TrimSpace(c.Blocker); blocker != "" {
					entry += " (blocker: " + blocker + ")"
				}
				in.UnmetCriteria = append(in.UnmetCriteria, entry)
			}
		}
		if paths, err := store.QueryAttackPaths(ctx, taskID, "", "", 3, 3); err == nil {
			for _, p := range paths {
				if len(in.AttackPathSummary) >= 3 {
					break
				}
				if summary := formatAttackPathForBoard(p); summary != "" {
					in.AttackPathSummary = append(in.AttackPathSummary, summary)
				}
			}
		}
		if attempts, err := store.ListAttempts(ctx, taskID, 15); err == nil {
			for _, attempt := range attempts {
				if len(in.RecentFailedAttempts) >= 3 {
					break
				}
				if !strings.EqualFold(strings.TrimSpace(attempt.Result), "failed") {
					continue
				}
				entry := strings.TrimSpace(strings.Join([]string{attempt.Tool, attempt.TargetAddr, attempt.Technique}, " "))
				if entry == "" {
					entry = attempt.ID
				}
				in.RecentFailedAttempts = append(in.RecentFailedAttempts, entry)
			}
		}
	}
	if sessions != nil && taskID != "" {
		for _, info := range sessions.List(taskID) {
			if len(in.ActiveSessions) >= 4 {
				break
			}
			entry := fmt.Sprintf("%s name=%q backend=%s status=%s running=%v", info.ID, info.Name, info.Backend, info.Status, info.Running)
			if strings.TrimSpace(info.TmuxSession) != "" {
				entry += " tmux=" + info.TmuxSession
			}
			in.ActiveSessions = append(in.ActiveSessions, entry)
		}
	}
	return prompt.RenderSituationBoard(in)
}

func formatAttackPathForBoard(path platform.AttackPath) string {
	if len(path.Hops) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(path.Hops[0].Src)
	for _, hop := range path.Hops {
		fmt.Fprintf(&b, " -[%s]-> %s", hop.Rel, hop.Dst)
	}
	fmt.Fprintf(&b, " (evidence_grade=%s verified=%v min_confidence=%.2f)", path.EvidenceGrade, path.FullyVerified, path.MinConfidence)
	if gap := strings.TrimSpace(path.UnverifiedGap); gap != "" {
		b.WriteString(" gap=" + gap)
	}
	return b.String()
}

func (s *Scheduler) graphProgressSignature(ctx context.Context, taskID string) string {
	if s.cfg.Platform == nil {
		return ""
	}
	store := s.cfg.Platform.Store()
	task, err := store.GetTask(ctx, taskID)
	if err != nil {
		return ""
	}
	hyps, _ := store.ListHypotheses(ctx, taskID, "all", 500)
	verified := 0
	for _, h := range hyps {
		if h.Status == platform.HypothesisVerified {
			verified++
		}
	}
	trf, _ := store.ListTraffic(ctx, platform.TrafficFilter{TaskID: taskID, Limit: 20})
	return fmt.Sprintf("a=%d|f=%d|h=%d|v=%d|t=%d", task.Stats.Assets, task.Stats.Findings, len(hyps), verified, len(trf))
}

func (s *Scheduler) egressAddr() string {
	if s.cfg.Egress != nil {
		return s.cfg.Egress.HTTPProxyURL()
	}
	return ""
}

func (s *Scheduler) targets() []query.ModelTarget {
	if s.cfg.ModelTargets != nil {
		return s.cfg.ModelTargets()
	}
	return nil
}

func (s *Scheduler) targetsForRole(role string) []query.ModelTarget {
	if s.cfg.ModelTargetsForRole != nil {
		if targets := s.cfg.ModelTargetsForRole(role); len(targets) > 0 {
			return targets
		}
	}
	return s.targets()
}

func (s *Scheduler) retryPolicy() query.RetryPolicy {
	if s.cfg.RetryPolicy != nil {
		return s.cfg.RetryPolicy()
	}
	return query.RetryPolicy{Enabled: false}
}

func (s *Scheduler) perAgentBudgetUSD() float64 {
	if s.cfg.PerAgentMaxCostUSD != nil {
		return s.cfg.PerAgentMaxCostUSD()
	}
	return 0
}

func canonicalJSONMatches(a, b string) bool {
	if strings.TrimSpace(a) == strings.TrimSpace(b) {
		return true
	}
	var va, vb any
	if json.Unmarshal([]byte(a), &va) != nil || json.Unmarshal([]byte(b), &vb) != nil {
		return false
	}
	ca, err1 := json.Marshal(va)
	cb, err2 := json.Marshal(vb)
	return err1 == nil && err2 == nil && string(ca) == string(cb)
}

func truncateConclusion(summary string, err error) string {
	summary = strings.TrimSpace(summary)
	if summary == "" && err != nil {
		summary = "worker error: " + err.Error()
	}
	if len(summary) > 240 {
		return summary[:240] + "…"
	}
	if summary == "" {
		return "completed turn budget without positive verification"
	}
	return summary
}
