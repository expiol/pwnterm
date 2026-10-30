package desktop

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"autopentest-go/internal/platform"
)

// Workspace-facing aliases keep the Wails binding surface in one place.
type (
	Coverage         = platform.TaskCoverage
	Task             = platform.Task
	TaskStats        = platform.TaskStats
	TaskFilter       = platform.TaskFilter
	CreateTaskInput  = platform.CreateTaskInput
	UpdateTaskInput  = platform.UpdateTaskInput
	Asset            = platform.Asset
	Finding          = platform.Finding
	FindingFilter    = platform.FindingFilter
	Evidence         = platform.Evidence
	Approval         = platform.Approval
	Traffic          = platform.Traffic
	TrafficFilter    = platform.TrafficFilter
	Report           = platform.Report
	Activity         = platform.Activity
	Graph            = platform.Graph
	GraphNode        = platform.GraphNode
	DashboardStats   = platform.DashboardStats
	PlatformActivity = platform.Activity
)

// TaskDetail is the single payload backing the task workspace screen.
type TaskDetail struct {
	Task      Task       `json:"task"`
	Assets    []Asset    `json:"assets"`
	Findings  []Finding  `json:"findings"`
	Activity  []Activity `json:"activity"`
	Graph     Graph      `json:"graph"`
	Approvals []Approval `json:"approvals"`
	Traffic   []Traffic  `json:"traffic"`
	Reports   []Report   `json:"reports"`
	Evidence  []Evidence `json:"evidence"`
}

// openDesktopPlatform opens the platform database, degrading to a temporary
// file (then to nil) so a locked/read-only home never prevents app startup.
func openDesktopPlatform(primaryPath string) *platform.Service {
	if store, err := platform.Open(primaryPath); err == nil {
		return platform.NewService(store)
	} else {
		fmt.Fprintf(os.Stderr, "desktop: open platform database %s: %v\n", primaryPath, err)
	}
	fallback := filepath.Join(os.TempDir(), fmt.Sprintf("autopentest-go-%d", os.Getpid()), "platform.db")
	store, err := platform.Open(fallback)
	if err != nil {
		fmt.Fprintf(os.Stderr, "desktop: platform database unavailable: %v\n", err)
		return nil
	}
	fmt.Fprintf(os.Stderr, "desktop: platform database fell back to %s\n", fallback)
	return platform.NewService(store)
}

func (a *Service) ensurePlatformSink() {
	if a == nil || a.platform == nil {
		return
	}
	a.platform.SetActivitySink(func(activity platform.Activity) {
		a.mu.Lock()
		emit := a.events.EmitPlatformActivity
		a.mu.Unlock()
		if emit != nil {
			emit(activity)
		}
	})
}

func (a *Service) platformRef() (*platform.Service, error) {
	if a == nil || a.platform == nil {
		return nil, fmt.Errorf("workspace database is not available")
	}
	return a.platform, nil
}

func (a *Service) platformCtx() context.Context {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ctx != nil {
		return a.ctx
	}
	return context.Background()
}

// PlatformStatus reports whether the workspace store is usable.
func (a *Service) PlatformStatus() map[string]any {
	status := map[string]any{"available": a.platform != nil}
	if a.platform != nil {
		status["path"] = a.platform.Store().Path()
	}
	return status
}

// GetWorkspaceStats powers the dashboard.
func (a *Service) GetWorkspaceStats() (DashboardStats, error) {
	svc, err := a.platformRef()
	if err != nil {
		return DashboardStats{}, err
	}
	stats, err := svc.Store().Dashboard(a.platformCtx())
	if err != nil {
		return stats, err
	}
	if a.memory != nil {
		if usage, uerr := a.memory.UsageSummary(time.Now()); uerr == nil {
			stats.Tokens = int64(usage.Total.TotalTokens)
		}
	}
	return stats, nil
}

// ---------------------------------------------------------------------------
// Tasks

// ListTasks returns engagement cards.
func (a *Service) ListTasks(filter TaskFilter) ([]Task, error) {
	svc, err := a.platformRef()
	if err != nil {
		return nil, err
	}
	return svc.Store().ListTasks(a.platformCtx(), filter)
}

// CreateTask creates a queued engagement and records the timeline event.
func (a *Service) CreateTask(input CreateTaskInput) (Task, error) {
	svc, err := a.platformRef()
	if err != nil {
		return Task{}, err
	}
	ctx := a.platformCtx()
	task, err := svc.Store().CreateTask(ctx, input)
	if err != nil {
		return Task{}, err
	}
	_, _ = svc.RecordActivity(ctx, platform.Activity{
		TaskID: task.ID, Kind: platform.ActivityTask, Title: "任务已创建",
		Detail:  task.Goal,
		Payload: map[string]any{"scope": task.Scope},
	})
	return task, nil
}

// GetTask loads one task.
func (a *Service) GetTask(id string) (Task, error) {
	svc, err := a.platformRef()
	if err != nil {
		return Task{}, err
	}
	return svc.Store().GetTask(a.platformCtx(), id)
}

// GetTaskDetail bundles everything the task workspace renders.
func (a *Service) GetTaskDetail(id string) (TaskDetail, error) {
	svc, err := a.platformRef()
	if err != nil {
		return TaskDetail{}, err
	}
	ctx := a.platformCtx()
	store := svc.Store()
	task, err := store.GetTask(ctx, id)
	if err != nil {
		return TaskDetail{}, err
	}
	detail := TaskDetail{Task: task}
	detail.Assets, _ = store.ListAssets(ctx, id, "", 500)
	detail.Findings, _ = store.ListFindings(ctx, platform.FindingFilter{TaskID: id, Limit: 500})
	detail.Activity, _ = store.ListActivity(ctx, id, 0, 200)
	detail.Graph, _ = store.GetGraph(ctx, id)
	detail.Approvals, _ = store.ListApprovals(ctx, id, "", 100)
	detail.Traffic, _ = store.ListTraffic(ctx, platform.TrafficFilter{TaskID: id, Limit: 200})
	detail.Reports, _ = store.ListReports(ctx, id, 50)
	detail.Evidence, _ = store.ListEvidence(ctx, id, "", 200)
	return detail, nil
}

// UpdateTask patches task metadata.
func (a *Service) UpdateTask(id string, input UpdateTaskInput) (Task, error) {
	svc, err := a.platformRef()
	if err != nil {
		return Task{}, err
	}
	return svc.Store().UpdateTask(a.platformCtx(), id, input)
}

// DeleteTask removes an engagement.
func (a *Service) DeleteTask(id string) error {
	svc, err := a.platformRef()
	if err != nil {
		return err
	}
	return svc.Store().DeleteTask(a.platformCtx(), id)
}

// StartTask launches (or relaunches) the agent on a task in its bound session.
func (a *Service) StartTask(id string) (Task, error) {
	svc, err := a.platformRef()
	if err != nil {
		return Task{}, err
	}
	ctx := a.platformCtx()
	task, err := svc.Store().GetTask(ctx, id)
	if err != nil {
		return Task{}, err
	}
	if task.Status == platform.TaskRunning {
		return task, nil
	}
	sessionID := task.SessionID
	if sessionID == "" {
		if a.memory == nil {
			return Task{}, fmt.Errorf("memory service is not available")
		}
		session := a.memory.StartSession()
		sessionID = session.ID
		if err := svc.Store().SetTaskSession(ctx, id, sessionID); err != nil {
			return Task{}, err
		}
	}
	updated, err := svc.Store().SetTaskStatus(ctx, id, platform.TaskRunning)
	if err != nil {
		return Task{}, err
	}
	_ = svc.Store().SetTaskAutoRun(ctx, id, true)
	_ = svc.Store().ResetTaskAutoTurns(ctx, id)
	a.setAutoContinue(sessionID, true)
	_, _ = svc.RecordActivity(ctx, platform.Activity{
		TaskID: id, SessionID: sessionID, Kind: platform.ActivityTask, Title: "任务开始执行（自动推进）",
	})
	prompt := taskRunPrompt(task)
	if status := a.CaptureStatus(); status.Running {
		prompt += fmt.Sprintf("\n本地流量录制代理已启动：%s。命令行工具可直接使用注入的 HTTP(S)_PROXY；"+
			"访问 HTTPS 目标时若证书校验失败，请加 --cacert %s（curl）或在允许的情况下使用 -k。\n",
			status.Addr, status.CACertPath)
	}
	if _, err := a.SubmitSessionTurn(SessionTurnRequest{SessionID: sessionID, Prompt: prompt}); err != nil {
		_, _ = svc.Store().SetTaskStatus(ctx, id, platform.TaskFailed)
		_, _ = svc.RecordActivity(ctx, platform.Activity{
			TaskID: id, SessionID: sessionID, Kind: platform.ActivityError, Title: "启动失败", Detail: err.Error(),
		})
		return Task{}, err
	}
	return updated, nil
}

// PauseTask stops the running turn but keeps the session resumable.
func (a *Service) PauseTask(id string) (Task, error) {
	svc, err := a.platformRef()
	if err != nil {
		return Task{}, err
	}
	ctx := a.platformCtx()
	task, err := svc.Store().GetTask(ctx, id)
	if err != nil {
		return Task{}, err
	}
	_ = svc.Store().SetTaskAutoRun(ctx, id, false)
	a.setAutoContinue(task.SessionID, false)
	if task.SessionID != "" {
		_ = a.StopSession(task.SessionID)
	}
	updated, err := svc.Store().SetTaskStatus(ctx, id, platform.TaskPaused)
	if err != nil {
		return Task{}, err
	}
	_, _ = svc.RecordActivity(ctx, platform.Activity{TaskID: id, Kind: platform.ActivityTask, Title: "任务已暂停"})
	return updated, nil
}

// ResumeTask continues a paused task, telling the agent to pick the thread up.
func (a *Service) ResumeTask(id string) (Task, error) {
	svc, err := a.platformRef()
	if err != nil {
		return Task{}, err
	}
	ctx := a.platformCtx()
	task, err := svc.Store().GetTask(ctx, id)
	if err != nil {
		return Task{}, err
	}
	if task.SessionID == "" {
		return a.StartTask(id)
	}
	updated, err := svc.Store().SetTaskStatus(ctx, id, platform.TaskRunning)
	if err != nil {
		return Task{}, err
	}
	_ = svc.Store().SetTaskAutoRun(ctx, id, true)
	a.setAutoContinue(task.SessionID, true)
	_, _ = svc.RecordActivity(ctx, platform.Activity{TaskID: id, Kind: platform.ActivityTask, Title: "任务已恢复"})
	if _, err := a.SubmitSessionTurn(SessionTurnRequest{
		SessionID: task.SessionID,
		Prompt:    "继续推进当前任务：先回顾已有进展与未覆盖的攻击面，再执行下一步验证。",
	}); err != nil {
		return Task{}, err
	}
	return updated, nil
}

// CompleteTask marks an engagement as done (goal achieved or review finished).
func (a *Service) CompleteTask(id string) (Task, error) {
	svc, err := a.platformRef()
	if err != nil {
		return Task{}, err
	}
	ctx := a.platformCtx()
	task, err := svc.Store().GetTask(ctx, id)
	if err != nil {
		return Task{}, err
	}
	_ = svc.Store().SetTaskAutoRun(ctx, id, false)
	a.setAutoContinue(task.SessionID, false)
	if task.SessionID != "" {
		_ = a.StopSession(task.SessionID)
	}
	updated, err := svc.Store().SetTaskStatus(ctx, id, platform.TaskDone)
	if err != nil {
		return Task{}, err
	}
	_, _ = svc.RecordActivity(ctx, platform.Activity{TaskID: id, Kind: platform.ActivityTask, Title: "任务标记为完成"})
	svc.NotifyTaskDone(ctx, id, "operator marked the task done")
	return updated, nil
}

// StopTask cancels the turn and marks the engagement stopped.
func (a *Service) StopTask(id string) (Task, error) {
	svc, err := a.platformRef()
	if err != nil {
		return Task{}, err
	}
	ctx := a.platformCtx()
	task, err := svc.Store().GetTask(ctx, id)
	if err != nil {
		return Task{}, err
	}
	_ = svc.Store().SetTaskAutoRun(ctx, id, false)
	a.setAutoContinue(task.SessionID, false)
	if task.SessionID != "" {
		_ = a.StopSession(task.SessionID)
	}
	updated, err := svc.Store().SetTaskStatus(ctx, id, platform.TaskStopped)
	if err != nil {
		return Task{}, err
	}
	_, _ = svc.RecordActivity(ctx, platform.Activity{TaskID: id, Kind: platform.ActivityTask, Title: "任务已停止"})
	return updated, nil
}

func taskRunPrompt(task Task) string {
	var b strings.Builder
	b.WriteString("你现在负责一次已获授权的安全评估任务。\n\n")
	fmt.Fprintf(&b, "任务名称：%s\n", task.Name)
	fmt.Fprintf(&b, "任务目标：%s\n", task.Goal)
	if task.Description != "" {
		fmt.Fprintf(&b, "补充说明：%s\n", task.Description)
	}
	if len(task.Scope) > 0 {
		fmt.Fprintf(&b, "授权范围（仅限以下目标）：%s\n", strings.Join(task.Scope, "、"))
	} else {
		b.WriteString("授权范围：未填写，执行任何外部操作前先向用户确认目标。\n")
	}
	b.WriteString(`
执行要求：
1. 先规划攻击面（资产、服务、入口），再逐步验证；每一步说明意图与依据。
2. 只对授权范围内的目标发起请求；范围外目标一律跳过并说明原因。
3. 证据优先：保留命令、请求/响应关键片段，便于后续复核。
4. 把结果写入工作区，而不是只留在对话里：
   - 发现资产用 insert_assets 记录；
   - 经验证或高置信度的问题用 report_finding 记录（含复现与修复建议）；
   - 关键事实/结论用 record_fact 记录；
   - 需要回顾时用 list_findings / list_assets 查询，避免重复；
   - 当目标达成、或没有新的高价值动作可做时，调用 goal_met 给出结论并结束任务。
   - 开始一项具体验证前，用 add_intent 记录意图；完成或受阻后用 update_intent 更新状态。
   - 对外请求优先用 http_request（自动记录流量、强制授权范围）；需要扩展范围时用 add_task_scope 申请。
   - 规划下一步时先用 list_untested_assets 看未触达资产，避免重复测试已覆盖目标。
5. 遇到需要人工确认的高风险操作时停下来说明，等待审批。
6. 结束时给出结论：已验证的问题、影响、复现要点与修复建议。
`)
	return b.String()
}

// ---------------------------------------------------------------------------
// Assets

// ListAssets returns discovered assets for a task.
func (a *Service) ListAssets(taskID, query string, limit int) ([]Asset, error) {
	svc, err := a.platformRef()
	if err != nil {
		return nil, err
	}
	return svc.Store().ListAssets(a.platformCtx(), taskID, query, limit)
}

// UpsertAsset records (or refreshes) one asset.
func (a *Service) UpsertAsset(asset Asset) (Asset, error) {
	svc, err := a.platformRef()
	if err != nil {
		return Asset{}, err
	}
	return svc.Store().UpsertAsset(a.platformCtx(), asset)
}

// DeleteAsset removes one asset.
func (a *Service) DeleteAsset(id string) error {
	svc, err := a.platformRef()
	if err != nil {
		return err
	}
	return svc.Store().DeleteAsset(a.platformCtx(), id)
}

// ---------------------------------------------------------------------------
// Findings

// ListFindings filters findings.
func (a *Service) ListFindings(filter FindingFilter) ([]Finding, error) {
	svc, err := a.platformRef()
	if err != nil {
		return nil, err
	}
	return svc.Store().ListFindings(a.platformCtx(), filter)
}

// GetFinding loads one finding.
func (a *Service) GetFinding(id string) (Finding, error) {
	svc, err := a.platformRef()
	if err != nil {
		return Finding{}, err
	}
	return svc.Store().GetFinding(a.platformCtx(), id)
}

// CreateFinding records a finding, a graph node and an activity entry.
func (a *Service) CreateFinding(finding Finding) (Finding, error) {
	svc, err := a.platformRef()
	if err != nil {
		return Finding{}, err
	}
	ctx := a.platformCtx()
	saved, err := svc.Store().CreateFinding(ctx, finding)
	if err == nil {
		a.linkFindingGraph(ctx, svc, saved)
		svc.NotifyFinding(ctx, saved)
		_, _ = svc.RecordActivity(ctx, platform.Activity{
			TaskID: saved.TaskID, Kind: platform.ActivityFinding, Title: "新增发现：" + saved.Title,
			Detail:  saved.Target,
			Payload: map[string]any{"findingId": saved.ID, "severity": saved.Severity},
		})
	}
	return saved, err
}

// UpdateFinding updates a finding.
func (a *Service) UpdateFinding(finding Finding) (Finding, error) {
	svc, err := a.platformRef()
	if err != nil {
		return Finding{}, err
	}
	return svc.Store().UpdateFinding(a.platformCtx(), finding)
}

// DeleteFinding removes a finding.
func (a *Service) DeleteFinding(id string) error {
	svc, err := a.platformRef()
	if err != nil {
		return err
	}
	return svc.Store().DeleteFinding(a.platformCtx(), id)
}

func (a *Service) linkFindingGraph(ctx context.Context, svc *platform.Service, finding platform.Finding) {
	store := svc.Store()
	graph, err := store.GetGraph(ctx, finding.TaskID)
	if err != nil {
		return
	}
	var parent string
	for _, node := range graph.Nodes {
		if node.Kind == platform.NodeGoal {
			parent = node.ID
			break
		}
	}
	node, err := store.UpsertGraphNode(ctx, platform.GraphNode{
		TaskID: finding.TaskID, Kind: platform.NodeFinding, Title: finding.Title,
		Status: finding.Status, Payload: map[string]any{"findingId": finding.ID, "severity": finding.Severity},
	})
	if err != nil || parent == "" {
		return
	}
	_ = store.AddGraphEdge(ctx, platform.GraphEdge{
		TaskID: finding.TaskID, Src: parent, Dst: node.ID, Rel: platform.EdgeYields,
	})
}

// ---------------------------------------------------------------------------
// Evidence

// ListEvidence returns evidence for a task/finding.
func (a *Service) ListEvidenceForTask(taskID, findingID string) ([]Evidence, error) {
	svc, err := a.platformRef()
	if err != nil {
		return nil, err
	}
	return svc.Store().ListEvidence(a.platformCtx(), taskID, findingID, 500)
}

// AddEvidence stores an evidence artifact.
func (a *Service) AddEvidence(evidence Evidence) (Evidence, error) {
	svc, err := a.platformRef()
	if err != nil {
		return Evidence{}, err
	}
	return svc.Store().AddEvidence(a.platformCtx(), evidence)
}

// ---------------------------------------------------------------------------
// Approvals

// ListApprovals lists approval records.
func (a *Service) ListApprovals(taskID, status string, limit int) ([]Approval, error) {
	svc, err := a.platformRef()
	if err != nil {
		return nil, err
	}
	return svc.Store().ListApprovals(a.platformCtx(), taskID, status, limit)
}

// RespondApproval decides a recorded approval and mirrors it to the live
// permission prompt when one is still waiting.
func (a *Service) RespondApproval(id, decision, feedback string) (Approval, error) {
	svc, err := a.platformRef()
	if err != nil {
		return Approval{}, err
	}
	ctx := a.platformCtx()
	decision = strings.ToLower(strings.TrimSpace(decision))
	if decision != platform.ApprovalApproved && decision != platform.ApprovalDenied {
		return Approval{}, fmt.Errorf("decision must be approved or denied")
	}
	approval, err := svc.Store().DecideApproval(ctx, id, decision, "operator", feedback)
	if err != nil {
		return Approval{}, err
	}
	permDecision := "allow"
	if decision == platform.ApprovalDenied {
		permDecision = "deny"
	}
	_ = a.RespondPermission(DesktopPermissionDecision{
		RequestID: id, Decision: permDecision, Scope: "once", Feedback: feedback,
	})
	_, _ = svc.RecordActivity(ctx, platform.Activity{
		TaskID: approval.TaskID, Kind: platform.ActivityApproval, Title: "审批：" + approval.ToolName,
		Detail: decision, Payload: map[string]any{"approvalId": approval.ID, "tool": approval.ToolName},
	})
	return approval, nil
}

// ---------------------------------------------------------------------------
// Traffic

// ListTraffic lists recorded exchanges.
func (a *Service) ListTraffic(filter TrafficFilter) ([]Traffic, error) {
	svc, err := a.platformRef()
	if err != nil {
		return nil, err
	}
	return svc.Store().ListTraffic(a.platformCtx(), filter)
}

// GetTraffic loads one exchange.
func (a *Service) GetTrafficForTask(id string) (Traffic, error) {
	svc, err := a.platformRef()
	if err != nil {
		return Traffic{}, err
	}
	return svc.Store().GetTraffic(a.platformCtx(), id)
}

// DeleteTraffic removes one exchange (or all of a task when id is empty).
func (a *Service) DeleteTraffic(id, taskID string) error {
	svc, err := a.platformRef()
	if err != nil {
		return err
	}
	return svc.Store().DeleteTraffic(a.platformCtx(), id, taskID)
}

// ---------------------------------------------------------------------------
// Reports

// GenerateReport renders and stores an engagement report.
func (a *Service) GenerateReport(taskID, format string) (Report, error) {
	svc, err := a.platformRef()
	if err != nil {
		return Report{}, err
	}
	ctx := a.platformCtx()
	report, err := svc.GenerateReport(ctx, taskID, format)
	if err != nil {
		return Report{}, err
	}
	_, _ = svc.RecordActivity(ctx, platform.Activity{
		TaskID: taskID, Kind: platform.ActivityReport, Title: "报告已生成",
		Payload: map[string]any{"reportId": report.ID, "format": report.Format},
	})
	return report, nil
}

// ListReports lists report metadata.
func (a *Service) ListReports(taskID string, limit int) ([]Report, error) {
	svc, err := a.platformRef()
	if err != nil {
		return nil, err
	}
	return svc.Store().ListReports(a.platformCtx(), taskID, limit)
}

// GetReport loads full report content.
func (a *Service) GetReport(id string) (Report, error) {
	svc, err := a.platformRef()
	if err != nil {
		return Report{}, err
	}
	return svc.Store().GetReport(a.platformCtx(), id)
}

// DeleteReport removes a report.
func (a *Service) DeleteReport(id string) error {
	svc, err := a.platformRef()
	if err != nil {
		return err
	}
	return svc.Store().DeleteReport(a.platformCtx(), id)
}

// ExportReport writes a stored report to path and returns the absolute path.
func (a *Service) ExportReport(id, path string) (string, error) {
	svc, err := a.platformRef()
	if err != nil {
		return "", err
	}
	path = strings.TrimSpace(path)
	if path == "" {
		return "", fmt.Errorf("export path is required")
	}
	report, err := svc.Store().GetReport(a.platformCtx(), id)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(path, []byte(report.Content), 0o644); err != nil {
		return "", err
	}
	return path, nil
}

// ---------------------------------------------------------------------------
// Activity & graph

// ListActivity returns events after afterSeq (oldest first).
func (a *Service) ListActivity(taskID string, afterSeq int64, limit int) ([]Activity, error) {
	svc, err := a.platformRef()
	if err != nil {
		return nil, err
	}
	return svc.Store().ListActivity(a.platformCtx(), taskID, afterSeq, limit)
}

// GetTaskCoverage reports which assets already saw traffic or findings.
func (a *Service) GetTaskCoverage(taskID string) (Coverage, error) {
	svc, err := a.platformRef()
	if err != nil {
		return Coverage{}, err
	}
	return svc.Store().TaskCoverage(a.platformCtx(), taskID)
}

// GetTaskGraph returns the exploration graph.
func (a *Service) GetTaskGraph(taskID string) (Graph, error) {
	svc, err := a.platformRef()
	if err != nil {
		return Graph{}, err
	}
	return svc.Store().GetGraph(a.platformCtx(), taskID)
}

// maxAutoTurns bounds unattended continuation so a stuck task cannot burn
// tokens forever. Each round is one full agent turn.
const maxAutoTurns = 8

func autoContinueDecision(task platform.Task, limit int) (bool, string) {
	if !task.AutoRun {
		return false, "auto-run disabled"
	}
	if task.Status != platform.TaskRunning {
		return false, "task is not running"
	}
	if limit <= 0 {
		limit = maxAutoTurns
	}
	if task.AutoTurns >= limit {
		return false, "turn limit reached"
	}
	return true, ""
}

func (a *Service) setAutoContinue(sessionID string, enabled bool) {
	if strings.TrimSpace(sessionID) == "" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.autoContinueSessions == nil {
		a.autoContinueSessions = make(map[string]bool)
	}
	if enabled {
		a.autoContinueSessions[sessionID] = true
	} else {
		delete(a.autoContinueSessions, sessionID)
	}
}

func (a *Service) autoContinueEnabled(sessionID string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.autoContinueSessions[sessionID]
}

// onSessionTurnFinished drives unattended task execution: when a task turn
// finishes and the task is still running with auto-run enabled, it submits a
// bounded continuation prompt. Sessions the operator is chatting in are not
// affected because only StartTask/ResumeTask enable the flag.
func (a *Service) onSessionTurnFinished(sessionID string) {
	if a.platform == nil || !a.autoContinueEnabled(sessionID) {
		return
	}
	ctx := a.platformCtx()
	svc := a.platform
	task, err := svc.Store().TaskForSession(ctx, sessionID)
	if err != nil {
		a.setAutoContinue(sessionID, false)
		return
	}
	if ok, reason := autoContinueDecision(task, maxAutoTurns); !ok {
		if reason == "turn limit reached" {
			_ = svc.Store().SetTaskAutoRun(ctx, task.ID, false)
			_, _ = svc.Store().SetTaskStatus(ctx, task.ID, platform.TaskPaused)
			_, _ = svc.RecordActivity(ctx, platform.Activity{
				TaskID: task.ID, SessionID: sessionID, Kind: platform.ActivityTask,
				Title:  "自动推进达到上限，任务已暂停",
				Detail: "检查进展后可手动继续；或在任务设置中重新开启自动运行。",
			})
		}
		a.setAutoContinue(sessionID, false)
		return
	}
	turns, err := svc.Store().IncrementTaskAutoTurns(ctx, task.ID)
	if err != nil {
		return
	}
	fresh, ferr := svc.Store().GetTask(ctx, task.ID)
	if ferr != nil {
		fresh = task
	}
	_, _ = svc.RecordActivity(ctx, platform.Activity{
		TaskID: task.ID, SessionID: sessionID, Kind: platform.ActivityTask,
		Title: fmt.Sprintf("自动推进 %d/%d", turns, maxAutoTurns),
	})
	if _, err := a.SubmitSessionTurn(SessionTurnRequest{
		SessionID: sessionID,
		Prompt:    autoContinuePrompt(fresh, turns, maxAutoTurns),
	}); err != nil {
		_ = svc.Store().SetTaskAutoRun(ctx, task.ID, false)
		_, _ = svc.Store().SetTaskStatus(ctx, task.ID, platform.TaskFailed)
		a.setAutoContinue(sessionID, false)
		_, _ = svc.RecordActivity(ctx, platform.Activity{
			TaskID: task.ID, SessionID: sessionID, Kind: platform.ActivityError,
			Title: "自动推进失败", Detail: err.Error(),
		})
	}
}

func autoContinuePrompt(task platform.Task, turn, limit int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "这是任务「%s」的第 %d/%d 轮自动推进。\n\n", task.Name, turn, limit)
	fmt.Fprintf(&b, "任务目标：%s\n", task.Goal)
	if len(task.Scope) > 0 {
		fmt.Fprintf(&b, "授权范围：%s\n", strings.Join(task.Scope, "、"))
	}
	fmt.Fprintf(&b, "当前进度：资产 %d，发现 %d（严重 %d / 高危 %d / 中危 %d）。\n\n",
		task.Stats.Assets, task.Stats.Findings, task.Stats.Critical, task.Stats.High, task.Stats.Medium)
	b.WriteString(`要求：
1. 先回顾工作区（list_findings / list_assets / list_untested_assets）与上一轮结论，避免重复劳动。
2. 用 add_intent 记录本轮要做的具体验证，完成后用 update_intent 标记 done/blocked；
   把结果用 report_finding / insert_assets / record_fact 写回。
3. 若目标已达成、或剩余动作价值不高，调用 goal_met 给出结论并结束任务。
4. 本轮结束时简要总结进展与下一步。`)
	return b.String()
}
