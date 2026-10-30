package main

import (
	"fmt"

	"autopentest-go/internal/capture"
	"autopentest-go/internal/desktop"

	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

// Platform domain types bound to the frontend.
type (
	Task            = desktop.Task
	TaskStats       = desktop.TaskStats
	TaskFilter      = desktop.TaskFilter
	CreateTaskInput = desktop.CreateTaskInput
	UpdateTaskInput = desktop.UpdateTaskInput
	TaskDetail      = desktop.TaskDetail
	Asset           = desktop.Asset
	Finding         = desktop.Finding
	FindingFilter   = desktop.FindingFilter
	EvidenceItem    = desktop.Evidence
	Approval        = desktop.Approval
	TrafficRecord   = desktop.Traffic
	TrafficFilter   = desktop.TrafficFilter
	Report          = desktop.Report
	ActivityEvent   = desktop.Activity
	TaskGraph       = desktop.Graph
	WorkspaceStats  = desktop.DashboardStats
	CaptureState    = capture.Status
	ReplayInput     = capture.ReplayInput
	LLMProfileState = desktop.LLMProfile
	EffectiveLLM    = desktop.EffectiveLLM
	FindingRetest   = desktop.FindingRetest
	MergeResult     = desktop.MergeFindingsResult
	CaptureRule     = desktop.CaptureRule
	NotifyChannel   = desktop.NotifyChannel
	NotifyDelivery  = desktop.NotifyDelivery
	Coverage        = desktop.Coverage
)

// GetWorkspaceStats returns dashboard counters.
func (a *DesktopApp) GetWorkspaceStats() (WorkspaceStats, error) {
	return a.service.GetWorkspaceStats()
}

// PlatformStatus reports whether the workspace database is usable.
func (a *DesktopApp) PlatformStatus() map[string]any {
	return a.service.PlatformStatus()
}

// ListTasks returns engagement cards.
func (a *DesktopApp) ListTasks(filter TaskFilter) ([]Task, error) {
	return a.service.ListTasks(filter)
}

// CreateTask creates a queued engagement.
func (a *DesktopApp) CreateTask(input CreateTaskInput) (Task, error) {
	return a.service.CreateTask(input)
}

// GetTask loads one engagement.
func (a *DesktopApp) GetTask(id string) (Task, error) {
	return a.service.GetTask(id)
}

// GetTaskDetail bundles the task workspace payload.
func (a *DesktopApp) GetTaskDetail(id string) (TaskDetail, error) {
	return a.service.GetTaskDetail(id)
}

// UpdateTask patches task metadata.
func (a *DesktopApp) UpdateTask(id string, input UpdateTaskInput) (Task, error) {
	return a.service.UpdateTask(id, input)
}

// DeleteTask removes an engagement.
func (a *DesktopApp) DeleteTask(id string) error {
	return a.service.DeleteTask(id)
}

// StartTask launches the agent on a task.
func (a *DesktopApp) StartTask(id string) (Task, error) {
	return a.service.StartTask(id)
}

// PauseTask pauses a running task.
func (a *DesktopApp) PauseTask(id string) (Task, error) {
	return a.service.PauseTask(id)
}

// ResumeTask resumes a paused task.
func (a *DesktopApp) ResumeTask(id string) (Task, error) {
	return a.service.ResumeTask(id)
}

// StopTask stops a task.
func (a *DesktopApp) StopTask(id string) (Task, error) {
	return a.service.StopTask(id)
}

// CompleteTask marks a task as done.
func (a *DesktopApp) CompleteTask(id string) (Task, error) {
	return a.service.CompleteTask(id)
}

// ListAssets returns discovered assets.
func (a *DesktopApp) ListAssets(taskID string, query string, limit int) ([]Asset, error) {
	return a.service.ListAssets(taskID, query, limit)
}

// UpsertAsset records one asset.
func (a *DesktopApp) UpsertAsset(asset Asset) (Asset, error) {
	return a.service.UpsertAsset(asset)
}

// DeleteAsset removes one asset.
func (a *DesktopApp) DeleteAsset(id string) error {
	return a.service.DeleteAsset(id)
}

// ListFindings filters findings.
func (a *DesktopApp) ListFindings(filter FindingFilter) ([]Finding, error) {
	return a.service.ListFindings(filter)
}

// GetFinding loads one finding.
func (a *DesktopApp) GetFinding(id string) (Finding, error) {
	return a.service.GetFinding(id)
}

// CreateFinding records a finding.
func (a *DesktopApp) CreateFinding(finding Finding) (Finding, error) {
	return a.service.CreateFinding(finding)
}

// UpdateFinding updates a finding.
func (a *DesktopApp) UpdateFinding(finding Finding) (Finding, error) {
	return a.service.UpdateFinding(finding)
}

// DeleteFinding removes a finding.
func (a *DesktopApp) DeleteFinding(id string) error {
	return a.service.DeleteFinding(id)
}

// ListTaskEvidence returns evidence for a task or finding.
func (a *DesktopApp) ListTaskEvidence(taskID string, findingID string) ([]EvidenceItem, error) {
	return a.service.ListEvidenceForTask(taskID, findingID)
}

// AddTaskEvidence stores an evidence artifact.
func (a *DesktopApp) AddTaskEvidence(evidence EvidenceItem) (EvidenceItem, error) {
	return a.service.AddEvidence(evidence)
}

// ListApprovals lists recorded tool approvals.
func (a *DesktopApp) ListApprovals(taskID string, status string, limit int) ([]Approval, error) {
	return a.service.ListApprovals(taskID, status, limit)
}

// RespondApproval decides a recorded approval.
func (a *DesktopApp) RespondApproval(id string, decision string, feedback string) (Approval, error) {
	return a.service.RespondApproval(id, decision, feedback)
}

// ListTraffic lists recorded HTTP exchanges.
func (a *DesktopApp) ListTraffic(filter TrafficFilter) ([]TrafficRecord, error) {
	return a.service.ListTraffic(filter)
}

// GetTraffic loads one exchange.
func (a *DesktopApp) GetTraffic(id string) (TrafficRecord, error) {
	return a.service.GetTrafficForTask(id)
}

// DeleteTraffic removes one exchange or a task's whole history.
func (a *DesktopApp) DeleteTraffic(id string, taskID string) error {
	return a.service.DeleteTraffic(id, taskID)
}

// GenerateReport renders and stores an engagement report.
func (a *DesktopApp) GenerateReport(taskID string, format string) (Report, error) {
	return a.service.GenerateReport(taskID, format)
}

// ListReports lists report metadata.
func (a *DesktopApp) ListReports(taskID string, limit int) ([]Report, error) {
	return a.service.ListReports(taskID, limit)
}

// GetReport loads full report content.
func (a *DesktopApp) GetReport(id string) (Report, error) {
	return a.service.GetReport(id)
}

// DeleteReport removes a report.
func (a *DesktopApp) DeleteReport(id string) error {
	return a.service.DeleteReport(id)
}

// ExportReport asks for a destination and writes the report there.
func (a *DesktopApp) ExportReport(id string) (string, error) {
	if a.ctx == nil {
		return "", fmt.Errorf("desktop runtime is not ready")
	}
	report, err := a.service.GetReport(id)
	if err != nil {
		return "", err
	}
	extension := ".md"
	if report.Format == "html" {
		extension = ".html"
	}
	path, err := wailsruntime.SaveFileDialog(a.ctx, wailsruntime.SaveDialogOptions{
		Title:           "导出报告",
		DefaultFilename: report.Title + extension,
	})
	if err != nil || path == "" {
		return "", err
	}
	return a.service.ExportReport(id, path)
}

// ListTaskActivity returns timeline events after a sequence number.
func (a *DesktopApp) ListTaskActivity(taskID string, afterSeq int64, limit int) ([]ActivityEvent, error) {
	return a.service.ListActivity(taskID, afterSeq, limit)
}

// GetTaskGraph returns the exploration graph.
func (a *DesktopApp) GetTaskGraph(taskID string) (TaskGraph, error) {
	return a.service.GetTaskGraph(taskID)
}

// CaptureStatus reports the traffic recording proxy state.
func (a *DesktopApp) CaptureStatus() CaptureState {
	return a.service.CaptureStatus()
}

// StartCapture starts the recording proxy for a task (taskID may be empty).
func (a *DesktopApp) StartCapture(taskID string, addr string) (CaptureState, error) {
	return a.service.StartCapture(taskID, addr)
}

// StopCapture stops the recording proxy.
func (a *DesktopApp) StopCapture() error {
	return a.service.StopCapture()
}

// SetCaptureTask switches which task new exchanges attach to.
func (a *DesktopApp) SetCaptureTask(taskID string) CaptureState {
	return a.service.SetCaptureTask(taskID)
}

// ReplayTraffic re-sends a recorded request and stores the new exchange.
func (a *DesktopApp) ReplayTraffic(input ReplayInput) (TrafficRecord, error) {
	return a.service.ReplayTraffic(input)
}

// ListLLMProfiles returns configured model profiles.
func (a *DesktopApp) ListLLMProfiles() ([]LLMProfileState, error) {
	return a.service.ListLLMProfiles()
}

// SaveLLMProfile creates or updates a model profile.
func (a *DesktopApp) SaveLLMProfile(profile LLMProfileState) (LLMProfileState, error) {
	return a.service.SaveLLMProfile(profile)
}

// DeleteLLMProfile removes a model profile.
func (a *DesktopApp) DeleteLLMProfile(id string) error {
	return a.service.DeleteLLMProfile(id)
}

// SetDefaultLLMProfile marks a profile as the default.
func (a *DesktopApp) SetDefaultLLMProfile(id string) error {
	return a.service.SetDefaultLLMProfile(id)
}

// TestLLMProfile verifies a profile's endpoint.
func (a *DesktopApp) TestLLMProfile(profile LLMProfileState) (string, error) {
	return a.service.TestLLMProfile(profile)
}

// GetEffectiveLLM reports the provider/model a session resolves to.
func (a *DesktopApp) GetEffectiveLLM(sessionID string) EffectiveLLM {
	return a.service.GetEffectiveLLM(sessionID)
}

// ExportFindingsCSV asks for a destination and writes the findings table.
func (a *DesktopApp) ExportFindingsCSV(taskID string) (string, error) {
	if a.ctx == nil {
		return "", fmt.Errorf("desktop runtime is not ready")
	}
	path, err := wailsruntime.SaveFileDialog(a.ctx, wailsruntime.SaveDialogOptions{
		Title:           "导出发现 CSV",
		DefaultFilename: "findings.csv",
		Filters:         []wailsruntime.FileFilter{{DisplayName: "CSV", Pattern: "*.csv"}},
	})
	if err != nil || path == "" {
		return "", err
	}
	return a.service.ExportFindingsCSV(taskID, path)
}

// ExportTaskBundle asks for a destination and writes the ZIP task bundle.
func (a *DesktopApp) ExportTaskBundle(taskID string) (string, error) {
	if a.ctx == nil {
		return "", fmt.Errorf("desktop runtime is not ready")
	}
	path, err := wailsruntime.SaveFileDialog(a.ctx, wailsruntime.SaveDialogOptions{
		Title:           "导出任务包",
		DefaultFilename: a.service.SuggestBundleName(taskID),
		Filters:         []wailsruntime.FileFilter{{DisplayName: "ZIP", Pattern: "*.zip"}},
	})
	if err != nil || path == "" {
		return "", err
	}
	return a.service.ExportTaskBundle(taskID, path)
}

// ListFindingRetests returns retest history for a finding.
func (a *DesktopApp) ListFindingRetests(findingID string) ([]FindingRetest, error) {
	return a.service.ListFindingRetests(findingID)
}

// RecordFindingRetest records a verification attempt.
func (a *DesktopApp) RecordFindingRetest(findingID string, status string, note string, trafficID string) (Finding, error) {
	return a.service.RecordFindingRetest(findingID, status, note, trafficID)
}

// MergeFindings folds duplicates into a primary finding.
func (a *DesktopApp) MergeFindings(primaryID string, duplicateIDs []string) (MergeResult, error) {
	return a.service.MergeFindings(primaryID, duplicateIDs)
}

// FindSimilarFindings lists likely duplicates.
func (a *DesktopApp) FindSimilarFindings(findingID string) ([]Finding, error) {
	return a.service.FindSimilarFindings(findingID)
}

// ListCaptureRules returns proxy host filters.
func (a *DesktopApp) ListCaptureRules() ([]CaptureRule, error) {
	return a.service.ListCaptureRules()
}

// SaveCaptureRule creates or updates a proxy host filter.
func (a *DesktopApp) SaveCaptureRule(rule CaptureRule) (CaptureRule, error) {
	return a.service.SaveCaptureRule(rule)
}

// DeleteCaptureRule removes a proxy host filter.
func (a *DesktopApp) DeleteCaptureRule(id string) error {
	return a.service.DeleteCaptureRule(id)
}

// ListNotifyChannels returns notification targets.
func (a *DesktopApp) ListNotifyChannels() ([]NotifyChannel, error) {
	return a.service.ListNotifyChannels()
}

// SaveNotifyChannel creates or updates a notification target.
func (a *DesktopApp) SaveNotifyChannel(channel NotifyChannel) (NotifyChannel, error) {
	return a.service.SaveNotifyChannel(channel)
}

// DeleteNotifyChannel removes a notification target.
func (a *DesktopApp) DeleteNotifyChannel(id string) error {
	return a.service.DeleteNotifyChannel(id)
}

// TestNotifyChannel sends a sample event.
func (a *DesktopApp) TestNotifyChannel(channel NotifyChannel) error {
	return a.service.TestNotifyChannel(channel)
}

// ListNotifyDeliveries returns recent delivery attempts.
func (a *DesktopApp) ListNotifyDeliveries(limit int) ([]NotifyDelivery, error) {
	return a.service.ListNotifyDeliveries(limit)
}

// GetTaskCoverage reports tested vs untested assets.
func (a *DesktopApp) GetTaskCoverage(taskID string) (Coverage, error) {
	return a.service.GetTaskCoverage(taskID)
}
