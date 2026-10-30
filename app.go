package main

import (
	"context"
	"fmt"

	"autopentest-go/internal/desktop"
	"autopentest-go/internal/memory"
	"autopentest-go/internal/services"

	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

// DesktopApp is the Wails adapter bound to the frontend.
type DesktopApp struct {
	ctx     context.Context
	service *desktop.Service
}

type AppSettings = desktop.AppSettings
type DesktopPermissionRule = desktop.DesktopPermissionRule
type DesktopPermissionRequest = desktop.DesktopPermissionRequest
type DesktopPermissionDecision = desktop.DesktopPermissionDecision
type DesktopTaskNotification = desktop.DesktopTaskNotification
type ToolRepository = desktop.ToolRepository
type ToolRepositoryProgressEvent = desktop.ToolRepositoryProgressEvent
type ToolRepositoryInput = desktop.ToolRepositoryInput
type GoalModeState = desktop.GoalModeState
type GoalInput = desktop.GoalInput
type PlanModeState = desktop.PlanModeState
type CronTask = desktop.CronTask
type CronTaskInput = desktop.CronTaskInput
type MCPServerInfo = desktop.MCPServerInfo
type MCPServerInput = desktop.MCPServerInput
type ChatMessage = memory.ChatMessage
type ChatAttachment = desktop.ChatAttachment
type SessionTurnRequest = desktop.SessionTurnRequest
type SessionTurnResponse = desktop.SessionTurnResponse
type ChatSessionSummary = memory.ChatSessionSummary
type ChatSession = memory.ChatSession
type MessageArtifact = memory.MessageArtifact
type TokenUsage = memory.TokenUsage
type TokenUsageDay = memory.TokenUsageDay
type TokenUsageSummary = memory.TokenUsageSummary
type MemoryCompactEvent = services.CompactEvent
type MemoryEntry = desktop.MemoryEntry
type MemoryFeatureStatus = desktop.MemoryFeatureStatus
type EvidenceEntry = desktop.EvidenceEntry

func NewDesktopApp() *DesktopApp {
	service := desktop.NewService()
	app := &DesktopApp{service: service}
	service.SetEventSink(desktop.EventSink{
		EmitChat: func(message desktop.ChatMessage) {
			if app.ctx != nil {
				wailsruntime.EventsEmit(app.ctx, "chat:event", message)
			}
		},
		EmitMemoryCompact: func(event desktop.MemoryCompactEvent) {
			if app.ctx != nil {
				wailsruntime.EventsEmit(app.ctx, "memory:compact", event)
			}
		},
		EmitPermissionRequest: func(request desktop.DesktopPermissionRequest) {
			if app.ctx != nil {
				wailsruntime.EventsEmit(app.ctx, "permission:request", request)
			}
		},
		EmitTaskNotification: func(notification desktop.DesktopTaskNotification) {
			if app.ctx != nil {
				wailsruntime.EventsEmit(app.ctx, "task:notification", notification)
			}
		},
		EmitToolRepositoryProgress: func(event desktop.ToolRepositoryProgressEvent) {
			if app.ctx != nil {
				wailsruntime.EventsEmit(app.ctx, "tool-repository:progress", event)
			}
		},
		EmitEvidence: func(entry desktop.EvidenceEntry) {
			if app.ctx != nil {
				wailsruntime.EventsEmit(app.ctx, "evidence:recorded", entry)
			}
		},
		EmitPlatformActivity: func(activity desktop.Activity) {
			if app.ctx != nil {
				wailsruntime.EventsEmit(app.ctx, "platform:activity", activity)
			}
		},
		EmitCaptureTraffic: func(traffic desktop.Traffic) {
			if app.ctx != nil {
				wailsruntime.EventsEmit(app.ctx, "capture:traffic", traffic)
			}
		},
	})
	return app
}

func (a *DesktopApp) Startup(ctx context.Context) {
	a.ctx = ctx
	a.service.Startup(ctx)
}

// Shutdown is invoked by Wails when the application is closing. It stops cron,
// disconnects MCP servers, and cancels in-flight streaming turns so no
// background work outlives the window.
func (a *DesktopApp) Shutdown(ctx context.Context) {
	a.service.Shutdown(ctx)
}

func (a *DesktopApp) GetSettings() AppSettings {
	return a.service.GetSettings()
}

func (a *DesktopApp) SaveSettings(settings AppSettings) error {
	return a.service.SaveSettings(settings)
}

func (a *DesktopApp) PickAttachmentFiles() ([]ChatAttachment, error) {
	if a.ctx == nil {
		return nil, fmt.Errorf("desktop runtime is not ready")
	}
	paths, err := wailsruntime.OpenMultipleFilesDialog(a.ctx, wailsruntime.OpenDialogOptions{
		Title: "选择要上传的文件",
	})
	if err != nil {
		return nil, err
	}
	return a.service.DescribeAttachmentPaths(paths)
}

func (a *DesktopApp) DescribeAttachmentPaths(paths []string) ([]ChatAttachment, error) {
	return a.service.DescribeAttachmentPaths(paths)
}

func (a *DesktopApp) SubmitSessionTurn(request SessionTurnRequest) (SessionTurnResponse, error) {
	return a.service.SubmitSessionTurn(request)
}

func (a *DesktopApp) GetGoalState() GoalModeState {
	return a.service.GetGoalState()
}

func (a *DesktopApp) SetGoal(input GoalInput) (GoalModeState, error) {
	return a.service.SetGoal(input)
}

func (a *DesktopApp) ClearGoal() GoalModeState {
	return a.service.ClearGoal()
}

func (a *DesktopApp) GetPlanModeState() PlanModeState {
	return a.service.GetPlanModeState()
}

func (a *DesktopApp) SetPlanModeEnabled(enabled bool) (PlanModeState, error) {
	return a.service.SetPlanModeEnabled(enabled)
}

func (a *DesktopApp) ListCronTasks() []CronTask {
	return a.service.ListCronTasks()
}

func (a *DesktopApp) CreateCronTask(input CronTaskInput) (CronTask, error) {
	return a.service.CreateCronTask(input)
}

func (a *DesktopApp) DeleteCronTask(id string) error {
	return a.service.DeleteCronTask(id)
}

func (a *DesktopApp) StopSession(sessionID string) error {
	return a.service.StopSession(sessionID)
}

func (a *DesktopApp) StartSession() (ChatSession, error) {
	return a.service.StartSession()
}

func (a *DesktopApp) ListSessions() ([]ChatSessionSummary, error) {
	return a.service.ListSessions()
}

func (a *DesktopApp) OpenSession(id string) (ChatSession, error) {
	return a.service.OpenSession(id)
}

func (a *DesktopApp) OpenMessageArtifact(sessionID string, artifactID string) (MessageArtifact, error) {
	return a.service.OpenMessageArtifact(sessionID, artifactID)
}

func (a *DesktopApp) DeleteSession(id string) error {
	return a.service.DeleteSession(id)
}

func (a *DesktopApp) GetTokenUsageSummary() (TokenUsageSummary, error) {
	return a.service.GetTokenUsageSummary()
}

func (a *DesktopApp) ListMemories() ([]MemoryEntry, error) {
	return a.service.ListMemories()
}

func (a *DesktopApp) DeleteMemory(id string) error {
	return a.service.DeleteMemory(id)
}

func (a *DesktopApp) UndoMemoryBatch(batchID string) error {
	return a.service.UndoMemoryBatch(batchID)
}

func (a *DesktopApp) UndoLatestMemoryBatch() (string, error) {
	return a.service.UndoLatestMemoryBatch()
}

func (a *DesktopApp) ClearProjectMemories() error {
	return a.service.ClearProjectMemories()
}

func (a *DesktopApp) ExportMemories() (string, error) {
	return a.service.ExportMemories()
}

func (a *DesktopApp) ReindexMemories() error {
	return a.service.ReindexMemories()
}

func (a *DesktopApp) TestMemoryEmbedding(settings AppSettings) (MemoryFeatureStatus, error) {
	return a.service.TestMemoryEmbedding(settings)
}

func (a *DesktopApp) GetMemoryFeatureStatus() MemoryFeatureStatus {
	return a.service.GetMemoryFeatureStatus()
}

func (a *DesktopApp) ListEvidence(sessionID string) ([]EvidenceEntry, error) {
	return a.service.ListEvidence(sessionID)
}

func (a *DesktopApp) DeleteEvidence(sessionID string, evidenceID string) error {
	return a.service.DeleteEvidence(sessionID, evidenceID)
}

func (a *DesktopApp) ExportEvidence(sessionID string) (string, error) {
	return a.service.ExportEvidence(sessionID)
}

func (a *DesktopApp) TestConnection(settings AppSettings) (string, error) {
	return a.service.TestConnection(settings)
}

func (a *DesktopApp) GetPermissionRules() []DesktopPermissionRule {
	return a.service.GetPermissionRules()
}

func (a *DesktopApp) SavePermissionRules(rules []DesktopPermissionRule) error {
	return a.service.SavePermissionRules(rules)
}

func (a *DesktopApp) RespondPermission(decision DesktopPermissionDecision) error {
	return a.service.RespondPermission(decision)
}

func (a *DesktopApp) AddToolRepository(input ToolRepositoryInput) (ToolRepository, error) {
	return a.service.AddToolRepository(input)
}

func (a *DesktopApp) SetToolRepositoryEnabled(id string, enabled bool) (ToolRepository, error) {
	return a.service.SetToolRepositoryEnabled(id, enabled)
}

func (a *DesktopApp) RemoveToolRepository(id string) error {
	return a.service.RemoveToolRepository(id)
}

func (a *DesktopApp) RefreshToolRepository(id string) (ToolRepository, error) {
	return a.service.RefreshToolRepository(id)
}

func (a *DesktopApp) ListMCPServers() []MCPServerInfo {
	return a.service.ListMCPServers()
}

func (a *DesktopApp) AddMCPServer(input MCPServerInput) ([]MCPServerInfo, error) {
	return a.service.AddMCPServer(input)
}

func (a *DesktopApp) RemoveMCPServer(name string) ([]MCPServerInfo, error) {
	return a.service.RemoveMCPServer(name)
}

func (a *DesktopApp) ReconnectMCPServer(name string) ([]MCPServerInfo, error) {
	return a.service.ReconnectMCPServer(name)
}
