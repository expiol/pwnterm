package main

import (
	"context"
	"fmt"

	"claude-code-go/internal/desktop"
	"claude-code-go/internal/memory"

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
type ToolRepository = desktop.ToolRepository
type ToolRepositoryProgressEvent = desktop.ToolRepositoryProgressEvent
type ToolRepositoryInput = desktop.ToolRepositoryInput
type ChatMessage = memory.ChatMessage
type ChatAttachment = desktop.ChatAttachment
type ChatResponse = desktop.ChatResponse
type ChatSessionSummary = memory.ChatSessionSummary
type ChatSession = memory.ChatSession
type MemoryCompactEvent = memory.CompactEvent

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
		EmitToolRepositoryProgress: func(event desktop.ToolRepositoryProgressEvent) {
			if app.ctx != nil {
				wailsruntime.EventsEmit(app.ctx, "tool-repository:progress", event)
			}
		},
	})
	return app
}

func (a *DesktopApp) Startup(ctx context.Context) {
	a.ctx = ctx
	a.service.Startup(ctx)
}

func (a *DesktopApp) GetSettings() AppSettings {
	return a.service.GetSettings()
}

func (a *DesktopApp) SaveSettings(settings AppSettings) error {
	return a.service.SaveSettings(settings)
}

func (a *DesktopApp) SendMessage(prompt string) (ChatResponse, error) {
	return a.service.SendMessage(prompt)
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

func (a *DesktopApp) SendMessageStream(prompt string) (string, error) {
	return a.service.SendMessageStream(prompt)
}

func (a *DesktopApp) SendMessageStreamWithAttachments(prompt string, attachments []ChatAttachment) (string, error) {
	return a.service.SendMessageStreamWithAttachments(prompt, attachments)
}

func (a *DesktopApp) StopStreaming() error {
	return a.service.StopStreaming()
}

func (a *DesktopApp) ResetConversation() error {
	return a.service.ResetConversation()
}

func (a *DesktopApp) ListSessions() ([]ChatSessionSummary, error) {
	return a.service.ListSessions()
}

func (a *DesktopApp) LoadSession(id string) (ChatSession, error) {
	return a.service.LoadSession(id)
}

func (a *DesktopApp) DeleteSession(id string) error {
	return a.service.DeleteSession(id)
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
