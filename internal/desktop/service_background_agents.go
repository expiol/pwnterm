package desktop

import (
	"context"
	"fmt"
	"strings"
	"time"

	"autopentest-go/internal/api"
	"autopentest-go/internal/constants"
	"autopentest-go/internal/tasks"
	"autopentest-go/internal/types"
)

// This file holds the desktop Service logic that links background (async) Agent
// tool calls to their originating chat session and turn, injects their results
// back into the conversation, and resumes an idle session so the model can act
// on those results.

func (a *Service) registerBackgroundAgentToolUse(sessionID, turnID, toolUseID, taskID, description string) {
	toolUseID = strings.TrimSpace(toolUseID)
	taskID = strings.TrimSpace(taskID)
	if toolUseID == "" || taskID == "" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.backgroundAgentLinks == nil {
		a.backgroundAgentLinks = make(map[string]backgroundAgentLink)
	}
	a.backgroundAgentLinks[taskID] = backgroundAgentLink{
		SessionID:   sessionID,
		TurnID:      turnID,
		TaskID:      taskID,
		Description: strings.TrimSpace(description),
	}
}

func (a *Service) handleBackgroundAgentNotification(notification tasks.TaskNotification) {
	if notification.TaskID == "" || notification.ToolUseID == "" {
		return
	}
	if notification.Status != string(types.TaskStatusCompleted) &&
		notification.Status != string(types.TaskStatusFailed) &&
		notification.Status != string(types.TaskStatusKilled) {
		return
	}

	a.mu.Lock()
	link, ok := a.backgroundAgentLinks[notification.TaskID]
	if !ok || link.Injected {
		a.mu.Unlock()
		return
	}
	link.Injected = true
	a.backgroundAgentLinks[notification.TaskID] = link
	a.mu.Unlock()

	a.injectBackgroundAgentResult(link, notification)
	a.queueBackgroundAgentResumeIfIdle(link.SessionID)
}

func (a *Service) injectBackgroundAgentResult(link backgroundAgentLink, notification tasks.TaskNotification) {
	content := formatBackgroundAgentResultMessage(notification)
	messageID := fmt.Sprintf("%s-bg-result-%s", link.TurnID, notification.TaskID)
	a.emitChatEventForSession(link.SessionID, ChatMessage{
		Type:      "tool",
		ID:        messageID,
		TurnID:    link.TurnID,
		Role:      "tool",
		ToolName:  constants.ToolAgent,
		ToolUseID: notification.ToolUseID,
		ToolInput: notification.TaskID,
		Content:   content,
		IsError:   notification.Status != string(types.TaskStatusCompleted),
		Timestamp: time.Now().UnixMilli(),
	})
	userMessage := api.Message{
		Role: "user",
		Content: []api.ContentBlock{
			{
				Type: "text",
				Text: content,
			},
		},
	}
	if a.memory != nil {
		_ = a.memory.AppendAPIMessagesForSession(link.SessionID, userMessage)
	}
	a.mu.Lock()
	if a.pendingInjectedMessages == nil {
		a.pendingInjectedMessages = make(map[string][]api.Message)
	}
	a.pendingInjectedMessages[link.SessionID] = append(a.pendingInjectedMessages[link.SessionID], userMessage)
	a.mu.Unlock()
}

func (a *Service) queueBackgroundAgentResumeIfIdle(sessionID string) {
	const resumePrompt = "请基于刚完成的后台任务结果继续当前工作，不要重复启动同一任务。"

	a.mu.Lock()
	defer a.mu.Unlock()

	stream := a.streams[sessionID]
	if stream != nil && stream.running {
		return
	}
	if len(a.pendingInjectedMessages[sessionID]) == 0 {
		return
	}

	turnID := fmt.Sprintf("turn-%d", time.Now().UnixNano())
	if a.internalTurnIDs == nil {
		a.internalTurnIDs = make(map[string]bool)
	}
	a.internalTurnIDs[turnID] = true

	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	streamCtx, cancel := context.WithCancel(ctx)
	a.streams[sessionID] = &sessionStreamState{cancel: cancel, running: true}
	go a.runSessionStreamLoop(sessionID, streamCtx, queuedStreamTurn{
		TurnID:   turnID,
		Prompt:   resumePrompt,
		Internal: true,
	})
}

func (a *Service) clearBackgroundLinksForSessionLocked(sessionID string) {
	if sessionID == "" {
		return
	}
	delete(a.pendingInjectedMessages, sessionID)
	delete(a.turnBudgetNotified, sessionID)
	for taskID, link := range a.backgroundAgentLinks {
		if link.SessionID == sessionID {
			delete(a.backgroundAgentLinks, taskID)
		}
	}
}

func (a *Service) dequeueInternalResumeTurnLocked(sessionID string) (queuedStreamTurn, bool) {
	if len(a.pendingInjectedMessages[sessionID]) == 0 {
		return queuedStreamTurn{}, false
	}
	turnID := fmt.Sprintf("turn-%d", time.Now().UnixNano())
	if a.internalTurnIDs == nil {
		a.internalTurnIDs = make(map[string]bool)
	}
	a.internalTurnIDs[turnID] = true
	return queuedStreamTurn{
		TurnID:   turnID,
		Prompt:   "请基于刚完成的后台任务结果继续当前工作，不要重复启动同一任务。",
		Internal: true,
	}, true
}

func (a *Service) consumeInternalTurn(turnID string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.internalTurnIDs[turnID] {
		return false
	}
	delete(a.internalTurnIDs, turnID)
	return true
}

func (a *Service) drainPendingInjectedMessages(sessionID string) []api.Message {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.pendingInjectedMessages[sessionID]) == 0 {
		return nil
	}
	messages := append([]api.Message(nil), a.pendingInjectedMessages[sessionID]...)
	delete(a.pendingInjectedMessages, sessionID)
	return messages
}

func formatBackgroundAgentResultMessage(notification tasks.TaskNotification) string {
	status := strings.TrimSpace(notification.Status)
	description := strings.TrimSpace(notification.Description)
	if description == "" {
		description = notification.TaskID
	}
	if status == string(types.TaskStatusCompleted) {
		if strings.TrimSpace(notification.Result) == "" {
			return fmt.Sprintf("后台 Agent %s 已完成。", notification.ToolUseID)
		}
		return fmt.Sprintf("后台 Agent %s 已完成。\n任务: %s\n结果如下：\n%s", notification.ToolUseID, description, strings.TrimSpace(notification.Result))
	}
	detail := strings.TrimSpace(notification.Error)
	if detail == "" {
		detail = "Task did not complete successfully."
	}
	return fmt.Sprintf("后台 Agent %s 已结束，状态为 %s。\n任务: %s\n详情：%s", notification.ToolUseID, status, description, detail)
}
