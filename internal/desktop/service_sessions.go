package desktop

import (
	"context"
	"fmt"
	"strings"
	"time"

	"autopentest-go/internal/memory"
	"autopentest-go/internal/platform"
	"autopentest-go/internal/state"
	"path/filepath"
)

type SessionTurnRequest struct {
	SessionID          string           `json:"sessionId,omitempty"`
	Prompt             string           `json:"prompt"`
	Attachments        []ChatAttachment `json:"attachments,omitempty"`
	RerunFromMessageID string           `json:"rerunFromMessageId,omitempty"`
}

type SessionTurnResponse struct {
	SessionID string `json:"sessionId"`
	TurnID    string `json:"turnId"`
	Queued    bool   `json:"queued"`
}

type sessionStreamState struct {
	cancel  context.CancelFunc
	running bool
	queue   []queuedStreamTurn
	hints   []queuedStreamTurn
}

type sessionTurnRunner func(context.Context, string, string, string, []ChatAttachment) (*ChatMessage, error)

type queuedStreamTurn struct {
	TurnID      string
	Prompt      string
	Attachments []ChatAttachment
	Internal    bool
}

type backgroundAgentLink struct {
	SessionID   string
	TurnID      string
	TaskID      string
	Description string
	Injected    bool
}

func (a *Service) DescribeAttachmentPaths(paths []string) ([]ChatAttachment, error) {
	attachments := make([]ChatAttachment, 0, len(paths))
	for _, rawPath := range paths {
		path := strings.TrimSpace(rawPath)
		if path == "" {
			continue
		}
		attachment, err := describeAttachmentPath(path)
		if err != nil {
			attachments = append(attachments, ChatAttachment{
				ID:    stableAttachmentID(path),
				Path:  path,
				Name:  filepath.Base(path),
				Error: err.Error(),
			})
			continue
		}
		attachments = append(attachments, attachment)
	}
	return attachments, nil
}

// SubmitSessionTurn starts or queues one chat turn for a specific session.

func (a *Service) SubmitSessionTurn(request SessionTurnRequest) (SessionTurnResponse, error) {
	prompt := request.Prompt
	attachments := append([]ChatAttachment(nil), request.Attachments...)
	if strings.TrimSpace(prompt) == "" && len(attachments) > 0 {
		prompt = "请分析我上传的文件。"
	}
	if strings.TrimSpace(prompt) == "" && len(attachments) == 0 {
		return SessionTurnResponse{}, fmt.Errorf("message is required")
	}
	if len(attachments) == 0 && strings.HasPrefix(strings.TrimSpace(prompt), "/goal") {
		return a.handleGoalCommandTurn(request.SessionID, prompt)
	}

	turnID := fmt.Sprintf("turn-%d", time.Now().UnixNano())
	sessionID := strings.TrimSpace(request.SessionID)
	if sessionID == "" {
		sessionID = memory.NewSessionID()
	}
	rerunFromMessageID := strings.TrimSpace(request.RerunFromMessageID)

	a.mu.Lock()
	if !memory.ValidSessionID(sessionID) {
		a.mu.Unlock()
		return SessionTurnResponse{}, fmt.Errorf("invalid session id")
	}
	if a.streams == nil {
		a.streams = make(map[string]*sessionStreamState)
	}
	stream := a.streams[sessionID]
	if stream != nil && stream.running {
		if rerunFromMessageID != "" {
			a.mu.Unlock()
			return SessionTurnResponse{}, fmt.Errorf("cannot edit and rerun while the session is running")
		}
		stream.hints = append(stream.hints, queuedStreamTurn{
			TurnID:      turnID,
			Prompt:      prompt,
			Attachments: attachments,
			Internal:    false,
		})
		a.mu.Unlock()
		return SessionTurnResponse{SessionID: sessionID, TurnID: turnID, Queued: true}, nil
	}
	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	streamCtx, cancel := context.WithCancel(ctx)
	streamState := &sessionStreamState{cancel: cancel, running: true}
	a.streams[sessionID] = streamState
	a.mu.Unlock()

	if rerunFromMessageID != "" {
		if a.memory == nil {
			cancel()
			a.mu.Lock()
			if current := a.streams[sessionID]; current == streamState {
				delete(a.streams, sessionID)
			}
			a.mu.Unlock()
			return SessionTurnResponse{}, fmt.Errorf("memory manager is not configured")
		}
		if err := a.memory.TruncateSessionFromMessage(sessionID, rerunFromMessageID); err != nil {
			cancel()
			a.mu.Lock()
			if current := a.streams[sessionID]; current == streamState {
				delete(a.streams, sessionID)
			}
			a.mu.Unlock()
			return SessionTurnResponse{}, err
		}
	}

	go a.runSessionStreamLoop(sessionID, streamCtx, queuedStreamTurn{
		TurnID:      turnID,
		Prompt:      prompt,
		Attachments: attachments,
		Internal:    false,
	})

	return SessionTurnResponse{SessionID: sessionID, TurnID: turnID}, nil
}

func (a *Service) handleGoalCommandTurn(sessionID, prompt string) (SessionTurnResponse, error) {
	turnID := fmt.Sprintf("turn-%d", time.Now().UnixNano())
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		sessionID = memory.NewSessionID()
	}
	if !memory.ValidSessionID(sessionID) {
		return SessionTurnResponse{}, fmt.Errorf("invalid session id")
	}
	_, args, _ := strings.Cut(strings.TrimSpace(prompt), " ")
	message := a.applyGoalCommand(args)
	a.emitChatEventForSession(sessionID, ChatMessage{
		Type:      "system",
		ID:        turnID + "-goal",
		TurnID:    turnID,
		Role:      "system",
		Content:   message,
		Phase:     "goal",
		Timestamp: time.Now().UnixMilli(),
	})
	return SessionTurnResponse{SessionID: sessionID, TurnID: turnID}, nil
}

func (a *Service) applyGoalCommand(args string) string {
	goal, shouldSet, action := state.ParseGoalCommand(args)
	a.mu.Lock()
	manager := a.goalManager
	a.mu.Unlock()
	if manager == nil {
		return "Goal manager is not available."
	}
	switch action {
	case "clear":
		manager.Clear()
		return "Goal cleared."
	case "status":
		if current, ok := manager.Current(); ok {
			return fmt.Sprintf("Active goal: %s (%s)", current.Text, current.Mode)
		}
		return "No active goal."
	default:
		if shouldSet {
			manager.Set(goal)
			return fmt.Sprintf("Goal set: %s", goal.Text)
		}
		return "Usage: /goal <keyword>, /goal regex:<pattern>, /goal cmd:<command>, /goal status, /goal clear"
	}
}

func (a *Service) runSessionStreamLoop(sessionID string, streamCtx context.Context, first queuedStreamTurn) {
	current := first
	for {
		runner := a.streamRunner
		if runner == nil {
			runner = a.runStreamTurn
		}
		terminalMessage, err := runner(streamCtx, sessionID, current.TurnID, current.Prompt, current.Attachments)
		if err != nil {
			a.emitChatEventForSession(sessionID, ChatMessage{
				Type:      "error",
				ID:        current.TurnID + "-error",
				TurnID:    current.TurnID,
				Role:      "system",
				Content:   err.Error(),
				Timestamp: time.Now().UnixMilli(),
			})
		} else if terminalMessage != nil {
			a.emitChatEventForSession(sessionID, *terminalMessage)
		}

		next, ok := a.finishStreamTurn(sessionID, streamCtx)
		if !ok {
			if err != nil {
				// A failed turn should not be retried unattended; leave the
				// task running so the operator can resume deliberately.
				a.setAutoContinue(sessionID, false)
			}
			a.onSessionTurnFinished(sessionID)
			return
		}
		current = next
	}
}

func (a *Service) finishStreamTurn(sessionID string, streamCtx context.Context) (queuedStreamTurn, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	stream := a.streams[sessionID]
	if stream == nil {
		return queuedStreamTurn{}, false
	}
	if streamCtx.Err() != nil {
		delete(a.streams, sessionID)
		return queuedStreamTurn{}, false
	}
	if len(stream.queue) == 0 {
		if len(stream.hints) > 0 {
			next := stream.hints[0]
			stream.hints = stream.hints[1:]
			return next, true
		}
		if next, ok := a.dequeueInternalResumeTurnLocked(sessionID); ok {
			return next, true
		}
		delete(a.streams, sessionID)
		return queuedStreamTurn{}, false
	}
	next := stream.queue[0]
	stream.queue = stream.queue[1:]
	return next, true
}

func (a *Service) drainStreamHints(sessionID string) []queuedStreamTurn {
	a.mu.Lock()
	defer a.mu.Unlock()
	stream := a.streams[sessionID]
	if stream == nil || len(stream.hints) == 0 {
		return nil
	}
	hints := append([]queuedStreamTurn(nil), stream.hints...)
	stream.hints = nil
	return hints
}

// StopSession cancels the active streaming turn for one session.

func (a *Service) StopSession(sessionID string) error {
	sessionID = strings.TrimSpace(sessionID)
	if !memory.ValidSessionID(sessionID) {
		return fmt.Errorf("invalid session id")
	}
	a.mu.Lock()
	if stream := a.streams[sessionID]; stream != nil {
		if stream.cancel != nil {
			stream.cancel()
		}
		delete(a.streams, sessionID)
	}
	a.cancelPendingPermissionsForSessionLocked(sessionID)
	a.mu.Unlock()
	a.setAutoContinue(sessionID, false)
	// Stopping a task session also pauses the engagement, otherwise the
	// unattended loop would immediately relaunch the turn the operator stopped.
	if a.platform != nil {
		ctx := a.platformCtx()
		if task, err := a.platform.Store().TaskForSession(ctx, sessionID); err == nil && task.Status == platform.TaskRunning {
			_ = a.platform.Store().SetTaskAutoRun(ctx, task.ID, false)
			_, _ = a.platform.Store().SetTaskStatus(ctx, task.ID, platform.TaskPaused)
			_, _ = a.platform.RecordActivity(ctx, platform.Activity{
				TaskID: task.ID, SessionID: sessionID, Kind: platform.ActivityTask,
				Title: "任务已暂停（用户停止当前回合）",
			})
		}
	}
	return nil
}

// Shutdown stops background subsystems and cancels in-flight work. It is wired
// to the Wails OnShutdown hook so closing the window does not leave orphaned
// cron runs, MCP subprocesses/reader goroutines, or streaming turns running
// until the OS finally reaps the process.

func (a *Service) StartSession() (ChatSession, error) {
	if a.memory != nil {
		return a.memory.StartSession(), nil
	}
	return ChatSession{}, fmt.Errorf("memory manager is not configured")
}

// ListSessions returns saved chat sessions ordered by latest activity.

func (a *Service) ListSessions() ([]ChatSessionSummary, error) {
	if a.memory == nil {
		return []ChatSessionSummary{}, nil
	}
	return a.memory.ListSessions()
}

// OpenSession restores a saved chat session into the active conversation.

func (a *Service) OpenSession(id string) (ChatSession, error) {
	if a.memory == nil {
		return ChatSession{}, fmt.Errorf("memory manager is not configured")
	}
	return a.memory.LoadSession(id)
}

// OpenMessageArtifact returns the complete payload behind a truncated message.

func (a *Service) OpenMessageArtifact(sessionID, artifactID string) (memory.MessageArtifact, error) {
	if a.memory == nil {
		return memory.MessageArtifact{}, fmt.Errorf("memory manager is not configured")
	}
	return a.memory.LoadMessageArtifact(sessionID, artifactID)
}

// DeleteSession removes a saved chat session.

func (a *Service) DeleteSession(id string) error {
	if a.memory == nil {
		return nil
	}
	a.mu.Lock()
	a.clearBackgroundLinksForSessionLocked(id)
	a.mu.Unlock()
	return a.memory.DeleteSession(id)
}

// TestConnection validates the current settings with a tiny request.
