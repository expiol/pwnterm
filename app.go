package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"claude-code-go/internal/query"
	"claude-code-go/internal/tools"
	"claude-code-go/internal/types"
	"claude-code-go/pkg/api"

	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

const defaultMaxToolTurnsPerMessage = 20

// DesktopApp is the Wails backend bound to the frontend.
type DesktopApp struct {
	ctx          context.Context
	mu           sync.Mutex
	settings     AppSettings
	settingsPath string
	historyDir   string
	currentID    string
	engine       *query.QueryEngine
	messages     []api.Message
	chatMessages []ChatMessage
	cancelStream context.CancelFunc
	streamActive bool
}

// AppSettings contains model API settings controlled from the desktop UI.
type AppSettings struct {
	Provider string `json:"provider"`
	BaseURL  string `json:"baseUrl"`
	APIKey   string `json:"apiKey"`
	Model    string `json:"model"`
	MaxTurns int    `json:"maxTurns"`
	Cwd      string `json:"cwd"`
}

// ChatMessage is a frontend-friendly conversation event.
type ChatMessage struct {
	Type      string `json:"type"`
	ID        string `json:"id,omitempty"`
	SessionID string `json:"sessionId,omitempty"`
	TurnID    string `json:"turnId,omitempty"`
	Role      string `json:"role,omitempty"`
	Content   string `json:"content"`
	ToolName  string `json:"toolName,omitempty"`
	ToolInput string `json:"toolInput,omitempty"`
	Phase     string `json:"phase,omitempty"`
	Mode      string `json:"mode,omitempty"`
	Duration  int64  `json:"duration,omitempty"`
	Timestamp int64  `json:"timestamp"`
}

// ChatResponse is returned after the backend finishes one user turn.
type ChatResponse struct {
	Messages []ChatMessage `json:"messages"`
	Usage    query.Usage   `json:"usage"`
}

// ChatSessionSummary is shown in the desktop history list.
type ChatSessionSummary struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	UpdatedAt int64  `json:"updatedAt"`
	Count     int    `json:"count"`
}

// ChatSession is the persisted frontend/backend conversation state.
type ChatSession struct {
	ID          string        `json:"id"`
	Title       string        `json:"title"`
	CreatedAt   int64         `json:"createdAt"`
	UpdatedAt   int64         `json:"updatedAt"`
	Messages    []ChatMessage `json:"messages"`
	APIMessages []api.Message `json:"apiMessages"`
}

// NewDesktopApp creates the Wails backend.
func NewDesktopApp() *DesktopApp {
	path, err := desktopSettingsPath()
	if err != nil {
		path = "autopentest-go-settings.json"
	}
	historyDir := filepath.Join(filepath.Dir(path), "history")
	return &DesktopApp{
		settings:     defaultSettings(),
		settingsPath: path,
		historyDir:   historyDir,
	}
}

// Startup stores the Wails runtime context and loads settings.
func (a *DesktopApp) Startup(ctx context.Context) {
	a.ctx = ctx
	if settings, err := a.loadSettings(); err == nil {
		a.settings = settings
	}
}

// GetSettings returns the current API settings.
func (a *DesktopApp) GetSettings() AppSettings {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.withResolvedDefaults(a.settings)
}

// SaveSettings persists API settings and rebuilds the query engine.
func (a *DesktopApp) SaveSettings(settings AppSettings) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	normalized := a.withResolvedDefaults(settings)
	if normalized.Provider == "" {
		return fmt.Errorf("provider is required")
	}
	if normalized.Model == "" {
		return fmt.Errorf("model is required")
	}
	if normalized.MaxTurns <= 0 {
		normalized.MaxTurns = 20
	}
	if normalized.Cwd == "" {
		cwd, _ := os.Getwd()
		normalized.Cwd = cwd
	}

	a.settings = normalized
	a.engine = nil
	a.messages = nil
	a.chatMessages = nil
	a.currentID = ""
	return a.saveSettings(normalized)
}

// SendMessage runs one chat turn through the configured model API.
func (a *DesktopApp) SendMessage(prompt string) (ChatResponse, error) {
	if strings.TrimSpace(prompt) == "" {
		return ChatResponse{}, fmt.Errorf("message is required")
	}

	engine, err := a.getEngine()
	if err != nil {
		return ChatResponse{}, err
	}

	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	output, err := engine.SubmitMessage(ctx, prompt)
	if err != nil {
		return ChatResponse{}, err
	}

	var response ChatResponse
	for event := range output {
		switch msg := event.(type) {
		case query.SDKMessage:
			response.Messages = append(response.Messages, sdkMessageToChatMessages(msg)...)
		case query.ResultMessage:
			response.Usage = msg.Usage
			response.Messages = append(response.Messages, ChatMessage{
				Type:      "result",
				Content:   resultSummary(msg),
				Duration:  msg.DurationMs,
				Timestamp: time.Now().UnixMilli(),
			})
		}
	}
	return response, nil
}

// SendMessageStream starts one chat turn and streams events to the frontend.
func (a *DesktopApp) SendMessageStream(prompt string) (string, error) {
	if strings.TrimSpace(prompt) == "" {
		return "", fmt.Errorf("message is required")
	}

	turnID := fmt.Sprintf("turn-%d", time.Now().UnixNano())
	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	streamCtx, cancel := context.WithCancel(ctx)

	a.mu.Lock()
	if a.streamActive {
		a.mu.Unlock()
		cancel()
		return "", fmt.Errorf("another message is already running")
	}
	a.cancelStream = cancel
	a.streamActive = true
	a.mu.Unlock()

	go func() {
		terminalMessage, err := a.runStreamTurn(streamCtx, turnID, prompt)
		a.finishStream()
		if err != nil {
			a.emitChatEvent(ChatMessage{
				Type:      "error",
				ID:        turnID + "-error",
				TurnID:    turnID,
				Role:      "system",
				Content:   err.Error(),
				Timestamp: time.Now().UnixMilli(),
			})
			return
		}
		if terminalMessage != nil {
			a.emitChatEvent(*terminalMessage)
		}
	}()

	return turnID, nil
}

func (a *DesktopApp) finishStream() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cancelStream = nil
	a.streamActive = false
}

// StopStreaming cancels the active streaming turn.
func (a *DesktopApp) StopStreaming() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cancelStream != nil {
		a.cancelStream()
		a.cancelStream = nil
	}
	a.streamActive = false
	return nil
}

// ResetConversation clears the current in-memory conversation.
func (a *DesktopApp) ResetConversation() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cancelStream != nil {
		a.cancelStream()
		a.cancelStream = nil
	}
	a.streamActive = false
	a.engine = nil
	a.messages = nil
	a.chatMessages = nil
	a.currentID = ""
	return nil
}

// ListSessions returns saved chat sessions ordered by latest activity.
func (a *DesktopApp) ListSessions() ([]ChatSessionSummary, error) {
	return a.listSessions()
}

// LoadSession restores a saved chat session into the active conversation.
func (a *DesktopApp) LoadSession(id string) (ChatSession, error) {
	session, err := a.readSession(id)
	if err != nil {
		return ChatSession{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cancelStream != nil {
		a.cancelStream()
		a.cancelStream = nil
	}
	a.streamActive = false
	a.engine = nil
	a.currentID = session.ID
	a.chatMessages = append([]ChatMessage(nil), session.Messages...)
	a.messages = append([]api.Message(nil), session.APIMessages...)
	return session, nil
}

// DeleteSession removes a saved chat session.
func (a *DesktopApp) DeleteSession(id string) error {
	if !validSessionID(id) {
		return fmt.Errorf("invalid session id")
	}
	a.mu.Lock()
	if a.currentID == id {
		a.currentID = ""
		a.messages = nil
		a.chatMessages = nil
		a.engine = nil
	}
	a.mu.Unlock()
	if err := os.Remove(a.sessionPath(id)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// TestConnection validates the current settings with a tiny request.
func (a *DesktopApp) TestConnection(settings AppSettings) (string, error) {
	normalized := a.withResolvedDefaults(settings)
	client := api.NewClient(api.Config{
		Provider: normalized.Provider,
		APIKey:   normalized.APIKey,
		BaseURL:  normalized.BaseURL,
	})
	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	req := api.MessageRequest{
		Model:     normalized.Model,
		MaxTokens: 32,
		Messages: []api.Message{
			{
				Role: "user",
				Content: []api.ContentBlock{
					{Type: "text", Text: "Reply with pong."},
				},
			},
		},
	}
	resp, err := client.CreateMessage(ctx, req)
	if err != nil {
		return "", err
	}
	text := responseText(resp)
	if text == "" {
		text = "connection ok"
	}
	return text, nil
}

func (a *DesktopApp) getEngine() (*query.QueryEngine, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.engine != nil {
		return a.engine, nil
	}

	settings := a.withResolvedDefaults(a.settings)
	registry := tools.NewToolRegistry()
	client := api.NewClient(api.Config{
		Provider: settings.Provider,
		APIKey:   settings.APIKey,
		BaseURL:  settings.BaseURL,
	})
	a.engine = query.NewQueryEngine(query.QueryEngineConfig{
		Cwd:         settings.Cwd,
		Tools:       registry.List(),
		MaxTurns:    settings.MaxTurns,
		APIClient:   client,
		APIProvider: settings.Provider,
		GetAppState: func() *types.AppState {
			return &types.AppState{MainLoopModel: settings.Model}
		},
		UserSpecifiedModel: settings.Model,
	})
	return a.engine, nil
}

func (a *DesktopApp) runStreamTurn(ctx context.Context, turnID, prompt string) (*ChatMessage, error) {
	start := time.Now()
	settings := a.GetSettings()
	mode, modelPrompt := parseDesktopPromptMode(prompt)
	registry := tools.NewToolRegistry()
	client := api.NewClient(api.Config{
		Provider: settings.Provider,
		APIKey:   settings.APIKey,
		BaseURL:  settings.BaseURL,
	})

	userMessage := api.Message{
		Role: "user",
		Content: []api.ContentBlock{
			{Type: "text", Text: modelPrompt},
		},
	}

	a.mu.Lock()
	a.messages = append(a.messages, userMessage)
	messages := append([]api.Message(nil), a.messages...)
	a.mu.Unlock()

	a.emitChatEvent(ChatMessage{
		Type:      "message",
		ID:        turnID + "-user",
		TurnID:    turnID,
		Role:      "user",
		Content:   prompt,
		Timestamp: time.Now().UnixMilli(),
	})

	maxTurns := settings.MaxTurns
	if maxTurns <= 0 {
		maxTurns = defaultMaxToolTurnsPerMessage
	}

	for turn := 0; turn < maxTurns; turn++ {
		assistantID := fmt.Sprintf("%s-assistant-%d", turnID, turn)
		var text strings.Builder
		var toolBlocks []api.ContentBlock
		stopReason := ""
		a.emitChatEvent(ChatMessage{
			Type:      "assistant_start",
			ID:        assistantID,
			TurnID:    turnID,
			Role:      "assistant",
			Phase:     fmt.Sprintf("turn-%d", turn+1),
			Mode:      mode.Name,
			Timestamp: time.Now().UnixMilli(),
		})

		req := api.MessageRequest{
			Model:     settings.Model,
			MaxTokens: 4096,
			Messages:  messages,
			System:    desktopSystemPrompt(settings, mode),
			Tools:     desktopToolsForAPI(registry.List()),
		}

		err := client.StreamChunks(ctx, req, func(chunk api.StreamChunk) error {
			switch chunk.Type {
			case "text_delta":
				if chunk.Text == "" {
					return nil
				}
				text.WriteString(chunk.Text)
				a.emitChatEvent(ChatMessage{
					Type:      "delta",
					ID:        assistantID,
					TurnID:    turnID,
					Role:      "assistant",
					Content:   chunk.Text,
					Timestamp: time.Now().UnixMilli(),
				})
			case "tool_use":
				block := api.ContentBlock{
					Type:  "tool_use",
					ID:    chunk.ToolID,
					Name:  chunk.ToolName,
					Input: chunk.ToolInput,
				}
				toolBlocks = append(toolBlocks, block)
				a.emitChatEvent(ChatMessage{
					Type:      "tool_call",
					ID:        fmt.Sprintf("%s-tool-call-%s", turnID, chunk.ToolID),
					TurnID:    turnID,
					Role:      "assistant",
					ToolName:  chunk.ToolName,
					ToolInput: string(chunk.ToolInput),
					Content:   fmt.Sprintf("Calling %s", chunk.ToolName),
					Phase:     fmt.Sprintf("turn-%d", turn+1),
					Timestamp: time.Now().UnixMilli(),
				})
			case "stop":
				if chunk.StopReason != "" {
					stopReason = chunk.StopReason
				}
			}
			return nil
		})
		if err := normalizeStreamError(ctx, err); err != nil {
			return nil, err
		}

		assistantBlocks := make([]api.ContentBlock, 0, 1+len(toolBlocks))
		if text.Len() > 0 {
			assistantBlocks = append(assistantBlocks, api.ContentBlock{Type: "text", Text: text.String()})
		}
		assistantBlocks = append(assistantBlocks, toolBlocks...)
		if len(assistantBlocks) > 0 {
			assistantMsg := api.Message{Role: "assistant", Content: assistantBlocks}
			messages = append(messages, assistantMsg)
			a.mu.Lock()
			a.messages = append(a.messages, assistantMsg)
			a.mu.Unlock()
		}

		if len(toolBlocks) == 0 {
			return &ChatMessage{
				Type:      "result",
				ID:        turnID + "-result",
				TurnID:    turnID,
				Role:      "system",
				Content:   streamResultSummary(turn+1, stopReason),
				Phase:     "done",
				Duration:  time.Since(start).Milliseconds(),
				Timestamp: time.Now().UnixMilli(),
			}, nil
		}

		toolMessages := a.executeStreamTools(ctx, turnID, registry, toolBlocks)
		messages = append(messages, toolMessages...)
		a.mu.Lock()
		a.messages = append(a.messages, toolMessages...)
		a.mu.Unlock()
	}

	limitText := fmt.Sprintf("本次消息的工具调用轮次上限（%d 轮）已用完。请不要再调用工具，基于已经得到的工具结果和已知上下文给出最终答复；如果信息不足，请说明结论边界和建议的下一步。", maxTurns)
	finalMessages := append([]api.Message(nil), messages...)
	finalMessages = append(finalMessages, api.Message{
		Role: "user",
		Content: []api.ContentBlock{
			{Type: "text", Text: limitText},
		},
	})

	assistantID := fmt.Sprintf("%s-assistant-final", turnID)
	var text strings.Builder
	stopReason := "tool_limit"
	a.emitChatEvent(ChatMessage{
		Type:      "assistant_start",
		ID:        assistantID,
		TurnID:    turnID,
		Role:      "assistant",
		Phase:     "final",
		Mode:      mode.Name,
		Timestamp: time.Now().UnixMilli(),
	})

	req := api.MessageRequest{
		Model:     settings.Model,
		MaxTokens: 4096,
		Messages:  finalMessages,
		System:    desktopSystemPrompt(settings, mode),
	}
	err := client.StreamChunks(ctx, req, func(chunk api.StreamChunk) error {
		switch chunk.Type {
		case "text_delta":
			if chunk.Text == "" {
				return nil
			}
			text.WriteString(chunk.Text)
			a.emitChatEvent(ChatMessage{
				Type:      "delta",
				ID:        assistantID,
				TurnID:    turnID,
				Role:      "assistant",
				Content:   chunk.Text,
				Timestamp: time.Now().UnixMilli(),
			})
		case "stop":
			if chunk.StopReason != "" {
				stopReason = chunk.StopReason
			}
		}
		return nil
	})
	if err := normalizeStreamError(ctx, err); err != nil {
		return nil, err
	}

	if text.Len() > 0 {
		assistantMsg := api.Message{
			Role: "assistant",
			Content: []api.ContentBlock{
				{Type: "text", Text: text.String()},
			},
		}
		a.mu.Lock()
		a.messages = append(a.messages, assistantMsg)
		a.mu.Unlock()
	}

	summary := fmt.Sprintf("验证完成：%d 轮 · 工具轮次已达上限，已基于现有结果总结", maxTurns)
	if stopReason != "" && stopReason != "end_turn" && stopReason != "stop" {
		summary = fmt.Sprintf("%s · %s", summary, stopReason)
	}
	return &ChatMessage{
		Type:      "result",
		ID:        turnID + "-result",
		TurnID:    turnID,
		Role:      "system",
		Content:   summary,
		Phase:     "done",
		Duration:  time.Since(start).Milliseconds(),
		Timestamp: time.Now().UnixMilli(),
	}, nil
}

func (a *DesktopApp) executeStreamTools(ctx context.Context, turnID string, registry *tools.Registry, blocks []api.ContentBlock) []api.Message {
	results := make([]api.Message, 0, len(blocks))
	for _, block := range blocks {
		content := ""
		tool, ok := registry.Get(block.Name)
		if !ok {
			content = fmt.Sprintf("Unknown tool: %s", block.Name)
		} else {
			toolCtx := &types.ToolContext{
				ToolUseId: block.ID,
				Options:   types.ToolOptions{},
			}
			result, err := tool.Call(ctx, block.Input, toolCtx, nil, nil, nil)
			if err != nil {
				content = err.Error()
			} else if result != nil && result.Error != nil {
				content = result.Error.Error()
			} else if result != nil {
				content = fmt.Sprintf("%v", result.Output)
			}
		}

		a.emitChatEvent(ChatMessage{
			Type:      "tool",
			ID:        fmt.Sprintf("%s-tool-%s", turnID, block.ID),
			TurnID:    turnID,
			Role:      "tool",
			ToolName:  block.Name,
			ToolInput: string(block.Input),
			Content:   content,
			Timestamp: time.Now().UnixMilli(),
		})

		results = append(results, api.Message{
			Role: "user",
			Content: []api.ContentBlock{
				{
					Type:      "tool_result",
					ToolUseID: block.ID,
					Content:   content,
				},
			},
		})
	}
	return results
}

func normalizeStreamError(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return nil
	}
	if errors.Is(err, api.ErrStreamInterrupted) {
		if errors.Is(ctx.Err(), context.Canceled) {
			return nil
		}
		return fmt.Errorf("模型流式响应超时，请缩短问题、减少工具轮次或稍后重试")
	}
	return err
}

func (a *DesktopApp) emitChatEvent(message ChatMessage) {
	message.SessionID = a.persistChatMessage(message)
	if a.ctx == nil {
		return
	}
	wailsruntime.EventsEmit(a.ctx, "chat:event", message)
}

func (a *DesktopApp) persistChatMessage(message ChatMessage) string {
	a.mu.Lock()
	if a.currentID == "" {
		a.currentID = newSessionID()
	}
	message.SessionID = a.currentID
	a.chatMessages = appendOrMergeChatMessage(a.chatMessages, message)
	session := a.sessionSnapshotLocked()
	sessionID := a.currentID
	a.mu.Unlock()
	if message.Type != "delta" {
		_ = a.writeSession(session)
	}
	return sessionID
}

func appendOrMergeChatMessage(messages []ChatMessage, message ChatMessage) []ChatMessage {
	if message.Type == "delta" {
		id := message.ID
		if id == "" {
			id = message.TurnID + "-assistant"
		}
		for index := range messages {
			if messages[index].ID == id && messages[index].Type == "message" {
				messages[index].Content += message.Content
				messages[index].Timestamp = message.Timestamp
				return messages
			}
		}
		return append(messages, ChatMessage{
			Type:      "message",
			ID:        id,
			TurnID:    message.TurnID,
			Role:      "assistant",
			Content:   message.Content,
			Timestamp: message.Timestamp,
		})
	}
	return append(messages, message)
}

func (a *DesktopApp) sessionSnapshotLocked() ChatSession {
	now := time.Now().UnixMilli()
	createdAt := now
	if len(a.chatMessages) > 0 && a.chatMessages[0].Timestamp > 0 {
		createdAt = a.chatMessages[0].Timestamp
	}
	updatedAt := now
	if len(a.chatMessages) > 0 && a.chatMessages[len(a.chatMessages)-1].Timestamp > 0 {
		updatedAt = a.chatMessages[len(a.chatMessages)-1].Timestamp
	}
	return ChatSession{
		ID:          a.currentID,
		Title:       sessionTitle(a.chatMessages),
		CreatedAt:   createdAt,
		UpdatedAt:   updatedAt,
		Messages:    append([]ChatMessage(nil), a.chatMessages...),
		APIMessages: append([]api.Message(nil), a.messages...),
	}
}

func sessionTitle(messages []ChatMessage) string {
	for _, message := range messages {
		if message.Role == "user" && strings.TrimSpace(message.Content) != "" {
			text := strings.TrimSpace(message.Content)
			if len([]rune(text)) > 24 {
				return string([]rune(text)[:24]) + "..."
			}
			return text
		}
	}
	return "未命名安全会话"
}

func nonEmpty(value, fallback string) string {
	if strings.TrimSpace(value) != "" {
		return value
	}
	return fallback
}

func sdkMessageToChatMessages(msg query.SDKMessage) []ChatMessage {
	timestamp := msg.Timestamp
	if timestamp == 0 {
		timestamp = time.Now().UnixMilli()
	}

	switch msg.Type {
	case "user":
		return []ChatMessage{{
			Type:      "message",
			Role:      "user",
			Content:   userMessageText(msg.Message),
			Timestamp: timestamp,
		}}
	case "assistant":
		return []ChatMessage{{
			Type:      "message",
			Role:      "assistant",
			Content:   assistantMessageText(msg.Message),
			Timestamp: timestamp,
		}}
	case "tool_result":
		if m, ok := msg.Message.(map[string]interface{}); ok {
			toolName, _ := m["tool_name"].(string)
			content, _ := m["content"].(string)
			return []ChatMessage{{
				Type:      "tool",
				Role:      "tool",
				ToolName:  toolName,
				Content:   content,
				Timestamp: timestamp,
			}}
		}
	case "system":
		return []ChatMessage{{
			Type:      "system",
			Role:      "system",
			Content:   systemMessageText(msg.Message),
			Timestamp: timestamp,
		}}
	}
	return nil
}

func responseText(response *api.MessageResponse) string {
	var parts []string
	for _, block := range response.Content {
		switch block.Type {
		case "text":
			parts = append(parts, block.Text)
		case "tool_use":
			parts = append(parts, fmt.Sprintf("[Tool: %s]", block.Name))
		}
	}
	return strings.Join(parts, "\n")
}

func userMessageText(message interface{}) string {
	if msg, ok := message.(types.Message); ok {
		var blocks []api.ContentBlock
		if err := json.Unmarshal(msg.Content, &blocks); err == nil {
			return contentBlocksText(blocks)
		}
		return string(msg.Content)
	}
	return stringify(message)
}

func assistantMessageText(message interface{}) string {
	if response, ok := message.(*api.MessageResponse); ok {
		return responseText(response)
	}
	return stringify(message)
}

func systemMessageText(message interface{}) string {
	if m, ok := message.(map[string]string); ok {
		if errText := m["error"]; errText != "" {
			return errText
		}
		if subtype := m["subtype"]; subtype != "" {
			return subtype
		}
	}
	return stringify(message)
}

func contentBlocksText(blocks []api.ContentBlock) string {
	var parts []string
	for _, block := range blocks {
		if block.Type == "text" && block.Text != "" {
			parts = append(parts, block.Text)
		}
	}
	return strings.Join(parts, "\n")
}

func resultSummary(msg query.ResultMessage) string {
	if msg.IsError {
		if msg.Result != "" {
			return msg.Result
		}
		return "Request failed: " + msg.Subtype
	}
	return fmt.Sprintf("Completed in %d turns · %d input / %d output tokens", msg.NumTurns, msg.Usage.InputTokens, msg.Usage.OutputTokens)
}

func streamResultSummary(turns int, stopReason string) string {
	if stopReason == "" {
		stopReason = "stop"
	}
	return fmt.Sprintf("验证完成：%d 轮 · %s", turns, stopReason)
}

type desktopPromptMode struct {
	Name         string
	DisplayName  string
	Instructions string
}

func parseDesktopPromptMode(prompt string) (desktopPromptMode, string) {
	mode := desktopPromptModes()["analysis"]
	text := strings.TrimSpace(prompt)
	if text == "" || !strings.HasPrefix(text, "/") {
		return mode, text
	}

	command, rest, _ := strings.Cut(text, " ")
	name := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(command)), "/")
	if matched, ok := desktopPromptModes()[name]; ok {
		cleaned := strings.TrimSpace(rest)
		if cleaned == "" {
			cleaned = fmt.Sprintf("请按%s模式开始，先说明你需要我补充哪些目标、日志、代码路径或授权范围。", matched.DisplayName)
		}
		return matched, cleaned
	}
	return mode, text
}

func desktopPromptModes() map[string]desktopPromptMode {
	return map[string]desktopPromptMode{
		"analysis": {
			Name:         "analysis",
			DisplayName:  "态势分析",
			Instructions: "Operate as a cyber security analysis copilot. Correlate user-provided artifacts, repository context, logs, tool output, and observable behavior. Produce concise threat hypotheses, evidence gaps, validation steps, and defensive recommendations. Make uncertainty explicit.",
		},
		"attack": {
			Name:         "attack",
			DisplayName:  "攻击面验证",
			Instructions: "Operate as an authorized penetration-testing planner. Stay within explicit authorization and local project scope. Focus on attack surface mapping, exploitability reasoning, safe proof-of-concept validation, preconditions, impact, and containment-aware next steps. Do not provide guidance for unauthorized access, persistence, stealth, credential theft, or real-world harm.",
		},
		"audit": {
			Name:         "audit",
			DisplayName:  "代码审计",
			Instructions: "Operate as a secure code review assistant. Trace sources, sinks, trust boundaries, authentication and authorization checks, dangerous APIs, serialization, command execution, path handling, crypto use, and error handling. Anchor findings to files, functions, data flow, exploit conditions, and minimal fixes.",
		},
		"triage": {
			Name:         "triage",
			DisplayName:  "应急研判",
			Instructions: "Operate as an incident triage assistant. Prioritize containment, scope assessment, evidence preservation, timeline reconstruction, indicators, affected assets, and immediate decision points. Separate confirmed facts from hypotheses and list the next evidence to collect.",
		},
		"report": {
			Name:         "report",
			DisplayName:  "报告输出",
			Instructions: "Operate as a security report writer. Convert the conversation evidence into a clear assessment with executive summary, affected components, risk rating rationale, reproduction boundaries, evidence, remediation, verification steps, and residual risk.",
		},
	}
}

func desktopSystemPrompt(settings AppSettings, mode desktopPromptMode) string {
	if mode.Name == "" {
		mode = desktopPromptModes()["analysis"]
	}
	return fmt.Sprintf(`You are AutoPentest Go, a desktop cyber security assistant for authorized security assessment and defensive analysis.

Current working directory: %s
Active workflow: %s

Core operating rules:
- Work only within the user's authorized scope and local project context.
- Prefer evidence-driven analysis over generic advice.
- Use available tools to inspect files and local context when that materially improves the answer.
- When information is insufficient, state the boundary and ask for the smallest useful missing artifact.
- Present security conclusions with impact, likelihood, evidence, and next verification step.

Workflow instructions:
%s`, settings.Cwd, mode.DisplayName, mode.Instructions)
}

func desktopToolsForAPI(toolList []types.Tool) []api.ToolDefinition {
	definitions := make([]api.ToolDefinition, 0, len(toolList))
	for _, tool := range toolList {
		schema := tool.InputSchema()
		inputSchema := map[string]interface{}{
			"type": "object",
		}
		if schema.Type != "" {
			inputSchema["type"] = schema.Type
		}
		if schema.Properties != nil {
			inputSchema["properties"] = schema.Properties
		}
		if len(schema.Required) > 0 {
			inputSchema["required"] = schema.Required
		}
		description, err := tool.Description(context.Background(), nil, types.ToolOptions{})
		if err != nil {
			description = tool.Name()
		}
		definitions = append(definitions, api.ToolDefinition{
			Name:        tool.Name(),
			Description: description,
			InputSchema: inputSchema,
		})
	}
	return definitions
}

func stringify(value interface{}) string {
	data, err := json.Marshal(value)
	if err != nil {
		return fmt.Sprint(value)
	}
	return string(data)
}

func (a *DesktopApp) withResolvedDefaults(settings AppSettings) AppSettings {
	settings.Provider = strings.TrimSpace(settings.Provider)
	settings.BaseURL = strings.TrimSpace(settings.BaseURL)
	settings.APIKey = strings.TrimSpace(settings.APIKey)
	settings.Model = strings.TrimSpace(settings.Model)
	settings.Cwd = strings.TrimSpace(settings.Cwd)
	if settings.Provider == "" {
		settings.Provider = api.ResolveProvider("")
	}
	if settings.Provider == api.ProviderOpenAI {
		if settings.BaseURL == "" {
			settings.BaseURL = api.DefaultOpenAIBaseURL
		}
	} else if settings.BaseURL == "" {
		settings.BaseURL = api.DefaultAnthropicBaseURL
	}
	if settings.APIKey == "" {
		if settings.Provider == api.ProviderOpenAI {
			settings.APIKey = os.Getenv("OPENAI_API_KEY")
		} else {
			settings.APIKey = os.Getenv("ANTHROPIC_API_KEY")
		}
	}
	if settings.Model == "" {
		settings.Model = api.DefaultModelForProvider(settings.Provider)
	}
	if settings.MaxTurns <= 0 {
		settings.MaxTurns = defaultMaxToolTurnsPerMessage
	}
	if settings.Cwd == "" {
		cwd, _ := os.Getwd()
		settings.Cwd = cwd
	}
	return settings
}

func (a *DesktopApp) loadSettings() (AppSettings, error) {
	data, err := os.ReadFile(a.settingsPath)
	if err != nil {
		return AppSettings{}, err
	}
	var settings AppSettings
	if err := json.Unmarshal(data, &settings); err != nil {
		return AppSettings{}, err
	}
	return a.withResolvedDefaults(settings), nil
}

func (a *DesktopApp) saveSettings(settings AppSettings) error {
	if err := os.MkdirAll(filepath.Dir(a.settingsPath), 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(a.settingsPath, data, 0600)
}

func (a *DesktopApp) listSessions() ([]ChatSessionSummary, error) {
	entries, err := os.ReadDir(a.historyDir)
	if err != nil {
		if os.IsNotExist(err) {
			return []ChatSessionSummary{}, nil
		}
		return nil, err
	}
	summaries := make([]ChatSessionSummary, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		session, err := a.readSession(id)
		if err != nil {
			continue
		}
		summaries = append(summaries, ChatSessionSummary{
			ID:        session.ID,
			Title:     nonEmpty(session.Title, sessionTitle(session.Messages)),
			UpdatedAt: session.UpdatedAt,
			Count:     len(session.Messages),
		})
	}
	sort.Slice(summaries, func(i, j int) bool {
		return summaries[i].UpdatedAt > summaries[j].UpdatedAt
	})
	return summaries, nil
}

func (a *DesktopApp) readSession(id string) (ChatSession, error) {
	if !validSessionID(id) {
		return ChatSession{}, fmt.Errorf("invalid session id")
	}
	data, err := os.ReadFile(a.sessionPath(id))
	if err != nil {
		return ChatSession{}, err
	}
	var session ChatSession
	if err := json.Unmarshal(data, &session); err != nil {
		return ChatSession{}, err
	}
	if session.ID == "" {
		session.ID = id
	}
	if session.Title == "" {
		session.Title = sessionTitle(session.Messages)
	}
	return session, nil
}

func (a *DesktopApp) writeSession(session ChatSession) error {
	if session.ID == "" {
		return nil
	}
	if err := os.MkdirAll(a.historyDir, 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(session, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(a.sessionPath(session.ID), data, 0600)
}

func (a *DesktopApp) sessionPath(id string) string {
	return filepath.Join(a.historyDir, id+".json")
}

func newSessionID() string {
	return fmt.Sprintf("session-%d", time.Now().UnixNano())
}

func validSessionID(id string) bool {
	if id == "" {
		return false
	}
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			continue
		}
		return false
	}
	return true
}

func defaultSettings() AppSettings {
	cwd, _ := os.Getwd()
	provider := api.ResolveProvider("")
	return AppSettings{
		Provider: provider,
		BaseURL:  defaultBaseURL(provider),
		APIKey:   defaultAPIKey(provider),
		Model:    api.DefaultModelForProvider(provider),
		MaxTurns: defaultMaxToolTurnsPerMessage,
		Cwd:      cwd,
	}
}

func defaultBaseURL(provider string) string {
	if provider == api.ProviderOpenAI {
		if baseURL := os.Getenv("OPENAI_BASE_URL"); baseURL != "" {
			return baseURL
		}
		return api.DefaultOpenAIBaseURL
	}
	if baseURL := os.Getenv("ANTHROPIC_BASE_URL"); baseURL != "" {
		return baseURL
	}
	return api.DefaultAnthropicBaseURL
}

func defaultAPIKey(provider string) string {
	if provider == api.ProviderOpenAI {
		return os.Getenv("OPENAI_API_KEY")
	}
	return os.Getenv("ANTHROPIC_API_KEY")
}

func desktopSettingsPath() (string, error) {
	cwd, err := os.Getwd()
	if err == nil && cwd != "" {
		return filepath.Join(cwd, ".autopentest-go", "config.json"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".autopentest-go", "config.json"), nil
}
