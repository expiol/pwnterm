package ui

import (
	"context"
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"autopentest-go/internal/query"
	"autopentest-go/internal/types"
	"autopentest-go/internal/ui/components"
)

// AppModel integrates QueryEngine with the Bubble Tea UI.
type AppModel struct {
	queryEngine  *query.QueryEngine
	chat         *components.ChatModel
	ctx          context.Context
	cancel       context.CancelFunc
	messageChan  <-chan any
	currentModel string
	models       map[string]types.ThinkingConfig

	initialPrompt  string
	welcome        string
	slashCommand   func(input string) (string, bool)
	onTurnComplete func(query.ResultMessage)
}

// AppModelConfig configures optional AppModel behavior.
type AppModelConfig struct {
	InitialPrompt string
	Welcome       string
	// SlashCommand handles a "/command" input. It returns the output to show
	// and whether the input was handled as a command.
	SlashCommand func(input string) (string, bool)
	// OnTurnComplete is invoked when a turn finishes (for analytics/notifications).
	OnTurnComplete func(query.ResultMessage)
}

// NewAppModel creates a new UI app model.
func NewAppModel(engine *query.QueryEngine, width, height int) *AppModel {
	return NewAppModelWithConfig(engine, width, height, AppModelConfig{})
}

// NewAppModelWithConfig creates a UI app model with optional configuration.
func NewAppModelWithConfig(engine *query.QueryEngine, width, height int, config AppModelConfig) *AppModel {
	ctx, cancel := context.WithCancel(context.Background())
	return &AppModel{
		queryEngine:    engine,
		chat:           components.NewChatModel(width, height),
		ctx:            ctx,
		cancel:         cancel,
		currentModel:   "claude-sonnet-4-20250514",
		models:         make(map[string]types.ThinkingConfig),
		initialPrompt:  config.InitialPrompt,
		welcome:        config.Welcome,
		slashCommand:   config.SlashCommand,
		onTurnComplete: config.OnTurnComplete,
	}
}

// Init initializes the app.
func (m *AppModel) Init() tea.Cmd {
	if m.welcome != "" {
		m.chat.AddAssistantMessage(m.welcome)
	}
	cmds := []tea.Cmd{m.chat.Init()}
	if strings.TrimSpace(m.initialPrompt) != "" {
		if cmd := m.submitPrompt(m.initialPrompt); cmd != nil {
			cmds = append(cmds, cmd)
		}
	}
	return tea.Batch(cmds...)
}

// submitPrompt routes a prompt: slash commands go to the handler, everything
// else is submitted to the query engine.
func (m *AppModel) submitPrompt(prompt string) tea.Cmd {
	prompt = strings.TrimSpace(prompt)
	if prompt == "" {
		return nil
	}
	m.chat.Messages.AddMessage(components.MessageModel{
		Role:    "user",
		Content: []components.ContentBlock{{Type: "text", Text: prompt}},
	})
	if strings.HasPrefix(prompt, "/") && m.slashCommand != nil {
		if output, handled := m.slashCommand(prompt); handled {
			if output != "" {
				m.chat.AddSystemMessage(output)
			}
			m.chat.State = components.ChatStateIdle
			return nil
		}
	}
	m.chat.State = components.ChatStateProcessing
	output, err := m.queryEngine.SubmitMessage(m.ctx, prompt)
	if err != nil {
		m.chat.State = components.ChatStateError
		m.chat.Error = err
		return nil
	}
	m.messageChan = output
	return m.waitForMessages()
}

// Update handles app updates.
func (m *AppModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmds []tea.Cmd

	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.chat.Width = msg.Width
		m.chat.Height = msg.Height

	case tea.KeyMsg:
		switch msg.Type {
		case tea.KeyCtrlC:
			m.cancel()
			return m, tea.Quit
		case tea.KeyEnter:
			if m.chat.State == components.ChatStateIdle && m.chat.Input.Value != "" {
				prompt := m.chat.Input.Value
				m.chat.Input.Clear()
				if cmd := m.submitPrompt(prompt); cmd != nil {
					cmds = append(cmds, cmd)
				}
			}
		}

	case QueryEngineMsg:
		switch data := msg.Data.(type) {
		case query.SDKMessage:
			m.handleSDKMessage(data)
		case query.ResultMessage:
			m.handleResultMessage(data)
		}
	}

	// Update chat component
	newChat, cmd := m.chat.Update(msg)
	m.chat = newChat.(*components.ChatModel)
	cmds = append(cmds, cmd)

	return m, tea.Batch(cmds...)
}

// View renders the app.
func (m *AppModel) View() string {
	return m.chat.View()
}

// QueryEngineMsg wraps messages from QueryEngine for Bubble Tea.
type QueryEngineMsg struct {
	Data any
}

// waitForMessages waits for messages from the QueryEngine.
func (m *AppModel) waitForMessages() tea.Cmd {
	return func() tea.Msg {
		if m.messageChan == nil {
			return nil
		}

		data, ok := <-m.messageChan
		if !ok {
			m.chat.State = components.ChatStateIdle
			return nil
		}

		return QueryEngineMsg{Data: data}
	}
}

// handleSDKMessage handles SDK messages from QueryEngine.
func (m *AppModel) handleSDKMessage(msg query.SDKMessage) {
	switch msg.Type {
	case "assistant":
		if content, ok := msg.Message.(map[string]any); ok {
			if contentBlocks, ok := content["content"].([]map[string]any); ok {
				var textParts []string
				for _, block := range contentBlocks {
					if block["type"] == "text" {
						if text, ok := block["text"].(string); ok {
							textParts = append(textParts, text)
						}
					}
				}
				if len(textParts) > 0 {
					m.chat.AddAssistantMessage(strings.Join(textParts, "\n"))
				}
			}
		}

	case "tool_result":
		if data, ok := msg.Message.(map[string]any); ok {
			toolName, _ := data["tool_name"].(string)
			content, _ := data["content"].(string)
			m.chat.AddToolResult(toolName, content)
		}

	case "system":
		if data, ok := msg.Message.(map[string]any); ok {
			if subtype, ok := data["subtype"].(string); ok {
				switch subtype {
				case "interrupted":
					m.chat.State = components.ChatStateIdle
					m.chat.AddSystemMessage("Operation interrupted")
				case "error":
					if errMsg, ok := data["error"].(string); ok {
						m.chat.State = components.ChatStateError
						m.chat.Error = fmt.Errorf("%s", errMsg)
					}
				}
			}
		}
	}
}

// handleResultMessage handles result messages from QueryEngine.
func (m *AppModel) handleResultMessage(msg query.ResultMessage) {
	m.chat.State = components.ChatStateIdle

	switch {
	case msg.Subtype == "interrupted":
		// User-initiated cancel: the "interrupted" system message already
		// reported it. Don't surface it as a query failure in the UI even though
		// the ResultMessage is flagged IsError for headless consumers.
	case msg.IsError:
		m.chat.Error = fmt.Errorf("query failed: %s", msg.Subtype)
	default:
		duration := fmt.Sprintf("%.2fs", float64(msg.DurationMs)/1000.0)
		cost := fmt.Sprintf("$%.6f", msg.TotalCostUsd)
		m.chat.AddSystemMessage(fmt.Sprintf("Completed in %s | Cost: %s | Turns: %d", duration, cost, msg.NumTurns))
	}
	if m.onTurnComplete != nil {
		m.onTurnComplete(msg)
	}
}

// RunUI runs the interactive UI.
func RunUI(engine *query.QueryEngine) error {
	return RunUIWithConfig(engine, AppModelConfig{})
}

// RunUIWithConfig runs the interactive UI with optional configuration.
func RunUIWithConfig(engine *query.QueryEngine, config AppModelConfig) error {
	p := tea.NewProgram(
		NewAppModelWithConfig(engine, 80, 24, config),
		tea.WithAltScreen(),
	)

	_, err := p.Run()
	return err
}
