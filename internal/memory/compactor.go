package memory

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"claude-code-go/internal/services"
	"claude-code-go/pkg/api"
)

const (
	DefaultCompactThresholdTokens = 80000
	DefaultRecentMessagesToKeep   = 12
	defaultCompactMaxTokens       = 4096
)

type CompactConfig struct {
	SessionID            string
	ThresholdTokens      int
	RecentMessagesToKeep int
	Model                string
	SystemPrompt         interface{}
}

type SummaryClient interface {
	CreateMessage(ctx context.Context, req api.MessageRequest) (*api.MessageResponse, error)
}

type SummaryClientFactory func() SummaryClient
type CompactEventHandler func(CompactEvent)

type Compactor struct {
	manager       *Manager
	clientFactory SummaryClientFactory
	emit          CompactEventHandler
}

func NewCompactor(manager *Manager, clientFactory SummaryClientFactory, emit CompactEventHandler) *Compactor {
	return &Compactor{
		manager:       manager,
		clientFactory: clientFactory,
		emit:          emit,
	}
}

func (c *Compactor) MaybeCompact(ctx context.Context, messages []api.Message, config CompactConfig) ([]api.Message, bool, error) {
	threshold := config.ThresholdTokens
	if threshold <= 0 {
		threshold = DefaultCompactThresholdTokens
	}
	beforeTokens := EstimateAPITokens(messages)
	if beforeTokens < threshold {
		return messages, false, nil
	}
	return c.Compact(ctx, messages, beforeTokens, config)
}

func (c *Compactor) Compact(ctx context.Context, messages []api.Message, beforeTokens int, config CompactConfig) ([]api.Message, bool, error) {
	if len(messages) <= 1 {
		return messages, false, nil
	}
	keep := config.RecentMessagesToKeep
	if keep <= 0 {
		keep = DefaultRecentMessagesToKeep
	}
	if keep >= len(messages) {
		keep = len(messages) - 1
	}
	if beforeTokens <= 0 {
		beforeTokens = EstimateAPITokens(messages)
	}
	sessionID := strings.TrimSpace(config.SessionID)
	if sessionID == "" && c.manager != nil {
		sessionID = c.manager.CurrentSessionID()
	}
	c.emitEvent(CompactEvent{
		SessionID:    sessionID,
		Phase:        "start",
		Running:      true,
		BeforeTokens: beforeTokens,
		Timestamp:    time.Now().UnixMilli(),
	})

	prefix := messages[:len(messages)-keep]
	recent := append([]api.Message(nil), messages[len(messages)-keep:]...)
	summary, err := c.generateSummary(ctx, prefix, config)
	if err != nil {
		c.emitEvent(CompactEvent{
			SessionID:    sessionID,
			Phase:        "error",
			Running:      false,
			BeforeTokens: beforeTokens,
			Error:        err.Error(),
			Timestamp:    time.Now().UnixMilli(),
		})
		return messages, false, err
	}

	compacted := make([]api.Message, 0, 1+len(recent))
	compacted = append(compacted, api.Message{
		Role: "user",
		Content: []api.ContentBlock{
			{Type: "text", Text: services.GetCompactUserSummaryMessage(summary, true, nil, len(recent) > 0)},
		},
	})
	compacted = append(compacted, recent...)
	afterTokens := EstimateAPITokens(compacted)
	if c.manager != nil {
		var err error
		if sessionID != "" {
			err = c.manager.SetAPIMessagesForSession(sessionID, compacted)
		} else {
			err = c.manager.SetAPIMessages(compacted)
		}
		if err != nil {
			c.emitEvent(CompactEvent{
				SessionID:    sessionID,
				Phase:        "error",
				Running:      false,
				BeforeTokens: beforeTokens,
				AfterTokens:  afterTokens,
				Error:        err.Error(),
				Timestamp:    time.Now().UnixMilli(),
			})
			return messages, false, err
		}
	}
	c.emitEvent(CompactEvent{
		SessionID:    sessionID,
		Phase:        "complete",
		Running:      false,
		BeforeTokens: beforeTokens,
		AfterTokens:  afterTokens,
		Timestamp:    time.Now().UnixMilli(),
	})
	return compacted, true, nil
}

func (c *Compactor) generateSummary(ctx context.Context, messages []api.Message, config CompactConfig) (string, error) {
	if c.clientFactory == nil {
		return "", fmt.Errorf("compact summary client is not configured")
	}
	client := c.clientFactory()
	if client == nil {
		return "", fmt.Errorf("compact summary client is not configured")
	}
	content := compactPrompt(messages)
	response, err := client.CreateMessage(ctx, api.MessageRequest{
		Model:     config.Model,
		MaxTokens: defaultCompactMaxTokens,
		System:    config.SystemPrompt,
		Messages: []api.Message{
			{
				Role: "user",
				Content: []api.ContentBlock{
					{Type: "text", Text: content},
				},
			},
		},
	})
	if err != nil {
		return "", err
	}
	summary := strings.TrimSpace(responseText(response))
	if summary == "" {
		return "", fmt.Errorf("compact summary was empty")
	}
	return services.FormatCompactSummary(summary), nil
}

func (c *Compactor) emitEvent(event CompactEvent) {
	if c.emit != nil {
		c.emit(event)
	}
}

func compactPrompt(messages []api.Message) string {
	var sb strings.Builder
	custom := "Summarize only the earlier portion of this conversation. Preserve the user's requests, security-analysis context, files/tools/results, decisions, errors, and the exact next-step context needed to continue. Do not call tools."
	prompt := services.GetCompactPrompt(&custom)
	sb.WriteString(prompt)
	sb.WriteString("\n\nConversation to summarize:\n")
	for index, message := range messages {
		sb.WriteString(fmt.Sprintf("\n[%d] %s:\n", index+1, message.Role))
		sb.WriteString(messageContentText(message))
		sb.WriteString("\n")
	}
	return sb.String()
}

func EstimateAPITokens(messages []api.Message) int {
	total := 0
	for _, message := range messages {
		total += estimateMessageTokens(message)
	}
	return total
}

func estimateMessageTokens(message api.Message) int {
	total := len(message.Role) / services.DefaultBytesPerToken
	for _, block := range message.Content {
		switch block.Type {
		case "text":
			total += len(block.Text) / services.DefaultBytesPerToken
		case "tool_result":
			total += len(fmt.Sprint(block.Content)) / services.DefaultBytesPerToken
		case "tool_use":
			total += len(block.Name) / services.DefaultBytesPerToken
			total += len(block.Input) / services.JSONBytesPerToken
		case "image":
			total += services.ImageMaxTokenSize
		case "document", "file":
			total += services.DocumentMaxTokenSize
			if block.File != nil {
				total += len(block.File.Filename) / services.DefaultBytesPerToken
			}
		default:
			data, _ := json.Marshal(block)
			total += len(data) / services.JSONBytesPerToken
		}
	}
	return total + 8
}

func messageContentText(message api.Message) string {
	var parts []string
	for _, block := range message.Content {
		switch block.Type {
		case "text":
			if strings.TrimSpace(block.Text) != "" {
				parts = append(parts, block.Text)
			}
		case "tool_use":
			parts = append(parts, fmt.Sprintf("[tool_use %s %s]", block.Name, string(block.Input)))
		case "tool_result":
			parts = append(parts, fmt.Sprintf("[tool_result %s] %v", block.ToolUseID, block.Content))
		case "image":
			parts = append(parts, "[image]")
		case "document", "file":
			name := ""
			if block.File != nil {
				name = block.File.Filename
			}
			parts = append(parts, fmt.Sprintf("[file %s]", name))
		default:
			data, _ := json.Marshal(block)
			parts = append(parts, string(data))
		}
	}
	return strings.Join(parts, "\n")
}

func responseText(response *api.MessageResponse) string {
	if response == nil {
		return ""
	}
	var builder strings.Builder
	for _, block := range response.Content {
		if block.Type == "text" && block.Text != "" {
			builder.WriteString(block.Text)
		}
	}
	return builder.String()
}

func IsContextTooLongError(err error) bool {
	if err == nil {
		return false
	}
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "prompt is too long") ||
		strings.Contains(text, "context limit") ||
		strings.Contains(text, "context length") ||
		strings.Contains(text, "maximum context") ||
		strings.Contains(text, "too many tokens") ||
		strings.Contains(text, "input length")
}
