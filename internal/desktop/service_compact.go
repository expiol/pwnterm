package desktop

import (
	"autopentest-go/internal/services"
	"autopentest-go/pkg/api"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

func (a *Service) compactMessagesIfNeeded(ctx context.Context, sessionID string, messages []api.Message, settings AppSettings, mode desktopPromptMode) ([]api.Message, bool, error) {
	compactMessages := apiMessagesToCompactMessages(messages)
	beforeTokens := services.EstimateCompactMessages(compactMessages)
	if beforeTokens < services.DefaultCompactThresholdTokens {
		return messages, false, nil
	}
	return a.compactMessages(ctx, sessionID, messages, settings, mode, beforeTokens)
}

func (a *Service) forceCompactMessages(ctx context.Context, sessionID string, messages []api.Message, settings AppSettings, mode desktopPromptMode) ([]api.Message, bool, error) {
	return a.compactMessages(ctx, sessionID, messages, settings, mode, services.EstimateCompactMessages(apiMessagesToCompactMessages(messages)))
}

func (a *Service) compactMessages(ctx context.Context, sessionID string, messages []api.Message, settings AppSettings, mode desktopPromptMode, beforeTokens int) ([]api.Message, bool, error) {
	if len(messages) <= 1 {
		return messages, false, nil
	}
	keep := services.DefaultRecentMessagesToKeep
	if keep >= len(messages) {
		keep = len(messages) - 1
	}
	if beforeTokens <= 0 {
		beforeTokens = services.EstimateCompactMessages(apiMessagesToCompactMessages(messages))
	}
	a.emitMemoryCompactEvent(services.CompactEvent{
		SessionID:    sessionID,
		Phase:        "start",
		Running:      true,
		BeforeTokens: beforeTokens,
		Timestamp:    time.Now().UnixMilli(),
	})

	prefix := apiMessagesToCompactMessages(messages[:len(messages)-keep])
	recent := append([]api.Message(nil), messages[len(messages)-keep:]...)
	compactService := services.NewCompactService()
	compactService.SetSummaryProvider(a.newCompactSummaryProvider(settings, mode))
	result, err := compactService.CompactConversation(
		ctx,
		prefix,
		"Summarize only the earlier portion of this conversation. Preserve the user's requests, security-analysis context, files/tools/results, decisions, errors, and the exact next-step context needed to continue. Do not call tools.",
		true,
		&services.RecompactionInfo{QuerySource: "compact"},
		nil,
	)
	if err != nil {
		a.emitMemoryCompactEvent(services.CompactEvent{
			SessionID:    sessionID,
			Phase:        "error",
			Running:      false,
			BeforeTokens: beforeTokens,
			Error:        err.Error(),
			Timestamp:    time.Now().UnixMilli(),
		})
		return messages, false, err
	}

	compacted := make([]api.Message, 0, len(result.SummaryMessages)+len(result.Attachments)+len(result.HookResults)+len(recent))
	for _, message := range result.SummaryMessages {
		compacted = append(compacted, compactMessageToAPIMessage(message))
	}
	for _, message := range result.Attachments {
		compacted = append(compacted, compactMessageToAPIMessage(message))
	}
	for _, message := range result.HookResults {
		compacted = append(compacted, compactMessageToAPIMessage(message))
	}
	compacted = append(compacted, recent...)
	afterTokens := services.EstimateCompactMessages(apiMessagesToCompactMessages(compacted))

	if a.memory != nil {
		var err error
		if strings.TrimSpace(sessionID) != "" {
			err = a.memory.SetAPIMessagesForSession(sessionID, compacted)
		} else {
			err = a.memory.SetAPIMessages(compacted)
		}
		if err != nil {
			a.emitMemoryCompactEvent(services.CompactEvent{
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

	a.emitMemoryCompactEvent(services.CompactEvent{
		SessionID:    sessionID,
		Phase:        "complete",
		Running:      false,
		BeforeTokens: beforeTokens,
		AfterTokens:  afterTokens,
		Timestamp:    time.Now().UnixMilli(),
	})
	return compacted, true, nil
}

func (a *Service) newCompactSummaryProvider(settings AppSettings, mode desktopPromptMode) services.SummaryProvider {
	return desktopCompactSummaryProvider{
		client: api.NewClient(api.Config{
			Provider:      settings.Provider,
			APIKey:        settings.APIKey,
			BaseURL:       settings.BaseURL,
			StreamTimeout: compactStreamTimeout,
			MaxRetries:    services.MaxCompactStreamingRetries,
			QuerySource:   "compact",
		}),
		model:        settings.Model,
		systemPrompt: desktopSystemPrompt(settings, mode),
	}
}

type desktopCompactSummaryProvider struct {
	client       *api.Client
	model        string
	systemPrompt any
}

func (p desktopCompactSummaryProvider) Summarize(ctx context.Context, messages []*services.CompactMessage, customInstructions string) (string, error) {
	if p.client == nil {
		return "", fmt.Errorf("compact summary client is not configured")
	}
	content := services.BuildCompactPromptFromMessages(messages, customInstructions)
	req := api.MessageRequest{
		Model:     p.model,
		MaxTokens: services.DefaultCompactMaxTokens,
		System:    p.systemPrompt,
		Messages: []api.Message{
			{
				Role: "user",
				Content: []api.ContentBlock{
					{Type: "text", Text: content},
				},
			},
		},
	}
	var builder strings.Builder
	if err := p.client.StreamChunks(ctx, req, func(chunk api.StreamChunk) error {
		if chunk.Type == "text_delta" {
			builder.WriteString(chunk.Text)
		}
		return nil
	}); err != nil {
		return "", fmt.Errorf("compact summary request failed; input approx %d tokens across %d messages: %w", services.RoughTokenCountEstimation(content), len(messages), err)
	}
	return services.FormatCompactSummary(strings.TrimSpace(builder.String())), nil
}

func apiMessagesToCompactMessages(messages []api.Message) []*services.CompactMessage {
	out := make([]*services.CompactMessage, 0, len(messages))
	for _, message := range messages {
		content, _ := json.Marshal(message.Content)
		out = append(out, &services.CompactMessage{
			Role:    message.Role,
			Content: content,
		})
	}
	return out
}

func compactMessageToAPIMessage(message *services.CompactMessage) api.Message {
	if message == nil {
		return api.Message{}
	}
	role := message.Role
	if strings.TrimSpace(role) == "" {
		role = "user"
	}
	text := compactMessageText(message)
	if message.Role == "user" && isCompactSummary(message) {
		text = services.GetCompactUserSummaryMessage(text, true, nil, true)
	}
	return api.Message{
		Role: role,
		Content: []api.ContentBlock{
			{Type: "text", Text: text},
		},
	}
}

func compactMessageText(message *services.CompactMessage) string {
	if message == nil {
		return ""
	}
	var text string
	if err := json.Unmarshal(message.Content, &text); err == nil {
		return text
	}
	return string(message.Content)
}

func isCompactSummary(message *services.CompactMessage) bool {
	if message == nil {
		return false
	}
	var metadata map[string]any
	if err := json.Unmarshal(message.Metadata, &metadata); err != nil {
		return false
	}
	value, _ := metadata["is_compact_summary"].(bool)
	return value
}
