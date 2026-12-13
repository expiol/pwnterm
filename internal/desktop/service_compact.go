package desktop

import (
	"autopentest-go/internal/api"
	"autopentest-go/internal/constants"
	"autopentest-go/internal/services"
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	compactPromptTokenBudget        = 56000
	compactFallbackSummaryTokens    = 6000
	compactOldToolResultMaxChars    = 6000
	compactRecentToolResultMaxChars = 12000
	compactToolResultCountThreshold = 32
	compactToolResultCharsThreshold = 180000
)

func (a *Service) compactMessagesIfNeeded(ctx context.Context, sessionID string, messages []api.Message, settings AppSettings, mode constants.WorkflowMode) ([]api.Message, bool, error) {
	messages = shrinkToolResultsForModelHistory(messages, compactRecentToolResultMaxChars)
	compactMessages := apiMessagesToCompactMessages(messages)
	beforeTokens := services.EstimateCompactMessages(compactMessages)
	if beforeTokens < services.DefaultCompactThresholdTokens && !shouldCompactByToolHistory(messages) {
		return messages, false, nil
	}
	return a.compactMessages(ctx, sessionID, messages, settings, mode, beforeTokens)
}

func (a *Service) forceCompactMessages(ctx context.Context, sessionID string, messages []api.Message, settings AppSettings, mode constants.WorkflowMode) ([]api.Message, bool, error) {
	messages = shrinkToolResultsForModelHistory(messages, compactOldToolResultMaxChars)
	return a.compactMessages(ctx, sessionID, messages, settings, mode, services.EstimateCompactMessages(apiMessagesToCompactMessages(messages)))
}

func (a *Service) compactMessages(ctx context.Context, sessionID string, messages []api.Message, settings AppSettings, mode constants.WorkflowMode, beforeTokens int) ([]api.Message, bool, error) {
	if len(messages) <= 1 {
		return messages, false, nil
	}
	keep := services.DefaultRecentMessagesToKeep
	if keep >= len(messages) {
		keep = len(messages) - 1
	}
	// Never split between an assistant tool_use and its matching tool_result:
	// the recent slice is kept verbatim while the prefix is summarized to text,
	// so a boundary inside a tool round-trip orphans the tool_result (Anthropic
	// rejects a tool_result with no preceding tool_use). Move the boundary
	// earlier to a tool-pair-safe point; if none exists without emptying the
	// prefix, skip compaction this round rather than corrupt the history.
	boundary := toolPairSafeBoundary(messages, len(messages)-keep)
	if boundary < 1 {
		return messages, false, nil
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

	prefixMessages := shrinkToolResultsForModelHistory(messages[:boundary], compactOldToolResultMaxChars)
	recent := shrinkToolResultsForModelHistory(messages[boundary:], compactRecentToolResultMaxChars)
	prefix := compactMessagesForPromptBudget(prefixMessages, compactPromptTokenBudget)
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
		compacted, afterTokens := localFallbackCompactedMessages(prefixMessages, recent, beforeTokens)
		persistErr := a.persistCompactedAPIMessages(ctx, sessionID, compacted, localFallbackSummaryText(compacted), beforeTokens, afterTokens)
		a.emitMemoryCompactEvent(services.CompactEvent{
			SessionID:    sessionID,
			Phase:        "degraded",
			Running:      false,
			BeforeTokens: beforeTokens,
			AfterTokens:  afterTokens,
			Error:        err.Error(),
			Timestamp:    time.Now().UnixMilli(),
		})
		if persistErr != nil {
			return messages, false, persistErr
		}
		return compacted, true, nil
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

	summary := ""
	if len(result.SummaryMessages) > 0 {
		summary = compactMessageText(result.SummaryMessages[0])
	}
	if err := a.persistCompactedAPIMessages(ctx, sessionID, compacted, summary, beforeTokens, afterTokens); err != nil {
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

func (a *Service) persistCompactedAPIMessages(ctx context.Context, sessionID string, messages []api.Message, summary string, beforeTokens, afterTokens int) error {
	if a.memory == nil {
		return nil
	}
	if strings.TrimSpace(sessionID) != "" {
		if err := a.memory.SetAPIMessagesForSession(sessionID, messages); err != nil {
			return err
		}
		if strings.TrimSpace(summary) != "" {
			_ = a.memory.SaveCompactSummary(ctx, sessionID, summary, beforeTokens, afterTokens)
		}
		return nil
	}
	return a.memory.SetAPIMessages(messages)
}

func (a *Service) newCompactSummaryProvider(settings AppSettings, mode constants.WorkflowMode) services.SummaryProvider {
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
		systemPrompt: a.desktopSystemPrompt(settings, mode),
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

func compactMessagesForPromptBudget(messages []api.Message, tokenBudget int) []*services.CompactMessage {
	compactMessages := apiMessagesToCompactMessages(messages)
	if tokenBudget <= 0 || services.EstimateCompactMessages(compactMessages) <= tokenBudget {
		return compactMessages
	}

	start := len(messages)
	used := 0
	for i := len(messages) - 1; i >= 0; i-- {
		candidate := apiMessagesToCompactMessages([]api.Message{messages[i]})
		next := services.EstimateCompactMessages(candidate)
		if used+next > tokenBudget {
			break
		}
		used += next
		start = i
	}
	summary := localConversationSummary(messages[:start], services.DefaultCompactThresholdTokens, used)
	reduced := make([]api.Message, 0, 1+len(messages)-start)
	reduced = append(reduced, summaryMessageFromText(summary))
	reduced = append(reduced, messages[start:]...)
	return apiMessagesToCompactMessages(reduced)
}

func localFallbackCompactedMessages(prefix, recent []api.Message, beforeTokens int) ([]api.Message, int) {
	summary := localConversationSummary(prefix, beforeTokens, services.EstimateCompactMessages(apiMessagesToCompactMessages(recent)))
	out := make([]api.Message, 0, 1+len(recent))
	out = append(out, summaryMessageFromText(summary))
	out = append(out, recent...)
	afterTokens := services.EstimateCompactMessages(apiMessagesToCompactMessages(out))
	if afterTokens <= compactFallbackSummaryTokens && len(out) > 1 {
		return out, afterTokens
	}
	return enforceCompactFallbackBudget(out, compactFallbackSummaryTokens)
}

func enforceCompactFallbackBudget(messages []api.Message, maxTokens int) ([]api.Message, int) {
	if len(messages) <= 1 || maxTokens <= 0 {
		return messages, services.EstimateCompactMessages(apiMessagesToCompactMessages(messages))
	}
	out := []api.Message{messages[0]}
	used := services.EstimateCompactMessages(apiMessagesToCompactMessages(out))
	recent := make([]api.Message, 0, len(messages)-1)
	for i := len(messages) - 1; i >= 1; i-- {
		candidate := apiMessagesToCompactMessages([]api.Message{messages[i]})
		next := services.EstimateCompactMessages(candidate)
		if used+next > maxTokens {
			break
		}
		used += next
		recent = append(recent, messages[i])
	}
	ordered := make([]api.Message, 0, len(recent))
	for i := len(recent) - 1; i >= 0; i-- {
		ordered = append(ordered, recent[i])
	}
	// The tail is trimmed from the front, so its earliest kept message may be a
	// tool_result whose tool_use was dropped. Drop such leading orphans so the
	// persisted history stays valid.
	for len(ordered) > 0 && messageContainsToolResult(ordered[0]) {
		ordered = ordered[1:]
	}
	out = append(out, ordered...)
	return out, services.EstimateCompactMessages(apiMessagesToCompactMessages(out))
}

// toolPairSafeBoundary returns a prefix/recent split index at or before desired
// such that the last prefix message does not contain a tool_use whose
// tool_result would fall into the recent slice. It moves the boundary earlier
// (keeping whole tool round-trips verbatim in recent) and returns 0 when no safe
// split exists without an empty prefix (e.g. a malformed leading tool_use).
func toolPairSafeBoundary(messages []api.Message, desired int) int {
	b := desired
	if b > len(messages) {
		b = len(messages)
	}
	for b > 1 && messageContainsToolUse(messages[b-1]) {
		b--
	}
	if b >= 1 && messageContainsToolUse(messages[b-1]) {
		return 0
	}
	return b
}

func messageContainsToolUse(message api.Message) bool {
	for _, block := range message.Content {
		if block.Type == "tool_use" {
			return true
		}
	}
	return false
}

func messageContainsToolResult(message api.Message) bool {
	for _, block := range message.Content {
		if block.Type == "tool_result" {
			return true
		}
	}
	return false
}

func localFallbackSummaryText(messages []api.Message) string {
	if len(messages) == 0 {
		return ""
	}
	return messageText(messages[0])
}

func summaryMessageFromText(summary string) api.Message {
	return api.Message{
		Role: "user",
		Content: []api.ContentBlock{{
			Type: "text",
			Text: services.GetCompactUserSummaryMessage(summary, true, nil, true),
		}},
	}
}

func localConversationSummary(messages []api.Message, beforeTokens, preservedTokens int) string {
	var users, assistants, toolUses, toolResults, errors []string
	fileHits := map[string]int{}
	for _, message := range messages {
		for _, block := range message.Content {
			text := blockText(block)
			switch {
			case block.Type == "tool_use":
				toolUses = appendLimited(toolUses, fmt.Sprintf("%s %s", block.Name, compactJSON(block.Input)), 10)
			case block.Type == "tool_result":
				line := compactLine(text)
				if block.ToolUseID != "" {
					line = block.ToolUseID + ": " + line
				}
				toolResults = appendLimited(toolResults, line, 12)
				if strings.Contains(strings.ToLower(line), "error") || strings.Contains(strings.ToLower(line), "failed") {
					errors = appendLimited(errors, line, 8)
				}
			case strings.ToLower(message.Role) == "user" && strings.TrimSpace(text) != "":
				users = appendLimited(users, compactLine(text), 12)
			case strings.ToLower(message.Role) == "assistant" && strings.TrimSpace(text) != "":
				assistants = appendLimited(assistants, compactLine(text), 8)
			}
			collectPathHints(text, fileHits)
		}
	}

	var b strings.Builder
	b.WriteString("Summary:\n")
	b.WriteString("1. Primary Request and Intent:\n")
	writeBullets(&b, users, "- Earlier user request context was compacted locally because model-based compaction was unavailable.")
	b.WriteString("\n2. Assistant Progress and Decisions:\n")
	writeBullets(&b, assistants, "- Earlier assistant progress was compacted; continue from the preserved recent messages.")
	b.WriteString("\n3. Files and Code Sections:\n")
	writeBullets(&b, topPathHints(fileHits, 12), "- No specific file paths were retained in the compacted prefix.")
	b.WriteString("\n4. Tool Calls and Results:\n")
	combinedTools := append([]string{}, toolUses...)
	combinedTools = append(combinedTools, toolResults...)
	writeBullets(&b, combinedTools, "- Earlier tool outputs were summarized locally and large raw output was omitted.")
	b.WriteString("\n5. Errors and Fixes:\n")
	writeBullets(&b, errors, "- No explicit earlier errors were retained in the compacted prefix.")
	b.WriteString("\n6. Pending Tasks and Next Step:\n")
	b.WriteString("- Continue using the recent preserved messages as the source of truth.\n")
	b.WriteString("- Re-read exact files or rerun narrow commands if omitted raw output is needed.\n")
	fmt.Fprintf(&b, "\nCompaction metadata: before_tokens=%d, preserved_recent_tokens=%d, compacted_messages=%d.\n", beforeTokens, preservedTokens, len(messages))
	return services.FormatCompactSummary(services.TruncateToTokens(b.String(), compactFallbackSummaryTokens))
}

func writeBullets(builder *strings.Builder, items []string, fallback string) {
	if len(items) == 0 {
		builder.WriteString(fallback)
		builder.WriteByte('\n')
		return
	}
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		builder.WriteString("- ")
		builder.WriteString(item)
		builder.WriteByte('\n')
	}
}

func appendLimited(items []string, next string, limit int) []string {
	next = strings.TrimSpace(next)
	if next == "" {
		return items
	}
	for _, existing := range items {
		if existing == next {
			return items
		}
	}
	if len(items) >= limit {
		copy(items, items[1:])
		items[len(items)-1] = next
		return items
	}
	return append(items, next)
}

func compactLine(text string) string {
	text = strings.Join(strings.Fields(text), " ")
	return services.TruncateToTokens(text, 120, " ...")
}

func compactJSON(raw json.RawMessage) string {
	text := strings.TrimSpace(string(raw))
	if text == "" {
		return "{}"
	}
	return services.TruncateToTokens(text, 80, " ...")
}

func collectPathHints(text string, hits map[string]int) {
	for _, field := range strings.Fields(text) {
		candidate := strings.Trim(field, " \t\r\n,:;()[]{}<>\"'`")
		if !looksLikePath(candidate) {
			continue
		}
		hits[candidate]++
	}
}

func looksLikePath(value string) bool {
	if len(value) < 4 || strings.Contains(value, "://") {
		return false
	}
	return strings.Contains(value, "/") || strings.Contains(value, ".go") || strings.Contains(value, ".js") || strings.Contains(value, ".ts") || strings.Contains(value, ".md")
}

func topPathHints(hits map[string]int, limit int) []string {
	type pathHit struct {
		path  string
		count int
	}
	items := make([]pathHit, 0, len(hits))
	for path, count := range hits {
		items = append(items, pathHit{path: path, count: count})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].count == items[j].count {
			return items[i].path < items[j].path
		}
		return items[i].count > items[j].count
	})
	out := make([]string, 0, desktopMinInt(len(items), limit))
	for i := 0; i < len(items) && i < limit; i++ {
		out = append(out, fmt.Sprintf("%s (%d references)", items[i].path, items[i].count))
	}
	return out
}

func shrinkToolResultsForModelHistory(messages []api.Message, maxChars int) []api.Message {
	if maxChars <= 0 {
		return append([]api.Message(nil), messages...)
	}
	out := make([]api.Message, len(messages))
	for i, message := range messages {
		out[i] = message
		if len(message.Content) == 0 {
			continue
		}
		out[i].Content = append([]api.ContentBlock(nil), message.Content...)
		for j := range out[i].Content {
			block := &out[i].Content[j]
			if block.Type != "tool_result" {
				continue
			}
			block.Content = services.TruncateToolResultContentPreservingStructure(block.Content, maxChars)
		}
	}
	return out
}

func shouldCompactByToolHistory(messages []api.Message) bool {
	toolResults := 0
	toolChars := 0
	for _, message := range messages {
		for _, block := range message.Content {
			if block.Type != "tool_result" {
				continue
			}
			toolResults++
			toolChars += toolResultTriggerRuneCount(block)
			if toolResults >= compactToolResultCountThreshold || toolChars >= compactToolResultCharsThreshold {
				return true
			}
		}
	}
	return false
}

// toolResultTriggerRuneCount returns the length of the textual portion of a
// tool_result block. Image and document blocks (screenshots, PDFs) carry large
// base64 payloads whose raw length must not count toward the tool-history
// compaction trigger: doing so lets a single screenshot trip the char
// threshold and force compaction on every subsequent turn.
func toolResultTriggerRuneCount(block api.ContentBlock) int {
	if text := strings.TrimSpace(block.Text); text != "" {
		return len([]rune(block.Text))
	}
	switch content := block.Content.(type) {
	case nil:
		return 0
	case string:
		return len([]rune(content))
	default:
		data, err := json.Marshal(content)
		if err != nil {
			return 0
		}
		var blocks []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		}
		if err := json.Unmarshal(data, &blocks); err != nil {
			return len([]rune(string(data)))
		}
		total := 0
		for _, inner := range blocks {
			if inner.Type == "text" {
				total += len([]rune(inner.Text))
			}
		}
		return total
	}
}

func messageText(message api.Message) string {
	var parts []string
	for _, block := range message.Content {
		if text := blockText(block); strings.TrimSpace(text) != "" {
			parts = append(parts, text)
		}
	}
	return strings.TrimSpace(strings.Join(parts, "\n"))
}

func blockText(block api.ContentBlock) string {
	if strings.TrimSpace(block.Text) != "" {
		return block.Text
	}
	if text, ok := block.Content.(string); ok {
		return text
	}
	if block.Content != nil {
		data, _ := json.Marshal(block.Content)
		return string(data)
	}
	if len(block.Input) > 0 {
		return string(block.Input)
	}
	return ""
}

func desktopMinInt(value, max int) int {
	if value < max {
		return value
	}
	return max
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
