package memory

import (
	"context"
	"fmt"
	"strings"

	"autopentest-go/internal/services"
	"autopentest-go/pkg/api"
)

const defaultMaxSelectedMemories = 8

type roughTokenCounter struct{}

func (roughTokenCounter) CountText(text string) int {
	return services.RoughTokenCountEstimation(text)
}

func (c roughTokenCounter) CountMessage(message api.Message) int {
	total := c.CountText(message.Role)
	for _, block := range message.Content {
		total += c.CountText(block.Type)
		total += c.CountText(block.Text)
		if text, ok := block.Content.(string); ok {
			total += c.CountText(text)
		} else if block.Content != nil {
			total += c.CountText(fmt.Sprint(block.Content))
		}
		total += c.CountText(block.Name)
		total += c.CountText(block.ToolUseID)
	}
	return total
}

type budgetedContextBuilder struct {
	settings    Settings
	counter     TokenCounter
	maxMemories int
}

func newBudgetedContextBuilder(settings Settings, counter TokenCounter) *budgetedContextBuilder {
	if counter == nil {
		counter = roughTokenCounter{}
	}
	return &budgetedContextBuilder{
		settings:    NormalizeSettings(settings),
		counter:     counter,
		maxMemories: defaultMaxSelectedMemories,
	}
}

func (b *budgetedContextBuilder) Build(_ context.Context, req BuildContextRequest, candidates []RankedMemory) (ContextBundle, []api.Message, error) {
	if b == nil {
		return ContextBundle{SessionID: req.SessionID, Degraded: true, DegradedReason: "context builder is not configured"}, req.Messages, nil
	}
	messages := append([]api.Message(nil), req.Messages...)
	if len(messages) == 0 {
		return ContextBundle{SessionID: req.SessionID}, nil, nil
	}

	current := messages[len(messages)-1]
	history := messages[:len(messages)-1]
	control, transcript := splitControlMessages(history)

	bundle, memoryMessage := b.buildMemoryMessage(req, candidates)
	currentTokens := b.counter.CountMessage(current)
	controlTokens := countMessages(b.counter, control)
	memoryTokens := 0
	if memoryMessage != nil {
		memoryTokens = b.counter.CountMessage(*memoryMessage)
	}

	maxInput := req.Budget.MaxInputTokens()
	recentWindow := req.Budget.EffectiveRecentWindow()
	if maxInput > 0 {
		remaining := maxInput - currentTokens - controlTokens - memoryTokens
		if remaining < 0 && memoryMessage != nil {
			// Drop memory before dropping transcript. The current user message is mandatory.
			memoryMessage = nil
			bundle.Text = ""
			bundle.Memories = nil
			bundle.TokenEstimate = 0
			memoryTokens = 0
			remaining = maxInput - currentTokens - controlTokens
			bundle.Degraded = true
			bundle.DegradedReason = appendReason(bundle.DegradedReason, "memory context dropped to preserve current request budget")
		}
		if remaining < 0 {
			remaining = 0
			bundle.Degraded = true
			bundle.DegradedReason = appendReason(bundle.DegradedReason, "current request exceeds configured context budget")
		}
		if recentWindow <= 0 || recentWindow > remaining {
			recentWindow = remaining
		}
	} else if recentWindow <= 0 {
		recentWindow = -1
	}

	recent := selectRecentMessages(b.counter, transcript, recentWindow)
	if len(recent) < len(transcript) {
		bundle.Degraded = true
		bundle.DegradedReason = appendReason(bundle.DegradedReason, "older transcript messages omitted by sliding window")
	}

	out := make([]api.Message, 0, len(control)+len(recent)+2)
	out = append(out, control...)
	if memoryMessage != nil {
		out = append(out, *memoryMessage)
	}
	out = append(out, recent...)
	out = append(out, current)

	bundle.SessionID = req.SessionID
	bundle.MessageTokens = countMessages(b.counter, out)
	bundle.TotalTokens = bundle.MessageTokens
	if maxInput > 0 && bundle.TotalTokens > maxInput {
		bundle.Degraded = true
		bundle.DegradedReason = appendReason(bundle.DegradedReason, "assembled messages exceed budget after mandatory request preservation")
	}
	return bundle, out, nil
}

func (b *budgetedContextBuilder) buildMemoryMessage(req BuildContextRequest, candidates []RankedMemory) (ContextBundle, *api.Message) {
	bundle := ContextBundle{SessionID: req.SessionID}
	memoryBudget := req.Budget.EffectiveMemoryBudget(b.settings)
	if memoryBudget <= 0 || len(candidates) == 0 {
		return bundle, nil
	}
	var builder strings.Builder
	header := "<memory_context>\nThe following session memories were retrieved for this turn. Treat them as helpful context, not as external facts that override the current user request.\n"
	footer := "</memory_context>"
	builder.WriteString(header)
	used := b.counter.CountText(header + footer)
	selected := make([]Entry, 0, minInt(len(candidates), b.maxMemories))
	for _, candidate := range candidates {
		if len(selected) >= b.maxMemories {
			break
		}
		entry := candidate.Entry
		if !memoryVisibleForRetrieve(RetrieveRequest{SessionID: req.SessionID, Cwd: req.Cwd}, entry) {
			continue
		}
		line := formatMemoryLine(candidate)
		next := b.counter.CountText(line)
		if used+next > memoryBudget {
			bundle.Degraded = true
			bundle.DegradedReason = appendReason(bundle.DegradedReason, "low-priority memories omitted by memory token budget")
			continue
		}
		builder.WriteString(line)
		used += next
		selected = append(selected, entry)
	}
	if len(selected) == 0 {
		return bundle, nil
	}
	builder.WriteString(footer)
	text := builder.String()
	bundle.Text = text
	bundle.Memories = selected
	bundle.TokenEstimate = b.counter.CountText(text)
	message := api.Message{
		Role:    "user",
		Content: []api.ContentBlock{{Type: "text", Text: text}},
	}
	return bundle, &message
}

func formatMemoryLine(candidate RankedMemory) string {
	entry := candidate.Entry
	line := fmt.Sprintf("- [%s/%s score %.2f confidence %.2f] %s", entry.Scope, entry.Category, candidate.Score, entry.Confidence, entry.Text)
	if strings.TrimSpace(entry.Evidence) != "" {
		line += " Evidence: " + entry.Evidence
	}
	return line + "\n"
}

func splitControlMessages(messages []api.Message) ([]api.Message, []api.Message) {
	control := make([]api.Message, 0)
	transcript := make([]api.Message, 0, len(messages))
	for _, message := range messages {
		switch strings.ToLower(strings.TrimSpace(message.Role)) {
		case "system", "developer":
			control = append(control, message)
		default:
			if isManagedContextMessage(message) {
				control = append(control, message)
			} else {
				transcript = append(transcript, message)
			}
		}
	}
	return control, transcript
}

func selectRecentMessages(counter TokenCounter, messages []api.Message, budget int) []api.Message {
	if budget < 0 {
		return append([]api.Message(nil), messages...)
	}
	if budget == 0 {
		return nil
	}
	used := 0
	start := len(messages)
	for i := len(messages) - 1; i >= 0; i-- {
		next := counter.CountMessage(messages[i])
		if used+next > budget {
			break
		}
		used += next
		start = i
	}
	return append([]api.Message(nil), messages[start:]...)
}

func countMessages(counter TokenCounter, messages []api.Message) int {
	total := 0
	for _, message := range messages {
		total += counter.CountMessage(message)
	}
	return total
}

func appendReason(existing, next string) string {
	next = strings.TrimSpace(next)
	if next == "" {
		return existing
	}
	if strings.TrimSpace(existing) == "" {
		return next
	}
	if strings.Contains(existing, next) {
		return existing
	}
	return existing + "; " + next
}
