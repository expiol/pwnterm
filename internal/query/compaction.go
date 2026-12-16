package query

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"

	"autopentest-go/internal/types"
)

// Context management defaults. A character budget is used instead of a model
// tokenizer so the same guard works for every provider and local model. The
// conservative default keeps a typical 32k-token window comfortable; operators
// can raise it with AUTOPENTEST_CONTEXT_CHARS for larger-context models.
const (
	DefaultContextCharBudget = 300000
	compactionSummaryMax     = 12000
	minCompactTargetChars    = 2048
)

// CompactionStats describes one context-compaction pass.
type CompactionStats struct {
	Compacted       bool
	BeforeMessages  int
	AfterMessages   int
	RemovedMessages int
	BeforeChars     int
	AfterChars      int
}

// ContextBudgetChars returns the configured context character budget.
// Precedence: explicit override > AUTOPENTEST_CONTEXT_CHARS > default.
func ContextBudgetChars(override int) int {
	if override > 0 {
		return override
	}
	if parsed, ok := parseContextCharsEnv(); ok {
		return parsed
	}
	return DefaultContextCharBudget
}

func parseContextCharsEnv() (int, bool) {
	raw := strings.TrimSpace(os.Getenv("AUTOPENTEST_CONTEXT_CHARS"))
	if raw == "" {
		return 0, false
	}
	parsed, err := strconv.Atoi(raw)
	if err != nil || parsed < 2000 {
		return 0, false
	}
	return parsed, true
}

// EstimateMessagesChars estimates the serialized character size of messages.
// It intentionally counts decoded text/output rather than base64 image payloads
// so a screenshot does not immediately trigger compaction.
func EstimateMessagesChars(messages []types.Message) int {
	total := 0
	for _, msg := range messages {
		total += len(msg.Role) + 16
		var blocks []map[string]any
		if err := json.Unmarshal(msg.Content, &blocks); err != nil {
			total += utf8.RuneCountInString(string(msg.Content))
			continue
		}
		for _, block := range blocks {
			total += estimateContentBlockChars(block)
		}
	}
	return total
}

func estimateContentBlockChars(block map[string]any) int {
	total := 16
	if text, ok := block["text"].(string); ok {
		total += utf8.RuneCountInString(text)
	}
	if content, ok := block["content"]; ok {
		switch v := content.(type) {
		case string:
			total += utf8.RuneCountInString(v)
		case []any:
			for _, item := range v {
				if m, ok := item.(map[string]any); ok {
					if m["type"] == "image" {
						total += 128
						continue
					}
					if text, ok := m["text"].(string); ok {
						total += utf8.RuneCountInString(text)
						continue
					}
					total += 64
				}
			}
		default:
			total += 64
		}
	}
	if input, ok := block["input"]; ok {
		if raw, err := json.Marshal(input); err == nil {
			total += len(raw)
		}
	}
	if name, ok := block["name"].(string); ok {
		total += len(name)
	}
	return total
}

// EstimateContextChars estimates the full request size including system prompt.
func EstimateContextChars(systemPrompt string, messages []types.Message) int {
	return utf8.RuneCountInString(systemPrompt) + EstimateMessagesChars(messages) + 64
}

func isToolResultMessage(msg types.Message) bool {
	var blocks []map[string]any
	if err := json.Unmarshal(msg.Content, &blocks); err != nil {
		return false
	}
	for _, block := range blocks {
		if block["type"] == "tool_result" {
			return true
		}
	}
	return false
}

// allowedCompactionCut reports whether messages[cut:] is a valid provider
// sequence. A cut before a tool_result would orphan it from its tool_use, so
// cut points are normal user messages or assistant messages.
func allowedCompactionCut(messages []types.Message, cut int) bool {
	if cut <= 0 || cut >= len(messages) {
		return false
	}
	if messages[cut].Role == "assistant" {
		return true
	}
	return messages[cut].Role == "user" && !isToolResultMessage(messages[cut])
}

// compactMessages deterministicly replaces the oldest messages with a compact
// summary while preserving the most recent complete tool-call sequence.
func compactMessages(messages []types.Message, targetChars int) ([]types.Message, CompactionStats) {
	beforeChars := EstimateMessagesChars(messages)
	stats := CompactionStats{
		BeforeMessages: len(messages),
		BeforeChars:    beforeChars,
		AfterMessages:  len(messages),
		AfterChars:     beforeChars,
	}
	if len(messages) <= 1 || targetChars < 512 {
		return messages, stats
	}
	if beforeChars <= targetChars {
		return messages, stats
	}

	// Precompute per-message character sizes so each candidate tail can be
	// measured without re-scanning the whole history.
	sizes := make([]int, len(messages))
	for i, msg := range messages {
		sizes[i] = EstimateMessagesChars([]types.Message{msg})
	}
	tailChars := 0
	bestCut := -1
	for i := len(messages) - 1; i > 0; i-- {
		tailChars += sizes[i]
		if !allowedCompactionCut(messages, i) {
			continue
		}
		// Reserve room for the summary inside the target budget.
		reserve := compactionSummaryMax
		if targetChars/6 < reserve {
			reserve = targetChars / 6
		}
		if reserve < 256 {
			reserve = 256
		}
		if tailChars+reserve <= targetChars {
			bestCut = i
		}
	}
	if bestCut < 0 {
		// No cut fit the budget. Prefer the latest valid cut (keeping the most
		// recent tool sequence) even if it slightly exceeds the target.
		for i := len(messages) - 1; i > 0; i-- {
			if allowedCompactionCut(messages, i) {
				bestCut = i
				break
			}
		}
	}
	if bestCut <= 0 {
		return messages, stats
	}

	dropped := messages[:bestCut]
	tail := append([]types.Message(nil), messages[bestCut:]...)
	reserve := compactionSummaryMax
	if targetChars/6 < reserve {
		reserve = targetChars / 6
	}
	if reserve < 256 {
		reserve = 256
	}
	summary := buildCompactionSummary(dropped, reserve)
	summaryMsg := types.Message{Role: "user", Content: mustMarshalJSON([]map[string]string{{"type": "text", "text": summary}})}
	var out []types.Message
	if len(tail) > 0 && tail[0].Role == "user" && !isToolResultMessage(tail[0]) {
		// Avoid adjacent user messages: merge the summary into the surviving
		// user message's content blocks.
		out = append(out, mergeUserMessages(summaryMsg, tail[0]))
		out = append(out, tail[1:]...)
	} else {
		out = append(out, summaryMsg)
		out = append(out, tail...)
	}
	stats.Compacted = true
	stats.AfterMessages = len(out)
	stats.RemovedMessages = len(messages) - len(out)
	stats.AfterChars = EstimateMessagesChars(out)
	return out, stats
}

// buildCompactionSummary keeps the most recent dropped messages first and drops
// the oldest lines when the reserve is exhausted, then restores chronological
// ordering. The summary tells the model to re-read workspace state when exact
// details are needed.
func buildCompactionSummary(dropped []types.Message, maxChars int) string {
	header := fmt.Sprintf("[context compacted] %d earlier messages were condensed to save context. Workspace state (task, assets, findings, intents) is authoritative; re-run tools if exact details are required.\n", len(dropped))
	remaining := maxChars - utf8.RuneCountInString(header)
	if remaining < 128 {
		return truncateRunes(header, maxChars)
	}
	var lines []string
	omitted := 0
	anchor := ""
	if len(dropped) > 0 {
		anchor = summarizeMessage(dropped[0])
	}
	// Preserve the earliest request/goal as an anchor even when the summary is
	// tight; recent dropped messages fill the remaining budget.
	if anchor != "" {
		if utf8.RuneCountInString(anchor)+1 <= remaining {
			remaining -= utf8.RuneCountInString(anchor) + 1
		} else {
			anchor = ""
		}
	}
	for i := len(dropped) - 1; i >= 1; i-- {
		line := summarizeMessage(dropped[i])
		if line == "" || line == anchor {
			continue
		}
		if utf8.RuneCountInString(line)+1 > remaining {
			omitted++
			if len(lines) >= 2 {
				break
			}
			continue
		}
		lines = append(lines, line)
		remaining -= utf8.RuneCountInString(line) + 1
	}
	var b strings.Builder
	b.WriteString(header)
	if anchor != "" {
		b.WriteString(anchor)
		b.WriteByte('\n')
	}
	if omitted > 0 {
		fmt.Fprintf(&b, "- ... %d older message(s) omitted ...\n", omitted)
	}
	for i := len(lines) - 1; i >= 0; i-- {
		b.WriteString(lines[i])
		b.WriteByte('\n')
	}
	return truncateRunes(b.String(), maxChars)
}

func summarizeMessage(msg types.Message) string {
	var blocks []map[string]any
	if err := json.Unmarshal(msg.Content, &blocks); err != nil {
		text := strings.TrimSpace(string(msg.Content))
		if text == "" {
			return ""
		}
		return fmt.Sprintf("- %s: %s", msg.Role, truncateRunes(text, 220))
	}
	parts := make([]string, 0, 2)
	for _, block := range blocks {
		switch block["type"] {
		case "text":
			if text, ok := block["text"].(string); ok && strings.TrimSpace(text) != "" {
				parts = append(parts, strings.TrimSpace(text))
			}
		case "tool_use":
			name, _ := block["name"].(string)
			args := ""
			if input, ok := block["input"]; ok {
				if raw, err := json.Marshal(input); err == nil {
					args = string(raw)
				}
			}
			parts = append(parts, fmt.Sprintf("tool_use %s(%s)", name, truncateRunes(args, 160)))
		case "tool_result":
			content := ""
			switch v := block["content"].(type) {
			case string:
				content = v
			default:
				if raw, err := json.Marshal(v); err == nil {
					content = string(raw)
				}
			}
			parts = append(parts, "tool_result: "+truncateRunes(strings.TrimSpace(content), 180))
		case "image":
			parts = append(parts, "[image]")
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return fmt.Sprintf("- %s: %s", msg.Role, truncateRunes(strings.Join(parts, " | "), 420))
}

func mergeUserMessages(summary, user types.Message) types.Message {
	var summaryBlocks []map[string]any
	var userBlocks []map[string]any
	if err := json.Unmarshal(summary.Content, &summaryBlocks); err != nil {
		return summary
	}
	if err := json.Unmarshal(user.Content, &userBlocks); err != nil {
		return summary
	}
	merged := append(summaryBlocks, userBlocks...)
	return types.Message{Role: "user", Content: mustMarshalJSON(merged)}
}

func truncateRunes(value string, limit int) string {
	if limit <= 0 || utf8.RuneCountInString(value) <= limit {
		return value
	}
	runes := []rune(value)
	return string(runes[:limit]) + "…"
}

// maybeCompact compacts history when it exceeds the configured context budget.
func (e *QueryEngine) maybeCompact(systemPrompt string) CompactionStats {
	if e.config.DisableCompaction {
		return CompactionStats{}
	}
	budget := ContextBudgetChars(e.config.ContextBudgetChars)
	msgs := e.snapshotMessages()
	if EstimateContextChars(systemPrompt, msgs) <= budget {
		return CompactionStats{}
	}
	// Leave headroom for the system prompt inside the message budget.
	messageBudget := budget - utf8.RuneCountInString(systemPrompt) - 256
	if messageBudget < minCompactTargetChars {
		messageBudget = minCompactTargetChars
	}
	compacted, stats := compactMessages(msgs, messageBudget)
	if !stats.Compacted {
		return stats
	}
	e.mu.Lock()
	e.mutableMessages = compacted
	e.compactionCount++
	e.lastCompaction = stats
	e.mu.Unlock()
	return stats
}

// CompactNow forces a half-size compaction pass regardless of the current
// budget. It backs the /compact slash command.
func (e *QueryEngine) CompactNow() CompactionStats {
	msgs := e.snapshotMessages()
	budget := ContextBudgetChars(e.config.ContextBudgetChars)
	current := EstimateMessagesChars(msgs)
	target := current / 2
	if target > budget {
		target = budget
	}
	if target < minCompactTargetChars {
		target = minCompactTargetChars
	}
	compacted, stats := compactMessages(msgs, target)
	if !stats.Compacted {
		return stats
	}
	e.mu.Lock()
	e.mutableMessages = compacted
	e.compactionCount++
	e.lastCompaction = stats
	e.mu.Unlock()
	return stats
}

// ContextStatus is a read-only snapshot for the /context command.
type ContextStatus struct {
	Messages       int
	Chars          int
	BudgetChars    int
	Compactions    int
	LastCompaction CompactionStats
	Percent        int
}

// ContextStatus reports current context occupancy.
func (e *QueryEngine) ContextStatus() ContextStatus {
	msgs := e.snapshotMessages()
	chars := EstimateMessagesChars(msgs)
	budget := ContextBudgetChars(e.config.ContextBudgetChars)
	e.mu.RLock()
	compactions := e.compactionCount
	last := e.lastCompaction
	e.mu.RUnlock()
	percent := 0
	if budget > 0 {
		percent = chars * 100 / budget
	}
	return ContextStatus{
		Messages:       len(msgs),
		Chars:          chars,
		BudgetChars:    budget,
		Compactions:    compactions,
		LastCompaction: last,
		Percent:        percent,
	}
}
