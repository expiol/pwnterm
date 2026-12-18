package api

import (
	"strings"

	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/services"
)

// repairAnthropicToolPairs rewrites a message list so every assistant tool_use
// is answered by a tool_result and every tool_result answers a real tool_use.
// Compaction and sliding-window trimming can sever these pairs, and Anthropic
// rejects such histories with a 400. Orphan tool_result blocks (no matching
// tool_use) are downgraded to text so their content is preserved; unanswered
// tool_use blocks get a synthetic tool_result so the message shape stays valid.
// The OpenAI path performs the equivalent repair in convertToOpenAIMessages, so
// this is only wired into the Anthropic transport.
func repairAnthropicToolPairs(messages []Message) []Message {
	out := make([]Message, 0, len(messages)+1)
	var pending []string
	pendingSet := map[string]bool{}
	answered := map[string]bool{}
	var combined []ContentBlock
	combining := false

	reset := func() {
		pending = nil
		pendingSet = map[string]bool{}
		answered = map[string]bool{}
		combined = nil
		combining = false
	}
	// flushPending emits the accumulated user tool_result turn, synthesizing
	// placeholder results for any tool_use that was never answered.
	flushPending := func() {
		if len(pending) == 0 && !combining {
			return
		}
		blocks := make([]ContentBlock, 0, len(combined)+len(pending))
		blocks = append(blocks, combined...)
		for _, id := range pending {
			if !answered[id] {
				blocks = append(blocks, syntheticToolResult(id))
			}
		}
		if len(blocks) > 0 {
			out = append(out, Message{Role: "user", Content: blocks})
		}
		reset()
	}

	for _, msg := range messages {
		if strings.EqualFold(strings.TrimSpace(msg.Role), "assistant") {
			// Unanswered tool_use from a prior assistant turn must be resolved
			// before another assistant turn begins.
			flushPending()
			// Anthropic's Messages API requires a cryptographic `signature` on any
			// `thinking` block sent back in history. Strip unsigned thinking blocks
			// (e.g. produced by DeepSeek/Ollama earlier in the session before a
			// mid-session `/model claude-...` switch) so Anthropic never 400s.
			filtered := make([]ContentBlock, 0, len(msg.Content))
			for _, block := range msg.Content {
				if block.Type == "thinking" && strings.TrimSpace(block.Signature) == "" {
					continue
				}
				filtered = append(filtered, block)
			}
			if len(filtered) == 0 {
				continue
			}
			msg.Content = filtered
			out = append(out, msg)
			for _, block := range msg.Content {
				if block.Type == "tool_use" && block.ID != "" && !pendingSet[block.ID] {
					pendingSet[block.ID] = true
					pending = append(pending, block.ID)
				}
			}
			continue
		}

		if len(pending) == 0 {
			out = append(out, downgradeOrphanToolResults(msg))
			continue
		}

		hasToolResult := false
		for _, block := range msg.Content {
			if block.Type == "tool_result" {
				hasToolResult = true
				break
			}
		}
		if !hasToolResult {
			// A new user message without tool results ends the tool-result turn;
			// synthesize any missing answers first.
			flushPending()
			out = append(out, downgradeOrphanToolResults(msg))
			continue
		}

		// Anthropic requires all tool_result blocks for parallel tool_use calls
		// to live in the SAME user message, immediately after the assistant
		// message. The engine may emit one user message per result, so collect
		// consecutive tool-result messages until every pending tool_use is
		// answered (or the turn boundary ends).
		combining = true
		for _, block := range msg.Content {
			if block.Type != "tool_result" {
				combined = append(combined, block)
				continue
			}
			if pendingSet[block.ToolUseID] && !answered[block.ToolUseID] {
				answered[block.ToolUseID] = true
				combined = append(combined, block)
			} else {
				combined = append(combined, orphanToolResultToText(block))
			}
		}
		allAnswered := true
		for _, id := range pending {
			if !answered[id] {
				allAnswered = false
				break
			}
		}
		if allAnswered {
			flushPending()
		}
	}
	flushPending()
	return out
}

func syntheticToolResult(toolUseID string) ContentBlock {
	return ContentBlock{Type: "tool_result", ToolUseID: toolUseID, Content: constants.SyntheticToolResultPlaceholder}
}

// downgradeOrphanToolResults converts any tool_result block in a message with
// no outstanding tool_use into a text block, so a severed pair does not reach
// the provider as an orphan.
func downgradeOrphanToolResults(msg Message) Message {
	hasToolResult := false
	for _, block := range msg.Content {
		if block.Type == "tool_result" {
			hasToolResult = true
			break
		}
	}
	if !hasToolResult {
		return msg
	}
	newContent := make([]ContentBlock, 0, len(msg.Content))
	for _, block := range msg.Content {
		if block.Type == "tool_result" {
			newContent = append(newContent, orphanToolResultToText(block))
			continue
		}
		newContent = append(newContent, block)
	}
	return Message{Role: msg.Role, Content: newContent}
}

func orphanToolResultToText(block ContentBlock) ContentBlock {
	text := stringifyContent(block.Content)
	var b strings.Builder
	b.WriteString("[tool result")
	if strings.TrimSpace(block.ToolUseID) != "" {
		b.WriteString(" for ")
		b.WriteString(block.ToolUseID)
	}
	b.WriteString("]")
	if strings.TrimSpace(text) != "" {
		b.WriteString("\n")
		b.WriteString(text)
	}
	return ContentBlock{Type: "text", Text: services.TruncateToolResultContent(b.String(), 0)}
}

func sanitizeToolResultsForProvider(messages []Message) []Message {
	out := make([]Message, len(messages))
	for i, message := range messages {
		out[i] = message
		if len(message.Content) == 0 {
			continue
		}
		out[i].Content = append([]ContentBlock(nil), message.Content...)
		toolResultCount := 0
		for _, block := range out[i].Content {
			if block.Type == "tool_result" {
				toolResultCount++
			}
		}
		perBlockLimit := services.ToolResultPerBlockLimit(toolResultCount)
		for j := range out[i].Content {
			if out[i].Content[j].Type == "tool_result" {
				out[i].Content[j].Content = services.TruncateToolResultContentPreservingStructure(out[i].Content[j].Content, perBlockLimit)
			}
		}
	}
	return out
}
