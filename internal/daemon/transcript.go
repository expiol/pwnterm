package daemon

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/expiol/pwnterm/internal/platform"
)

// TranscriptOptions supplies display metadata that is not stored on RunEvent.
// RunEvent itself remains the durable source of truth.
type TranscriptOptions struct {
	TaskID        string
	IssueKey      string
	AgentRunID    string
	AgentName     string
	Depth         int
	MaxToolOutput int
}

// ProjectRunTranscript projects the durable RunEvent log into the same
// LiveTurnEntry stream used by the live Web CLI. The projection is read-only:
// it never writes run state or replaces FoldSurface for resume.
func ProjectRunTranscript(events []platform.RunEvent, opts TranscriptOptions) []LiveTurnEntry {
	if len(events) == 0 {
		return nil
	}
	maxTool := opts.MaxToolOutput
	if maxTool <= 0 {
		maxTool = 4000
	}
	sorted := append([]platform.RunEvent(nil), events...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Seq < sorted[j].Seq })

	out := make([]LiveTurnEntry, 0, len(sorted))
	toolIndex := make(map[string]int)
	base := func(ev platform.RunEvent, id, kind string) LiveTurnEntry {
		return LiveTurnEntry{
			ID:         id,
			RunID:      ev.RunID,
			Seq:        ev.Seq,
			Kind:       kind,
			TaskID:     opts.TaskID,
			IssueKey:   opts.IssueKey,
			AgentRunID: opts.AgentRunID,
			AgentName:  opts.AgentName,
			Depth:      opts.Depth,
			Timestamp:  ev.Time,
		}
	}
	appendEntry := func(ev platform.RunEvent, id, kind, text string) {
		entry := base(ev, id, kind)
		entry.Text = text
		out = append(out, entry)
	}
	toolKey := func(ev platform.RunEvent, toolUseID string) string {
		id := strings.TrimSpace(toolUseID)
		if id == "" {
			id = "seq-" + strconv.FormatInt(ev.Seq, 10)
		}
		return ev.RunID + ":tool:" + id
	}

	for _, ev := range sorted {
		switch ev.Type {
		case platform.RunEventUserMessage:
			text, _ := transcriptMessageText(ev.Data)
			if strings.TrimSpace(text) == "" {
				continue
			}
			appendEntry(ev, fmt.Sprintf("%s:seq:%d:user", ev.RunID, ev.Seq), "user", text)
		case platform.RunEventAssistantMessage:
			text, thinking := transcriptAssistantParts(ev.Data)
			if strings.TrimSpace(thinking) != "" {
				appendEntry(ev, fmt.Sprintf("%s:seq:%d:thinking", ev.RunID, ev.Seq), "thinking", thinking)
			}
			if strings.TrimSpace(text) != "" {
				appendEntry(ev, fmt.Sprintf("%s:seq:%d:assistant", ev.RunID, ev.Seq), "assistant", text)
			}
		case platform.RunEventToolCall:
			call := transcriptToolCallFrom(ev.Data)
			id := toolKey(ev, call.ToolUseID)
			entry := base(ev, id, "tool")
			entry.ToolName = call.ToolName
			entry.ToolInput = call.RawInput
			entry.Streaming = true
			if idx, ok := toolIndex[id]; ok {
				out[idx] = entry
			} else {
				toolIndex[id] = len(out)
				out = append(out, entry)
			}
		case platform.RunEventToolResult:
			res := transcriptToolResultFrom(ev.Data)
			id := toolKey(ev, res.ToolUseID)
			entry := base(ev, id, "tool")
			entry.ToolName = res.ToolName
			entry.ToolOutput = truncateTranscriptText(res.Content, maxTool)
			entry.IsError = res.IsError
			entry.DurationMs = res.DurationMs
			entry.Streaming = false
			if idx, ok := toolIndex[id]; ok {
				existing := out[idx]
				if entry.ToolName == "" {
					entry.ToolName = existing.ToolName
				}
				if entry.ToolInput == "" {
					entry.ToolInput = existing.ToolInput
				}
				// Preserve the original tool-call timestamp so a long-running
				// tool stays at its position in the timeline.
				if !existing.Timestamp.IsZero() {
					entry.Timestamp = existing.Timestamp
				}
				out[idx] = entry
			} else {
				toolIndex[id] = len(out)
				out = append(out, entry)
			}
		case platform.RunEventCompactionEnd:
			text := transcriptCompactionText(ev.Data)
			appendEntry(ev, fmt.Sprintf("%s:seq:%d:compaction", ev.RunID, ev.Seq), "system", text)
		case platform.RunEventRefusal:
			if text := transcriptRefusalText(ev.Data); strings.TrimSpace(text) != "" {
				appendEntry(ev, fmt.Sprintf("%s:seq:%d:refusal", ev.RunID, ev.Seq), "system", "Refusal: "+text)
			}
		}
	}
	return out
}

func transcriptMessageText(data string) (text, thinking string) {
	var payload struct {
		Message struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		} `json:"message"`
	}
	if json.Unmarshal([]byte(data), &payload) != nil {
		return "", ""
	}
	return transcriptContentParts(payload.Message.Content)
}

func transcriptAssistantParts(data string) (text, thinking string) {
	return transcriptMessageText(data)
}

func transcriptContentParts(raw json.RawMessage) (text, thinking string) {
	if len(raw) == 0 {
		return "", ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s, ""
	}
	var blocks []struct {
		Type     string `json:"type"`
		Text     string `json:"text"`
		Thinking string `json:"thinking"`
	}
	if json.Unmarshal(raw, &blocks) != nil {
		return "", ""
	}
	var texts, thinks []string
	for _, block := range blocks {
		switch strings.ToLower(strings.TrimSpace(block.Type)) {
		case "thinking":
			if strings.TrimSpace(block.Thinking) != "" {
				thinks = append(thinks, block.Thinking)
			}
		case "text":
			if strings.TrimSpace(block.Text) != "" {
				texts = append(texts, block.Text)
			}
		}
	}
	return strings.Join(texts, "\n\n"), strings.Join(thinks, "\n\n")
}

type transcriptToolCall struct {
	ToolUseID string
	ToolName  string
	RawInput  string
}

func transcriptToolCallFrom(data string) transcriptToolCall {
	var raw struct {
		ToolUseID string          `json:"tool_use_id"`
		ToolName  string          `json:"tool_name"`
		RawInput  json.RawMessage `json:"raw_input"`
		Input     json.RawMessage `json:"input"`
	}
	if json.Unmarshal([]byte(data), &raw) != nil {
		return transcriptToolCall{}
	}
	input := transcriptRawString(raw.RawInput)
	if input == "" {
		input = transcriptRawString(raw.Input)
	}
	return transcriptToolCall{ToolUseID: raw.ToolUseID, ToolName: raw.ToolName, RawInput: input}
}

type transcriptToolResult struct {
	ToolUseID  string
	ToolName   string
	Content    string
	IsError    bool
	DurationMs int64
}

func transcriptToolResultFrom(data string) transcriptToolResult {
	var raw struct {
		ToolUseID  string          `json:"tool_use_id"`
		ToolName   string          `json:"tool_name"`
		IsError    bool            `json:"is_error"`
		DurationMs int64           `json:"duration_ms"`
		Block      json.RawMessage `json:"block"`
	}
	if json.Unmarshal([]byte(data), &raw) != nil {
		return transcriptToolResult{}
	}
	content := transcriptRawString(raw.Block)
	duration := raw.DurationMs
	var block struct {
		Content    json.RawMessage `json:"content"`
		DurationMs int64           `json:"duration_ms"`
	}
	if json.Unmarshal(raw.Block, &block) == nil {
		if block.Content != nil {
			content = transcriptRawString(block.Content)
		}
		if block.DurationMs > 0 {
			duration = block.DurationMs
		}
	}
	return transcriptToolResult{
		ToolUseID: raw.ToolUseID, ToolName: raw.ToolName,
		Content: content, IsError: raw.IsError, DurationMs: duration,
	}
}

func transcriptRawString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var block struct {
		Content string `json:"content"`
		Text    string `json:"text"`
	}
	if json.Unmarshal(raw, &block) == nil {
		if block.Content != "" {
			return block.Content
		}
		if block.Text != "" {
			return block.Text
		}
	}
	return string(raw)
}

func transcriptCompactionText(data string) string {
	var raw struct {
		BeforeTokens int    `json:"before_tokens"`
		AfterTokens  int    `json:"after_tokens"`
		Reason       string `json:"reason"`
	}
	if json.Unmarshal([]byte(data), &raw) == nil && (raw.BeforeTokens > 0 || raw.AfterTokens > 0) {
		text := fmt.Sprintf("Context compacted: %d → %d tokens", raw.BeforeTokens, raw.AfterTokens)
		if strings.TrimSpace(raw.Reason) != "" {
			text += " (" + raw.Reason + ")"
		}
		return text
	}
	return "Context compacted"
}

func transcriptRefusalText(data string) string {
	var raw struct {
		Message string `json:"message"`
		Reason  string `json:"reason"`
	}
	if json.Unmarshal([]byte(data), &raw) != nil {
		return ""
	}
	if strings.TrimSpace(raw.Message) != "" {
		return raw.Message
	}
	return raw.Reason
}

func truncateTranscriptText(value string, maxRunes int) string {
	if maxRunes <= 0 {
		maxRunes = 4000
	}
	value = strings.TrimSpace(value)
	runes := []rune(value)
	if len(runes) <= maxRunes {
		return value
	}
	return string(runes[:maxRunes]) + "\n…[truncated in live preview]"
}

// TranscriptEntriesForRun is a convenience wrapper used by the Web/CLI
// transcript readers. It projects one run's events without touching run state.
func TranscriptEntriesForRun(events []platform.RunEvent, taskID, issueKey string) []LiveTurnEntry {
	return ProjectRunTranscript(events, TranscriptOptions{TaskID: taskID, IssueKey: issueKey})
}
