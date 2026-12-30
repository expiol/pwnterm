package daemon

import (
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
)

func transcriptTestEvents() []platform.RunEvent {
	t0 := time.Date(2026, 12, 30, 8, 0, 0, 0, time.UTC)
	return []platform.RunEvent{
		{RunID: "run_t", Seq: 1, Type: platform.RunEventStarted, Time: t0, Data: `{"model":"deepseek-flash"}`},
		{RunID: "run_t", Seq: 2, Type: platform.RunEventUserMessage, Time: t0.Add(time.Second), Data: `{"message":{"role":"user","content":[{"type":"text","text":"hello"}]}}`},
		{RunID: "run_t", Seq: 3, Type: platform.RunEventAssistantMessage, Time: t0.Add(2 * time.Second), Data: `{"message":{"role":"assistant","content":[{"type":"thinking","thinking":"plan"},{"type":"text","text":"hi"}]}}`},
		{RunID: "run_t", Seq: 4, Type: platform.RunEventToolCall, Time: t0.Add(3 * time.Second), Data: `{"tool_use_id":"tu1","tool_name":"configure_runtime","raw_input":"{\"action\":\"status\"}"}`},
		{RunID: "run_t", Seq: 5, Type: platform.RunEventToolResult, Time: t0.Add(4 * time.Second), Data: `{"tool_use_id":"tu1","tool_name":"configure_runtime","is_error":false,"block":{"content":"status ok"}}`},
		{RunID: "run_t", Seq: 6, Type: platform.RunEventCompactionEnd, Time: t0.Add(5 * time.Second), Data: `{"before_tokens":100,"after_tokens":40,"reason":"auto"}`},
		{RunID: "run_t", Seq: 7, Type: platform.RunEventRefusal, Time: t0.Add(6 * time.Second), Data: `{"message":"policy refusal"}`},
	}
}

func TestProjectRunTranscriptBuildsLiveEntriesFromRunEvents(t *testing.T) {
	entries := ProjectRunTranscript(transcriptTestEvents(), TranscriptOptions{TaskID: "tsk_1", IssueKey: "PWN-1"})
	if len(entries) != 6 {
		t.Fatalf("entries = %d, want 6: %+v", len(entries), entries)
	}
	if entries[0].Kind != "user" || entries[0].Text != "hello" || entries[0].RunID != "run_t" || entries[0].Seq != 2 {
		t.Fatalf("user entry = %+v", entries[0])
	}
	if entries[1].Kind != "thinking" || entries[1].Text != "plan" {
		t.Fatalf("thinking entry = %+v", entries[1])
	}
	if entries[2].Kind != "assistant" || entries[2].Text != "hi" {
		t.Fatalf("assistant entry = %+v", entries[2])
	}
	tool := entries[3]
	if tool.Kind != "tool" || tool.ToolName != "configure_runtime" || !strings.Contains(tool.ToolInput, "status") || tool.ToolOutput != "status ok" || tool.Streaming {
		t.Fatalf("tool entry = %+v", tool)
	}
	if tool.ID != "run_t:tool:tu1" || tool.TaskID != "tsk_1" || tool.IssueKey != "PWN-1" {
		t.Fatalf("tool identity = %+v", tool)
	}
	if entries[4].Kind != "system" || !strings.Contains(entries[4].Text, "Context compacted") {
		t.Fatalf("compaction entry = %+v", entries[4])
	}
	if entries[5].Kind != "system" || !strings.Contains(entries[5].Text, "policy refusal") {
		t.Fatalf("refusal entry = %+v", entries[5])
	}
}

func TestProjectRunTranscriptCombinesToolCallAndTruncatesOutput(t *testing.T) {
	events := []platform.RunEvent{
		{RunID: "r", Seq: 1, Type: platform.RunEventToolCall, Time: time.Now(), Data: `{"tool_use_id":"t1","tool_name":"Bash","raw_input":"{\"command\":\"echo hi\"}"}`},
		{RunID: "r", Seq: 2, Type: platform.RunEventToolResult, Time: time.Now(), Data: `{"tool_use_id":"t1","tool_name":"Bash","block":{"content":"` + strings.Repeat("x", 50) + `"}}`},
	}
	entries := ProjectRunTranscript(events, TranscriptOptions{MaxToolOutput: 10})
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(entries))
	}
	if entries[0].ToolOutput == "" || !strings.Contains(entries[0].ToolOutput, "truncated") {
		t.Fatalf("tool output was not truncated: %q", entries[0].ToolOutput)
	}
	if entries[0].ToolInput == "" {
		t.Fatalf("tool call input was lost: %+v", entries[0])
	}
}

func TestProjectRunTranscriptToolResultWithoutCallStillAppears(t *testing.T) {
	events := []platform.RunEvent{{
		RunID: "r", Seq: 1, Type: platform.RunEventToolResult, Time: time.Now(),
		Data: `{"tool_use_id":"orphan","tool_name":"Bash","is_error":true,"block":{"content":"denied"}}`,
	}}
	entries := ProjectRunTranscript(events, TranscriptOptions{})
	if len(entries) != 1 || entries[0].Kind != "tool" || !entries[0].IsError || entries[0].ToolName != "Bash" {
		t.Fatalf("orphan tool result = %+v", entries)
	}
}
