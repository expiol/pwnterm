package api

import (
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/constants"
)

func toolUseMsg(ids ...string) Message {
	blocks := make([]ContentBlock, 0, len(ids))
	for _, id := range ids {
		blocks = append(blocks, ContentBlock{Type: "tool_use", ID: id, Name: "Read"})
	}
	return Message{Role: "assistant", Content: blocks}
}

func toolResultMsg(id, content string) Message {
	return Message{Role: "user", Content: []ContentBlock{{Type: "tool_result", ToolUseID: id, Content: content}}}
}

func countBlocks(msgs []Message, blockType string) int {
	n := 0
	for _, m := range msgs {
		for _, b := range m.Content {
			if b.Type == blockType {
				n++
			}
		}
	}
	return n
}

// A valid, already-paired history must pass through unchanged in shape.
func TestRepairAnthropicToolPairsKeepsValidPairs(t *testing.T) {
	in := []Message{
		{Role: "user", Content: []ContentBlock{{Type: "text", Text: "hi"}}},
		toolUseMsg("a"),
		toolResultMsg("a", "ok"),
	}
	out := repairAnthropicToolPairs(in)
	if len(out) != 3 {
		t.Fatalf("len(out) = %d, want 3", len(out))
	}
	if countBlocks(out, "tool_result") != 1 || countBlocks(out, "tool_use") != 1 {
		t.Fatalf("valid pair altered: %+v", out)
	}
}

// An orphan tool_result (its tool_use was compacted away) must be downgraded to
// text, never sent as an orphan.
func TestRepairAnthropicToolPairsDowngradesOrphanResult(t *testing.T) {
	in := []Message{
		toolResultMsg("gone", "leftover output"),
		{Role: "user", Content: []ContentBlock{{Type: "text", Text: "continue"}}},
	}
	out := repairAnthropicToolPairs(in)
	if countBlocks(out, "tool_result") != 0 {
		t.Fatalf("orphan tool_result not downgraded: %+v", out)
	}
	if countBlocks(out, "text") < 1 {
		t.Fatalf("expected downgraded text block, got %+v", out)
	}
	// The original content should survive inside the downgraded text.
	joined := ""
	for _, m := range out {
		for _, b := range m.Content {
			joined += b.Text
		}
	}
	if !strings.Contains(joined, "leftover output") {
		t.Fatalf("downgraded text lost content: %q", joined)
	}
}

// A dangling tool_use with no following tool_result must get a synthetic result.
func TestRepairAnthropicToolPairsSynthesizesMissingResult(t *testing.T) {
	in := []Message{
		toolUseMsg("x"),
		// next turn is another assistant message: "x" was never answered
		{Role: "assistant", Content: []ContentBlock{{Type: "text", Text: "done"}}},
	}
	out := repairAnthropicToolPairs(in)
	if countBlocks(out, "tool_result") != 1 {
		t.Fatalf("missing synthetic tool_result: %+v", out)
	}
	found := false
	for _, m := range out {
		for _, b := range m.Content {
			if b.Type == "tool_result" {
				if s, ok := b.Content.(string); ok && s == constants.SyntheticToolResultPlaceholder {
					found = true
				}
			}
		}
	}
	if !found {
		t.Fatalf("synthetic placeholder not used: %+v", out)
	}
}

// A tool_use at the very end (no following message) must also be answered.
func TestRepairAnthropicToolPairsSynthesizesTrailingResult(t *testing.T) {
	in := []Message{toolUseMsg("last")}
	out := repairAnthropicToolPairs(in)
	if len(out) != 2 {
		t.Fatalf("len(out) = %d, want 2 (assistant + synthetic user)", len(out))
	}
	if out[len(out)-1].Role != "user" || countBlocks(out, "tool_result") != 1 {
		t.Fatalf("trailing tool_use not answered: %+v", out)
	}
}

// Partial answers: assistant calls two tools, user answers one; the other gets
// synthesized into the same user turn.
func TestRepairAnthropicToolPairsPartialAnswers(t *testing.T) {
	in := []Message{
		toolUseMsg("a", "b"),
		toolResultMsg("a", "done a"),
	}
	out := repairAnthropicToolPairs(in)
	if countBlocks(out, "tool_result") != 2 {
		t.Fatalf("expected 2 tool_results (1 real + 1 synthetic), got %+v", out)
	}
}
