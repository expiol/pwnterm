package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/types"
)

// =============================================================================
// Ask User Question Tool
// =============================================================================

// AskUserFunc presents a question to the user and returns their answer. It is
// injected by the host CLI app so the tools package stays
// free of UI/transport concerns. An error indicates the question could not be
// answered (no interactive surface, user declined, cancelled, or timed out).
type AskUserFunc func(ctx context.Context, question string, suggestions []string) (string, error)

// AskUserQuestionTool asks the user a question during execution and returns
// their response. Without an injected asker (for example, non-interactive
// runs), it reports that user input is unavailable instead of fabricating one.
type AskUserQuestionTool struct {
	*BaseTool
	asker AskUserFunc
}

// NewAskUserQuestionTool creates a new ask-user-question tool.
func NewAskUserQuestionTool(asker AskUserFunc) *AskUserQuestionTool {
	return &AskUserQuestionTool{
		BaseTool: &BaseTool{
			name:        constants.ToolAskUser,
			description: "Ask the user a question during execution and wait for their answer. Use when you need a decision, clarification, or preference that you cannot determine yourself. Provide optional suggestions to guide the response.",
			inputSchema: types.ToolInputJSONSchema{
				Type: "object",
				Properties: map[string]map[string]any{
					"question": {
						"type":        "string",
						"description": "The question to ask the user",
					},
					"suggestions": {
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "Optional suggested answers to present",
					},
				},
				Required: []string{"question"},
			},
			isEnabled:  true,
			isReadOnly: true,
		},
		asker: asker,
	}
}

// Call asks the user and returns their answer.
func (t *AskUserQuestionTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	toolUseID := ""
	if toolCtx != nil {
		toolUseID = toolCtx.ToolUseId
	}

	var input struct {
		Question    string   `json:"question"`
		Suggestions []string `json:"suggestions,omitempty"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}
	input.Question = strings.TrimSpace(input.Question)
	if input.Question == "" {
		return &types.ToolResult{
			Error:     fmt.Errorf("question is required"),
			ToolUseID: toolUseID,
		}, nil
	}

	if t.asker == nil {
		return &types.ToolResult{
			Error:     fmt.Errorf("no interactive user surface is available to answer questions in this environment"),
			ToolUseID: toolUseID,
		}, nil
	}

	answer, err := t.asker(ctx, input.Question, input.Suggestions)
	if err != nil {
		return &types.ToolResult{
			Error:     fmt.Errorf("question was not answered: %w", err),
			ToolUseID: toolUseID,
		}, nil
	}
	answer = strings.TrimSpace(answer)
	if answer == "" {
		answer = "(user provided no answer)"
	}
	return &types.ToolResult{
		Output:    fmt.Sprintf("User answered: %s", answer),
		ToolUseID: toolUseID,
	}, nil
}

// UserFacingName surfaces the question text.
func (t *AskUserQuestionTool) UserFacingName(input json.RawMessage) string {
	var parsed struct {
		Question string `json:"question"`
	}
	if err := json.Unmarshal(input, &parsed); err == nil && strings.TrimSpace(parsed.Question) != "" {
		return parsed.Question
	}
	return "AskUserQuestion"
}
