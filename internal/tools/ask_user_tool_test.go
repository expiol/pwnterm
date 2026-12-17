package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/types"
)

func TestAskUserQuestionReturnsAnswer(t *testing.T) {
	var gotQuestion string
	tool := NewAskUserQuestionTool(func(ctx context.Context, question string, suggestions []string) (string, error) {
		gotQuestion = question
		return "blue", nil
	})

	args, _ := json.Marshal(map[string]any{
		"question":    "Favorite color?",
		"suggestions": []string{"red", "blue"},
	})
	result, err := tool.Call(context.Background(), args, &types.ToolContext{ToolUseId: "q1"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("Call error: %v", err)
	}
	if result.Error != nil {
		t.Fatalf("unexpected result error: %v", result.Error)
	}
	if gotQuestion != "Favorite color?" {
		t.Fatalf("question = %q", gotQuestion)
	}
	if !strings.Contains(outputString(t, result.Output), "blue") {
		t.Fatalf("answer not surfaced: %v", result.Output)
	}
}

func TestAskUserQuestionNilAsker(t *testing.T) {
	tool := NewAskUserQuestionTool(nil)
	args, _ := json.Marshal(map[string]any{"question": "anything?"})
	result, err := tool.Call(context.Background(), args, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("Call error: %v", err)
	}
	if result.Error == nil {
		t.Fatal("expected error when no asker configured")
	}
}

func TestAskUserQuestionRequiresQuestion(t *testing.T) {
	tool := NewAskUserQuestionTool(func(ctx context.Context, q string, s []string) (string, error) {
		return "x", nil
	})
	args, _ := json.Marshal(map[string]any{"question": "  "})
	result, err := tool.Call(context.Background(), args, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("Call error: %v", err)
	}
	if result.Error == nil {
		t.Fatal("expected error for empty question")
	}
}

func TestAskUserQuestionAskerError(t *testing.T) {
	tool := NewAskUserQuestionTool(func(ctx context.Context, q string, s []string) (string, error) {
		return "", fmt.Errorf("user declined")
	})
	args, _ := json.Marshal(map[string]any{"question": "ok?"})
	result, err := tool.Call(context.Background(), args, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("Call error: %v", err)
	}
	if result.Error == nil {
		t.Fatal("expected error result when asker fails")
	}
}

func TestAskUserQuestionUserFacingName(t *testing.T) {
	tool := NewAskUserQuestionTool(nil)
	args, _ := json.Marshal(map[string]any{"question": "Proceed with deploy?"})
	if name := tool.UserFacingName(args); name != "Proceed with deploy?" {
		t.Fatalf("UserFacingName = %q", name)
	}
}
