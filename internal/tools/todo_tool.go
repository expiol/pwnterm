package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/types"
	"strings"
)

// TodoItem represents a todo item
type TodoItem struct {
	ID      string `json:"id"`
	Content string `json:"content"`
	Status  string `json:"status"`
}

// TodoWriteTool manages a task list.
type TodoWriteTool struct {
	*BaseTool
	todos []TodoItem
}

// NewTodoWriteTool creates a new todo write tool.
func NewTodoWriteTool() *TodoWriteTool {
	return &TodoWriteTool{
		BaseTool: &BaseTool{
			name:        constants.ToolTodoWrite,
			description: constants.DescTodoWrite,
			inputSchema: convertSchema(constants.GetTodoWriteToolSchema()),
			isEnabled:   true,
			isReadOnly:  false,
		},
		todos: make([]TodoItem, 0),
	}
}

// Call updates the todo list.
func (t *TodoWriteTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		Todos []TodoItem `json:"todos"`
		Merge bool       `json:"merge,omitempty"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}

	if input.Merge {
		// Merge with existing todos
		existingMap := make(map[string]TodoItem)
		for _, todo := range t.todos {
			existingMap[todo.ID] = todo
		}
		for _, todo := range input.Todos {
			existingMap[todo.ID] = todo
		}
		t.todos = make([]TodoItem, 0, len(existingMap))
		for _, todo := range existingMap {
			t.todos = append(t.todos, todo)
		}
	} else {
		t.todos = input.Todos
	}

	// Format output
	var result strings.Builder
	result.WriteString("Todo list updated:\n")
	for _, todo := range t.todos {
		statusIcon := "○"
		switch todo.Status {
		case "in_progress":
			statusIcon = "◐"
		case "completed":
			statusIcon = "●"
		case "cancelled":
			statusIcon = "✗"
		}
		fmt.Fprintf(&result, "  %s [%s] %s\n", statusIcon, todo.ID, todo.Content)
	}

	return &types.ToolResult{
		Output:    result.String(),
		ToolUseID: toolCtx.ToolUseId,
	}, nil
}

// GetTodos returns the current todo list
func (t *TodoWriteTool) GetTodos() []TodoItem {
	return t.todos
}
