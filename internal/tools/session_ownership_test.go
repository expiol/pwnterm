package tools

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/runtime"
	"github.com/expiol/pwnterm/internal/types"
)

func TestSessionToolsEnforceTaskOwnership(t *testing.T) {
	ctx := context.Background()
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	svc := platform.NewService(store)

	taskA, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "task A", Scope: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatalf("create task A: %v", err)
	}
	taskB, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "task B", Scope: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatalf("create task B: %v", err)
	}

	sessMgr := runtime.NewSessionManager(nil)
	defer sessMgr.CloseAll()

	setA := &platformToolset{service: svc, sessionID: "sess_a", boundTaskID: taskA.ID}
	setB := &platformToolset{service: svc, sessionID: "sess_b", boundTaskID: taskB.ID}
	unbound := &platformToolset{service: svc, sessionID: "no-such-session"}

	toolsFor := func(set *platformToolset) map[string]types.Tool {
		out := map[string]types.Tool{}
		for _, tool := range NewWorkbenchTools(set, sessMgr) {
			out[tool.Name()] = tool
		}
		return out
	}
	aTools := toolsFor(setA)
	bTools := toolsFor(setB)
	uTools := toolsFor(unbound)

	// Unbound session tools must fail instead of listing every task's sessions.
	if _, err := uTools[toolSessionOpen].Call(ctx, json.RawMessage(`{"command":"sleep 5"}`), &types.ToolContext{ToolUseId: "u1"}, nil, nil, nil); err == nil {
		t.Fatal("unbound session_open succeeded")
	}
	if _, err := uTools[toolSessionList].Call(ctx, json.RawMessage(`{}`), &types.ToolContext{ToolUseId: "u2"}, nil, nil, nil); err == nil {
		t.Fatal("unbound session_list succeeded")
	}

	res, err := aTools[toolSessionOpen].Call(ctx, json.RawMessage(`{"name":"a-shell","command":"/bin/sh"}`), &types.ToolContext{ToolUseId: "a1"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("task A session_open: %v", err)
	}
	var sessionID string
	for _, field := range strings.Fields(res.Output.(string)) {
		if strings.HasPrefix(field, "id=") {
			sessionID = strings.TrimPrefix(field, "id=")
			break
		}
	}
	if sessionID == "" {
		t.Fatalf("missing session id in %q", res.Output)
	}

	// Task B cannot send to, list or close task A's session.
	execArgs, _ := json.Marshal(map[string]any{"session_id": sessionID, "input": "echo CROSS", "wait_ms": 100})
	if _, err := bTools[toolSessionSend].Call(ctx, execArgs, &types.ToolContext{ToolUseId: "b1"}, nil, nil, nil); err == nil {
		t.Fatal("task B session_send succeeded on task A session")
	}
	listB, err := bTools[toolSessionList].Call(ctx, json.RawMessage(`{}`), &types.ToolContext{ToolUseId: "b2"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("task B session_list: %v", err)
	}
	if strings.Contains(listB.Output.(string), sessionID) {
		t.Fatalf("task B session_list leaked task A session %s: %s", sessionID, listB.Output)
	}
	closeArgs, _ := json.Marshal(map[string]any{"session_id": sessionID})
	if _, err := bTools[toolSessionClose].Call(ctx, closeArgs, &types.ToolContext{ToolUseId: "b3"}, nil, nil, nil); err == nil {
		t.Fatal("task B session_close succeeded on task A session")
	}

	// Task A still owns and can drive/close it.
	execA, _ := json.Marshal(map[string]any{"session_id": sessionID, "input": "echo A_OK", "wait_ms": 200})
	outA, err := aTools[toolSessionSend].Call(ctx, execA, &types.ToolContext{ToolUseId: "a2"}, nil, nil, nil)
	if err != nil || !strings.Contains(outA.Output.(string), "A_OK") {
		t.Fatalf("task A session_send = %v, %v", outA, err)
	}
	listA, err := aTools[toolSessionList].Call(ctx, json.RawMessage(`{}`), &types.ToolContext{ToolUseId: "a3"}, nil, nil, nil)
	if err != nil || !strings.Contains(listA.Output.(string), sessionID) {
		t.Fatalf("task A session_list = %v, %v", listA, err)
	}
	if _, err := aTools[toolSessionClose].Call(ctx, closeArgs, &types.ToolContext{ToolUseId: "a4"}, nil, nil, nil); err != nil {
		t.Fatalf("task A session_close: %v", err)
	}
}
