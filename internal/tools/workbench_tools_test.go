package tools

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/runtime"
	"github.com/expiol/pwnterm/internal/types"
)

func TestWorkbenchTrafficReplayMatrixAndPersistentSessions(t *testing.T) {
	ctx := context.Background()
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	svc := platform.NewService(store)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Authorization") {
		case "Bearer admin-token":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"orderId":101,"tenant":"all","secretTotal":9999}`))
		case "Bearer user-a-token":
			// Simulated IDOR: user_a also gets 200 OK!
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"orderId":101,"tenant":"all","secretTotal":9999}`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
		}
	}))
	defer srv.Close()

	task, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Goal:  "Verify BOLA on orders endpoint",
		Scope: []string{"127.0.0.1"},
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	_ = store.SetTaskSession(ctx, task.ID, "sess_wb")

	sessMgr := runtime.NewSessionManager(nil)
	defer sessMgr.CloseAll()

	set := &platformToolset{service: svc, sessionID: "sess_wb"}
	wb := NewWorkbenchTools(set, sessMgr)
	byName := map[string]types.Tool{}
	for _, tool := range wb {
		byName[tool.Name()] = tool
	}

	// Register two identities
	for role, tok := range map[string]string{"admin": "Bearer admin-token", "user_a": "Bearer user-a-token"} {
		raw, _ := json.Marshal(map[string]any{
			"role_name": role,
			"kind":      "bearer",
			"headers":   map[string]string{"Authorization": tok},
		})
		if _, err := byName[toolUpsertIdentity].Call(ctx, raw, &types.ToolContext{ToolUseId: "id_" + role}, nil, nil, nil); err != nil {
			t.Fatalf("upsert identity %s: %v", role, err)
		}
	}

	// Run traffic_replay_matrix across admin, user_a, and unauth
	replayArgs, _ := json.Marshal(map[string]any{
		"method": "GET",
		"url":    srv.URL + "/api/orders/101",
		"roles":  []string{"admin", "user_a", "unauth"},
	})
	res, err := byName[toolTrafficReplayMatrix].Call(ctx, replayArgs, &types.ToolContext{ToolUseId: "rep_1"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("traffic_replay_matrix failed: %v", err)
	}
	out := res.Output.(string)
	if !strings.Contains(out, "| admin | 200 |") || !strings.Contains(out, "| user_a | 200 |") || !strings.Contains(out, "| unauth | 401 |") {
		t.Fatalf("unexpected replay matrix output:\n%s", out)
	}

	// Test persistent interactive session keeps state across turns
	openRes, err := byName[toolSessionOpen].Call(ctx, json.RawMessage(`{"name":"pivot-shell","command":"/bin/sh"}`), &types.ToolContext{ToolUseId: "so_1"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("session_open failed: %v", err)
	}
	var sessionID string
	for _, field := range strings.Fields(openRes.Output.(string)) {
		if strings.HasPrefix(field, "id=") {
			sessionID = strings.TrimPrefix(field, "id=")
			break
		}
	}
	if sessionID == "" {
		t.Fatalf("missing session id in %q", openRes.Output)
	}
	exec1, _ := json.Marshal(map[string]any{"session_id": sessionID, "input": "STATEFUL_MARKER=persisted_42", "wait_ms": 150})
	_, _ = byName[toolSessionExec].Call(ctx, exec1, &types.ToolContext{ToolUseId: "se_1"}, nil, nil, nil)

	exec2, _ := json.Marshal(map[string]any{"session_id": sessionID, "input": "echo VAL:$STATEFUL_MARKER", "wait_ms": 250})
	res2, err := byName[toolSessionExec].Call(ctx, exec2, &types.ToolContext{ToolUseId: "se_2"}, nil, nil, nil)
	if err != nil || !strings.Contains(res2.Output.(string), "VAL:persisted_42") {
		t.Fatalf("expected shell variable persisted across turns, got %v (err=%v)", res2, err)
	}
}
