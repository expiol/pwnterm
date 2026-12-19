package tools

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
)

// TestTrafficReplayMatrixPopulatesIdentityRole checks the v15 attribution: each
// replay matrix row records IdentityRole = the symbolic role (unauth included)
// and keeps Source = replay:<role>.
func TestTrafficReplayMatrixPopulatesIdentityRole(t *testing.T) {
	ctx := context.Background()
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	svc := platform.NewService(store)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Authorization") {
		case "Bearer admin-token", "Bearer analyst-token":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"orderId":"101","owner":"admin"}`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
		}
	}))
	defer srv.Close()

	task, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "replay identity role", Scope: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	if err := store.SetTaskSession(ctx, task.ID, "sess_replay_role"); err != nil {
		t.Fatalf("set session: %v", err)
	}
	for role, tok := range map[string]string{"admin": "Bearer admin-token", "analyst": "Bearer analyst-token"} {
		if _, err := store.UpsertIdentity(ctx, platform.Identity{
			TaskID: task.ID, RoleName: role, Kind: "bearer",
			Headers: map[string]string{"Authorization": tok},
		}); err != nil {
			t.Fatalf("upsert identity %s: %v", role, err)
		}
	}

	set := &platformToolset{service: svc, sessionID: "sess_replay_role"}
	wb := NewWorkbenchTools(set, nil)
	var replay types.Tool
	for _, tool := range wb {
		if tool.Name() == toolTrafficReplayMatrix {
			replay = tool
		}
	}
	if replay == nil {
		t.Fatal("traffic_replay_matrix not registered")
	}
	args, _ := json.Marshal(map[string]any{
		"method": "GET",
		"url":    srv.URL + "/api/orders/101",
		"roles":  []string{"admin", "analyst", "unauth"},
	})
	if _, err := replay.Call(ctx, args, &types.ToolContext{ToolUseId: "tu_replay_role"}, nil, nil, nil); err != nil {
		t.Fatalf("traffic_replay_matrix: %v", err)
	}

	rows, err := store.ListTrafficAll(ctx, task.ID, 100)
	if err != nil {
		t.Fatalf("list traffic: %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("traffic rows = %d, want 3", len(rows))
	}
	byRole := map[string]platform.Traffic{}
	for _, row := range rows {
		byRole[row.IdentityRole] = row
	}
	for role, wantStatus := range map[string]int{"admin": 200, "analyst": 200, "unauth": 401} {
		row, ok := byRole[role]
		if !ok {
			t.Fatalf("no traffic row with identity_role=%q (rows=%+v)", role, rows)
		}
		if row.StatusCode != wantStatus {
			t.Fatalf("role %s status = %d, want %d", role, row.StatusCode, wantStatus)
		}
		if row.Source != "replay:"+role {
			t.Fatalf("role %s source = %q, want replay:%s", role, row.Source, role)
		}
		if row.IdentityRole != role {
			t.Fatalf("identity_role = %q, want %q", row.IdentityRole, role)
		}
	}
	// GetTraffic returns the same attribution.
	got, err := store.GetTraffic(ctx, byRole["unauth"].ID)
	if err != nil || got.IdentityRole != "unauth" {
		t.Fatalf("GetTraffic identity_role = %q (err %v), want unauth", got.IdentityRole, err)
	}
}
