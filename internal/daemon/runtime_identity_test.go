package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/orchestrator"
	"github.com/expiol/pwnterm/internal/platform"
)

func newRuntimeWSTestServer(t *testing.T) (*Server, *platform.Store, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	svc := platform.NewService(store)
	sched := orchestrator.New(orchestrator.Config{Cwd: t.TempDir(), Platform: svc})
	srv, err := New(Config{ListenAddr: "127.0.0.1:0", Version: constants.Version, Platform: svc, Scheduler: sched})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	go func() { _ = srv.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		_ = srv.Shutdown(context.Background())
		_ = store.Close()
	})
	return srv, store, cancel
}

func dialRuntimeWS(t *testing.T, srv *Server, token string) *websocket.Conn {
	t.Helper()
	wsURL := strings.Replace(srv.URL(), "http://", "ws://", 1) + "/api/v1/runtime/ws"
	hdr := make(map[string][]string)
	hdr["Authorization"] = []string{"Bearer " + token}
	conn, resp, err := websocket.DefaultDialer.Dial(wsURL, hdr)
	if err != nil {
		t.Fatalf("dial runtime websocket: %v", err)
	}
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	return conn
}

func waitForRuntime(t *testing.T, store *platform.Store, id string) platform.RuntimeNode {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if rt, err := store.GetRuntime(context.Background(), id); err == nil {
			return rt
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("runtime %s was not registered", id)
	return platform.RuntimeNode{}
}

func TestRuntimeTokenRejectsClaimingAnotherRuntimeIdentity(t *testing.T) {
	srv, store, _ := newRuntimeWSTestServer(t)
	bound, token, err := store.CreateHubRuntimeToken(context.Background(), "allowed", "rt_allowed")
	if err != nil {
		t.Fatalf("create token: %v", err)
	}
	_ = bound
	conn := dialRuntimeWS(t, srv, token)
	defer conn.Close()

	hello, _ := json.Marshal(RuntimeFrame{
		Type:    "hello",
		Runtime: &platform.RuntimeNode{ID: "rt_victim", Name: "victim"},
	})
	if err := conn.WriteMessage(websocket.TextMessage, hello); err != nil {
		t.Fatalf("write hello: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _, readErr := conn.ReadMessage()
	if readErr == nil {
		t.Fatal("expected server to close a websocket whose runtime ID differs from the token binding")
	}
	if _, err := store.GetRuntime(context.Background(), "rt_victim"); !errors.Is(err, platform.ErrNotFound) {
		t.Fatalf("victim runtime should not be registered, got err=%v", err)
	}
}

func TestRuntimeLegacyTokenBindsOnFirstUse(t *testing.T) {
	srv, store, _ := newRuntimeWSTestServer(t)
	_, token, err := store.CreateHubRuntimeToken(context.Background(), "legacy", "")
	if err != nil {
		t.Fatalf("create token: %v", err)
	}
	conn := dialRuntimeWS(t, srv, token)
	hello, _ := json.Marshal(RuntimeFrame{
		Type:    "hello",
		Runtime: &platform.RuntimeNode{ID: "rt_legacy", Name: "legacy"},
	})
	if err := conn.WriteMessage(websocket.TextMessage, hello); err != nil {
		t.Fatalf("write hello: %v", err)
	}
	waitForRuntime(t, store, "rt_legacy")
	_ = conn.Close()

	tokens, err := store.ListHubRuntimeTokens(context.Background())
	if err != nil {
		t.Fatalf("list tokens: %v", err)
	}
	for _, tk := range tokens {
		if tk.Name == "legacy" && tk.RuntimeID == "rt_legacy" {
			return
		}
	}
	t.Fatal("legacy runtime token was not bound to the first runtime identity")
}

func TestRevokeDisconnectsActiveRuntimeConnection(t *testing.T) {
	srv, store, _ := newRuntimeWSTestServer(t)
	tok, token, err := store.CreateHubRuntimeToken(context.Background(), "active", "rt_active")
	if err != nil {
		t.Fatalf("create token: %v", err)
	}
	conn := dialRuntimeWS(t, srv, token)
	hello, _ := json.Marshal(RuntimeFrame{
		Type:    "hello",
		Runtime: &platform.RuntimeNode{ID: "rt_active", Name: "active"},
	})
	if err := conn.WriteMessage(websocket.TextMessage, hello); err != nil {
		t.Fatalf("write hello: %v", err)
	}
	waitForRuntime(t, store, "rt_active")

	if err := store.RevokeHubRuntimeToken(context.Background(), tok.ID); err != nil {
		t.Fatalf("revoke token: %v", err)
	}
	srv.runtimeHub.DisconnectToken(tok.ID)

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := conn.ReadMessage(); err == nil {
		t.Fatal("revoked runtime token connection remained open")
	}
}
