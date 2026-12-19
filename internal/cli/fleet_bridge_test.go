package cli

import (
	"context"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/fleet"
)

var (
	_ fleet.FleetExecutor   = (*appFleetBridge)(nil)
	_ fleet.BrowserExecutor = (*appFleetBridge)(nil)
)

func TestAppFleetBridgeBrowserMethodsFailClosedWithoutCoordinator(t *testing.T) {
	b := &appFleetBridge{app: &App{}}

	// Without a running coordinator the browser methods must return a clear
	// error instead of falling back to a local browser.
	if _, err := b.browserExecutor(false); err == nil || !strings.Contains(err.Error(), "fleet coordinator") {
		t.Fatalf("browserExecutor(false) error = %v, want no coordinator error", err)
	}
	ctx := context.Background()
	if _, err := b.BrowserActionOnNode(ctx, "worker-a", fleet.RemoteBrowserActionRequest{TaskID: "t", SessionID: "br_1", Action: "snapshot"}); err == nil {
		t.Fatal("BrowserActionOnNode without coordinator unexpectedly succeeded")
	}
	if _, err := b.BrowserCloseOnNode(ctx, "worker-a", fleet.RemoteBrowserCloseRequest{TaskID: "t", SessionID: "br_1"}); err == nil {
		t.Fatal("BrowserCloseOnNode without coordinator unexpectedly succeeded")
	}
}
