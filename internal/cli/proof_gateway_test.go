package cli

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/egress"
	"github.com/expiol/pwnterm/internal/platform"
)

func newProofGatewayFixture(t *testing.T) (context.Context, *platform.Store, platform.Task) {
	t.Helper()
	ctx := context.Background()
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Goal:        "proof gateway enforcement",
		ScopePolicy: &platform.ScopePolicy{Include: []string{"127.0.0.1"}},
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	return ctx, store, task
}

func proofGatewayRoE(task platform.Task) platform.RoE {
	roe := platform.DefaultConservativeRoE(task.IssueKey, task.ScopePolicy.Include, task.ScopePolicy.Exclude)
	roe.Targets.AllowedPortsToRoE(task.ScopePolicy)
	return roe
}

// TestProofEgressGatewayIsFixedToTaskAndEnforcesScopeRoE verifies the standalone
// egress.New gateway built by proof replay (enforce=true, fixed task resolvers,
// no CLI App state) applies the task scope, the active RoE kill switch, RoE
// time windows and the WAF circuit breaker at dial time.
func TestProofEgressGatewayIsFixedToTaskAndEnforcesScopeRoE(t *testing.T) {
	t.Run("out-of-scope target refused", func(t *testing.T) {
		ctx, store, task := newProofGatewayFixture(t)
		gw, err := newProofEgressGateway(ctx, store, task.ID)
		if err != nil {
			t.Fatalf("newProofEgressGateway: %v", err)
		}
		defer func() { _ = gw.Close() }()
		_, _, derr := gw.DialScoped(ctx, "http://169.254.169.254/latest/meta-data/", "169.254.169.254:80")
		if !errors.Is(derr, egress.ErrScopeDenied) {
			t.Fatalf("out-of-scope dial error = %v, want egress.ErrScopeDenied", derr)
		}
	})

	t.Run("RoE kill switch denied at gateway", func(t *testing.T) {
		ctx, store, task := newProofGatewayFixture(t)
		roe := proofGatewayRoE(task)
		roe.Authorization.KillSwitch = true
		if _, err := store.SaveActiveRoE(ctx, task.ID, roe, "test", "test"); err != nil {
			t.Fatalf("save kill-switch RoE: %v", err)
		}
		gw, err := newProofEgressGateway(ctx, store, task.ID)
		if err != nil {
			t.Fatalf("newProofEgressGateway: %v", err)
		}
		defer func() { _ = gw.Close() }()
		// In-scope target: the kill switch (not the scope policy) must deny it.
		_, _, derr := gw.DialScoped(ctx, "http://127.0.0.1:1/", "127.0.0.1:1")
		if !errors.Is(derr, egress.ErrScopeDenied) || !strings.Contains(derr.Error(), "kill switch") {
			t.Fatalf("kill-switch dial error = %v, want egress.ErrScopeDenied mentioning the kill switch", derr)
		}
	})

	t.Run("RoE time window denied at gateway", func(t *testing.T) {
		ctx, store, task := newProofGatewayFixture(t)
		now := time.Now().UTC()
		start := now.Add(3 * time.Hour)
		end := now.Add(4 * time.Hour)
		roe := proofGatewayRoE(task)
		roe.TimeWindows = []platform.RoETimeWindow{{
			Start: start.Format("15:04"),
			End:   end.Format("15:04"),
			TZ:    "UTC",
		}}
		if _, err := store.SaveActiveRoE(ctx, task.ID, roe, "test", "test"); err != nil {
			t.Fatalf("save time-window RoE: %v", err)
		}
		gw, err := newProofEgressGateway(ctx, store, task.ID)
		if err != nil {
			t.Fatalf("newProofEgressGateway: %v", err)
		}
		defer func() { _ = gw.Close() }()
		_, _, derr := gw.DialScoped(ctx, "http://127.0.0.1:1/", "127.0.0.1:1")
		if !errors.Is(derr, egress.ErrOutsideTimeWindow) {
			t.Fatalf("time-window dial error = %v, want egress.ErrOutsideTimeWindow", derr)
		}
	})

	t.Run("WAF circuit open denied at gateway", func(t *testing.T) {
		ctx, store, task := newProofGatewayFixture(t)
		gw, err := newProofEgressGateway(ctx, store, task.ID)
		if err != nil {
			t.Fatalf("newProofEgressGateway: %v", err)
		}
		defer func() { _ = gw.Close() }()
		policy := task.ScopePolicy
		policy.WAFErrorRatio = 0.5
		// 10 recent 403s trip the WAF circuit for the host.
		for i := 0; i < 10; i++ {
			gw.ObserveStatus(task.ID, "127.0.0.1", 403, policy)
		}
		_, _, derr := gw.DialScoped(ctx, "http://127.0.0.1:1/", "127.0.0.1:1")
		if !errors.Is(derr, egress.ErrWAFCircuitOpen) {
			t.Fatalf("WAF-open dial error = %v, want egress.ErrWAFCircuitOpen", derr)
		}
	})

	t.Run("gateway is pinned to its task, not a caller-selected one", func(t *testing.T) {
		ctx, store, task := newProofGatewayFixture(t)
		// A second task with a broader scope must not influence the gateway.
		other, err := store.CreateTask(ctx, platform.CreateTaskInput{
			Goal: "other task", ScopePolicy: &platform.ScopePolicy{Include: []string{"127.0.0.1", "169.254.169.254"}},
		})
		if err != nil {
			t.Fatalf("create other task: %v", err)
		}
		_ = other
		gw, err := newProofEgressGateway(ctx, store, task.ID)
		if err != nil {
			t.Fatalf("newProofEgressGateway: %v", err)
		}
		defer func() { _ = gw.Close() }()
		_, _, derr := gw.DialScoped(ctx, "http://169.254.169.254/", "169.254.169.254:80")
		if !errors.Is(derr, egress.ErrScopeDenied) {
			t.Fatalf("pinned gateway accepted a target allowed only by another task: %v", derr)
		}
	})
}
