package egress

import (
	"sync"
	"testing"
	"time"
)

// The gateway is where denials actually happen, so drift detection has to be
// wired into the blocking path rather than bolted on beside it. These tests
// exercise that wiring directly through recordBlockMeta, which every denial
// funnels through.

// driftClock is a mutable time source so tests can drive the sliding window.
type driftClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *driftClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *driftClock) advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func newDriftTestGateway(t *testing.T, onDrift func(DriftVerdict)) (*Gateway, *driftClock) {
	t.Helper()
	clock := &driftClock{now: time.Now()}
	return &Gateway{
		cfg:   Config{OnDrift: onDrift, NowFunc: clock.Now},
		drift: NewDriftDetector(DefaultDriftConfig()),
	}, clock
}

func TestGatewayRecordsBlocksIntoDrift(t *testing.T) {
	g, clock := newDriftTestGateway(t, nil)
	for _, target := range []string{"10.0.1.1", "10.0.1.2", "10.0.2.1", "10.0.2.2"} {
		clock.advance(time.Second)
		g.recordBlockMeta("t1", target, "not in scope", "roe.scope_policy", "hash", 1, false)
	}
	verdict := g.DriftVerdict("t1")
	if verdict.Events != 4 {
		t.Fatalf("gateway did not record blocks into drift: %+v", verdict)
	}
	if verdict.Distinct != 4 {
		t.Fatalf("distinct hosts = %d, want 4", verdict.Distinct)
	}
}

func TestGatewayFiresOnDriftOnceForSystemicPattern(t *testing.T) {
	var mu sync.Mutex
	var fired []DriftVerdict
	g, clock := newDriftTestGateway(t, func(v DriftVerdict) {
		mu.Lock()
		fired = append(fired, v)
		mu.Unlock()
	})
	hosts := []string{
		"10.1.1.1", "10.1.1.2", "10.2.2.1", "10.2.2.2",
		"10.3.3.1", "10.3.3.2", "10.4.4.1", "10.5.5.1",
	}
	for _, host := range hosts {
		clock.advance(time.Second)
		g.recordBlockMeta("t1", host, "not in scope", "roe.scope_policy", "hash", 1, false)
	}
	// OnDrift is dispatched asynchronously.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(fired)
		mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(fired) != 1 {
		t.Fatalf("expected exactly one drift notification, got %d", len(fired))
	}
	if !fired[0].Suspected {
		t.Fatalf("notification carried a non-suspected verdict: %+v", fired[0])
	}
	if len(fired[0].SampleHosts) == 0 {
		t.Fatal("drift notification should include sample hosts for the operator")
	}
}

func TestGatewayDriftNilSafeWhenUnconfigured(t *testing.T) {
	g := &Gateway{cfg: Config{}}
	// No detector configured: recording must not panic and querying is empty.
	g.recordBlockMeta("t1", "10.0.0.1", "denied", "rule", "", 0, false)
	verdict := g.DriftVerdict("t1")
	if verdict.Suspected || verdict.Events != 0 {
		t.Fatalf("unconfigured gateway should report no drift: %+v", verdict)
	}
	var nilGateway *Gateway
	if got := nilGateway.DriftVerdict("t1"); got.Suspected {
		t.Fatalf("nil gateway must be safe: %+v", got)
	}
	nilGateway.ResetDrift("t1") // must not panic
}

func TestGatewayResetDriftAfterRoeReview(t *testing.T) {
	g, _ := newDriftTestGateway(t, nil)
	for i := 0; i < 10; i++ {
		g.recordBlockMeta("t1", "10.0."+itoa(i)+".1", "not in scope", "roe.scope_policy", "h", 1, false)
	}
	if g.DriftVerdict("t1").Events == 0 {
		t.Fatal("expected events before reset")
	}
	g.ResetDrift("t1")
	if got := g.DriftVerdict("t1"); got.Events != 0 || got.Suspected {
		t.Fatalf("reset did not clear drift: %+v", got)
	}
}

func TestGatewayDriftCountsWAFBlocksToo(t *testing.T) {
	// WAF circuit trips are still denials, so they must feed the same signal.
	g, _ := newDriftTestGateway(t, nil)
	g.recordBlockMeta("t1", "10.0.0.1", "waf", "waf.rule", "", 0, true)
	if got := g.DriftVerdict("t1"); got.Events != 1 {
		t.Fatalf("WAF block not recorded: %+v", got)
	}
}
