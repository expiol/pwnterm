package egress

import (
	"strings"
	"testing"
	"time"
)

func driftEvent(taskID, target string, at time.Time) BlockedEvent {
	return BlockedEvent{
		TaskID:    taskID,
		Target:    target,
		Reason:    "not in scope",
		RuleID:    "roe.scope_policy",
		Timestamp: at,
	}
}

func TestDriftIgnoresIncidentalTypos(t *testing.T) {
	d := NewDriftDetector(DefaultDriftConfig())
	now := time.Now()
	// Two misses on the same host must never look like drift.
	verdict := DriftVerdict{}
	for i := 0; i < 3; i++ {
		verdict = d.Observe(driftEvent("t1", "api.example.com", now.Add(time.Duration(i)*time.Second)))
	}
	if verdict.Suspected {
		t.Fatalf("incidental denials must not raise drift: %+v", verdict)
	}
}

func TestDriftDetectsBroadProbing(t *testing.T) {
	d := NewDriftDetector(DefaultDriftConfig())
	now := time.Now()
	hosts := []string{
		"10.0.1.10", "10.0.1.11", "10.0.1.12", "10.0.1.13", // one /24
		"10.0.2.20", "10.0.2.21", // a second /24
		"other.example.com", "third.example.com",
	}
	var verdict DriftVerdict
	for i, host := range hosts {
		verdict = d.Observe(driftEvent("t1", host, now.Add(time.Duration(i)*time.Second)))
	}
	if !verdict.Suspected {
		t.Fatalf("broad probing across subnets should raise drift: %+v", verdict)
	}
	if verdict.Subnets < 2 {
		t.Fatalf("expected >=2 subnets, got %d", verdict.Subnets)
	}
	if len(verdict.Reasons) == 0 {
		t.Fatal("a suspected verdict must explain itself")
	}
	if !strings.Contains(strings.Join(verdict.Reasons, " "), "re-review") {
		t.Fatalf("expected an RoE re-review recommendation: %v", verdict.Reasons)
	}
}

func TestDriftSingleSubnetIsNotReported(t *testing.T) {
	cfg := DefaultDriftConfig()
	d := NewDriftDetector(cfg)
	now := time.Now()
	var verdict DriftVerdict
	// Many hosts, but all inside one /24: usually one mis-scoped service.
	for i := 0; i < 12; i++ {
		verdict = d.Observe(driftEvent("t1", "10.0.5."+itoa(10+i), now.Add(time.Duration(i)*time.Second)))
	}
	if verdict.Suspected {
		t.Fatalf("a single subnet should not be reported as drift: %+v", verdict)
	}
}

func TestDriftVolumeBelowThreshold(t *testing.T) {
	cfg := DefaultDriftConfig()
	cfg.MinEvents = 20
	d := NewDriftDetector(cfg)
	now := time.Now()
	var verdict DriftVerdict
	for i := 0; i < 8; i++ {
		verdict = d.Observe(driftEvent("t1", "10.0."+itoa(i)+".1", now.Add(time.Duration(i)*time.Second)))
	}
	if verdict.Suspected {
		t.Fatalf("below MinEvents must not raise drift: %+v", verdict)
	}
}

func TestDriftWindowExpiresOldEvents(t *testing.T) {
	cfg := DefaultDriftConfig()
	cfg.Window = time.Minute
	d := NewDriftDetector(cfg)
	base := time.Now().Add(-2 * time.Hour)
	for i := 0; i < 20; i++ {
		d.Observe(driftEvent("t1", "10.0."+itoa(i)+".1", base.Add(time.Duration(i)*time.Second)))
	}
	latest := d.Observe(driftEvent("t1", "10.1.9.9", time.Now()))
	if latest.Events > 2 {
		t.Fatalf("old events should have expired, got %d in window", latest.Events)
	}
	if latest.Suspected {
		t.Fatalf("expired events must not raise drift: %+v", latest)
	}
}

func TestDriftCooldownSuppressesRepeats(t *testing.T) {
	d := NewDriftDetector(DefaultDriftConfig())
	now := time.Now()
	hosts := []string{
		"10.1.1.1", "10.1.1.2", "10.2.2.1", "10.2.2.2",
		"10.3.3.1", "10.3.3.2", "10.4.4.1", "10.5.5.1",
	}
	var first DriftVerdict
	for i, host := range hosts {
		first = d.Observe(driftEvent("t1", host, now.Add(time.Duration(i)*time.Second)))
	}
	if !first.Suspected {
		t.Fatalf("expected the first verdict to raise: %+v", first)
	}
	// Immediately after, further denials must not re-raise (cooldown).
	second := d.Observe(driftEvent("t1", "10.4.4.4", now.Add(time.Minute)))
	if second.Suspected {
		t.Fatalf("cooldown did not suppress the repeat: %+v", second)
	}
	if !strings.Contains(strings.Join(second.Reasons, " "), "cooldown") {
		t.Fatalf("expected a cooldown reason: %v", second.Reasons)
	}
}

func TestDriftIsPerTask(t *testing.T) {
	d := NewDriftDetector(DefaultDriftConfig())
	now := time.Now()
	for i := 0; i < 10; i++ {
		d.Observe(driftEvent("task-a", "10.0."+itoa(i)+".1", now))
	}
	other := d.Verdict("task-b")
	if other.Suspected || other.Events != 0 {
		t.Fatalf("drift must not leak across tasks: %+v", other)
	}
}

func TestDriftResetClearsState(t *testing.T) {
	d := NewDriftDetector(DefaultDriftConfig())
	now := time.Now()
	for i := 0; i < 10; i++ {
		d.Observe(driftEvent("t1", "10.0."+itoa(i)+".1", now))
	}
	d.Reset("t1")
	if verdict := d.Verdict("t1"); verdict.Events != 0 || verdict.Suspected {
		t.Fatalf("reset did not clear state: %+v", verdict)
	}
}

func TestCanonicalHostNormalization(t *testing.T) {
	cases := map[string]string{
		"https://api.example.com:8443/v1/x":  "api.example.com",
		"http://user:pass@api.example.com/x": "api.example.com",
		"api.example.com:443":                "api.example.com",
		"API.Example.COM.":                   "api.example.com",
		"10.0.0.1:80":                        "10.0.0.1",
		"[2001:db8::1]:443":                  "2001:db8::1",
		"":                                   "",
	}
	for input, want := range cases {
		if got := canonicalHost(input); got != want {
			t.Errorf("canonicalHost(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestSubnetOfGrouping(t *testing.T) {
	cases := map[string]string{
		"10.0.1.55":       "10.0.1.0/24",
		"10.0.2.9":        "10.0.2.0/24",
		"api.example.com": "api.example.com",
		"example.com":     "example.com",
	}
	for input, want := range cases {
		if got := subnetOf(input); got != want {
			t.Errorf("subnetOf(%q) = %q, want %q", input, got, want)
		}
	}
	if a, b := subnetOf("10.0.1.1"), subnetOf("10.0.1.200"); a != b {
		t.Errorf("hosts in one /24 must share a subnet group: %q vs %q", a, b)
	}
	// Distinct hostnames must never collapse into one group: a tester working
	// through several subdomains of one site is spanning several targets.
	if a, b := subnetOf("a.example.com"), subnetOf("b.example.com"); a == b {
		t.Errorf("distinct hostnames must not collapse: %q vs %q", a, b)
	}
}

// Cross-domain probing under one registrable domain used to be invisible
// because names collapsed to their last two labels.
func TestDriftDetectsSiblingSubdomains(t *testing.T) {
	cfg := DefaultDriftConfig()
	cfg.MinEvents = 6
	cfg.DistinctHosts = 4
	d := NewDriftDetector(cfg)
	now := time.Now()
	hosts := []string{
		"api.example.com", "admin.example.com", "staging.example.com",
		"internal.example.com", "beta.example.com", "old.example.com",
	}
	var verdict DriftVerdict
	for i, host := range hosts {
		verdict = d.Observe(driftEvent("t1", "https://"+host+"/probe", now.Add(time.Duration(i)*time.Second)))
	}
	if !verdict.Suspected {
		t.Fatalf("sibling-subdomain probing must be reported: %+v", verdict)
	}
	if verdict.Subnets < 2 {
		t.Fatalf("each hostname is its own group, got %d", verdict.Subnets)
	}
}

func TestDriftVerdictNeverWidensScope(t *testing.T) {
	// The detector exposes only observational data: no allow-list mutation.
	d := NewDriftDetector(DefaultDriftConfig())
	now := time.Now()
	for i := 0; i < 12; i++ {
		d.Observe(driftEvent("t1", "10.9."+itoa(i)+".1", now))
	}
	verdict := d.Verdict("t1")
	if verdict.Suspected && len(verdict.SampleHosts) == 0 {
		t.Fatal("a suspected verdict should include sample hosts for the operator")
	}
	if len(verdict.SampleHosts) > 10 {
		t.Fatalf("sample hosts must be bounded, got %d", len(verdict.SampleHosts))
	}
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
