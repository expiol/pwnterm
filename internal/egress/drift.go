package egress

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// Scope drift detection.
//
// Point-wise enforcement ("is this host in scope? if not, deny") is necessary
// but not sufficient during a real engagement. Attackers — and honest testers —
// "feel the edges" of a scope: they try the neighbouring host in the same /24,
// then an adjacent domain, then a sibling service. Each individual request is
// denied, but the *pattern* is a signal: the operator's stated scope does not
// match what the engagement is actually discovering, and the RoE probably needs
// to be revisited rather than silently rejecting forever.
//
// DriftDetector turns the stream of denials into a score over a sliding window
// and raises a review request when the pattern looks systemic rather than
// incidental. It never widens scope by itself: the only action is to ask a
// human to re-review the RoE.

// DriftConfig tunes the detector. The zero value is not useful; use
// DefaultDriftConfig.
type DriftConfig struct {
	// Window is the sliding time window considered.
	Window time.Duration
	// MinEvents is the minimum number of denials in the window before any
	// verdict is produced. Prevents noise from a single typo.
	MinEvents int
	// DistinctHosts is how many different hosts must be denied before the
	// pattern is considered systemic (as opposed to one repeatedly-typoed host).
	DistinctHosts int
	// DistinctSubnets is how many different /24 (IPv4) or /64-ish groups must
	// appear. Probing several neighbours in one subnet is a different signal
	// from probing several unrelated subnets.
	DistinctSubnets int
	// DenyRatioThreshold is the fraction of window events that must be denials
	// for the pattern to count as "mostly blocked".
	DenyRatioThreshold float64
	// Cooldown suppresses repeated review requests for the same task.
	Cooldown time.Duration
}

// DefaultDriftConfig returns conservative defaults tuned for engagement work:
// one or two typos must never trigger a review request.
func DefaultDriftConfig() DriftConfig {
	return DriftConfig{
		Window:             10 * time.Minute,
		MinEvents:          8,
		DistinctHosts:      5,
		DistinctSubnets:    2,
		DenyRatioThreshold: 0.8,
		Cooldown:           15 * time.Minute,
	}
}

// DriftVerdict summarizes the current drift assessment for one task.
type DriftVerdict struct {
	TaskID      string    `json:"taskId,omitempty"`
	Events      int       `json:"events"`
	Distinct    int       `json:"distinctHosts"`
	Subnets     int       `json:"distinctSubnets"`
	DenyRatio   float64   `json:"denyRatio"`
	Score       float64   `json:"score"`
	Suspected   bool      `json:"suspected"`
	Reasons     []string  `json:"reasons,omitempty"`
	SampleHosts []string  `json:"sampleHosts,omitempty"`
	EvaluatedAt time.Time `json:"evaluatedAt"`
}

// DriftDetector accumulates denial events and evaluates drift.
type DriftDetector struct {
	config DriftConfig

	mu       sync.Mutex
	events   map[string][]BlockedEvent // taskID -> window
	lastWarn map[string]time.Time
}

// NewDriftDetector builds a detector with the given config (zero value falls
// back to defaults).
func NewDriftDetector(config DriftConfig) *DriftDetector {
	if config.Window <= 0 {
		config = DefaultDriftConfig()
	}
	return &DriftDetector{
		config:   config,
		events:   map[string][]BlockedEvent{},
		lastWarn: map[string]time.Time{},
	}
}

// Observe records a denied event. It returns the current verdict; Suspected is
// only true when the cooldown has elapsed, so callers can act on it directly
// without de-duplicating notifications themselves.
func (d *DriftDetector) Observe(event BlockedEvent) DriftVerdict {
	now := event.Timestamp
	if now.IsZero() {
		now = time.Now()
	}
	event.Timestamp = now

	d.mu.Lock()
	defer d.mu.Unlock()

	key := event.TaskID
	window := append(d.events[key], event)
	cutoff := now.Add(-d.config.Window)
	kept := window[:0]
	for _, item := range window {
		if !item.Timestamp.Before(cutoff) {
			kept = append(kept, item)
		}
	}
	d.events[key] = kept

	verdict := d.evaluateLocked(key, kept, now)
	if verdict.Suspected {
		if last, ok := d.lastWarn[key]; ok && now.Sub(last) < d.config.Cooldown {
			verdict.Suspected = false
			verdict.Reasons = append(verdict.Reasons, "within cooldown; not re-raising")
		} else {
			d.lastWarn[key] = now
		}
	}
	return verdict
}

// Verdict returns the current assessment without recording an event.
func (d *DriftDetector) Verdict(taskID string) DriftVerdict {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.evaluateLocked(taskID, d.events[taskID], time.Now())
}

// Reset drops all state for one task (e.g. after the operator re-ratifies the RoE).
func (d *DriftDetector) Reset(taskID string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.events, taskID)
	delete(d.lastWarn, taskID)
}

func (d *DriftDetector) evaluateLocked(taskID string, events []BlockedEvent, now time.Time) DriftVerdict {
	verdict := DriftVerdict{TaskID: taskID, Events: len(events), EvaluatedAt: now}

	hosts := map[string]struct{}{}
	subnets := map[string]struct{}{}
	for _, event := range events {
		host := canonicalHost(event.Target)
		if host == "" {
			continue
		}
		hosts[host] = struct{}{}
		if subnet := subnetOf(host); subnet != "" {
			subnets[subnet] = struct{}{}
		}
	}
	verdict.Distinct = len(hosts)
	verdict.Subnets = len(subnets)

	sample := make([]string, 0, len(hosts))
	for host := range hosts {
		sample = append(sample, host)
	}
	sort.Strings(sample)
	if len(sample) > 10 {
		sample = sample[:10]
	}
	verdict.SampleHosts = sample

	if verdict.Events > 0 {
		verdict.DenyRatio = 1.0 // every recorded event in this detector is a denial
	}

	// Score blends breadth (how many distinct targets) with volume, so that
	// both "many hosts once" and "one host many times" move it.
	breadth := float64(verdict.Distinct) / float64(maxInt(d.config.DistinctHosts, 1))
	volume := float64(verdict.Events) / float64(maxInt(d.config.MinEvents, 1))
	verdict.Score = round2(minFloat(maxFloat(breadth, volume), 5.0))

	if verdict.Events < d.config.MinEvents {
		verdict.Reasons = append(verdict.Reasons, fmt.Sprintf(
			"only %d denial(s) in the last %s; below the %d-event threshold",
			verdict.Events, d.config.Window, d.config.MinEvents))
		return verdict
	}
	if verdict.Distinct < d.config.DistinctHosts {
		verdict.Reasons = append(verdict.Reasons, fmt.Sprintf(
			"%d distinct host(s) denied; below the %d-host threshold",
			verdict.Distinct, d.config.DistinctHosts))
		return verdict
	}
	if verdict.Subnets < d.config.DistinctSubnets {
		verdict.Reasons = append(verdict.Reasons, fmt.Sprintf(
			"%d distinct subnet(s) denied; a single subnet is usually a typo or one mis-scoped service",
			verdict.Subnets))
		return verdict
	}
	if verdict.DenyRatio < d.config.DenyRatioThreshold {
		verdict.Reasons = append(verdict.Reasons, "deny ratio below threshold")
		return verdict
	}

	verdict.Suspected = true
	verdict.Reasons = append(verdict.Reasons, fmt.Sprintf(
		"%d denials across %d hosts in %d subnet(s) within %s: the engagement is probing well beyond its stated scope",
		verdict.Events, verdict.Distinct, verdict.Subnets, d.config.Window))
	verdict.Reasons = append(verdict.Reasons,
		"re-review the Rules of Engagement: either the scope is too narrow for the engagement or the testing is off-target")
	return verdict
}

// canonicalHost normalizes an event target (which may be "host", "host:port" or
// a full URL) to a bare lowercase hostname or IP literal.
func canonicalHost(target string) string {
	value := strings.TrimSpace(target)
	if value == "" {
		return ""
	}
	if idx := strings.Index(value, "://"); idx >= 0 {
		value = value[idx+3:]
	}
	if idx := strings.IndexAny(value, "/?#"); idx >= 0 {
		value = value[:idx]
	}
	// Strip userinfo and port. IPv6 literals are bracketed.
	if at := strings.LastIndex(value, "@"); at >= 0 {
		value = value[at+1:]
	}
	if strings.HasPrefix(value, "[") {
		if end := strings.Index(value, "]"); end > 0 {
			value = value[1:end]
		}
	} else if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
}

// subnetOf groups a host for breadth analysis.
//
// IP literals collapse to a network (IPv4 /24, IPv6 /48) because probing
// neighbouring addresses in one range is the classic scope-drift signal. A
// hostname is its own group: collapsing names to their registrable domain would
// hide exactly the pattern we care about, since a tester working through
// a.example.com, b.example.com and c.example.com is spanning three targets, not
// one. The "same site, many hosts" case is still visible through the distinct
// host count.
func subnetOf(host string) string {
	if host == "" {
		return ""
	}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return fmt.Sprintf("%d.%d.%d.0/24", v4[0], v4[1], v4[2])
		}
		return ip.Mask(net.CIDRMask(48, 128)).String() + "/48"
	}
	return host
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func maxFloat(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}

func minFloat(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}

func round2(v float64) float64 {
	return float64(int(v*100+0.5)) / 100
}
