package orchestrator

import "time"

// scaledTestTimeout preserves normal test timeouts but gives race-instrumented
// runs extra headroom. These are test deadlines, never harness/agent limits.
func scaledTestTimeout(d time.Duration) time.Duration {
	if raceEnabled {
		return d * 3
	}
	return d
}
