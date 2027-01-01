//go:build race

package orchestrator

// raceEnabled is true for -race test binaries; scheduler tests make several
// in-process model turns and need headroom when the race detector slows them.
const raceEnabled = true
