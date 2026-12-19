//go:build race

package daemon

// raceDetectorEnabled lets timing-sensitive in-process relay tests skip only in
// the -race job. They remain covered by the normal Build & Test gate.
const raceDetectorEnabled = true
