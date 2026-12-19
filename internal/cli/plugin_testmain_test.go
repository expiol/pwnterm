package cli

import (
	"os"
	"testing"

	"github.com/expiol/pwnterm/internal/plugin/mcpbuiltin"
)

// TestMain lets the cli test binary double as the pwnterm executable for
// first-party builtin adapters:
//
//	os.Executable() __plugin-adapter <plugin-id>
//
// The real mcplauncher spawns the test binary with that fixed argv; the
// mcp-cve-kb reference adapter is served by mcpbuiltin.HandleProcess. This is
// the only TestMain in package cli (the C2 workstream's tests build the real
// pwnterm binary instead of hooking this test binary).
func TestMain(m *testing.M) {
	if handled, code := mcpbuiltin.HandleProcess(os.Args); handled {
		os.Exit(code)
	}
	os.Exit(m.Run())
}
