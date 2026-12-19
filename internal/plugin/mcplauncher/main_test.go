package mcplauncher

import (
	"os"
	"testing"

	"github.com/expiol/pwnterm/internal/plugin/mcpbuiltin"
)

// TestMain makes the test binary double as the pwnterm executable for builtin
// adapters (`os.Executable() __plugin-adapter <id>`), so the real launcher can
// spawn the real reference adapter (mcp-cve-kb) and deterministic test adapters
// without building cmd/pwnterm first.
func TestMain(m *testing.M) {
	if handled, code := mcpbuiltin.HandleProcess(os.Args); handled {
		os.Exit(code)
	}
	if handled, code := handleTestAdapterProcess(os.Args); handled {
		os.Exit(code)
	}
	os.Exit(m.Run())
}
