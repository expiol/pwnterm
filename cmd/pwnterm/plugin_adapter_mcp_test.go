package main

import (
	"testing"

	"github.com/expiol/pwnterm/internal/plugin/mcpbuiltin"
)

// TestBuiltinMCPAdapterRegistered pins that the first-party mcp-cve-kb driver is
// wired into the real binary's __plugin-adapter dispatcher via
// registerBuiltinAdapter, and that the reference adapter id matches the example
// manifest.
func TestBuiltinMCPAdapterRegistered(t *testing.T) {
	driver, ok := builtinAdapterDrivers[mcpbuiltin.CVEKBPluginID]
	if !ok || driver == nil {
		t.Fatalf("builtin adapter %q is not registered in cmd/pwnterm", mcpbuiltin.CVEKBPluginID)
	}
	if mcpbuiltin.CVEKBPluginID != "mcp-cve-kb" {
		t.Fatalf("reference adapter id drifted: %q", mcpbuiltin.CVEKBPluginID)
	}
}
