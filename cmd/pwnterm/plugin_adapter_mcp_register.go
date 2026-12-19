package main

import (
	"github.com/expiol/pwnterm/internal/plugin/mcpbuiltin"
)

// First-party builtin read-only MCP adapters. These are compiled into the
// pwnterm binary and launched only as
//
//	os.Executable() __plugin-adapter <plugin-id>
//
// by internal/plugin/mcplauncher. The plugin manifest can never supply a
// command, argv or shell; unknown ids fail closed in plugin_adapter_cmd.go and
// third-party binaries are refused before any spawn (OS sandbox deferred).
//
// mcp-cve-kb is the reference adapter: an offline CVE lookup/search knowledge
// base that deliberately also advertises an undeclared write_note tool so the
// launcher's manifest-allowlist filtering is exercised end to end.
func init() {
	registerBuiltinAdapter(mcpbuiltin.CVEKBPluginID, mcpbuiltin.CVEKB)
}
