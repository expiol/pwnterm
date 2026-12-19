package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/expiol/pwnterm/internal/plugin"
)

// BuiltinAdapterDriver implements the adapter side of a first-party builtin
// plugin (kind stdio-mcp or c2-adapter with entrypoint.type="builtin").
//
// The MCP launcher / C2 broker spawns
//
//	os.Executable() __plugin-adapter <plugin-id>
//
// with a clean environment and a real stdio pipe (see plugin.BuiltinAdapterCommand
// and plugin.LaunchPolicy.Argv). The driver reads the JSON-RPC / pwnterm-c2/1
// frames from stdin and writes responses to stdout; diagnostics must go to
// stderr. It returns the process exit code. It must NOT read os.Environ()
// directly for secrets — the launcher injects only the manifest-declared
// `env:` references — and must not retry execute/stop requests.
//
// Reference adapter implementations (read-only stdio MCP, HTTP MCP, C2
// mock/caldera/...) are provided by the MCP/C2 plugin workstreams. Register
// them here via registerBuiltinAdapter in an init() (or wire the dispatch
// switch); unknown ids fail closed with a clear error.
type BuiltinAdapterDriver func(ctx context.Context, pluginID string, stdin io.Reader, stdout, stderr io.Writer) int

var builtinAdapterDrivers = map[string]BuiltinAdapterDriver{}

// registerBuiltinAdapter registers a first-party compiled-in adapter driver for
// one plugin id. It panics on duplicate/invalid registrations at startup so a
// bad build fails fast instead of shadowing another adapter.
func registerBuiltinAdapter(pluginID string, driver BuiltinAdapterDriver) {
	id := strings.ToLower(strings.TrimSpace(pluginID))
	if err := plugin.ValidateID(id); err != nil {
		panic(fmt.Sprintf("registerBuiltinAdapter: %v", err))
	}
	if driver == nil {
		panic(fmt.Sprintf("registerBuiltinAdapter(%q): nil driver", id))
	}
	if _, exists := builtinAdapterDrivers[id]; exists {
		panic(fmt.Sprintf("registerBuiltinAdapter(%q): duplicate driver", id))
	}
	builtinAdapterDrivers[id] = driver
}

var pluginAdapterCmd = &cobra.Command{
	Use:    "__plugin-adapter <plugin-id>",
	Short:  "Internal: run a first-party builtin plugin adapter over stdio",
	Hidden: true,
	Args:   cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		id := strings.ToLower(strings.TrimSpace(args[0]))
		if err := plugin.ValidateID(id); err != nil {
			return err
		}
		driver, ok := builtinAdapterDrivers[id]
		if !ok {
			return fmt.Errorf("no builtin adapter driver registered for plugin %q: builtin adapters are first-party and compiled into this pwnterm binary; third-party executables use entrypoint.type=binary and are launched only inside the OS sandbox", id)
		}
		if code := driver(cmd.Context(), id, os.Stdin, os.Stdout, os.Stderr); code != 0 {
			return fmt.Errorf("builtin adapter %s exited with status %d", id, code)
		}
		return nil
	},
}

func init() {
	rootCmd.AddCommand(pluginAdapterCmd)
}
