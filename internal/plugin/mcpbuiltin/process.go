package mcpbuiltin

import (
	"context"
	"io"
	"os"
	"strings"

	"github.com/expiol/pwnterm/internal/plugin"
)

// Driver is the adapter side of one first-party builtin plugin. It reads
// JSON-RPC frames from stdin, writes responses to stdout and returns the
// process exit code. Diagnostics (if any) belong on stderr.
type Driver func(ctx context.Context, pluginID string, stdin io.Reader, stdout, stderr io.Writer) int

// registry maps builtin plugin ids to their compiled-in driver. cmd/pwnterm
// registers the same drivers with registerBuiltinAdapter; this table exists so
// test binaries (internal/cli, mcplauncher) can double as the real pwnterm
// binary for `os.Executable() __plugin-adapter <id>` E2E tests without a
// separate build step.
var registry = map[string]Driver{
	CVEKBPluginID: CVEKB,
}

// Lookup returns the first-party driver for a builtin plugin id.
func Lookup(id string) (Driver, bool) {
	driver, ok := registry[plugin.NormalizePluginID(id)]
	return driver, ok
}

// HandleProcess inspects args (os.Args) and, when they are the hidden
// `__plugin-adapter <id>` invocation for a known first-party adapter, runs the
// driver against os.Stdin/os.Stdout/os.Stderr and returns handled=true with the
// driver exit code. It is used by test TestMain hooks; the production binary
// uses registerBuiltinAdapter in cmd/pwnterm instead.
func HandleProcess(args []string) (handled bool, code int) {
	if len(args) != 3 || args[1] != plugin.BuiltinAdapterCommand {
		return false, 0
	}
	driver, ok := Lookup(args[2])
	if !ok {
		return false, 0
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	return true, driver(ctx, plugin.NormalizePluginID(strings.TrimSpace(args[2])), os.Stdin, os.Stdout, os.Stderr)
}
