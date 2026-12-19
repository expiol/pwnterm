package main

import (
	"context"
	"fmt"
	"io"

	"github.com/expiol/pwnterm/internal/plugin/c2ref"
)

// v3.3 C2 reference adapters — first-party, compiled into the pwnterm binary
// and launched via the hidden `pwnterm __plugin-adapter <plugin-id>` path
// (plugin.BuiltinAdapterArgv). No third-party executable, no C2 server /
// listener / payload / bundled C2 binary is shipped.
//
//   - c2-mock    deterministic stateless reference (E2E: normal, slow/timeout,
//     simulated crash → unknown_crash, rejection, call counting)
//   - c2-caldera real MITRE Caldera API v2 REST adapter (KEY header from
//     CALDERA_API_KEY; endpoint from CALDERA_URL or the single
//     permissions.network entry)
//   - c2-sliver  Sliver operator .cfg parser + documented HTTP/JSON bridge
//     adapter (native mTLS gRPC / sliverpb is NOT bundled)
//
// Registration lives in this file (not plugin_adapter_cmd.go) so the C2
// workstream stays disjoint from the MCP adapter registration.
func init() {
	for _, id := range []string{"c2-mock", "c2-caldera", "c2-sliver"} {
		registerBuiltinAdapter(id, c2BuiltinAdapterDriver(id))
	}
}

// c2BuiltinAdapterDriver builds the BuiltinAdapterDriver for one compiled-in
// C2 reference adapter id. The provider mapping is fixed (c2-mock→mock,
// c2-caldera→caldera, c2-sliver→sliver) and any mismatch fails closed.
func c2BuiltinAdapterDriver(pluginID string) BuiltinAdapterDriver {
	return func(ctx context.Context, id string, stdin io.Reader, stdout, stderr io.Writer) int {
		provider, ok := c2ref.ProviderForPluginID(id)
		if !ok || id != pluginID {
			if stderr != nil {
				fmt.Fprintf(stderr, "pwnterm: %q is not a builtin C2 reference adapter\n", id)
			}
			return 2
		}
		adapter, err := c2ref.New(provider, id)
		if err != nil {
			// c2ref.New errors are configuration errors and never include
			// secret values (operator configs are parsed in memory only).
			if stderr != nil {
				fmt.Fprintf(stderr, "pwnterm: %s adapter unavailable: %v\n", id, err)
			}
			return 2
		}
		return c2ref.Serve(ctx, adapter, stdin, stdout, stderr)
	}
}
