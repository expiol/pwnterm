package c2broker

import (
	"context"
	"os"
	"testing"

	"github.com/expiol/pwnterm/internal/plugin/c2ref"
)

// TestMain lets the c2broker test binary double as a builtin c2-mock adapter
// for ProcessRunner tests (real pipes, real handshake, real clean env).
func TestMain(m *testing.M) {
	if os.Getenv("PWNTERM_C2_BROKER_TEST_ADAPTER") != "" {
		os.Exit(c2BrokerTestAdapter(os.Args))
	}
	os.Exit(m.Run())
}

func c2BrokerTestAdapter(args []string) int {
	id := ""
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "__plugin-adapter" {
			id = args[i+1]
			break
		}
	}
	provider, ok := c2ref.ProviderForPluginID(id)
	if !ok {
		return 2
	}
	a, err := c2ref.New(provider, id)
	if err != nil {
		return 2
	}
	return c2ref.Serve(context.Background(), a, os.Stdin, os.Stdout, os.Stderr)
}
