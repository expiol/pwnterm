package main

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/plugin"
)

// TestBuiltinAdapterDispatcherFailsClosed pins the hidden first-party adapter
// entrypoint contract used by the future MCP launcher and C2 broker:
//   - unknown/unregistered ids fail closed with a clear error;
//   - ids must be valid plugin ids (no traversal / weird names);
//   - a registered driver receives the validated id and its exit code maps to
//     an error.
func TestBuiltinAdapterDispatcherFailsClosed(t *testing.T) {
	prev := builtinAdapterDrivers
	builtinAdapterDrivers = map[string]BuiltinAdapterDriver{}
	t.Cleanup(func() { builtinAdapterDrivers = prev })

	if !pluginAdapterCmd.Hidden {
		t.Fatal("__plugin-adapter must be a hidden internal subcommand")
	}
	if err := pluginAdapterCmd.RunE(pluginAdapterCmd, []string{"missing-adapter"}); err == nil || !strings.Contains(err.Error(), "no builtin adapter driver registered") {
		t.Fatalf("unregistered adapter err = %v, want fail-closed error", err)
	}
	if err := pluginAdapterCmd.RunE(pluginAdapterCmd, []string{"../evil"}); err == nil {
		t.Fatal("invalid plugin id accepted by adapter dispatcher")
	}

	var gotID string
	registerBuiltinAdapter("test-adapter", func(ctx context.Context, id string, stdin io.Reader, stdout, stderr io.Writer) int {
		gotID = id
		return 0
	})
	if err := pluginAdapterCmd.RunE(pluginAdapterCmd, []string{"test-adapter"}); err != nil {
		t.Fatalf("registered adapter run: %v", err)
	}
	if gotID != "test-adapter" {
		t.Fatalf("driver got id %q, want test-adapter", gotID)
	}

	registerBuiltinAdapter("exit-adapter", func(ctx context.Context, id string, stdin io.Reader, stdout, stderr io.Writer) int {
		return 3
	})
	if err := pluginAdapterCmd.RunE(pluginAdapterCmd, []string{"exit-adapter"}); err == nil || !strings.Contains(err.Error(), "status 3") {
		t.Fatalf("failing adapter err = %v, want status 3", err)
	}

	// Duplicate registration is a build error, not silent shadowing.
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("duplicate builtin adapter registration did not panic")
			}
		}()
		registerBuiltinAdapter("test-adapter", func(context.Context, string, io.Reader, io.Writer, io.Writer) int { return 0 })
	}()

	// Every builtin adapter constant matches the constant used by the dispatcher.
	if plugin.BuiltinAdapterArgs("test-adapter")[0] != plugin.BuiltinAdapterCommand || plugin.BuiltinAdapterCommand != "__plugin-adapter" {
		t.Fatalf("builtin adapter constant drift: %q", plugin.BuiltinAdapterCommand)
	}
}
