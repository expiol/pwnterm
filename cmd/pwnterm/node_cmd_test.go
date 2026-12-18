package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// The root command reserves -p for --print. A subcommand that also claims -p
// makes Cobra panic while merging persistent flags, even for `node add --help`.
func TestNodeAddHelpDoesNotConflictWithRootPrintFlag(t *testing.T) {
	root := &cobra.Command{Use: "pwnterm"}
	root.PersistentFlags().BoolP("print", "p", false, "non-interactive one-shot print mode")
	root.AddCommand(newNodeCommand())

	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"node", "add", "--help"})

	if err := root.Execute(); err != nil {
		t.Fatalf("node add --help: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "--port") {
		t.Fatalf("node add help does not advertise --port:\n%s", out.String())
	}
}
