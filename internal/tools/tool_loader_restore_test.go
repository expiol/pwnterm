package tools

import (
	"testing"

	"github.com/expiol/pwnterm/internal/types"
)

func TestToolLoaderRestoreLoaded(t *testing.T) {
	all := []types.Tool{
		stubLoaderTool("Bash", "run commands"),
		stubLoaderTool("http_request", "http"),
		stubLoaderTool("raw_http_request", "raw http"),
	}
	loader := NewToolLoader(map[string]bool{"Bash": true}, func() []types.Tool { return all })
	missing := loader.RestoreLoaded([]string{"http_request", "missing_tool", "Bash"})
	if len(missing) != 1 || missing[0] != "missing_tool" {
		t.Fatalf("missing = %v, want [missing_tool]", missing)
	}
	loaded := loader.LoadedNames()
	if len(loaded) != 1 || loaded[0] != "http_request" {
		t.Fatalf("loaded = %v, want [http_request]", loaded)
	}
}
