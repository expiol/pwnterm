package tools

import (
	"context"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/plugin/c2broker"
	"github.com/expiol/pwnterm/internal/types"
)

// TestC2ToolDescriptionsDoNotAdvertiseHiddenTestAdapters: c2-mock is a hidden
// internal test adapter and must not be named in the agent-visible C2 tool
// descriptions (nor should test-only wording leak into them).
func TestC2ToolDescriptionsDoNotAdvertiseHiddenTestAdapters(t *testing.T) {
	c2Tools := NewC2Tools(&c2broker.Broker{})
	if len(c2Tools) == 0 {
		t.Fatal("NewC2Tools returned no tools")
	}
	for _, tool := range c2Tools {
		desc, err := tool.Description(context.Background(), nil, types.ToolOptions{})
		if err != nil {
			t.Fatalf("Description(%s): %v", tool.Name(), err)
		}
		for _, leak := range []string{"c2-mock", "test-only", "--test-only", "include-test"} {
			if strings.Contains(strings.ToLower(desc), leak) {
				t.Errorf("c2 tool %s description leaks hidden test-only integration %q:\n%s", tool.Name(), leak, desc)
			}
		}
	}
}
