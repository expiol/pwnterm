package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"autopentest-go/internal/constants"
	"autopentest-go/internal/types"
)

func TestBashAcceptsIntegralJSONNumberTimeouts(t *testing.T) {
	for _, timeout := range []string{"30000.0", "3e4"} {
		t.Run(timeout, func(t *testing.T) {
			result, err := NewBashTool().Call(
				context.Background(),
				json.RawMessage(`{"command":"printf ok","timeout":`+timeout+`}`),
				&types.ToolContext{ToolUseId: "bash-number"},
				nil,
				nil,
				nil,
			)
			if err != nil {
				t.Fatalf("Bash.Call() error = %v", err)
			}
			if result == nil || result.Error != nil || result.Output != "ok" {
				t.Fatalf("Bash.Call() result = %#v, want successful output", result)
			}
		})
	}
}

func TestBashRejectsInvalidTimeouts(t *testing.T) {
	tests := []struct {
		name    string
		timeout string
		want    string
	}{
		{name: "fractional", timeout: "30000.5", want: "integer"},
		{name: "zero", timeout: "0", want: "between 1 and 600000"},
		{name: "negative", timeout: "-1", want: "between 1 and 600000"},
		{name: "over maximum", timeout: "600001", want: "between 1 and 600000"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := NewBashTool().Call(
				context.Background(),
				json.RawMessage(`{"command":"printf should-not-run","timeout":`+tt.timeout+`}`),
				&types.ToolContext{ToolUseId: "bash-invalid-timeout"},
				nil,
				nil,
				nil,
			)
			message := ""
			if err != nil {
				message = err.Error()
			} else if result != nil && result.Error != nil {
				message = result.Error.Error()
			}
			if !strings.Contains(message, tt.want) {
				t.Fatalf("failure = %q, want %q", message, tt.want)
			}
		})
	}
}

func TestBashRejectsEmptyCommand(t *testing.T) {
	result, err := NewBashTool().Call(
		context.Background(),
		json.RawMessage(`{"command":"   "}`),
		&types.ToolContext{ToolUseId: "bash-empty"},
		nil,
		nil,
		nil,
	)
	if err != nil {
		t.Fatalf("Bash.Call() error = %v", err)
	}
	if result == nil || result.Error == nil || result.Error.Error() != "command is required" {
		t.Fatalf("Bash.Call() result = %#v, want command-required error", result)
	}
}

func TestBashRejectsBackgroundExecutionWithoutStartingCommand(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "background-ran")
	args, err := json.Marshal(map[string]any{
		"command":       "printf done > " + marker,
		"is_background": true,
	})
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}

	result, err := NewBashTool().Call(
		context.Background(),
		args,
		&types.ToolContext{ToolUseId: "bash-background"},
		nil,
		nil,
		nil,
	)
	if err != nil {
		t.Fatalf("Bash.Call() error = %v", err)
	}
	if result == nil || result.Error == nil || !strings.Contains(result.Error.Error(), "background execution is not supported") {
		t.Fatalf("Bash.Call() result = %#v, want unsupported background error", result)
	}
	time.Sleep(100 * time.Millisecond)
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("background command unexpectedly created %s", marker)
	}
}

func TestReadAcceptsIntegralJSONNumberOffsetAndLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lines.txt")
	if err := os.WriteFile(path, []byte("alpha\nbeta\ngamma\n"), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	result, err := NewFileReadTool().Call(
		context.Background(),
		json.RawMessage(`{"target_file":`+mustJSONQuote(t, path)+`,"offset":1.0,"limit":1e0}`),
		&types.ToolContext{ToolUseId: "read-number"},
		nil,
		nil,
		nil,
	)
	if err != nil {
		t.Fatalf("Read.Call() error = %v", err)
	}
	if result == nil || result.Error != nil || result.Output != "2|beta\n" {
		t.Fatalf("Read.Call() result = %#v, want second line", result)
	}
}

func TestReadRejectsExplicitZeroLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lines.txt")
	if err := os.WriteFile(path, []byte("alpha\nbeta\n"), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	result, err := NewFileReadTool().Call(
		context.Background(),
		json.RawMessage(`{"target_file":`+mustJSONQuote(t, path)+`,"limit":0}`),
		&types.ToolContext{ToolUseId: "read-zero-limit"},
		nil,
		nil,
		nil,
	)
	if err != nil {
		t.Fatalf("Read.Call() error = %v", err)
	}
	if result == nil || result.Error == nil || !strings.Contains(result.Error.Error(), "between 1 and 2000") {
		t.Fatalf("Read.Call() result = %#v, want invalid limit error", result)
	}
}

func TestIntegerToolSchemasMatchRuntimeContracts(t *testing.T) {
	bash := convertSchema(constants.GetBashToolSchema())
	if _, exists := bash.Properties["is_background"]; exists {
		t.Fatal("Bash schema still advertises is_background")
	}
	assertIntegerSchema(t, bash, "timeout", 1, constants.MaxCommandTimeoutMs)

	read := convertSchema(constants.GetReadToolSchema())
	assertIntegerSchema(t, read, "offset", 0, 0)
	assertIntegerSchema(t, read, "limit", 1, 2000)

	powerShell := NewPowerShellTool().InputSchema()
	assertIntegerSchema(t, powerShell, "timeout", 1, constants.MaxCommandTimeoutMs)

	lsp := NewLSPTool().InputSchema()
	assertIntegerSchema(t, lsp, "line", 1, 0)
	assertIntegerSchema(t, lsp, "character", 1, 0)
}

func mustJSONQuote(t *testing.T, value string) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	return string(data)
}

func assertIntegerSchema(t *testing.T, schema types.ToolInputJSONSchema, field string, minimum, maximum int) {
	t.Helper()
	property, ok := schema.Properties[field]
	if !ok {
		t.Fatalf("schema missing %q", field)
	}
	if got := property["type"]; got != "integer" {
		t.Fatalf("%s schema type = %v, want integer", field, got)
	}
	if got := property["minimum"]; got != minimum {
		t.Fatalf("%s schema minimum = %v, want %d", field, got, minimum)
	}
	if maximum > 0 {
		if got := property["maximum"]; got != maximum {
			t.Fatalf("%s schema maximum = %v, want %d", field, got, maximum)
		}
	}
}
