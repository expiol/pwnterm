package tools

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"autopentest-go/internal/constants"
	"autopentest-go/internal/types"
)

func TestLSPToolSchemaUsesCanonicalNames(t *testing.T) {
	tool := NewLSPTool()
	if tool.Name() != constants.ToolLSP {
		t.Fatalf("Name() = %q, want %q", tool.Name(), constants.ToolLSP)
	}

	schema := tool.InputSchema()
	if _, ok := schema.Properties["file_path"]; !ok {
		t.Fatalf("schema missing file_path")
	}
	if _, ok := schema.Properties["include_declaration"]; !ok {
		t.Fatalf("schema missing include_declaration")
	}
	if _, ok := schema.Properties["filePath"]; ok {
		t.Fatalf("schema includes legacy filePath")
	}
	if _, ok := schema.Properties["includeDeclaration"]; ok {
		t.Fatalf("schema includes legacy includeDeclaration")
	}

	operation := schema.Properties["operation"]
	values, ok := operation["enum"].([]string)
	if !ok {
		t.Fatalf("operation enum has type %T, want []string", operation["enum"])
	}
	got := make(map[string]bool, len(values))
	for _, value := range values {
		got[value] = true
	}
	for _, want := range []string{"definition", "references", "hover", "completion", "document_symbols", "diagnostics"} {
		if !got[want] {
			t.Fatalf("operation enum missing %q", want)
		}
	}
	for _, legacy := range []string{"goToDefinition", "findReferences", "documentSymbol", "documentSymbols", "completions"} {
		if got[legacy] {
			t.Fatalf("operation enum includes legacy value %q", legacy)
		}
	}
}

func TestLSPToolRejectsInvalidProvidedPositionForAnyOperation(t *testing.T) {
	result, err := NewLSPTool().Call(
		context.Background(),
		json.RawMessage(`{"operation":"diagnostics","file_path":"missing.go","line":0,"character":-1}`),
		&types.ToolContext{ToolUseId: "lsp-invalid-position"},
		nil,
		nil,
		nil,
	)
	if err != nil {
		t.Fatalf("LSP.Call() error = %v", err)
	}
	if result == nil || result.Error == nil || !strings.Contains(result.Error.Error(), "positive integers") {
		t.Fatalf("LSP.Call() result = %#v, want invalid position error", result)
	}
}
