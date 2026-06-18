package tools

import (
	"testing"

	"claude-code-go/internal/constants"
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
