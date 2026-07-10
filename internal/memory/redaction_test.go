package memory

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRedactRawJSONForStorageRedactsAndStaysValid(t *testing.T) {
	raw := json.RawMessage(`{"api_key":"supersecretvalue123","note":"hello"}`)
	out := redactRawJSONForStorage(raw)

	if !json.Valid([]byte(out)) {
		t.Fatalf("redacted output is not valid JSON: %s", out)
	}
	if strings.Contains(string(out), "supersecretvalue123") {
		t.Fatalf("secret leaked into stored JSON: %s", out)
	}
	if !strings.Contains(string(out), "REDACTED") {
		t.Fatalf("expected a redaction marker, got: %s", out)
	}
}

func TestRedactAnyForStorageRedactsNestedString(t *testing.T) {
	value := map[string]any{
		"token": "abcdefghijklmnop1234",
		"inner": map[string]any{"password": "hunter2hunter2hunter2"},
	}
	out := redactAnyForStorage(value)

	encoded, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("marshal redacted value: %v", err)
	}
	if strings.Contains(string(encoded), "abcdefghijklmnop1234") ||
		strings.Contains(string(encoded), "hunter2hunter2hunter2") {
		t.Fatalf("secret leaked into stored value: %s", encoded)
	}
}
