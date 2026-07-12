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

// TestDigestFromChatMessagesRedactsEgress guards that the digest built for the
// summarizer/writer LLM and model context scrubs secrets instead of forwarding
// raw chat content (previously whole messages were dropped, and other digest
// paths kept raw text).
func TestDigestFromChatMessagesRedactsEgress(t *testing.T) {
	messages := []ChatMessage{
		{Role: "user", Content: "please deploy the service"},
		{Role: "assistant", Content: "using token=abcdefghijklmnop1234 for the call"},
		{Role: "tool", ToolName: "curl", ToolInput: `{"header":"authorization: Bearer supersecrettoken12345"}`, Content: "AKIAIOSFODNN7EXAMPLE returned 200"},
	}
	digest := digestFromChatMessages("session-1", messages)
	if strings.Contains(digest.Text, "abcdefghijklmnop1234") ||
		strings.Contains(digest.Text, "supersecrettoken12345") ||
		strings.Contains(digest.Text, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("secret leaked into digest text: %s", digest.Text)
	}
	if !strings.Contains(digest.Text, "deploy the service") {
		t.Fatalf("benign content was dropped from digest: %s", digest.Text)
	}
}

// TestRedactDigestFieldsScrubsEverySlice guards the field-level scrub used by
// BuildDigest before the digest is rendered or sent out.
func TestRedactDigestFieldsScrubsEverySlice(t *testing.T) {
	d := TaskRunDigest{
		Goal:        "token=abcdefghijklmnop1234",
		FinalAnswer: "done sk-abcdefghijklmnop1234",
		Findings:    []string{"leaked AKIAIOSFODNN7EXAMPLE here"},
		Checked:     []string{"authorization: Bearer supersecrettoken12345"},
	}
	redactDigestFields(&d)
	joined := d.Goal + d.FinalAnswer + strings.Join(d.Findings, "") + strings.Join(d.Checked, "")
	for _, secret := range []string{"abcdefghijklmnop1234", "AKIAIOSFODNN7EXAMPLE", "supersecrettoken12345"} {
		if strings.Contains(joined, secret) {
			t.Fatalf("secret %q survived redactDigestFields: %s", secret, joined)
		}
	}
}
