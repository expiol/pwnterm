package memory

import (
	"encoding/json"

	"autopentest-go/internal/api"
)

func redactAPIMessageForStorage(message api.Message) api.Message {
	redacted := message
	redacted.Content = append([]api.ContentBlock(nil), message.Content...)
	for i := range redacted.Content {
		redacted.Content[i] = redactContentBlockForStorage(redacted.Content[i])
	}
	return redacted
}

func redactContentBlockForStorage(block api.ContentBlock) api.ContentBlock {
	block.Text = RedactSensitiveText(block.Text)
	block.Thinking = RedactSensitiveText(block.Thinking)
	block.Input = redactRawJSONForStorage(block.Input)
	block.Content = redactAnyForStorage(block.Content)
	if block.Source != nil {
		source := *block.Source
		source.Data = RedactSensitiveText(source.Data)
		block.Source = &source
	}
	if block.ImageURL != nil {
		imageURL := *block.ImageURL
		imageURL.URL = RedactSensitiveText(imageURL.URL)
		block.ImageURL = &imageURL
	}
	if block.File != nil {
		file := *block.File
		file.FileData = RedactSensitiveText(file.FileData)
		block.File = &file
	}
	return block
}

func redactChatMessageForStorage(message ChatMessage) ChatMessage {
	message.Content = RedactSensitiveText(message.Content)
	message.ToolInput = RedactSensitiveText(message.ToolInput)
	return message
}

func redactRawJSONForStorage(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return raw
	}
	redacted := RedactSensitiveText(string(raw))
	if json.Valid([]byte(redacted)) {
		return json.RawMessage(redacted)
	}
	// Redaction ran but left structurally invalid JSON (rare). Never fall back
	// to the raw unredacted bytes; persist the redacted text as a JSON string
	// so the record stays valid and secret-free.
	safe, err := json.Marshal(redacted)
	if err != nil {
		return json.RawMessage(`"[REDACTED_SECRET]"`)
	}
	return json.RawMessage(safe)
}

func redactAnyForStorage(value any) any {
	switch typed := value.(type) {
	case nil:
		return nil
	case string:
		return RedactSensitiveText(typed)
	case []byte:
		return []byte(RedactSensitiveText(string(typed)))
	}
	data, err := json.Marshal(value)
	if err != nil {
		// The value cannot be introspected as JSON; fail closed rather than
		// persisting it unredacted.
		return "[REDACTED_SECRET]"
	}
	redacted := RedactSensitiveText(string(data))
	if redacted == string(data) {
		return value
	}
	var out any
	if err := json.Unmarshal([]byte(redacted), &out); err != nil {
		// Redaction changed the value but the result no longer parses; return
		// the redacted text instead of the original (which still holds the
		// secret).
		return redacted
	}
	return out
}
