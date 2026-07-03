package services

import (
	"encoding/json"
	"testing"
)

func TestExtractToolResultImageValid(t *testing.T) {
	uri := "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAAC0lEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
	img, ok := extractToolResultImage(uri)
	if !ok {
		t.Fatal("expected image to be detected")
	}
	if img.MediaType != "image/png" {
		t.Fatalf("mediaType = %q", img.MediaType)
	}
	if img.Data == "" {
		t.Fatal("data should not be empty")
	}
}

func TestExtractToolResultImageRejectsPlainText(t *testing.T) {
	if _, ok := extractToolResultImage("total 0\ndrwxr-xr-x  2 user staff"); ok {
		t.Fatal("plain text must not be detected as image")
	}
	if _, ok := extractToolResultImage("data:text/plain;base64,aGk="); ok {
		t.Fatal("non-image data URI must not be detected as image")
	}
}

func TestToolResultMapEmbedsImageBlocks(t *testing.T) {
	msg := ToolResultMessage{
		ToolUseID: "t1",
		Content:   "[image output]",
		Images:    []ToolResultImage{{MediaType: "image/png", Data: "AAAA"}},
	}
	block := toolResultMap(msg)
	content, ok := block["content"].([]map[string]any)
	if !ok {
		t.Fatalf("content should be a block array, got %T", block["content"])
	}
	// Expect a text block followed by an image block.
	foundImage := false
	for _, b := range content {
		if b["type"] == "image" {
			foundImage = true
			source, _ := b["source"].(map[string]any)
			if source["media_type"] != "image/png" || source["data"] != "AAAA" {
				t.Fatalf("image source malformed: %v", source)
			}
		}
	}
	if !foundImage {
		t.Fatal("expected an image content block")
	}

	// Ensure it still marshals cleanly.
	if _, err := json.Marshal(block); err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
}

func TestToolResultMapPlainStringWhenNoImages(t *testing.T) {
	msg := ToolResultMessage{ToolUseID: "t2", Content: "hello"}
	block := toolResultMap(msg)
	if block["content"] != "hello" {
		t.Fatalf("expected plain string content, got %T %v", block["content"], block["content"])
	}
}

func TestToolResultAPIContent(t *testing.T) {
	plain := ToolResultAPIContent(ToolResultMessage{Content: "x"})
	if plain != "x" {
		t.Fatalf("expected plain string, got %v", plain)
	}
	withImg := ToolResultAPIContent(ToolResultMessage{
		Content: "[image output]",
		Images:  []ToolResultImage{{MediaType: "image/jpeg", Data: "ZZ"}},
	})
	if _, ok := withImg.([]map[string]any); !ok {
		t.Fatalf("expected block array for image content, got %T", withImg)
	}
}

func TestToolResultMessageProjectionForImage(t *testing.T) {
	msg := ToolResultMessage{
		ToolUseID: "t1",
		Content:   "[image output]",
		Images:    []ToolResultImage{{MediaType: "image/png", Data: "AAAA"}},
	}

	if msg.DisplayContent() != "[image output: image/png]" {
		t.Fatalf("display content = %q", msg.DisplayContent())
	}
	if msg.EvidenceContent() != "[image output: image/png]" {
		t.Fatalf("evidence content = %q", msg.EvidenceContent())
	}
	if _, ok := msg.APIContent().([]map[string]any); !ok {
		t.Fatalf("API content = %T, want block array", msg.APIContent())
	}
}

func TestToolExecutionResultProjectionForImage(t *testing.T) {
	result := ToolExecutionResult{
		Content: "[image output]",
		Images:  []ToolResultImage{{MediaType: "image/jpeg", Data: "ZZ"}},
	}

	if result.DisplayContent() != "[image output: image/jpeg]" {
		t.Fatalf("display content = %q", result.DisplayContent())
	}
	if result.EvidenceContent() != "[image output: image/jpeg]" {
		t.Fatalf("evidence content = %q", result.EvidenceContent())
	}
}
