package api

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestRealOpenAIStream(t *testing.T) {
	if os.Getenv("RUN_REAL_OPENAI_STREAM") != "1" {
		t.Skip("set RUN_REAL_OPENAI_STREAM=1 to run this integration test")
	}

	baseURL := os.Getenv("OPENAI_BASE_URL")
	apiKey := os.Getenv("OPENAI_API_KEY")
	model := os.Getenv("OPENAI_MODEL")
	if baseURL == "" || apiKey == "" || model == "" {
		t.Fatal("OPENAI_BASE_URL, OPENAI_API_KEY, and OPENAI_MODEL are required")
	}

	client := NewClient(Config{
		Provider: ProviderOpenAI,
		BaseURL:  baseURL,
		APIKey:   apiKey,
		Timeout:  30 * time.Second,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	chunks := 0
	text := ""
	err := client.StreamChunks(ctx, MessageRequest{
		Model:     model,
		MaxTokens: 64,
		Messages: []Message{
			{Role: "user", Content: []ContentBlock{{Type: "text", Text: "只回复 pong"}}},
		},
	}, func(chunk StreamChunk) error {
		if chunk.Type == "text_delta" {
			chunks++
			text += chunk.Text
		}
		return nil
	})
	if err != nil {
		t.Fatalf("StreamChunks() error = %v", err)
	}
	if chunks == 0 {
		t.Fatal("no text chunks received")
	}
	if text == "" {
		t.Fatal("empty streamed text")
	}
}
