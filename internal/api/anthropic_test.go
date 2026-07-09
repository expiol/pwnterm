package api

import (
	"strings"
	"testing"
)

func TestAnthropicProviderCloudEndpointUsesRequestModel(t *testing.T) {
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("ANTHROPIC_SMALL_FAST_MODEL_AWS_REGION", "us-west-2")
	t.Setenv("ANTHROPIC_VERTEX_PROJECT_ID", "test-project")
	t.Setenv("VERTEX_REGION_CLAUDE_3_5_HAIKU", "europe-west1")
	t.Setenv("CLOUD_ML_REGION", "us-central1")

	bedrock := NewAnthropicProvider(Config{Provider: ProviderBedrock}, nil, nil)
	if got, want := bedrock.endpoint("/messages", "claude-3-5-haiku"), "https://bedrock-runtime.us-west-2.amazonaws.com/messages"; got != want {
		t.Fatalf("bedrock endpoint = %q, want %q", got, want)
	}

	vertex := NewAnthropicProvider(Config{Provider: ProviderVertex}, nil, nil)
	got := vertex.endpoint("/messages", "claude-3-5-haiku")
	if !strings.Contains(got, "https://europe-west1-aiplatform.googleapis.com/") {
		t.Fatalf("vertex endpoint = %q, want model-specific region", got)
	}
	if !strings.Contains(got, "/projects/test-project/locations/europe-west1/") {
		t.Fatalf("vertex endpoint = %q, want project and model-specific location", got)
	}
}

func TestAnthropicProviderExplicitBaseURLWins(t *testing.T) {
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("ANTHROPIC_SMALL_FAST_MODEL_AWS_REGION", "us-west-2")

	provider := NewAnthropicProvider(Config{
		Provider: ProviderBedrock,
		BaseURL:  "https://example.test/v1/",
	}, nil, nil)
	if got, want := provider.endpoint("/messages", "claude-3-5-haiku"), "https://example.test/v1/messages"; got != want {
		t.Fatalf("endpoint = %q, want %q", got, want)
	}
}
