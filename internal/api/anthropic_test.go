package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	internalapi "github.com/expiol/pwnterm/internal/services/api"
)

func TestAnthropicProviderCloudEndpointUsesRequestModel(t *testing.T) {
	t.Setenv("AWS_REGION", "")
	t.Setenv("AWS_DEFAULT_REGION", "")
	t.Setenv("ANTHROPIC_SMALL_FAST_MODEL_AWS_REGION", "")
	t.Setenv("ANTHROPIC_VERTEX_PROJECT_ID", "test-project")
	t.Setenv("GOOGLE_CLOUD_PROJECT", "")
	t.Setenv("VERTEX_REGION_CLAUDE_3_5_HAIKU", "europe-west1")
	t.Setenv("VERTEX_REGION_CLAUDE_3_7_SONNET", "")
	t.Setenv("CLOUD_ML_REGION", "")
	t.Setenv("GOOGLE_CLOUD_LOCATION", "us-central1")

	bedrock := NewAnthropicProvider(Config{Provider: ProviderBedrock}, nil, nil)
	got := bedrock.endpoint(bedrock.apiPathFor("claude-3-5-haiku", false), "claude-3-5-haiku")
	if want := "https://bedrock-runtime.us-east-1.amazonaws.com/anthropic/v1/messages"; got != want {
		t.Fatalf("bedrock endpoint = %q, want %q", got, want)
	}
	if got := bedrock.endpoint(bedrock.apiPathFor("claude-3-5-haiku", true), "claude-3-5-haiku"); got != "https://bedrock-runtime.us-east-1.amazonaws.com/anthropic/v1/messages" {
		t.Fatalf("bedrock streaming endpoint = %q", got)
	}

	vertex := NewAnthropicProvider(Config{Provider: ProviderVertex}, nil, nil)
	got = vertex.endpoint(vertex.apiPathFor("claude-3-5-haiku", false), "claude-3-5-haiku")
	want := "https://europe-west1-aiplatform.googleapis.com/v1/projects/test-project/locations/europe-west1/publishers/anthropic/models/claude-3-5-haiku:rawPredict"
	if got != want {
		t.Fatalf("vertex endpoint = %q, want %q", got, want)
	}
	got = vertex.endpoint(vertex.apiPathFor("claude-sonnet-4@20250514", true), "claude-sonnet-4@20250514")
	want = "https://us-central1-aiplatform.googleapis.com/v1/projects/test-project/locations/us-central1/publishers/anthropic/models/claude-sonnet-4@20250514:streamRawPredict"
	if got != want {
		t.Fatalf("vertex streaming endpoint = %q, want %q", got, want)
	}
}

func TestAnthropicProviderExplicitBaseURLWins(t *testing.T) {
	t.Setenv("AWS_REGION", "us-east-1")
	provider := NewAnthropicProvider(Config{
		Provider: ProviderBedrock,
		BaseURL:  "https://example.test/anthropic",
	}, nil, nil)
	if got, want := provider.endpoint(provider.apiPathFor("m", false), "m"), "https://example.test/anthropic/v1/messages"; got != want {
		t.Fatalf("bedrock explicit endpoint = %q, want %q", got, want)
	}
	vertex := NewAnthropicProvider(Config{
		Provider: ProviderVertex,
		BaseURL:  "https://vertex.example.test/publishers/anthropic",
	}, nil, nil)
	if got, want := vertex.endpoint(vertex.apiPathFor("claude-sonnet-4@20250514", false), "claude-sonnet-4@20250514"), "https://vertex.example.test/publishers/anthropic/models/claude-sonnet-4@20250514:rawPredict"; got != want {
		t.Fatalf("vertex explicit endpoint = %q, want %q", got, want)
	}
}

type capturedCloudRequest struct {
	path    string
	headers http.Header
	body    map[string]any
	rawBody []byte
}

func captureCloudServer(t *testing.T, respond func(w http.ResponseWriter, r *http.Request)) (*httptest.Server, *[]capturedCloudRequest) {
	t.Helper()
	captured := make([]capturedCloudRequest, 0, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var parsed map[string]any
		_ = json.Unmarshal(raw, &parsed)
		captured = append(captured, capturedCloudRequest{path: r.URL.Path, headers: r.Header.Clone(), body: parsed, rawBody: raw})
		respond(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv, &captured
}

func writeAnthropicMessage(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"id":"msg_1","type":"message","role":"assistant","model":"m","content":[{"type":"text","text":"OK"}],"stop_reason":"end_turn","usage":{"input_tokens":10,"output_tokens":2}}`))
}

func TestBedrockMessagesAPIUsesCorrectPathBodyAndBearerAuth(t *testing.T) {
	srv, captured := captureCloudServer(t, func(w http.ResponseWriter, r *http.Request) {
		writeAnthropicMessage(w)
	})
	t.Setenv("AWS_BEARER_TOKEN_BEDROCK", "bedrock-bearer-test")
	t.Setenv("PWNTERM_SKIP_BEDROCK_AUTH", "")
	provider := NewAnthropicProvider(Config{
		Provider: ProviderBedrock,
		BaseURL:  srv.URL + "/anthropic",
	}, srv.Client(), srv.Client())

	resp, err := provider.CreateMessage(context.Background(), MessageRequest{
		Model:     "anthropic.claude-sonnet-4-20250514-v1:0",
		MaxTokens: 64,
		Messages:  []Message{{Role: "user", Content: []ContentBlock{{Type: "text", Text: "hi"}}}},
	})
	if err != nil {
		t.Fatalf("Bedrock CreateMessage error: %v", err)
	}
	if len(resp.Content) != 1 || resp.Content[0].Text != "OK" {
		t.Fatalf("Bedrock response = %+v", resp)
	}
	if len(*captured) != 1 {
		t.Fatalf("captured %d requests, want 1", len(*captured))
	}
	req := (*captured)[0]
	if req.path != "/anthropic/v1/messages" {
		t.Fatalf("Bedrock path = %q, want /anthropic/v1/messages", req.path)
	}
	if req.body["anthropic_version"] != "bedrock-2023-05-31" {
		t.Fatalf("Bedrock body anthropic_version = %v", req.body["anthropic_version"])
	}
	if req.body["model"] != "anthropic.claude-sonnet-4-20250514-v1:0" {
		t.Fatalf("Bedrock body model = %v", req.body["model"])
	}
	if req.headers.Get("Authorization") != "Bearer bedrock-bearer-test" {
		t.Fatalf("Bedrock Authorization = %q, want bearer token", req.headers.Get("Authorization"))
	}
	if req.headers.Get("x-api-key") != "" {
		t.Fatal("Bedrock request must not send x-api-key")
	}
}

func TestBedrockMessagesAPISigV4SignsBody(t *testing.T) {
	srv, captured := captureCloudServer(t, func(w http.ResponseWriter, r *http.Request) {
		writeAnthropicMessage(w)
	})
	t.Setenv("AWS_BEARER_TOKEN_BEDROCK", "")
	t.Setenv("PWNTERM_SKIP_BEDROCK_AUTH", "")
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAEXAMPLE123456789")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secret-example-value")
	t.Setenv("AWS_SESSION_TOKEN", "")
	t.Setenv("AWS_REGION", "us-west-2")
	internalapi.ResetAWSAuthCache()
	provider := NewAnthropicProvider(Config{
		Provider: ProviderBedrock,
		BaseURL:  srv.URL + "/anthropic",
	}, srv.Client(), srv.Client())

	if _, err := provider.CreateMessage(context.Background(), MessageRequest{
		Model:     "anthropic.claude-sonnet-4-20250514-v1:0",
		MaxTokens: 64,
		Messages:  []Message{{Role: "user", Content: []ContentBlock{{Type: "text", Text: "hi"}}}},
	}); err != nil {
		t.Fatalf("Bedrock SigV4 CreateMessage error: %v", err)
	}
	req := (*captured)[0]
	auth := req.headers.Get("Authorization")
	if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE123456789/") ||
		!strings.Contains(auth, "/us-west-2/bedrock/aws4_request") ||
		!strings.Contains(auth, "SignedHeaders=") || !strings.Contains(auth, "Signature=") {
		t.Fatalf("Bedrock SigV4 Authorization = %q", auth)
	}
	if req.headers.Get("X-Amz-Date") == "" {
		t.Fatal("Bedrock SigV4 request missing X-Amz-Date")
	}
	digest := sha256.Sum256(req.rawBody)
	if got := req.headers.Get("X-Amz-Content-Sha256"); got != hex.EncodeToString(digest[:]) {
		t.Fatalf("X-Amz-Content-Sha256 = %q, want body SHA-256", got)
	}
	if !strings.Contains(auth, "x-amz-content-sha256") || !strings.Contains(auth, "host") {
		t.Fatalf("signed headers missing payload/host: %q", auth)
	}
}

func TestVertexAnthropicUsesRawPredictAndStreamRawPredict(t *testing.T) {
	srv, captured := captureCloudServer(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, ":streamRawPredict") {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"m\",\"role\":\"assistant\",\"content\":[],\"usage\":{\"input_tokens\":5,\"output_tokens\":0}}}\n\n"))
			_, _ = w.Write([]byte("event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"HI\"}}\n\n"))
			_, _ = w.Write([]byte("event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":1}}\n\n"))
			_, _ = w.Write([]byte("event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"))
			return
		}
		writeAnthropicMessage(w)
	})
	t.Setenv("PWNTERM_SKIP_VERTEX_AUTH", "")
	t.Setenv("ANTHROPIC_VERTEX_PROJECT_ID", "proj-123")
	t.Setenv("GOOGLE_CLOUD_PROJECT", "")
	t.Setenv("GOOGLE_CLOUD_LOCATION", "us-east5")
	t.Setenv("CLOUD_ML_REGION", "")
	t.Setenv("GOOGLE_ACCESS_TOKEN", "vertex-token-test")
	internalapi.ResetGoogleAuthCache()
	provider := NewAnthropicProvider(Config{
		Provider: ProviderVertex,
		BaseURL:  srv.URL + "/v1/projects/proj-123/locations/us-east5/publishers/anthropic",
		APIKey:   "should-not-be-used",
	}, srv.Client(), srv.Client())

	if _, err := provider.CreateMessage(context.Background(), MessageRequest{
		Model:     "claude-sonnet-4@20250514",
		MaxTokens: 64,
		Messages:  []Message{{Role: "user", Content: []ContentBlock{{Type: "text", Text: "hi"}}}},
	}); err != nil {
		t.Fatalf("Vertex CreateMessage error: %v", err)
	}
	req := (*captured)[0]
	if !strings.HasSuffix(req.path, "/models/claude-sonnet-4@20250514:rawPredict") {
		t.Fatalf("Vertex non-stream path = %q", req.path)
	}
	if req.body["anthropic_version"] != "vertex-2023-10-16" {
		t.Fatalf("Vertex body anthropic_version = %v", req.body["anthropic_version"])
	}
	if _, hasModel := req.body["model"]; hasModel {
		t.Fatalf("Vertex body must not include model: %v", req.body)
	}
	if _, hasStream := req.body["stream"]; hasStream {
		t.Fatalf("Vertex rawPredict body must not include stream: %v", req.body)
	}
	if req.headers.Get("Authorization") != "Bearer vertex-token-test" {
		t.Fatalf("Vertex Authorization = %q", req.headers.Get("Authorization"))
	}
	if req.headers.Get("x-api-key") != "" {
		t.Fatal("Vertex request must not send x-api-key")
	}

	var gotText strings.Builder
	err := provider.StreamChunks(context.Background(), MessageRequest{
		Model:     "claude-sonnet-4@20250514",
		MaxTokens: 64,
		Messages:  []Message{{Role: "user", Content: []ContentBlock{{Type: "text", Text: "hi"}}}},
	}, func(chunk StreamChunk) error {
		if chunk.Type == "text_delta" {
			gotText.WriteString(chunk.Text)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("Vertex StreamChunks error: %v", err)
	}
	if gotText.String() != "HI" {
		t.Fatalf("Vertex stream text = %q, want HI", gotText.String())
	}
	if len(*captured) != 2 {
		t.Fatalf("captured %d requests, want 2", len(*captured))
	}
	streamReq := (*captured)[1]
	if !strings.HasSuffix(streamReq.path, ":streamRawPredict") {
		t.Fatalf("Vertex stream path = %q", streamReq.path)
	}
	if _, hasStream := streamReq.body["stream"]; hasStream {
		t.Fatalf("Vertex stream body must not include stream: %v", streamReq.body)
	}
	if streamReq.body["anthropic_version"] != "vertex-2023-10-16" {
		t.Fatalf("Vertex stream body version = %v", streamReq.body["anthropic_version"])
	}
}

func TestFoundryAnthropicEndpointHeadersAndFailClosed(t *testing.T) {
	srv, captured := captureCloudServer(t, func(w http.ResponseWriter, r *http.Request) {
		writeAnthropicMessage(w)
	})
	t.Setenv("PWNTERM_SKIP_FOUNDRY_AUTH", "")
	t.Setenv("ANTHROPIC_FOUNDRY_BASE_URL", srv.URL+"/anthropic")
	t.Setenv("ANTHROPIC_FOUNDRY_RESOURCE", "")
	t.Setenv("ANTHROPIC_FOUNDRY_API_KEY", "foundry-key-test")
	t.Setenv("ANTHROPIC_FOUNDRY_AUTH_TOKEN", "")
	t.Setenv("AZURE_ACCESS_TOKEN", "")
	provider := NewAnthropicProvider(Config{Provider: ProviderFoundry}, srv.Client(), srv.Client())

	if _, err := provider.CreateMessage(context.Background(), MessageRequest{
		Model:     "claude-sonnet-4-20250514",
		MaxTokens: 64,
		Messages:  []Message{{Role: "user", Content: []ContentBlock{{Type: "text", Text: "hi"}}}},
	}); err != nil {
		t.Fatalf("Foundry CreateMessage error: %v", err)
	}
	req := (*captured)[0]
	if req.path != "/anthropic/v1/messages" {
		t.Fatalf("Foundry path = %q, want /anthropic/v1/messages", req.path)
	}
	if req.headers.Get("x-api-key") != "foundry-key-test" || req.headers.Get("api-key") != "foundry-key-test" {
		t.Fatalf("Foundry auth headers = x-api-key:%q api-key:%q", req.headers.Get("x-api-key"), req.headers.Get("api-key"))
	}
	if req.headers.Get("anthropic-version") == "" {
		t.Fatal("Foundry request missing anthropic-version header")
	}
	if req.body["model"] != "claude-sonnet-4-20250514" {
		t.Fatalf("Foundry body model = %v", req.body["model"])
	}
}

func TestCloudProvidersFailClosedWithoutConfig(t *testing.T) {
	// Foundry: missing resource/base URL must not fall back to api.anthropic.com.
	t.Setenv("ANTHROPIC_FOUNDRY_BASE_URL", "")
	t.Setenv("ANTHROPIC_FOUNDRY_RESOURCE", "")
	t.Setenv("PWNTERM_SKIP_FOUNDRY_AUTH", "")
	foundry := NewAnthropicProvider(Config{Provider: ProviderFoundry}, nil, nil)
	if _, err := foundry.CreateMessage(context.Background(), MessageRequest{Model: "m", Messages: []Message{{Role: "user", Content: []ContentBlock{{Type: "text", Text: "hi"}}}}}); err == nil || !strings.Contains(err.Error(), "Foundry is not configured") {
		t.Fatalf("Foundry missing config error = %v, want fail-closed configuration error", err)
	}

	// Vertex: missing project must fail before any request.
	t.Setenv("PWNTERM_SKIP_VERTEX_AUTH", "")
	t.Setenv("ANTHROPIC_VERTEX_PROJECT_ID", "")
	t.Setenv("GOOGLE_CLOUD_PROJECT", "")
	t.Setenv("GCLOUD_PROJECT", "")
	t.Setenv("GOOGLE_ACCESS_TOKEN", "")
	vertex := NewAnthropicProvider(Config{Provider: ProviderVertex}, nil, nil)
	if _, err := vertex.CreateMessage(context.Background(), MessageRequest{Model: "claude-sonnet-4@20250514", Messages: []Message{{Role: "user", Content: []ContentBlock{{Type: "text", Text: "hi"}}}}}); err == nil || !strings.Contains(err.Error(), "vertex AI is not configured") {
		t.Fatalf("Vertex missing project error = %v, want fail-closed configuration error", err)
	}

	// Bedrock: access key without secret must error rather than send unsigned requests.
	t.Setenv("PWNTERM_SKIP_BEDROCK_AUTH", "")
	t.Setenv("AWS_BEARER_TOKEN_BEDROCK", "")
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAINCOMPLETE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	internalapi.ResetAWSAuthCache()
	bedrock := NewAnthropicProvider(Config{Provider: ProviderBedrock}, nil, nil)
	if _, err := bedrock.CreateMessage(context.Background(), MessageRequest{Model: "anthropic.claude-sonnet-4-20250514-v1:0", Messages: []Message{{Role: "user", Content: []ContentBlock{{Type: "text", Text: "hi"}}}}}); err == nil || !strings.Contains(err.Error(), "AWS_SECRET_ACCESS_KEY") {
		t.Fatalf("Bedrock incomplete credentials error = %v, want explicit AWS auth error", err)
	}
}
