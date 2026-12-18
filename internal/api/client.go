package api

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	internalapi "github.com/expiol/pwnterm/internal/services/api"
)

const (
	defaultRequestTimeout = 60 * time.Second
	defaultStreamTimeout  = 10 * time.Minute
)

// Provider implements a concrete model API backend.
type Provider interface {
	CreateMessage(ctx context.Context, req MessageRequest) (*MessageResponse, error)
	StreamMessage(ctx context.Context, req MessageRequest, onEvent func(event StreamEvent) error) error
	StreamChunks(ctx context.Context, req MessageRequest, onChunk func(chunk StreamChunk) error) error
	CountTokens(ctx context.Context, req MessageRequest) (int, error)
	SetAPIKey(apiKey string)
	SetBaseURL(baseURL string)
}

// Client delegates provider-neutral API calls to a configured provider.
type Client struct {
	provider Provider
}

// NewClient creates a new API client.
func NewClient(config Config) *Client {
	config.Provider = ResolveProvider(config.Provider)
	if config.APIKey == "" {
		config.APIKey = apiKeyFromEnv(config.Provider)
	}
	if config.BaseURL == "" {
		config.BaseURL = baseURLFromEnv(config.Provider)
	}
	if config.Timeout == 0 {
		config.Timeout = defaultRequestTimeout
	}
	if config.StreamTimeout == 0 {
		config.StreamTimeout = defaultStreamTimeout
	}
	if config.MaxRetries < 0 {
		config.MaxRetries = 0
	}

	var transport http.RoundTripper
	if config.DialContext != nil {
		transport = &http.Transport{
			Proxy:             nil,
			ForceAttemptHTTP2: true,
			DialContext:       config.DialContext,
		}
	}
	httpClient := &http.Client{Timeout: config.Timeout, Transport: transport}
	streamClient := &http.Client{Timeout: config.StreamTimeout, Transport: transport}
	var provider Provider
	switch normalizeProvider(config.Provider) {
	case ProviderOpenAI:
		provider = NewOpenAIProvider(config, httpClient, streamClient)
	default:
		provider = NewAnthropicProvider(config, httpClient, streamClient)
	}

	return &Client{provider: provider}
}

// ResolveProvider normalizes an explicit provider or infers one from environment variables.
func ResolveProvider(provider string) string {
	if strings.TrimSpace(provider) != "" {
		return normalizeProvider(provider)
	}
	for _, key := range []string{"API_PROVIDER", "LLM_PROVIDER", "AI_PROVIDER"} {
		if envProvider := os.Getenv(key); envProvider != "" {
			return normalizeProvider(envProvider)
		}
	}
	if hasOpenAIEnv() && os.Getenv("ANTHROPIC_API_KEY") == "" {
		return ProviderOpenAI
	}
	return ProviderAnthropic
}

// DefaultModelForProvider returns a reasonable default model for the provider.
func DefaultModelForProvider(provider string) string {
	switch ResolveProvider(provider) {
	case ProviderOpenAI:
		if model := os.Getenv("OPENAI_MODEL"); model != "" {
			return model
		}
		return "gpt-4o-mini"
	default:
		if model := os.Getenv("PWNTERM_MODEL"); model != "" {
			return model
		}
		return "claude-sonnet-4-20250514"
	}
}

// CreateMessage sends a message request.
func (c *Client) CreateMessage(ctx context.Context, req MessageRequest) (*MessageResponse, error) {
	if c.provider == nil {
		return nil, fmt.Errorf("API provider not configured")
	}
	return c.provider.CreateMessage(ctx, req)
}

// StreamMessage sends a message request with streaming.
func (c *Client) StreamMessage(ctx context.Context, req MessageRequest, onEvent func(event StreamEvent) error) error {
	if c.provider == nil {
		return fmt.Errorf("API provider not configured")
	}
	return c.provider.StreamMessage(ctx, req, onEvent)
}

// StreamChunks sends a message request with provider-neutral streaming chunks.
func (c *Client) StreamChunks(ctx context.Context, req MessageRequest, onChunk func(chunk StreamChunk) error) error {
	if c.provider == nil {
		return fmt.Errorf("API provider not configured")
	}
	return c.provider.StreamChunks(ctx, req, onChunk)
}

// CountTokens counts tokens for a message.
func (c *Client) CountTokens(ctx context.Context, req MessageRequest) (int, error) {
	if c.provider == nil {
		return 0, fmt.Errorf("API provider not configured")
	}
	return c.provider.CountTokens(ctx, req)
}

// SetAPIKey sets the API key on the active provider.
func (c *Client) SetAPIKey(apiKey string) {
	if c.provider != nil {
		c.provider.SetAPIKey(apiKey)
	}
}

// SetBaseURL sets the base URL on the active provider.
func (c *Client) SetBaseURL(baseURL string) {
	if c.provider != nil {
		c.provider.SetBaseURL(baseURL)
	}
}

func normalizeProvider(provider string) string {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "openai", "open_ai", "chatgpt", "gpt":
		return ProviderOpenAI
	case "bedrock", "aws", "aws-bedrock":
		return ProviderBedrock
	case "vertex", "vertexai", "google", "gcp":
		return ProviderVertex
	case "foundry", "azure", "azure-foundry":
		return ProviderFoundry
	case "anthropic", "claude":
		return ProviderAnthropic
	default:
		return ProviderAnthropic
	}
}

func apiKeyFromEnv(provider string) string {
	switch normalizeProvider(provider) {
	case ProviderOpenAI:
		return strings.TrimSpace(os.Getenv("OPENAI_API_KEY"))
	case ProviderAnthropic:
		return strings.TrimSpace(os.Getenv("ANTHROPIC_API_KEY"))
	case ProviderFoundry:
		return strings.TrimSpace(os.Getenv("ANTHROPIC_FOUNDRY_API_KEY"))
	case ProviderBedrock, ProviderVertex:
		// Bedrock/Vertex authenticate through AWS SigV4/bearer and Google ADC;
		// never fall back to an unrelated Anthropic/OpenAI key.
		return ""
	default:
		return ""
	}
}

func baseURLFromEnv(provider string) string {
	switch normalizeProvider(provider) {
	case ProviderOpenAI:
		if baseURL := os.Getenv("OPENAI_BASE_URL"); baseURL != "" {
			return baseURL
		}
		return DefaultOpenAIBaseURL
	case ProviderBedrock, ProviderVertex, ProviderFoundry:
		return ""
	}
	if baseURL := os.Getenv("ANTHROPIC_BASE_URL"); baseURL != "" {
		return baseURL
	}
	return DefaultAnthropicBaseURL
}

func hasOpenAIEnv() bool {
	return os.Getenv("OPENAI_API_KEY") != "" ||
		os.Getenv("OPENAI_BASE_URL") != "" ||
		os.Getenv("OPENAI_MODEL") != ""
}

func requestOptions(client *http.Client, config Config, model string) internalapi.RequestOptions {
	timeout := config.Timeout
	if client != nil && client.Timeout > 0 {
		timeout = client.Timeout
	}
	querySource := strings.TrimSpace(config.QuerySource)
	if querySource == "" {
		querySource = "repl_main_thread"
	}
	return internalapi.RequestOptions{
		HTTPClient:    client,
		MaxRetries:    config.MaxRetries,
		MaxRetriesSet: true,
		Timeout:       timeout,
		Model:         model,
		QuerySource:   querySource,
	}
}
