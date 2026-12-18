package api

import (
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/expiol/pwnterm/internal/utils"
)

var apiLoggingEnabled atomic.Bool

// SetAPILoggingEnabled turns on structured API request/success/error logging.
// It is enabled by --debug or a non-empty PWNTERM_LOG_FILE.
func SetAPILoggingEnabled(enabled bool) {
	apiLoggingEnabled.Store(enabled)
}

// APILoggingEnabled reports whether API logging is active. A PWNTERM_LOG_FILE
// env var also enables it so standalone clients (eval/tests) can capture logs
// without the CLI wiring.
func APILoggingEnabled() bool {
	if apiLoggingEnabled.Load() {
		return true
	}
	return strings.TrimSpace(os.Getenv("PWNTERM_LOG_FILE")) != ""
}

// GlobalCacheStrategy represents the strategy used for global prompt caching
type GlobalCacheStrategy string

const (
	GlobalCacheStrategyToolBased    GlobalCacheStrategy = "tool_based"
	GlobalCacheStrategySystemPrompt GlobalCacheStrategy = "system_prompt"
	GlobalCacheStrategyNone         GlobalCacheStrategy = "none"
)

// KnownGateway represents a known AI gateway
type KnownGateway string

const (
	GatewayLiteLLM             KnownGateway = "litellm"
	GatewayHelicone            KnownGateway = "helicone"
	GatewayPortkey             KnownGateway = "portkey"
	GatewayCloudflareAIGateway KnownGateway = "cloudflare-ai-gateway"
	GatewayKong                KnownGateway = "kong"
	GatewayBraintrust          KnownGateway = "braintrust"
	GatewayDatabricks          KnownGateway = "databricks"
)

// Gateway fingerprints for detecting AI gateways from response headers
var gatewayFingerprints = map[KnownGateway][]string{
	GatewayLiteLLM:             {"x-litellm-"},
	GatewayHelicone:            {"helicone-"},
	GatewayPortkey:             {"x-portkey-"},
	GatewayCloudflareAIGateway: {"cf-aig-"},
	GatewayKong:                {"x-kong-"},
	GatewayBraintrust:          {"x-bt-"},
}

// Gateway host suffixes for detecting gateways from base URL
var gatewayHostSuffixes = map[KnownGateway][]string{
	GatewayDatabricks: {
		".cloud.databricks.com",
		".azuredatabricks.net",
		".gcp.databricks.com",
	},
}

// DetectGateway detects the AI gateway from response headers or base URL
func DetectGateway(headers http.Header, baseURL string) KnownGateway {
	// Check headers first
	if headers != nil {
		for gw, prefixes := range gatewayFingerprints {
			for _, prefix := range prefixes {
				for key := range headers {
					if strings.HasPrefix(strings.ToLower(key), prefix) {
						return gw
					}
				}
			}
		}
	}

	// Check base URL
	if baseURL != "" {
		// Parse hostname
		host := baseURL
		if strings.Contains(baseURL, "://") {
			parts := strings.SplitN(baseURL, "://", 2)
			if len(parts) > 1 {
				host = strings.SplitN(parts[1], "/", 2)[0]
			}
		}
		host = strings.ToLower(host)

		for gw, suffixes := range gatewayHostSuffixes {
			for _, suffix := range suffixes {
				if strings.HasSuffix(host, suffix) {
					return gw
				}
			}
		}
	}

	return ""
}

// APILogger provides logging utilities for API calls
type APILogger struct {
	// TODO: Add fields for tracking metrics, spans, etc.
}

// NewAPILogger creates a new API logger
func NewAPILogger() *APILogger {
	return &APILogger{}
}

// LogAPIQuery logs an API query event (metadata only; never prompts or keys).
func (l *APILogger) LogAPIQuery(params LogAPIQueryParams) {
	if !params.Debug && !APILoggingEnabled() {
		return
	}
	utils.Infof("[API Query] model=%s messages=%d temp=%.2f source=%s",
		params.Model, params.MessagesLength, params.Temperature, params.QuerySource)
}

// LogAPIError logs an API error event
func (l *APILogger) LogAPIError(params LogAPIErrorParams) {
	if !params.Debug && !APILoggingEnabled() {
		return
	}
	// Detect gateway
	gateway := DetectGateway(params.Headers, params.BaseURL)

	errText := ""
	if params.Error != nil {
		errText = params.Error.Error()
	}
	utils.Warnf("[API Error] model=%s level=error error=%s status=%s gateway=%s attempt=%d duration=%dms",
		params.Model, errText, params.Status, gateway, params.Attempt, params.DurationMs)
}

// LogAPISuccess logs a successful API call
func (l *APILogger) LogAPISuccess(params LogAPISuccessParams) {
	// Detect gateway
	gateway := DetectGateway(params.Headers, params.BaseURL)

	if !params.Debug && !APILoggingEnabled() {
		return
	}
	if params.Usage != nil {
		utils.Infof("[API Success] model=%s tokens_in=%d tokens_out=%d cache_read=%d cache_write=%d duration=%dms gateway=%s stop=%s",
			params.Model, params.Usage.InputTokens, params.Usage.OutputTokens,
			params.Usage.CacheReadInputTokens, params.Usage.CacheCreationInputTokens,
			params.DurationMs, gateway, params.StopReason)
		return
	}
	utils.Infof("[API Success] model=%s duration=%dms gateway=%s", params.Model, params.DurationMs, gateway)
}

// LogAPIQueryParams contains parameters for logging an API query
type LogAPIQueryParams struct {
	Model          string
	MessagesLength int
	Temperature    float64
	Betas          []string
	PermissionMode string
	QuerySource    string
	ThinkingType   string
	EffortValue    string
	FastMode       bool
	Debug          bool
}

// LogAPIErrorParams contains parameters for logging an API error
type LogAPIErrorParams struct {
	Error                      error
	Model                      string
	MessageCount               int
	MessageTokens              int
	DurationMs                 int64
	DurationMsIncludingRetries int64
	Attempt                    int
	RequestID                  string
	ClientRequestID            string
	DidFallBackToNonStreaming  bool
	PromptCategory             string
	Headers                    http.Header
	BaseURL                    string
	Status                     string
	FastMode                   bool
	Debug                      bool
}

// LogAPISuccessParams contains parameters for logging a successful API call
type LogAPISuccessParams struct {
	Model                      string
	PreNormalizedModel         string
	MessageCount               int
	MessageTokens              int
	Usage                      *NonNullableUsage
	DurationMs                 int64
	DurationMsIncludingRetries int64
	Attempt                    int
	TTFTMs                     int64
	RequestID                  string
	StopReason                 string
	CostUSD                    float64
	DidFallBackToNonStreaming  bool
	QuerySource                string
	Headers                    http.Header
	BaseURL                    string
	PermissionMode             string
	GlobalCacheStrategy        GlobalCacheStrategy
	TextContentLength          int
	ThinkingContentLength      int
	ToolUseContentLengths      map[string]int
	FastMode                   bool
	Debug                      bool
}

// GetBuildAgeMinutes returns the age of the build in minutes
func GetBuildAgeMinutes() int {
	// TODO: Use actual build time when available
	// For now, return 0 (unknown)
	return 0
}

// GetAnthropicEnvMetadata returns metadata about Anthropic environment variables
func GetAnthropicEnvMetadata() map[string]string {
	// TODO: Read from environment variables
	// ANTHROPIC_BASE_URL, ANTHROPIC_MODEL, ANTHROPIC_SMALL_FAST_MODEL
	return make(map[string]string)
}

// GetLastAPITimestamp returns the last API call timestamp for tracking intervals
func GetLastAPITimestamp() *time.Time {
	// TODO: Implement with global state
	return nil
}

// SetLastAPITimestamp sets the last API call timestamp
func SetLastAPITimestamp(t time.Time) {
	// TODO: Implement with global state
}
