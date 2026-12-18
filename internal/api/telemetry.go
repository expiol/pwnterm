package api

import (
	"net/url"
	"strings"
	"time"

	internalapi "github.com/expiol/pwnterm/internal/services/api"
)

var apiTelemetry = internalapi.NewAPILogger()

// logAPIQuery records a metadata-only query event when API logging is enabled.
func logAPIQuery(config Config, req MessageRequest) {
	if !internalapi.APILoggingEnabled() {
		return
	}
	apiTelemetry.LogAPIQuery(internalapi.LogAPIQueryParams{
		Model:          req.Model,
		MessagesLength: len(req.Messages),
		Temperature:    req.Temperature,
		QuerySource:    config.QuerySource,
	})
}

func logAPISuccess(config Config, req MessageRequest, start time.Time, usage Usage, stopReason string) {
	if !internalapi.APILoggingEnabled() {
		return
	}
	u := internalapi.NonNullableUsage{
		InputTokens:              usage.InputTokens,
		OutputTokens:             usage.OutputTokens,
		CacheCreationInputTokens: usage.CacheCreationInputTokens,
		CacheReadInputTokens:     usage.CacheReadInputTokens,
	}
	apiTelemetry.LogAPISuccess(internalapi.LogAPISuccessParams{
		Model:      req.Model,
		Usage:      &u,
		DurationMs: time.Since(start).Milliseconds(),
		StopReason: stopReason,
		BaseURL:    sanitizeBaseURL(config.BaseURL),
	})
}

func logAPIError(config Config, req MessageRequest, start time.Time, err error) {
	if err == nil || !internalapi.APILoggingEnabled() {
		return
	}
	// Never include API keys or userinfo from base URLs in logs.
	msg := err.Error()
	if key := strings.TrimSpace(config.APIKey); key != "" {
		msg = strings.ReplaceAll(msg, key, "[REDACTED]")
	}
	apiTelemetry.LogAPIError(internalapi.LogAPIErrorParams{
		Error:      &redactedError{msg: msg},
		Model:      req.Model,
		DurationMs: time.Since(start).Milliseconds(),
		BaseURL:    sanitizeBaseURL(config.BaseURL),
	})
}

type redactedError struct{ msg string }

func (e *redactedError) Error() string { return e.msg }

// sanitizeBaseURL strips credentials and query strings (some custom providers
// put API keys in query parameters) before a base URL is logged.
func sanitizeBaseURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	parsed.User = nil
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return strings.TrimRight(parsed.String(), "/")
}
