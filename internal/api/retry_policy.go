package api

import (
	"context"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	internalapi "github.com/expiol/pwnterm/internal/services/api"
)

// Retry classification follows pi's provider-error model: transient capacity,
// rate-limit, gateway, transport and stream errors are retried; quota/billing
// and usage-limit errors are not retried against the same provider but may
// trigger fallback to the next configured provider profile.
var (
	nonRetryableLimitPattern = regexp.MustCompile(`(?i)(GoUsageLimitError|FreeUsageLimitError|Monthly usage limit reached|available balance|insufficient_quota|out of budget|quota exceeded|billing|subscription_sharing_usage_limit_exceeded|subscription_sharing_workplace_individual_usage_limit_exceeded|"code"\s*:\s*"?1308([^0-9]|$))`)
	retryableProviderPattern = regexp.MustCompile(`(?i)(overloaded|overloaded_error|server_busy|servers are currently busy|currently experiencing high demand|model is at capacity|admission ceiling|rate[\s_-]?limit|too many requests|rate increased too quickly|\b(?:429|500|502|503|504|520|524|525)\b|service.{0,3}(?:is.{0,3})?(?:temporarily.{0,3})?unavailable|provider.{0,3}(?:is.{0,3})?(?:temporarily.{0,3})?unavailable|server[\s_-]?error|internal[\s_-]?error|provider.{0,3}returned.{0,3}(?:an.{0,3})?error|"type"\s*:\s*"api_error"|exceeded request buffer limit|unable to forward upstream|upstream.{0,3}request.{0,3}failed|upstream_stream_read_error|stream was interrupted|http/?2 stream failed|network[\s_-]?error|connection[\s_-]?error|connection[\s_-]?refused|connection[\s_-]?lost|connection[\s_-]?closed|other side closed|fetch failed|getaddrinfo|ECONNRESET|ECONNABORTED|ECONNREFUSED|ETIMEDOUT|EPIPE|connection reset by peer|ENOTFOUND|EAI_AGAIN|reset before headers|socket hang up|socket connection was closed|timed? out|timeout|terminated|websocket.{0,3}(?:closed|error|connection.{0,3}limit.{0,3}reached)|ended without|stream ended before message_stop|stream ended before a terminal response event|http2 request did not get a response|provider finish_reason:\s*error|provider stopped with:\s*error|deadline exceeded)`)
	authFailurePattern       = regexp.MustCompile(`(?i)(invalid api key|invalid_api_key|unauthorized|authentication failed|token revoked|incorrect api key|permission denied|model_not_found|model not found|invalid model|does not exist)`)
)

// IsRetryableError reports whether the same provider should be retried after
// delay. Context cancellation is never retried.
func IsRetryableError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return false
	}
	msg := err.Error()
	if nonRetryableLimitPattern.MatchString(msg) {
		return false
	}
	// Stream interruptions (including our idle-timeout sentinel) are transient:
	// the upstream connection stalled or was cut before a terminal event, so the
	// same provider may be retried and the next profile is eligible as fallback.
	if errors.Is(err, internalapi.ErrStreamIdleTimeout) || errors.Is(err, internalapi.ErrStreamInterrupted) {
		return true
	}
	var apiErr *internalapi.APIError
	if errors.As(err, &apiErr) {
		if header := strings.ToLower(strings.TrimSpace(apiErr.Headers["X-Should-Retry"])); header == "false" {
			return false
		} else if header == "true" {
			return true
		}
		if apiErr.Status == http.StatusUnauthorized || apiErr.Status == http.StatusForbidden {
			return false
		}
		if apiErr.Status == http.StatusRequestTimeout || apiErr.Status == http.StatusConflict ||
			apiErr.Status == http.StatusTooManyRequests || apiErr.Status == 529 || apiErr.Status >= 500 {
			// 4xx with explicit context overflow is handled by compaction, not retry.
			if isContextOverflowMessage(msg) {
				return false
			}
			return true
		}
		if apiErr.Status >= 400 && apiErr.Status < 500 {
			return false
		}
	}
	if retryableProviderPattern.MatchString(msg) {
		return true
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		strings.Contains(strings.ToLower(msg), "unexpected eof") ||
		strings.HasSuffix(strings.ToLower(strings.TrimSpace(msg)), ": eof") ||
		strings.Contains(strings.ToLower(msg), "broken pipe") ||
		strings.Contains(strings.ToLower(msg), "client connection lost") {
		return true
	}
	var timeoutErr *internalapi.APIConnectionTimeoutError
	var connErr *internalapi.APIConnectionError
	if errors.As(err, &timeoutErr) || errors.As(err, &connErr) {
		return true
	}
	var urlErr interface{ Timeout() bool }
	if errors.As(err, &urlErr) && urlErr.Timeout() {
		return true
	}
	return false
}

// IsFallbackEligibleError reports whether a failed provider call should try the
// next profile in the fallback chain. This includes transient errors plus
// auth, quota/billing, missing-model and not-found failures.
func IsFallbackEligibleError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	if IsRetryableError(err) {
		return true
	}
	msg := err.Error()
	if nonRetryableLimitPattern.MatchString(msg) || authFailurePattern.MatchString(msg) {
		return true
	}
	var apiErr *internalapi.APIError
	if errors.As(err, &apiErr) {
		switch {
		case apiErr.Status == http.StatusUnauthorized, apiErr.Status == http.StatusForbidden,
			apiErr.Status == http.StatusNotFound, apiErr.Status == http.StatusTooManyRequests:
			return true
		case apiErr.Status >= 500:
			return true
		case apiErr.Status == http.StatusBadRequest && strings.Contains(strings.ToLower(msg), "model"):
			return true
		}
	}
	var timeoutErr *internalapi.APIConnectionTimeoutError
	var connErr *internalapi.APIConnectionError
	if errors.As(err, &timeoutErr) || errors.As(err, &connErr) {
		return true
	}
	return false
}

func isContextOverflowMessage(msg string) bool {
	lower := strings.ToLower(msg)
	for _, needle := range []string{
		"context_length_exceeded",
		"context length exceeded",
		"maximum context length",
		"prompt is too long",
		"prompt too long",
		"input is too long",
		"input length",
		"exceeds context limit",
		"exceed context limit",
		"reduce the length of the messages",
		"too many tokens",
		"token limit",
		"context window",
	} {
		if strings.Contains(lower, needle) {
			// Avoid treating generic model/context mentions as overflow unless
			// they also carry an explicit limit/exceed cue.
			if needle == "input length" || needle == "context window" || needle == "token limit" {
				if !strings.Contains(lower, "exceed") && !strings.Contains(lower, "too long") &&
					!strings.Contains(lower, "too small") && !strings.Contains(lower, "maximum") &&
					!strings.Contains(lower, "max") && !strings.Contains(lower, "limit") {
					continue
				}
			}
			return true
		}
	}
	return false
}

// IsContextOverflowError reports whether err represents a provider
// context-window / token-limit overflow. The query engine uses it to trigger
// pi-style compact-and-retry recovery.
func IsContextOverflowError(err error) bool {
	if err == nil {
		return false
	}
	return isContextOverflowMessage(err.Error())
}

// RetryDelay returns the pi-style exponential retry delay for a 1-based attempt,
// honoring server-provided retry-after headers and capping at maxDelay.
func RetryDelay(attempt int, err error, baseDelay, maxDelay time.Duration) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	if baseDelay <= 0 {
		baseDelay = 2 * time.Second
	}
	if maxDelay <= 0 {
		maxDelay = 60 * time.Second
	}
	if delay, ok := serverRetryDelay(err); ok {
		if delay < 0 {
			delay = 0
		}
		if delay > maxDelay {
			delay = maxDelay
		}
		return delay
	}
	delay := baseDelay
	for i := 1; i < attempt; i++ {
		if delay >= maxDelay/2 {
			delay = maxDelay
			break
		}
		delay *= 2
	}
	if delay > maxDelay {
		delay = maxDelay
	}
	return delay
}

func serverRetryDelay(err error) (time.Duration, bool) {
	var apiErr *internalapi.APIError
	if !errors.As(err, &apiErr) || len(apiErr.Headers) == 0 {
		return 0, false
	}
	if raw := strings.TrimSpace(apiErr.Headers["Retry-After-Ms"]); raw != "" {
		if ms, parseErr := strconv.ParseFloat(raw, 64); parseErr == nil {
			return time.Duration(ms * float64(time.Millisecond)), true
		}
	}
	if raw := strings.TrimSpace(apiErr.Headers["Retry-After"]); raw != "" {
		if seconds, parseErr := strconv.ParseFloat(raw, 64); parseErr == nil {
			return time.Duration(seconds * float64(time.Second)), true
		}
		if when, parseErr := http.ParseTime(raw); parseErr == nil {
			return time.Until(when), true
		}
	}
	return 0, false
}
