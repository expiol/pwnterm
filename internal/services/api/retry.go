// Package api provides API client functionality for the AutoPentest Go CLI.
// This file contains enhanced retry logic with exponential backoff and error handling.
package api

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"strconv"
	"strings"
	"time"

	"autopentest-go/internal/utils"
)

// Retry constants
const (
	DefaultMaxRetries         = 10
	FloorOutputTokens         = 3000
	BaseDelayMs               = 500
	MaxDelayMs                = 32000
	PersistentResetCapMs      = 6 * 60 * 60 * 1000 // 6 hours
	DefaultFastModeFallbackMs = 30 * 60 * 1000     // 30 minutes
	ShortRetryThresholdMs     = 20 * 1000          // 20 seconds
	MinCooldownMs             = 10 * 60 * 1000     // 10 minutes
)

// RetryContext contains context for retry operations.
type RetryContext struct {
	Model             string
	MaxTokensOverride *int
	ThinkingConfig    any
	FastMode          bool
}

// CannotRetryError indicates that a retry is not possible.
type CannotRetryError struct {
	OriginalError error
	RetryContext  RetryContext
	AttemptCount  int
}

func (e *CannotRetryError) Error() string {
	if e.OriginalError != nil {
		return e.OriginalError.Error()
	}
	return "cannot retry"
}

func (e *CannotRetryError) Unwrap() error {
	return e.OriginalError
}

func (e *CannotRetryError) Attempts() int {
	return e.AttemptCount
}

// FallbackTriggeredError indicates that a model fallback was triggered.
type FallbackTriggeredError struct {
	OriginalModel string
	FallbackModel string
}

func (e *FallbackTriggeredError) Error() string {
	return fmt.Sprintf("model fallback triggered: %s -> %s", e.OriginalModel, e.FallbackModel)
}

// RetryOptions contains options for retry operations.
type RetryOptions struct {
	MaxRetries                  int
	MaxRetriesSet               bool
	Model                       string
	FallbackModel               string
	ThinkingConfig              any
	FastMode                    bool
	QuerySource                 string
	InitialConsecutive529Errors int
}

// RetryManager manages retry logic.
type RetryManager struct{}

// NewRetryManager creates a new retry manager.
func NewRetryManager() *RetryManager {
	return &RetryManager{}
}

// Foreground529RetrySources defines query sources where the user IS blocking on the result.
// These retry on 529. Everything else (summaries, titles, suggestions, classifiers)
// bails immediately during capacity cascades.
var Foreground529RetrySources = map[string]bool{
	"repl_main_thread":                         true,
	"repl_main_thread:outputStyle:custom":      true,
	"repl_main_thread:outputStyle:Explanatory": true,
	"repl_main_thread:outputStyle:Learning":    true,
	"sdk":                                      true,
	"agent:custom":                             true,
	"agent:default":                            true,
	"agent:builtin":                            true,
	"compact":                                  true,
	"hook_agent":                               true,
	"hook_prompt":                              true,
	"verification_agent":                       true,
	"side_question":                            true,
	"auto_mode":                                true,
	"bash_classifier":                          true,
}

// IsPersistentRetryEnabled checks if persistent retry mode is enabled for unattended sessions.
func IsPersistentRetryEnabled() bool {
	return utils.IsEnvTruthy(os.Getenv("AUTOPENTEST_UNATTENDED_RETRY"))
}

// ShouldRetry529 determines if 529 errors should be retried based on query source.
func ShouldRetry529(querySource string) bool {
	// Empty source defaults to retry (conservative for untagged call paths)
	if querySource == "" {
		return true
	}
	return Foreground529RetrySources[querySource]
}

// IsTransientCapacityError checks if error is a transient capacity error (529 or 429).
func IsTransientCapacityError(err *APIError) bool {
	return Is529Error(err) || err.Status == 429
}

// GetMaxRetries returns the maximum number of retries.
func GetMaxRetries(opts *RetryOptions) int {
	if opts != nil && opts.MaxRetriesSet {
		if opts.MaxRetries < 0 {
			return 0
		}
		return opts.MaxRetries
	}
	if opts == nil || opts.MaxRetries == 0 {
		if maxRetries := os.Getenv("AUTOPENTEST_MAX_RETRIES"); maxRetries != "" {
			if val, err := strconv.Atoi(maxRetries); err == nil {
				return val
			}
		}
		return DefaultMaxRetries
	}
	return opts.MaxRetries
}

// GetRetryDelay calculates the delay before the next retry.
func GetRetryDelay(attempt int, retryAfterHeader string, maxDelayMs int) time.Duration {
	if maxDelayMs == 0 {
		maxDelayMs = MaxDelayMs
	}

	// Check retry-after header first
	if retryAfterHeader != "" {
		if seconds, err := strconv.Atoi(retryAfterHeader); err == nil {
			return time.Duration(seconds) * time.Second
		}
	}

	// Exponential backoff with jitter
	baseDelay := BaseDelayMs * (1 << uint(attempt-1))
	if baseDelay > maxDelayMs {
		baseDelay = maxDelayMs
	}

	// Add jitter (0-25% of base delay)
	jitter := rand.Intn(baseDelay/4 + 1)
	return time.Duration(baseDelay+jitter) * time.Millisecond
}

// ShouldRetry determines if an error should be retried.
func ShouldRetry(err error, opts *RetryOptions) bool {
	if err == nil {
		return false
	}

	apiErr := &APIError{}
	ok := errors.As(err, &apiErr)
	if !ok {
		return isRetryableTransportError(err)
	}

	// Never retry mock errors
	if IsMockRateLimitError(apiErr) {
		return false
	}

	// Check for overloaded errors (529 or message content)
	if Is529Error(apiErr) {
		return true
	}

	// Check for max tokens context overflow
	if ParseMaxTokensContextOverflowError(apiErr) != nil {
		return true
	}

	// Check x-should-retry header
	shouldRetryHeader := apiErr.Headers["X-Should-Retry"]
	if shouldRetryHeader == "true" {
		// For subscription users, check if enterprise
		// Enterprise users can retry because they typically use PAYG
		return true
	}

	if shouldRetryHeader == "false" {
		// Ant users can ignore for 5xx errors
		if os.Getenv("USER_TYPE") == "ant" && apiErr.Status >= 500 {
			return true
		}
		return false
	}

	// Request timeout
	if apiErr.Status == 408 {
		return true
	}

	// Lock timeout
	if apiErr.Status == 409 {
		return true
	}

	// Rate limit (429)
	if apiErr.Status == 429 {
		return true
	}

	// A bare 401 means the presented credentials are invalid or expired. This
	// retry path has no in-loop credential refresh, so re-sending the same
	// credentials only wastes the retry budget and delays surfacing the real
	// error. Server-directed retries are already honored above via the
	// X-Should-Retry header. Do not blindly retry 401.

	// OAuth token revoked
	if IsOAuthTokenRevokedError(apiErr) {
		return true
	}

	// Server errors (5xx)
	if apiErr.Status >= 500 {
		return true
	}

	return false
}

func isRetryableTransportError(err error) bool {
	if err == nil {
		return false
	}
	errStr := strings.ToLower(err.Error())
	retryableFragments := []string{
		"connection reset",
		"timeout",
		"eof",
		"connection refused",
		"bad record mac",
		"unexpected message",
		"server gave http response to https client",
		"tls handshake timeout",
	}
	for _, fragment := range retryableFragments {
		if strings.Contains(errStr, fragment) {
			return true
		}
	}
	return false
}

// Is529Error checks if an error is a 529 (overloaded) error.
func Is529Error(err *APIError) bool {
	if err == nil {
		return false
	}

	// Check status code
	if err.Status == 529 {
		return true
	}

	// Check message content (SDK sometimes fails to pass 529 status during streaming)
	if strings.Contains(err.Message, `"type":"overloaded_error"`) {
		return true
	}

	return false
}

// IsOAuthTokenRevokedError checks if an error is an OAuth token revoked error.
func IsOAuthTokenRevokedError(err *APIError) bool {
	if err == nil {
		return false
	}
	return err.Status == 403 && strings.Contains(err.Message, "OAuth token has been revoked")
}

// IsFastModeNotEnabledError checks if an error indicates fast mode is not enabled.
func IsFastModeNotEnabledError(err *APIError) bool {
	if err == nil {
		return false
	}
	return err.Status == 400 && strings.Contains(err.Message, "Fast mode is not enabled")
}

// IsMockRateLimitError checks if this is a mock rate limit error (for testing).
func IsMockRateLimitError(err *APIError) bool {
	if err == nil {
		return false
	}
	// Check for mock rate limit marker
	return err.Headers["X-Mock-Rate-Limit"] == "true"
}

// MaxTokensOverflow contains parsed max tokens overflow error data.
type MaxTokensOverflow struct {
	InputTokens  int
	MaxTokens    int
	ContextLimit int
}

// ParseMaxTokensContextOverflowError parses max tokens context overflow errors.
func ParseMaxTokensContextOverflowError(err *APIError) *MaxTokensOverflow {
	if err == nil || err.Status != 400 || err.Message == "" {
		return nil
	}

	if !strings.Contains(err.Message, "input length and `max_tokens` exceed context limit") {
		return nil
	}

	// Parse: "input length and `max_tokens` exceed context limit: 188059 + 20000 > 200000"
	parts := strings.Split(err.Message, ":")
	if len(parts) < 2 {
		return nil
	}

	numPart := strings.TrimSpace(parts[1])
	// Parse: "188059 + 20000 > 200000"
	components := strings.Fields(numPart)
	if len(components) < 5 {
		return nil
	}

	inputTokens, err1 := strconv.Atoi(components[0])
	maxTokens, err2 := strconv.Atoi(components[2])
	contextLimit, err3 := strconv.Atoi(components[4])

	if err1 != nil || err2 != nil || err3 != nil {
		return nil
	}

	return &MaxTokensOverflow{
		InputTokens:  inputTokens,
		MaxTokens:    maxTokens,
		ContextLimit: contextLimit,
	}
}

// HandleCloudAuthError handles cloud provider authentication errors.
func HandleCloudAuthError(err error) bool {
	if err == nil {
		return false
	}

	apiErr := &APIError{}
	ok := errors.As(err, &apiErr)
	if !ok {
		return false
	}

	// AWS Bedrock auth errors
	if utils.IsEnvTruthy(os.Getenv("AUTOPENTEST_USE_BEDROCK")) {
		if apiErr.Status == 403 {
			// Clear AWS credentials cache
			GetAWSAuthManager().ClearCache()
			return true
		}
	}

	// Google Vertex auth errors
	if utils.IsEnvTruthy(os.Getenv("AUTOPENTEST_USE_VERTEX")) {
		if apiErr.Status == 401 {
			// Clear GCP credentials cache
			GetGoogleAuthManager().ClearCache()
			return true
		}
	}

	return false
}

// GetRetryAfter extracts the retry-after value from an error.
func GetRetryAfter(err error) string {
	apiErr := &APIError{}
	ok := errors.As(err, &apiErr)
	if !ok {
		return ""
	}

	// Check header
	if retryAfter := apiErr.Headers["Retry-After"]; retryAfter != "" {
		return retryAfter
	}

	return ""
}

// GetRetryAfterMs extracts the retry-after value in milliseconds.
func GetRetryAfterMs(err error) int {
	retryAfter := GetRetryAfter(err)
	if retryAfter == "" {
		return 0
	}

	seconds, err := strconv.Atoi(retryAfter)
	if err != nil {
		return 0
	}

	return seconds * 1000
}

// GetRateLimitResetDelayMs extracts the rate limit reset delay from headers.
// Window-based limits (e.g. 5hr Max/Pro) include a reset timestamp.
func GetRateLimitResetDelayMs(err *APIError) int {
	if err == nil {
		return 0
	}

	resetHeader := err.Headers["Anthropic-Ratelimit-Unified-Reset"]
	if resetHeader == "" {
		return 0
	}

	resetUnixSec, parseErr := strconv.ParseFloat(resetHeader, 64)
	if parseErr != nil {
		return 0
	}

	delayMs := int(resetUnixSec*1000) - int(time.Now().UnixMilli())
	if delayMs <= 0 {
		return 0
	}

	// Cap at persistent reset cap
	if delayMs > PersistentResetCapMs {
		return PersistentResetCapMs
	}

	return delayMs
}

// GetRetryDelayMs returns retry delay in milliseconds.
func GetRetryDelayMs(attempt int, retryAfterHeader string, maxDelayMs int) int {
	return int(GetRetryDelay(attempt, retryAfterHeader, maxDelayMs) / time.Millisecond)
}

// RetryOperation is a provider-agnostic operation that can be retried.
type RetryOperation func(attempt int) error

// ExecuteWithRetry executes a provider-agnostic operation with the shared retry
// policy. It is intentionally free of Client cloud-auth side effects so pkg/api
// provider transports can reuse the same retry decision and delay behavior.
func ExecuteWithRetry(ctx context.Context, operation RetryOperation, opts *RetryOptions) error {
	if opts == nil {
		opts = &RetryOptions{}
	}
	maxRetries := GetMaxRetries(opts)
	var lastErr error

	for attempt := 1; attempt <= maxRetries+1; attempt++ {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		err := operation(attempt)
		if err == nil {
			return nil
		}
		lastErr = err

		apiErr := &APIError{}
		isAPIErr := errors.As(err, &apiErr)
		if isAPIErr && Is529Error(apiErr) && !ShouldRetry529(opts.QuerySource) {
			return &CannotRetryError{
				OriginalError: err,
				RetryContext:  RetryContext{Model: opts.Model},
				AttemptCount:  attempt,
			}
		}
		if attempt > maxRetries || !ShouldRetry(err, opts) {
			return &CannotRetryError{
				OriginalError: err,
				RetryContext:  RetryContext{Model: opts.Model},
				AttemptCount:  attempt,
			}
		}

		retryAfter := GetRetryAfter(err)
		delayMs := GetRetryDelayMs(attempt, retryAfter, MaxDelayMs)
		// Window-based rate limits (429/529 carrying an Anthropic unified-reset
		// timestamp) do not clear until the window resets, so the short
		// exponential backoff would just hammer the endpoint until the budget is
		// spent. Wait for the reset window when it is longer than the backoff
		// (already capped at PersistentResetCapMs; ctx cancellation stays the
		// escape hatch).
		if isAPIErr && IsTransientCapacityError(apiErr) {
			if resetMs := GetRateLimitResetDelayMs(apiErr); resetMs > delayMs {
				delayMs = resetMs
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(delayMs) * time.Millisecond):
		}
	}

	return &CannotRetryError{
		OriginalError: lastErr,
		RetryContext:  RetryContext{Model: opts.Model},
		AttemptCount:  maxRetries + 1,
	}
}
