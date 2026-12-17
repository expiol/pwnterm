package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/constants"
)

// ErrStreamInterrupted marks stream body read interruptions so callers can
// distinguish a partial stream from an API-level rejection before streaming.
var ErrStreamInterrupted = errors.New("stream interrupted")

// RequestOptions contains transport options used by the high-level pkg/api client.
type RequestOptions struct {
	HTTPClient    *http.Client
	MaxRetries    int
	MaxRetriesSet bool
	Timeout       time.Duration
	Model         string
	QuerySource   string
}

// DoJSONWithRetry sends a JSON request, retries transient failures, and decodes
// the successful JSON response into result.
func DoJSONWithRetry(ctx context.Context, options RequestOptions, method, url string, body []byte, setHeaders func(*http.Request), result any) error {
	resp, err := openHTTPWithSharedRetry(ctx, options, method, url, body, setHeaders)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if result == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}
	if err := json.NewDecoder(resp.Body).Decode(result); err != nil {
		return fmt.Errorf("failed to decode response: %w", err)
	}
	return nil
}

// OpenStreamWithRetry opens a streaming HTTP response. Retries happen only
// before a successful stream response is returned to the caller.
func OpenStreamWithRetry(ctx context.Context, options RequestOptions, method, url string, body []byte, setHeaders func(*http.Request)) (*http.Response, error) {
	return openHTTPWithSharedRetry(ctx, options, method, url, body, setHeaders)
}

// ReadServerSentEvents reads Server-Sent Events (as well as single-newline
// back-to-back `data:` lines from reverse proxies/gateways and raw NDJSON lines
// from local servers) and invokes onData for each payload. A [DONE] payload
// terminates the stream cleanly.
func ReadServerSentEvents(reader io.Reader, onData func(data []byte) error) error {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 0, 64*1024), constants.MaxToolResultBytes)

	var dataLines []string
	dispatch := func(payload string) error {
		trimmed := strings.TrimSpace(payload)
		if trimmed == "" {
			return nil
		}
		if trimmed == "[DONE]" || strings.EqualFold(trimmed, "\"[DONE]\"") {
			return io.EOF
		}
		return onData([]byte(payload))
	}
	flush := func() error {
		if len(dataLines) == 0 {
			return nil
		}
		payload := strings.Join(dataLines, "\n")
		dataLines = dataLines[:0]
		return dispatch(payload)
	}

	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
		if line == "" {
			if err := flush(); err != nil {
				if errors.Is(err, io.EOF) {
					return nil
				}
				return err
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if strings.HasPrefix(line, "event:") || strings.HasPrefix(line, "id:") || strings.HasPrefix(line, "retry:") {
			// A new SSE event header after an unflushed JSON data line flushes the prior event.
			if len(dataLines) > 0 && json.Valid([]byte(strings.Join(dataLines, "\n"))) {
				if err := flush(); err != nil {
					if errors.Is(err, io.EOF) {
						return nil
					}
					return err
				}
			}
			continue
		}
		if strings.HasPrefix(line, "data:") {
			val := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			if val == "[DONE]" {
				if err := flush(); err != nil && !errors.Is(err, io.EOF) {
					return err
				}
				return nil
			}
			// If we already buffered a complete JSON object and another `data:` line
			// arrives without an intervening blank line (common on Nginx/OneAPI/DashScope
			// proxies), flush the previous object before starting the next one.
			if len(dataLines) > 0 && json.Valid([]byte(strings.Join(dataLines, "\n"))) {
				if err := flush(); err != nil {
					if errors.Is(err, io.EOF) {
						return nil
					}
					return err
				}
			}
			// Deliver self-contained single-line JSON chunks immediately without
			// waiting for the trailing blank line packet to minimize token latency.
			if len(dataLines) == 0 && strings.HasPrefix(val, "{") && json.Valid([]byte(val)) {
				if err := dispatch(val); err != nil {
					if errors.Is(err, io.EOF) {
						return nil
					}
					return err
				}
				continue
			}
			dataLines = append(dataLines, val)
			continue
		}
		// Raw NDJSON fallback (e.g. local/custom gateways returning `{...}\n` lines).
		trimmed := strings.TrimSpace(line)
		if len(dataLines) == 0 && strings.HasPrefix(trimmed, "{") && json.Valid([]byte(trimmed)) {
			if err := dispatch(trimmed); err != nil {
				if errors.Is(err, io.EOF) {
					return nil
				}
				return err
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("%w: %w", ErrStreamInterrupted, err)
	}
	if err := flush(); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func openHTTPWithSharedRetry(ctx context.Context, options RequestOptions, method, url string, body []byte, setHeaders func(*http.Request)) (*http.Response, error) {
	client := options.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: options.Timeout}
	}
	var response *http.Response
	err := ExecuteWithRetry(ctx, func(attempt int) error {
		req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
		if err != nil {
			return err
		}
		if setHeaders != nil {
			setHeaders(req)
		}
		if req.Header.Get("Content-Type") == "" {
			req.Header.Set("Content-Type", "application/json")
		}

		resp, err := client.Do(req)
		if err != nil {
			return err
		}

		if resp.StatusCode < 400 {
			response = resp
			return nil
		}

		apiErr := apiErrorFromResponse(resp)
		_ = resp.Body.Close()
		return apiErr
	}, &RetryOptions{
		MaxRetries:    options.MaxRetries,
		MaxRetriesSet: options.MaxRetriesSet,
		Model:         options.Model,
		QuerySource:   options.QuerySource,
	})
	if err != nil {
		return nil, retryAttemptsError(err, retryAttemptsFromError(err, options.MaxRetries+1))
	}
	if response == nil {
		return nil, fmt.Errorf("request failed")
	}
	return response, nil
}

func retryAttemptsError(err error, attempts int) error {
	if err == nil {
		return fmt.Errorf("request failed after %d attempts", attempts)
	}
	var cannotRetry *CannotRetryError
	if errors.As(err, &cannotRetry) && cannotRetry.OriginalError != nil {
		err = cannotRetry.OriginalError
	}
	if attempts <= 1 {
		return err
	}
	return fmt.Errorf("request failed after %d attempts: %w", attempts, err)
}

func retryAttemptsFromError(err error, fallback int) int {
	var withAttempts interface{ Attempts() int }
	if errors.As(err, &withAttempts) && withAttempts.Attempts() > 0 {
		return withAttempts.Attempts()
	}
	return fallback
}

func apiErrorFromResponse(resp *http.Response) *APIError {
	body, _ := io.ReadAll(resp.Body)
	apiErr := &APIError{
		Status:  resp.StatusCode,
		Message: strings.TrimSpace(string(body)),
		Headers: map[string]string{
			"Retry-After":                       resp.Header.Get("Retry-After"),
			"X-Should-Retry":                    resp.Header.Get("X-Should-Retry"),
			"Anthropic-Ratelimit-Unified-Reset": resp.Header.Get("Anthropic-Ratelimit-Unified-Reset"),
		},
	}
	var parsed struct {
		Error struct {
			Message string `json:"message"`
			Type    string `json:"type"`
			Param   string `json:"param"`
		} `json:"error"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(body, &parsed); err == nil {
		if parsed.Error.Message != "" {
			apiErr.Message = parsed.Error.Message
			if parsed.Error.Param != "" {
				apiErr.Message += ": " + parsed.Error.Param
			}
		} else if parsed.Message != "" {
			apiErr.Message = parsed.Message
		}
	}
	return apiErr
}
