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

	"claude-code-go/internal/constants"
)

// ErrStreamInterrupted marks stream body read interruptions so callers can
// distinguish a partial stream from an API-level rejection before streaming.
var ErrStreamInterrupted = errors.New("stream interrupted")

// RequestOptions contains transport options used by the high-level pkg/api client.
type RequestOptions struct {
	HTTPClient  *http.Client
	MaxRetries  int
	Timeout     time.Duration
	Model       string
	QuerySource string
}

// DoJSONWithRetry sends a JSON request, retries transient failures, and decodes
// the successful JSON response into result.
func DoJSONWithRetry(ctx context.Context, options RequestOptions, method, url string, body []byte, setHeaders func(*http.Request), result interface{}) error {
	resp, err := doHTTPWithRetry(ctx, options, method, url, body, setHeaders, false)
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
	return doHTTPWithRetry(ctx, options, method, url, body, setHeaders, true)
}

// ReadServerSentEvents reads Server-Sent Events and invokes onData for each
// data payload. A [DONE] payload terminates the stream.
func ReadServerSentEvents(reader io.Reader, onData func(data []byte) error) error {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 0, 64*1024), constants.MaxToolResultBytes)

	var dataLines []string
	flush := func() error {
		if len(dataLines) == 0 {
			return nil
		}
		payload := strings.Join(dataLines, "\n")
		dataLines = dataLines[:0]
		if strings.TrimSpace(payload) == "[DONE]" {
			return io.EOF
		}
		return onData([]byte(payload))
	}

	for scanner.Scan() {
		line := scanner.Text()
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
		if strings.HasPrefix(line, "data:") {
			dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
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

func doHTTPWithRetry(ctx context.Context, options RequestOptions, method, url string, body []byte, setHeaders func(*http.Request), stream bool) (*http.Response, error) {
	client := options.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: options.Timeout}
	}
	maxRetries := options.MaxRetries
	var lastErr error

	for attempt := 0; attempt <= maxRetries; attempt++ {
		req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		if setHeaders != nil {
			setHeaders(req)
		}
		if req.Header.Get("Content-Type") == "" {
			req.Header.Set("Content-Type", "application/json")
		}

		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			if attempt < maxRetries && ShouldRetry(err, &RetryOptions{QuerySource: options.QuerySource}) {
				sleepRetryDelay(ctx, attempt, "")
				continue
			}
			return nil, retryAttemptsError(err, attempt+1)
		}

		if resp.StatusCode < 400 {
			return resp, nil
		}

		apiErr := apiErrorFromResponse(resp)
		resp.Body.Close()
		lastErr = apiErr
		if attempt < maxRetries && ShouldRetry(apiErr, &RetryOptions{QuerySource: options.QuerySource}) {
			sleepRetryDelay(ctx, attempt, resp.Header.Get("Retry-After"))
			continue
		}
		return nil, retryAttemptsError(apiErr, attempt+1)
	}

	if lastErr != nil {
		return nil, retryAttemptsError(lastErr, maxRetries+1)
	}
	return nil, fmt.Errorf("request failed")
}

func retryAttemptsError(err error, attempts int) error {
	if err == nil {
		return fmt.Errorf("request failed after %d attempts", attempts)
	}
	if attempts <= 1 {
		return err
	}
	return fmt.Errorf("request failed after %d attempts: %w", attempts, err)
}

func apiErrorFromResponse(resp *http.Response) *APIError {
	body, _ := io.ReadAll(resp.Body)
	apiErr := &APIError{
		Status:  resp.StatusCode,
		Message: strings.TrimSpace(string(body)),
		Headers: map[string]string{
			"Retry-After":    resp.Header.Get("Retry-After"),
			"X-Should-Retry": resp.Header.Get("X-Should-Retry"),
		},
	}
	var parsed struct {
		Error struct {
			Message string `json:"message"`
			Type    string `json:"type"`
		} `json:"error"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(body, &parsed); err == nil {
		if parsed.Error.Message != "" {
			apiErr.Message = parsed.Error.Message
		} else if parsed.Message != "" {
			apiErr.Message = parsed.Message
		}
	}
	return apiErr
}

func sleepRetryDelay(ctx context.Context, attempt int, retryAfter string) {
	delay := GetRetryDelay(attempt+1, retryAfter, MaxDelayMs)
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}
