package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
)

var errStopStream = errors.New("stop stream")

// ErrStreamInterrupted lets callers distinguish stream timeouts or cancellations
// from provider-side API errors and malformed SSE payloads.
var ErrStreamInterrupted = errors.New("event stream interrupted")

func parseAPIError(prefix, status string, body []byte) error {
	var apiErr struct {
		Error struct {
			Type    string `json:"type"`
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &apiErr); err == nil && apiErr.Error.Message != "" {
		errorType := apiErr.Error.Type
		if errorType == "" {
			errorType = apiErr.Error.Code
		}
		if errorType != "" {
			return fmt.Errorf("%s error: %s - %s", prefix, errorType, apiErr.Error.Message)
		}
		return fmt.Errorf("%s error: %s", prefix, apiErr.Error.Message)
	}
	if len(body) > 0 {
		return fmt.Errorf("%s error: %s - %s", prefix, status, strings.TrimSpace(string(body)))
	}
	return fmt.Errorf("%s error: %s", prefix, status)
}

func readServerSentEvents(reader io.Reader, onData func(data []byte) error) error {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var data bytes.Buffer
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			if err := flushServerSentEvent(&data, onData); err != nil {
				if errors.Is(err, errStopStream) {
					return nil
				}
				return err
			}
			continue
		}
		if strings.HasPrefix(line, "data:") {
			data.WriteString(strings.TrimSpace(strings.TrimPrefix(line, "data:")))
		}
	}
	if err := scanner.Err(); err != nil {
		if errors.Is(err, context.Canceled) {
			return fmt.Errorf("%w: stream canceled: %w", ErrStreamInterrupted, err)
		}
		if errors.Is(err, context.DeadlineExceeded) || isTimeoutError(err) {
			return fmt.Errorf("%w: stream timed out while reading the response body: %w", ErrStreamInterrupted, err)
		}
		return fmt.Errorf("failed to read event stream: %w", err)
	}
	if err := flushServerSentEvent(&data, onData); err != nil && !errors.Is(err, errStopStream) {
		return err
	}
	return nil
}

func flushServerSentEvent(data *bytes.Buffer, onData func(data []byte) error) error {
	if data.Len() == 0 {
		return nil
	}
	defer data.Reset()

	eventData := bytes.TrimSpace(data.Bytes())
	if bytes.Equal(eventData, []byte("[DONE]")) {
		return errStopStream
	}
	return onData(eventData)
}

func trimTrailingSlash(value string) string {
	return strings.TrimRight(value, "/")
}

func isTimeoutError(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
