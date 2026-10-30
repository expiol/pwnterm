package capture

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"autopentest-go/internal/platform"
)

// ReplayInput describes a request to re-send. Empty fields fall back to the
// original recorded exchange when TrafficID is set.
type ReplayInput struct {
	TrafficID string `json:"trafficId"`
	TaskID    string `json:"taskId,omitempty"`
	Method    string `json:"method,omitempty"`
	URL       string `json:"url,omitempty"`
	Headers   string `json:"headers,omitempty"`
	Body      string `json:"body,omitempty"`
}

// Replay re-sends a recorded (or edited) request and stores the new exchange as
// a "replay" traffic row. Redirects are not followed so 3xx behaviour stays
// visible; upstream TLS verification is skipped, matching interception.
func Replay(ctx context.Context, store *platform.Store, input ReplayInput) (platform.Traffic, error) {
	if store == nil {
		return platform.Traffic{}, fmt.Errorf("workspace is not available")
	}
	var original platform.Traffic
	if strings.TrimSpace(input.TrafficID) != "" {
		recorded, err := store.GetTraffic(ctx, input.TrafficID)
		if err != nil {
			return platform.Traffic{}, err
		}
		original = recorded
	}
	method := strings.ToUpper(strings.TrimSpace(input.Method))
	if method == "" {
		method = original.Method
	}
	if method == "" {
		method = http.MethodGet
	}
	rawURL := strings.TrimSpace(input.URL)
	if rawURL == "" {
		rawURL = original.URL
	}
	if rawURL == "" {
		return platform.Traffic{}, fmt.Errorf("request URL is required")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" {
		return platform.Traffic{}, fmt.Errorf("invalid request URL %q", rawURL)
	}
	headers := input.Headers
	if strings.TrimSpace(headers) == "" {
		headers = original.RequestHeaders
	}
	body := input.Body
	if body == "" {
		body = original.RequestBody
	}
	taskID := strings.TrimSpace(input.TaskID)
	if taskID == "" {
		taskID = original.TaskID
	}

	request, err := http.NewRequestWithContext(ctx, method, rawURL, strings.NewReader(body))
	if err != nil {
		return platform.Traffic{}, err
	}
	applyHeaders(request, headers)
	request.Header.Del("Content-Length")
	request.Header.Del("Proxy-Connection")

	client := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			Proxy:               nil,
			ForceAttemptHTTP2:   true,
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
			MaxIdleConnsPerHost: 4,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	start := time.Now()
	response, err := client.Do(request)
	if err != nil {
		return platform.Traffic{}, err
	}
	defer response.Body.Close()
	raw, readErr := io.ReadAll(io.LimitReader(response.Body, maxReplayBody+1))
	truncated := readErr == nil && len(raw) > maxReplayBody
	if len(raw) > maxReplayBody {
		raw = raw[:maxReplayBody]
	}
	decoded := decodeBody(response.Header, raw)
	if truncated {
		decoded = append(decoded, []byte("\n...[truncated]")...)
	}
	record := platform.Traffic{
		TaskID:          taskID,
		Method:          method,
		URL:             rawURL,
		Host:            parsed.Host,
		Path:            parsed.Path,
		StatusCode:      response.StatusCode,
		RequestHeaders:  headers,
		RequestBody:     body,
		ResponseHeaders: headersText(response.Header),
		ResponseBody:    string(decoded),
		DurationMS:      time.Since(start).Milliseconds(),
		Source:          "replay",
	}
	if !utf8.ValidString(record.ResponseBody) {
		record.ResponseBody = "[base64] " + base64.StdEncoding.EncodeToString([]byte(record.ResponseBody))
	}
	return store.AddTraffic(ctx, record)
}

func applyHeaders(request *http.Request, raw string) {
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if key == "" {
			continue
		}
		if strings.EqualFold(key, "Host") {
			request.Host = value
			continue
		}
		request.Header.Add(key, value)
	}
	if request.Header.Get("User-Agent") == "" {
		request.Header.Set("User-Agent", "AutoPentest-Go/2")
	}
}
