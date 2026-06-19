package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestDoJSONWithRetryRetriesBadRecordMAC(t *testing.T) {
	attempts := 0
	httpClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			attempts++
			if attempts <= 2 {
				return nil, errors.New("local error: tls: bad record MAC")
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
				Request:    req,
			}, nil
		}),
	}

	var result map[string]bool
	err := DoJSONWithRetry(context.Background(), RequestOptions{
		HTTPClient: httpClient,
		MaxRetries: 5,
		Timeout:    time.Second,
	}, http.MethodPost, "https://example.test/v1/chat/completions", []byte(`{}`), nil, &result)
	if err != nil {
		t.Fatalf("DoJSONWithRetry() error = %v", err)
	}
	if attempts != 3 {
		t.Fatalf("attempts = %d, want 3", attempts)
	}
	if !result["ok"] {
		t.Fatalf("result = %#v, want ok=true", result)
	}
}

func TestDoJSONWithRetryReportsAttemptCountAfterTransportRetries(t *testing.T) {
	attempts := 0
	httpClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			attempts++
			return nil, errors.New("local error: tls: bad record MAC")
		}),
	}

	var result map[string]bool
	err := DoJSONWithRetry(context.Background(), RequestOptions{
		HTTPClient: httpClient,
		MaxRetries: 2,
		Timeout:    time.Second,
	}, http.MethodPost, "https://example.test/v1/chat/completions", []byte(`{}`), nil, &result)
	if err == nil {
		t.Fatal("DoJSONWithRetry() error = nil, want retry exhaustion error")
	}
	if attempts != 3 {
		t.Fatalf("attempts = %d, want initial + 2 retries", attempts)
	}
	if !strings.Contains(err.Error(), "request failed after 3 attempts") {
		t.Fatalf("error = %q, want attempt count", err.Error())
	}
	if !strings.Contains(strings.ToLower(err.Error()), "bad record mac") {
		t.Fatalf("error = %q, want bad record MAC", err.Error())
	}
}

func TestDoJSONWithRetryReportsAttemptCountAfterAPIRetries(t *testing.T) {
	attempts := 0
	httpClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			attempts++
			return &http.Response{
				StatusCode: http.StatusTooManyRequests,
				Header:     http.Header{"Retry-After": []string{"0"}},
				Body:       io.NopCloser(strings.NewReader(`{"error":{"message":"too many requests"}}`)),
				Request:    req,
			}, nil
		}),
	}

	err := DoJSONWithRetry(context.Background(), RequestOptions{
		HTTPClient: httpClient,
		MaxRetries: 2,
		Timeout:    time.Second,
	}, http.MethodPost, "https://example.test/v1/chat/completions", []byte(`{}`), nil, nil)
	if err == nil {
		t.Fatal("DoJSONWithRetry() error = nil, want retry exhaustion error")
	}
	if attempts != 3 {
		t.Fatalf("attempts = %d, want initial + 2 retries", attempts)
	}
	want := fmt.Sprintf("request failed after %d attempts", attempts)
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("error = %q, want %q", err.Error(), want)
	}
}

func TestDoJSONWithRetryIncludesAPIErrorParam(t *testing.T) {
	httpClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusBadRequest,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(`{"error":{"code":"400","message":"Param Incorrect","param":"Not supported model Mimo-v2.5-pro"}}`)),
				Request:    req,
			}, nil
		}),
	}

	err := DoJSONWithRetry(context.Background(), RequestOptions{
		HTTPClient: httpClient,
		MaxRetries: 0,
		Timeout:    time.Second,
	}, http.MethodPost, "https://example.test/v1/chat/completions", []byte(`{}`), nil, nil)
	if err == nil {
		t.Fatal("DoJSONWithRetry() error = nil, want API error")
	}
	if !strings.Contains(err.Error(), "Param Incorrect: Not supported model Mimo-v2.5-pro") {
		t.Fatalf("error = %q, want param detail", err.Error())
	}
}
