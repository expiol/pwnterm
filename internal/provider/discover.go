package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

var nonSlugRe = regexp.MustCompile(`[^a-z0-9]+`)

// NormalizeCustomBaseURL cleans user-entered gateway URLs: auto-adds http:// for
// loopback/private addresses or https:// for remote domains, and appends /v1 for
// bare root OpenAI-compatible hosts when no path was specified.
func NormalizeCustomBaseURL(raw, protocol string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		lower := strings.ToLower(s)
		if strings.HasPrefix(lower, "localhost") ||
			strings.HasPrefix(lower, "127.") ||
			strings.HasPrefix(lower, "10.") ||
			strings.HasPrefix(lower, "192.168.") ||
			strings.HasPrefix(lower, "[::1]") {
			s = "http://" + s
		} else {
			s = "https://" + s
		}
	}
	s = strings.TrimRight(s, "/")
	u, err := url.Parse(s)
	if err != nil {
		return s
	}
	if (u.Path == "" || u.Path == "/") && strings.ToLower(strings.TrimSpace(protocol)) != "anthropic" {
		u.Path = "/v1"
		return strings.TrimRight(u.String(), "/")
	}
	return s
}

// SuggestCustomProfileName derives a collision-free profile slug from a BaseURL
// so operators can add multiple custom gateways without overwriting prior ones.
func SuggestCustomProfileName(baseURL string, exists func(name string) bool) string {
	base := "custom"
	if u, err := url.Parse(strings.TrimSpace(baseURL)); err == nil && u.Host != "" {
		host := u.Hostname()
		port := u.Port()
		lowerHost := strings.ToLower(host)
		if lowerHost == "localhost" || lowerHost == "127.0.0.1" || lowerHost == "::1" {
			if port != "" {
				base = "local-" + port
			} else {
				base = "local-custom"
			}
		} else {
			parts := strings.Split(lowerHost, ".")
			if len(parts) >= 2 && (parts[0] == "api" || parts[0] == "llm" || parts[0] == "gateway") {
				base = "custom-" + parts[1]
			} else if len(parts) > 0 {
				base = "custom-" + parts[0]
			}
		}
	}
	base = strings.Trim(nonSlugRe.ReplaceAllString(strings.ToLower(base), "-"), "-")
	if base == "" {
		base = "custom"
	}
	if exists == nil || !exists(base) {
		return base
	}
	for i := 2; i < 100; i++ {
		candidate := fmt.Sprintf("%s-%d", base, i)
		if !exists(candidate) {
			return candidate
		}
	}
	return fmt.Sprintf("%s-%d", base, time.Now().Unix()%1000)
}

// DialContextFunc dials a TCP connection (optionally routed through a pinned proxy).
type DialContextFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// DiscoverRemoteModels queries GET <baseURL>/models (supporting both OpenAI/Anthropic
// `{"data":[{"id":...}]}` and Ollama `{"models":[{"name":...}]}` responses) with a
// short timeout so custom endpoint setup can offer live model selection.
func DiscoverRemoteModels(ctx context.Context, baseURL, apiKey, protocol string) ([]string, error) {
	return DiscoverRemoteModelsWithDialer(ctx, baseURL, apiKey, protocol, nil)
}

// DiscoverRemoteModelsWithDialer is like DiscoverRemoteModels but uses dialer when
// non-nil (for example when a fail-closed outbound proxy with include_llm is active).
func DiscoverRemoteModelsWithDialer(ctx context.Context, baseURL, apiKey, protocol string, dialer DialContextFunc) ([]string, error) {
	cleanURL := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if cleanURL == "" {
		return nil, fmt.Errorf("empty base URL")
	}
	endpoint := cleanURL + "/models"
	if strings.ToLower(strings.TrimSpace(protocol)) == "anthropic" && !strings.HasSuffix(cleanURL, "/v1") {
		endpoint = cleanURL + "/v1/models"
	}

	reqCtx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if key := strings.TrimSpace(apiKey); key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
		if strings.ToLower(strings.TrimSpace(protocol)) == "anthropic" {
			req.Header.Set("x-api-key", key)
			req.Header.Set("anthropic-version", "2023-06-01")
		}
	}

	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout: 2 * time.Second,
		}).DialContext,
	}
	if dialer != nil {
		transport.Proxy = nil
		transport.DialContext = dialer
	}
	client := &http.Client{
		Timeout:   3500 * time.Millisecond,
		Transport: transport,
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, endpoint)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}

	var envelope struct {
		Data []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"data"`
		Models []struct {
			ID    string `json:"id"`
			Name  string `json:"name"`
			Model string `json:"model"`
		} `json:"models"`
	}
	seen := map[string]bool{}
	var models []string
	add := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			return
		}
		seen[id] = true
		models = append(models, id)
	}

	if err := json.Unmarshal(raw, &envelope); err == nil {
		for _, item := range envelope.Data {
			if item.ID != "" {
				add(item.ID)
			} else {
				add(item.Name)
			}
		}
		for _, item := range envelope.Models {
			switch {
			case item.ID != "":
				add(item.ID)
			case item.Model != "":
				add(item.Model)
			default:
				add(item.Name)
			}
		}
	} else {
		var list []struct {
			ID string `json:"id"`
		}
		if err2 := json.Unmarshal(raw, &list); err2 == nil {
			for _, item := range list {
				add(item.ID)
			}
		}
	}

	if len(models) == 0 {
		return nil, fmt.Errorf("no models listed at %s", endpoint)
	}
	sort.Strings(models)
	return models, nil
}
