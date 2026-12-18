// Package api provides API client functionality for the PwnTerm CLI.
// This file contains Azure AI Foundry (Claude) endpoint and auth helpers.
package api

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/expiol/pwnterm/internal/utils"
)

// FoundryBaseURL returns the Azure AI Foundry Anthropic base URL. Claude on
// Microsoft Foundry uses https://{resource}.services.ai.azure.com/anthropic/v1/*.
// It returns "" when neither ANTHROPIC_FOUNDRY_RESOURCE nor
// ANTHROPIC_FOUNDRY_BASE_URL is configured; callers must fail closed rather
// than falling back to api.anthropic.com (which would send data to the wrong
// provider).
func FoundryBaseURL() string {
	if override := strings.TrimSpace(os.Getenv("ANTHROPIC_FOUNDRY_BASE_URL")); override != "" {
		url := strings.TrimRight(override, "/")
		// Accept either .../anthropic or .../anthropic/v1 as base URL.
		if strings.HasSuffix(strings.ToLower(url), "/anthropic") {
			url += "/v1"
		}
		return url
	}
	if resource := strings.TrimSpace(os.Getenv("ANTHROPIC_FOUNDRY_RESOURCE")); resource != "" {
		resource = strings.TrimRight(resource, "/")
		return fmt.Sprintf("https://%s.services.ai.azure.com/anthropic/v1", resource)
	}
	return ""
}

// ValidateFoundryConfig checks that a Foundry endpoint and credentials exist
// before any request is sent.
func ValidateFoundryConfig() error {
	return ValidateFoundryConfigWithBaseURL("")
}

// ValidateFoundryConfigWithBaseURL validates an explicit base URL (for example
// --base-url or a profile BaseURL) in addition to the environment-configured
// Foundry resource. An explicit endpoint is a valid configuration even when
// ANTHROPIC_FOUNDRY_RESOURCE is unset.
func ValidateFoundryConfigWithBaseURL(baseURL string) error {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = FoundryBaseURL()
	}
	if strings.TrimSpace(baseURL) == "" {
		return fmt.Errorf("azure AI Foundry is not configured: set ANTHROPIC_FOUNDRY_RESOURCE or ANTHROPIC_FOUNDRY_BASE_URL")
	}
	if utils.IsEnvTruthy(os.Getenv("PWNTERM_SKIP_FOUNDRY_AUTH")) {
		return nil
	}
	if strings.TrimSpace(os.Getenv("ANTHROPIC_FOUNDRY_AUTH_TOKEN")) != "" ||
		strings.TrimSpace(os.Getenv("AZURE_ACCESS_TOKEN")) != "" {
		return nil
	}
	if strings.TrimSpace(os.Getenv("ANTHROPIC_FOUNDRY_API_KEY")) == "" {
		return fmt.Errorf("azure AI Foundry API key is not configured: set ANTHROPIC_FOUNDRY_API_KEY (or ANTHROPIC_FOUNDRY_AUTH_TOKEN for Entra ID)")
	}
	return nil
}

// ConfigureFoundryHeaders adds Foundry authentication headers. API keys are
// sent as x-api-key (Anthropic/Foundry standard) plus api-key for clients that
// expect the Azure-style spelling; Entra ID tokens use Authorization: Bearer.
func ConfigureFoundryHeaders(_ context.Context, req *http.Request) error {
	if utils.IsEnvTruthy(os.Getenv("PWNTERM_SKIP_FOUNDRY_AUTH")) {
		return nil
	}
	if token := strings.TrimSpace(os.Getenv("ANTHROPIC_FOUNDRY_AUTH_TOKEN")); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
		return nil
	}
	if token := strings.TrimSpace(os.Getenv("AZURE_ACCESS_TOKEN")); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
		return nil
	}
	apiKey := strings.TrimSpace(os.Getenv("ANTHROPIC_FOUNDRY_API_KEY"))
	if apiKey == "" {
		return fmt.Errorf("azure AI Foundry API key is not configured")
	}
	req.Header.Set("x-api-key", apiKey)
	req.Header.Set("api-key", apiKey)
	return nil
}
