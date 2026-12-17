// Package api provides API client functionality for the PwnTerm CLI.
// This file contains Azure Foundry endpoint helpers. Foundry is accessed as an
// Anthropic-compatible endpoint authenticated with a Foundry API key.
package api

import (
	"context"
	"fmt"
	"net/http"
	"os"

	"github.com/expiol/pwnterm/internal/utils"
)

// FoundryBaseURL returns the Azure Foundry Anthropic endpoint.
func FoundryBaseURL() string {
	if baseURLOverride := os.Getenv("ANTHROPIC_FOUNDRY_BASE_URL"); baseURLOverride != "" {
		return baseURLOverride
	}
	if resource := os.Getenv("ANTHROPIC_FOUNDRY_RESOURCE"); resource != "" {
		return fmt.Sprintf("https://%s.services.ai.azure.com/anthropic/v1", resource)
	}
	return ""
}

// ConfigureFoundryHeaders adds the Azure Foundry API-key header when available.
func ConfigureFoundryHeaders(_ context.Context, req *http.Request) error {
	if utils.IsEnvTruthy(os.Getenv("PWNTERM_SKIP_FOUNDRY_AUTH")) {
		return nil
	}
	if apiKey := os.Getenv("ANTHROPIC_FOUNDRY_API_KEY"); apiKey != "" {
		req.Header.Set("api-key", apiKey)
	}
	return nil
}
