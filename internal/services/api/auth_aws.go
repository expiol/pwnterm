// Package api provides API client functionality for PwnTerm.
// This file contains AWS Bedrock authentication utilities.
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/expiol/pwnterm/internal/storage"
	"github.com/expiol/pwnterm/internal/utils"
)

// AWSCredentials represents AWS session credentials.
type AWSCredentials struct {
	AccessKeyID     string `json:"AccessKeyId"`
	SecretAccessKey string `json:"SecretAccessKey"`
	SessionToken    string `json:"SessionToken"`
	Expiration      time.Time
}

// AWSAuthManager manages AWS authentication state.
type AWSAuthManager struct {
	mu          sync.RWMutex
	credentials *AWSCredentials
	lastRefresh time.Time
}

var (
	awsAuthManager     *AWSAuthManager
	awsAuthManagerOnce sync.Once
)

// GetAWSAuthManager returns the singleton AWS auth manager.
func GetAWSAuthManager() *AWSAuthManager {
	awsAuthManagerOnce.Do(func() {
		awsAuthManager = &AWSAuthManager{}
	})
	return awsAuthManager
}

// Default TTL for AWS STS credentials (1 hour)
const defaultAWSSTSTTL = 60 * time.Minute

// RefreshAndGetAWSCredentials refreshes AWS credentials if needed.
// This implements the credential refresh logic similar to the TypeScript version.
func (a *AWSAuthManager) RefreshAndGetAWSCredentials(ctx context.Context) (*AWSCredentials, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	// Check if credentials are still valid. When explicit env credentials are
	// present, never reuse a cached identity from a different key (tests and
	// long-lived processes may rotate env/config).
	if a.credentials != nil && time.Since(a.lastRefresh) < defaultAWSSTSTTL {
		if envAccess := os.Getenv("AWS_ACCESS_KEY_ID"); envAccess == "" || envAccess == a.credentials.AccessKeyID {
			return a.credentials, nil
		}
	}

	// Try to get credentials from various sources
	creds, err := a.getCredentials(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get AWS credentials: %w", err)
	}

	a.credentials = creds
	a.lastRefresh = time.Now()
	return creds, nil
}

// getCredentials attempts to get AWS credentials from multiple sources.
func (a *AWSAuthManager) getCredentials(ctx context.Context) (*AWSCredentials, error) {
	// 1. Check for AWS Bearer Token (Bedrock API key authentication)
	if bearerToken := os.Getenv("AWS_BEARER_TOKEN_BEDROCK"); bearerToken != "" {
		// Bearer token authentication - no need for standard credentials
		return &AWSCredentials{
			// Bearer token is handled separately in the request headers
			AccessKeyID:     "",
			SecretAccessKey: "",
			SessionToken:    "",
		}, nil
	}

	// 2. Check for explicit AWS credentials from environment
	if accessKey := os.Getenv("AWS_ACCESS_KEY_ID"); accessKey != "" {
		secret := os.Getenv("AWS_SECRET_ACCESS_KEY")
		if secret == "" {
			return nil, fmt.Errorf("AWS_ACCESS_KEY_ID is set but AWS_SECRET_ACCESS_KEY is missing")
		}
		return &AWSCredentials{
			AccessKeyID:     accessKey,
			SecretAccessKey: secret,
			SessionToken:    os.Getenv("AWS_SESSION_TOKEN"),
		}, nil
	}

	// 2b. ECS/container credentials endpoint (full URI form).
	if fullURI := strings.TrimSpace(os.Getenv("AWS_CONTAINER_CREDENTIALS_FULL_URI")); fullURI != "" {
		if creds, cerr := fetchContainerCredentials(ctx, fullURI); cerr == nil && creds != nil {
			return creds, nil
		}
	}

	// 3. Try AWS credential export command (similar to TypeScript's awsCredentialExport)
	creds, err := a.getAWSCredsFromCredentialExport(ctx)
	if err == nil && creds != nil {
		return creds, nil
	}

	// 4. Try AWS CLI configured credentials
	creds, err = a.getAWSCredsFromCLI(ctx)
	if err == nil && creds != nil {
		return creds, nil
	}

	return nil, fmt.Errorf("no AWS credentials found")
}

// fetchContainerCredentials retrieves ECS/container task-role credentials.
func fetchContainerCredentials(ctx context.Context, endpoint string) (*AWSCredentials, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil) //nolint:gosec // G704: endpoint comes from operator-controlled AWS_CONTAINER_CREDENTIALS_FULL_URI
	if err != nil {
		return nil, err
	}
	if token := strings.TrimSpace(os.Getenv("AWS_CONTAINER_AUTHORIZATION_TOKEN")); token != "" {
		req.Header.Set("Authorization", token)
	}
	resp, err := http.DefaultClient.Do(req) //nolint:gosec // G704: operator-controlled ECS credential endpoint
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("container credentials endpoint returned HTTP %d", resp.StatusCode)
	}
	var payload struct {
		AccessKeyID     string `json:"AccessKeyId"`
		SecretAccessKey string `json:"SecretAccessKey"`
		Token           string `json:"Token"`
		Expiration      string `json:"Expiration"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}
	if payload.AccessKeyID == "" || payload.SecretAccessKey == "" {
		return nil, fmt.Errorf("container credentials response is missing keys")
	}
	creds := &AWSCredentials{
		AccessKeyID:     payload.AccessKeyID,
		SecretAccessKey: payload.SecretAccessKey,
		SessionToken:    payload.Token,
	}
	if payload.Expiration != "" {
		if exp, perr := time.Parse(time.RFC3339, payload.Expiration); perr == nil {
			creds.Expiration = exp
		}
	}
	return creds, nil
}

// getAWSCredsFromCredentialExport runs the awsCredentialExport command if configured.
func (a *AWSAuthManager) getAWSCredsFromCredentialExport(ctx context.Context) (*AWSCredentials, error) {
	// This would be read from settings, for now we skip this
	// as the Go version doesn't have the full settings system yet
	return nil, fmt.Errorf("awsCredentialExport not configured")
}

// getAWSCredsFromCLI attempts to get credentials from AWS CLI.
func (a *AWSAuthManager) getAWSCredsFromCLI(ctx context.Context) (*AWSCredentials, error) {
	// Try to get credentials using AWS CLI
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "aws", "sts", "get-caller-identity", "--output", "json")
	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("AWS CLI not available or not configured: %w", err)
	}

	// Parse the output to verify we have valid credentials
	var identity struct {
		Account string `json:"Account"`
		Arn     string `json:"Arn"`
		UserId  string `json:"UserId"`
	}
	if err := json.Unmarshal(output, &identity); err != nil {
		return nil, fmt.Errorf("failed to parse AWS CLI output: %w", err)
	}

	// AWS CLI handles credential resolution automatically
	// We need to get the actual credentials
	creds, err := a.getAWSCredsFromCLIConfig()
	if err != nil {
		return nil, err
	}

	return creds, nil
}

// getAWSCredsFromCLIConfig reads credentials from AWS CLI config files.
func (a *AWSAuthManager) getAWSCredsFromCLIConfig() (*AWSCredentials, error) {
	// Get the active profile
	profile := os.Getenv("AWS_PROFILE")
	if profile == "" {
		profile = "default"
	}

	// Read credentials file
	home := storage.UserHomeDir()
	if home == "" {
		return nil, fmt.Errorf("operator home directory is unavailable")
	}

	credsPath := home + "/.aws/credentials"
	credsData, err := os.ReadFile(credsPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read AWS credentials file: %w", err)
	}

	// Parse the credentials file (simple INI format)
	creds, err := parseAWSCreds(string(credsData), profile)
	if err != nil {
		return nil, err
	}

	return creds, nil
}

// parseAWSCreds parses AWS credentials file in INI format.
func parseAWSCreds(data string, profile string) (*AWSCredentials, error) {
	lines := strings.Split(data, "\n")
	currentProfile := ""
	creds := &AWSCredentials{}

	for _, line := range lines {
		line = strings.TrimSpace(line)

		// Skip empty lines and comments
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}

		// Check for profile header
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			currentProfile = strings.Trim(line, "[]")
			// Handle [profile name] format
			currentProfile = strings.TrimPrefix(currentProfile, "profile ")
			continue
		}

		// Parse key=value
		if currentProfile == profile {
			parts := strings.SplitN(line, "=", 2)
			if len(parts) != 2 {
				continue
			}
			key := strings.TrimSpace(parts[0])
			value := strings.TrimSpace(parts[1])

			switch key {
			case "aws_access_key_id":
				creds.AccessKeyID = value
			case "aws_secret_access_key":
				creds.SecretAccessKey = value
			case "aws_session_token":
				creds.SessionToken = value
			}
		}
	}

	if creds.AccessKeyID == "" || creds.SecretAccessKey == "" {
		return nil, fmt.Errorf("no credentials found for profile %s", profile)
	}

	return creds, nil
}

// CheckSTSCallerIdentity verifies AWS credentials by calling STS GetCallerIdentity.
func (a *AWSAuthManager) CheckSTSCallerIdentity(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "aws", "sts", "get-caller-identity", "--output", "json")
	output, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("failed to verify AWS credentials: %w", err)
	}

	var identity struct {
		Account string `json:"Account"`
		Arn     string `json:"Arn"`
		UserId  string `json:"UserId"`
	}
	if err := json.Unmarshal(output, &identity); err != nil {
		return fmt.Errorf("failed to parse STS response: %w", err)
	}

	return nil
}

// ClearCache clears the cached credentials.
func (a *AWSAuthManager) ClearCache() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.credentials = nil
	a.lastRefresh = time.Time{}
}

// BedrockBaseURL returns the AWS Bedrock runtime endpoint for the selected model.
// BedrockBaseURL returns the Bedrock Runtime Anthropic Messages API base URL.
// AWS exposes the Messages API at https://bedrock-runtime.<region>.amazonaws.com/anthropic
// (the provider appends /v1/messages); the legacy root + /messages path was
// invalid.
func BedrockBaseURL(model string) string {
	region := BedrockRegion(model)
	return fmt.Sprintf("https://bedrock-runtime.%s.amazonaws.com/anthropic", region)
}

// BedrockRegion returns the AWS region used for the selected model.
func BedrockRegion(model string) string {
	region := utils.GetAWSRegion()
	if model != "" && os.Getenv("ANTHROPIC_SMALL_FAST_MODEL_AWS_REGION") != "" {
		return os.Getenv("ANTHROPIC_SMALL_FAST_MODEL_AWS_REGION")
	}
	return region
}

// ValidateBedrockAuth verifies Bedrock authentication before any request is
// sent, so missing AWS credentials fail closed with a clear error instead of an
// unsigned request to the wrong endpoint.
func ValidateBedrockAuth(ctx context.Context, model string) error {
	if utils.IsEnvTruthy(os.Getenv("PWNTERM_SKIP_BEDROCK_AUTH")) {
		return nil
	}
	if strings.TrimSpace(os.Getenv("AWS_BEARER_TOKEN_BEDROCK")) != "" {
		return nil
	}
	creds, err := GetAWSAuthManager().RefreshAndGetAWSCredentials(ctx)
	if err != nil {
		return fmt.Errorf("bedrock authentication is not configured: %w (set AWS_BEARER_TOKEN_BEDROCK, AWS_ACCESS_KEY_ID+AWS_SECRET_ACCESS_KEY, AWS_PROFILE, or configure AWS CLI)", err)
	}
	if creds == nil || creds.AccessKeyID == "" || creds.SecretAccessKey == "" {
		return fmt.Errorf("bedrock authentication is not configured: no AWS SigV4 credentials available")
	}
	return nil
}

// ConfigureBedrockHeaders adds Bedrock authentication headers (bearer token or
// SigV4). Missing credentials return an error instead of sending unsigned
// requests.
func ConfigureBedrockHeaders(ctx context.Context, req *http.Request, model string) error {
	if utils.IsEnvTruthy(os.Getenv("PWNTERM_SKIP_BEDROCK_AUTH")) {
		return nil
	}
	if bearerToken := strings.TrimSpace(os.Getenv("AWS_BEARER_TOKEN_BEDROCK")); bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
		return nil
	}
	creds, err := GetAWSAuthManager().RefreshAndGetAWSCredentials(ctx)
	if err != nil {
		return fmt.Errorf("failed to get AWS credentials: %w", err)
	}
	if creds == nil || creds.AccessKeyID == "" || creds.SecretAccessKey == "" {
		return fmt.Errorf("no AWS SigV4 credentials available")
	}
	return NewAWSSigner(creds, BedrockRegion(model)).SignRequest(req)
}

// ResetAWSAuthCache clears cached AWS credentials (used by tests and after
// profile/credential changes).
func ResetAWSAuthCache() {
	if awsAuthManager != nil {
		awsAuthManager.mu.Lock()
		awsAuthManager.credentials = nil
		awsAuthManager.lastRefresh = time.Time{}
		awsAuthManager.mu.Unlock()
	}
}
