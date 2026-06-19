package constants

import (
	"os"
)

// System prompt prefix types
type CLISyspromptPrefix string

const (
	DefaultPrefix             CLISyspromptPrefix = "You are AutoPentest Go, an AI-powered cybersecurity assistant for offensive security assessment and red team operations."
	AgentSDKAutoPentestPrefix CLISyspromptPrefix = "You are AutoPentest Go, an AI-powered cybersecurity assistant for offensive security assessment, running within the Agent SDK."
	AgentSDKPrefix            CLISyspromptPrefix = "You are an AI agent, built on the Agent SDK."
)

// CLISyspromptPrefixes contains all possible CLI sysprompt prefix values
var CLISyspromptPrefixes = map[CLISyspromptPrefix]bool{
	DefaultPrefix:             true,
	AgentSDKAutoPentestPrefix: true,
	AgentSDKPrefix:            true,
}

// GetCLISyspromptPrefix returns the appropriate CLI sysprompt prefix based on context
func GetCLISyspromptPrefix(isNonInteractive bool, hasAppendSystemPrompt bool) CLISyspromptPrefix {
	// For now, return default prefix
	// TODO: Add API provider check when vertex support is added
	if isNonInteractive {
		if hasAppendSystemPrompt {
			return AgentSDKAutoPentestPrefix
		}
		return AgentSDKPrefix
	}
	return DefaultPrefix
}

// SystemPromptDynamicBoundary is a marker separating static from dynamic content
const SystemPromptDynamicBoundary = "__SYSTEM_PROMPT_DYNAMIC_BOUNDARY__"

// GetAttributionHeader returns the attribution header for API requests
func GetAttributionHeader(fingerprint string) string {
	// Check if attribution header is enabled
	if isAttributionHeaderEnabled() {
		return ""
	}

	version := "1.0.0." + fingerprint // TODO: Use actual version
	entrypoint := getEnvOrDefault("AUTOPENTEST_ENTRYPOINT", "unknown")

	// TODO: Add native client attestation when supported
	// TODO: Add workload context when supported
	header := "x-anthropic-billing-header: cc_version=" + version + "; cc_entrypoint=" + entrypoint + ";"

	return header
}

func isAttributionHeaderEnabled() bool {
	// Check environment variable
	val := os.Getenv("AUTOPENTEST_ATTRIBUTION_HEADER")
	if val == "false" || val == "0" || val == "no" {
		return false
	}
	// TODO: Add GrowthBook feature flag check when implemented
	return true
}

// AutoPentestDocsMapURL is the URL for the AutoPentest Go docs map.
const AutoPentestDocsMapURL = "https://github.com/autopentest-go/autopentest-go"

// GetUnameSR returns OS type and release (similar to uname -sr)
func GetUnameSR() string {
	// TODO: Implement actual OS detection
	// For now, return a generic value
	return "Unknown OS"
}

// Helper function - uses getEnvOrDefault from oauth.go
