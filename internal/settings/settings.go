// Package settings stores the CLI configuration and provider profiles in
// <PWNTERM_HOME>/config.json (mode 0600).
package settings

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/expiol/pwnterm/internal/contextbudget"
	"github.com/expiol/pwnterm/internal/provider"
	"github.com/expiol/pwnterm/internal/storage"
)

// Profile is one named model endpoint configuration.
type Profile struct {
	Provider    string   `json:"provider"`
	ProviderID  string   `json:"providerId,omitempty"` // catalog service id, e.g. deepseek, anthropic
	BaseURL     string   `json:"baseUrl,omitempty"`
	APIKey      string   `json:"apiKey,omitempty"`
	Model       string   `json:"model"`
	PromptStyle string   `json:"promptStyle,omitempty"` // auto | aggressive | relaxed | guarded
	Fallbacks   []string `json:"fallbacks,omitempty"`   // profile names tried in order on failure
}

// RetrySettings configures agent-level retry and provider-level retry.
// Defaults follow pi: 3 agent retries with 2s exponential backoff capped at
// 60s, and no provider-level retries so quota/usage errors surface promptly.
type RetrySettings struct {
	Disabled           bool `json:"disabled,omitempty"`
	MaxRetries         int  `json:"maxRetries,omitempty"`
	BaseDelayMs        int  `json:"baseDelayMs,omitempty"`
	MaxAgentDelayMs    int  `json:"maxAgentDelayMs,omitempty"`
	ProviderMaxRetries int  `json:"providerMaxRetries,omitempty"`
}

// DefaultRetrySettings returns pi-like retry defaults.
func DefaultRetrySettings() RetrySettings {
	return RetrySettings{
		Disabled:           false,
		MaxRetries:         3,
		BaseDelayMs:        2000,
		MaxAgentDelayMs:    60000,
		ProviderMaxRetries: 0,
	}
}

// ProxySettings optionally persists an outbound egress proxy across sessions
// when the operator explicitly saves it (session-only by default).
type ProxySettings struct {
	URL        string `json:"url,omitempty"`
	IncludeLLM bool   `json:"includeLlm,omitempty"`
}

// ProxyProfile is one operator-defined named outbound egress route for the
// v3.2 proxy-profile feature. Profiles are never created by the model: they
// live in the 0600 config.json and the agent may only select a profile by id.
//
// URL may reference environment variables as ${NAME}; references are resolved
// in memory at load time and the referenced variable names are stripped from
// every Bash/session/MCP child-process environment so the model cannot read
// the credentials through `env`.
//
// RemoteDNS opts a profile out of the default local DNS + ValidateDialIP guard
// (for upstreams that must resolve hostnames on the exit node). socks5h://
// always implies remote DNS. IncludeLLM is not supported in this slice and is
// rejected explicitly when true. AllowedTasks optionally restricts the profile
// to the listed task IDs / issue keys in addition to the task allowlist.
type ProxyProfile struct {
	URL          string   `json:"url"`
	RemoteDNS    bool     `json:"remoteDns,omitempty"`
	IncludeLLM   bool     `json:"includeLlm,omitempty"`
	AllowedTasks []string `json:"allowedTasks,omitempty"`
	Description  string   `json:"description,omitempty"`
}

// Config is the persisted CLI configuration.
type Config struct {
	Version         int                `json:"version"`
	ActiveProfile   string             `json:"activeProfile,omitempty"`
	Profiles        map[string]Profile `json:"profiles,omitempty"`
	PromptStyle     string             `json:"promptStyle,omitempty"`
	Workflow        string             `json:"workflow,omitempty"`
	PermissionMode  string             `json:"permissionMode,omitempty"`
	MaxTurns        int                `json:"maxTurns,omitempty"`
	Language        string             `json:"language,omitempty"`
	AutoInstallDeps bool               `json:"autoInstallDeps,omitempty"`
	// AutoUpdateCheck controls the silent TUI update hint / background cache
	// refresh. Nil means enabled (the default); set false to opt out, or use
	// PWNTERM_NO_UPDATE_CHECK=1 / PWNTERM_UPDATE_CHECK=0. Explicit /update
	// and `pwnterm update` always work regardless of this switch.
	AutoUpdateCheck *bool `json:"autoUpdateCheck,omitempty"`
	// Token-native context budgeting. ContextWindow is an optional model
	// context-window override in tokens; 0 means auto-detect from provider/model
	// metadata. Automatic compaction triggers at Window - ReserveTokens.
	ContextWindow        int           `json:"contextWindow,omitempty"`
	ContextReserveTokens int           `json:"contextReserveTokens,omitempty"`
	KeepRecentTokens     int           `json:"keepRecentTokens,omitempty"`
	Retry                RetrySettings `json:"retry,omitempty"`
	Proxy                ProxySettings `json:"proxy,omitempty"`
	// ProxyProfiles are operator-defined named egress profiles (v3.2). Empty
	// (or absent) keeps the v3.1 single-upstream behaviour unchanged.
	ProxyProfiles map[string]ProxyProfile `json:"proxyProfiles,omitempty"`
	// RoleProfiles maps execution roles ("planner", "challenger", "worker",
	// "subagent") to named profile keys in Profiles for role-tiered model routing.
	RoleProfiles map[string]string `json:"roleProfiles,omitempty"`
	// PerAgentMaxCostUSD caps estimated USD spend for a single agent/worker run
	// (0 = unlimited).
	PerAgentMaxCostUSD float64 `json:"perAgentMaxCostUsd,omitempty"`
}

// Canonical role names for Config.RoleProfiles.
const (
	RolePlanner    = "planner"
	RoleChallenger = "challenger"
	RoleWorker     = "worker"
	RoleSubagent   = "subagent"
)

// Default returns the built-in defaults.
func Default() *Config {
	return &Config{
		Version:              2,
		Profiles:             map[string]Profile{},
		PromptStyle:          "auto",
		Workflow:             "attack",
		PermissionMode:       "default",
		MaxTurns:             0,
		Language:             "",
		ContextWindow:        0,
		ContextReserveTokens: contextbudget.DefaultReserveTokens,
		KeepRecentTokens:     contextbudget.DefaultKeepRecentTokens,
		Retry:                DefaultRetrySettings(),
	}
}

// Load reads config.json, returning defaults when it does not exist yet.
func Load() (*Config, error) {
	cfg := Default()
	path := storage.Current().CLIConfigFile
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return cfg, nil
	}
	// v1 configs stored contextChars (characters). Migrate that budget 1:1 into
	// the new token window so existing operators keep an explicit limit; the
	// token estimator and model metadata take over when no override is present.
	type configAlias Config
	var wire struct {
		*configAlias
		LegacyContextChars *int `json:"contextChars,omitempty"`
	}
	wire.configAlias = (*configAlias)(cfg)
	if err := json.Unmarshal(data, &wire); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if cfg.ContextWindow == 0 && wire.LegacyContextChars != nil && *wire.LegacyContextChars > 0 {
		// Migrate a legacy character budget 1:1 only when it fits the model's
		// token window. A 2.2M-char budget, for example, must not become a 2.2M
		// token budget that lets a 1M-token model overflow before compaction;
		// for oversized legacy values fall back to auto model metadata instead.
		legacy := *wire.LegacyContextChars
		if legacy <= legacyAutoWindow(cfg) {
			cfg.ContextWindow = legacy
		}
	}
	cfg.Version = 2
	if cfg.Profiles == nil {
		cfg.Profiles = map[string]Profile{}
	}
	if cfg.PromptStyle == "" {
		cfg.PromptStyle = "auto"
	}
	if cfg.Workflow == "" {
		cfg.Workflow = "attack"
	}
	if cfg.PermissionMode == "" {
		cfg.PermissionMode = "default"
	}
	if cfg.MaxTurns < 0 {
		cfg.MaxTurns = 0
	}
	if cfg.ContextWindow < 0 {
		cfg.ContextWindow = 0
	}
	if cfg.ContextReserveTokens < 0 {
		cfg.ContextReserveTokens = 0
	}
	if cfg.KeepRecentTokens < 0 {
		cfg.KeepRecentTokens = 0
	}
	if cfg.Retry.MaxRetries <= 0 {
		cfg.Retry.MaxRetries = 3
	}
	if cfg.Retry.BaseDelayMs <= 0 {
		cfg.Retry.BaseDelayMs = 2000
	}
	if cfg.Retry.MaxAgentDelayMs <= 0 {
		cfg.Retry.MaxAgentDelayMs = 60000
	}
	if cfg.Retry.ProviderMaxRetries < 0 {
		cfg.Retry.ProviderMaxRetries = 0
	}
	if cfg.PerAgentMaxCostUSD < 0 {
		cfg.PerAgentMaxCostUSD = 0
	}
	if len(cfg.RoleProfiles) > 0 {
		cleaned := make(map[string]string, len(cfg.RoleProfiles))
		for role, prof := range cfg.RoleProfiles {
			r := strings.ToLower(strings.TrimSpace(role))
			p := strings.TrimSpace(prof)
			if r != "" && p != "" {
				cleaned[r] = p
			}
		}
		if len(cleaned) == 0 {
			cfg.RoleProfiles = nil
		} else {
			cfg.RoleProfiles = cleaned
		}
	}
	return cfg, nil
}

var proxyProfileEnvRefRE = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// ValidateProxyProfileID enforces the stable, shell-safe profile identifier
// format used in tool parameters, audit records and /proxy commands.
func ValidateProxyProfileID(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return fmt.Errorf("proxy profile id is required")
	}
	if len(name) > 64 {
		return fmt.Errorf("proxy profile id %q is too long (max 64 characters)", name)
	}
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			continue
		}
		return fmt.Errorf("proxy profile id %q must contain only lowercase letters, digits, '-' or '_'", name)
	}
	return nil
}

// ProxyProfileEnvRefs returns the sorted unique ${ENV} variable names
// referenced by a raw profile URL. Loading never echoes the URL.
func ProxyProfileEnvRefs(rawURL string) []string {
	seen := map[string]bool{}
	var out []string
	for _, match := range proxyProfileEnvRefRE.FindAllStringSubmatch(rawURL, -1) {
		name := match[1]
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// ResolveProxyProfileEnv expands ${ENV} references in a raw profile URL using
// getenv. Missing or empty variables are an explicit error (never expanded to
// an empty string that could silently alter the proxy endpoint).
func ResolveProxyProfileEnv(rawURL string, getenv func(string) string) (string, []string, error) {
	refs := ProxyProfileEnvRefs(rawURL)
	if getenv == nil {
		getenv = os.Getenv
	}
	var missing []string
	for _, name := range refs {
		if strings.TrimSpace(getenv(name)) == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return "", refs, fmt.Errorf("proxy profile references unset environment variable(s): %s", strings.Join(missing, ", "))
	}
	resolved := proxyProfileEnvRefRE.ReplaceAllStringFunc(rawURL, func(match string) string {
		name := match[2 : len(match)-1]
		return getenv(name)
	})
	return resolved, refs, nil
}

// ProxyProfileNames returns sorted configured profile ids.
func (c *Config) ProxyProfileNames() []string {
	if c == nil {
		return nil
	}
	names := make([]string, 0, len(c.ProxyProfiles))
	for name := range c.ProxyProfiles {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Save writes config.json with private permissions.
func Save(cfg *Config) error {
	layout := storage.Current()
	if err := layout.Ensure(); err != nil {
		return err
	}
	if cfg.Profiles == nil {
		cfg.Profiles = map[string]Profile{}
	}
	cfg.Version = 2
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(layout.CLIConfigFile, append(data, '\n'), 0o600); err != nil {
		return err
	}
	// Best-effort tighten permissions on pre-existing files.
	_ = os.Chmod(layout.CLIConfigFile, 0o600)
	return nil
}

// ProfileNames returns sorted profile names.
func (c *Config) ProfileNames() []string {
	names := make([]string, 0, len(c.Profiles))
	for name := range c.Profiles {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Active returns the active profile, if present.
func (c *Config) Active() (string, Profile, bool) {
	name := strings.TrimSpace(c.ActiveProfile)
	if name == "" {
		return "", Profile{}, false
	}
	p, ok := c.Profiles[name]
	return name, p, ok
}

// ProfileForRole returns the configured profile name for role ("planner",
// "challenger", "worker", "subagent") when present in Profiles, or "" to fall
// back to the default active profile.
func (c *Config) ProfileForRole(role string) string {
	if c == nil || len(c.RoleProfiles) == 0 {
		return ""
	}
	key := strings.ToLower(strings.TrimSpace(role))
	if key == "" {
		return ""
	}
	profName := strings.TrimSpace(c.RoleProfiles[key])
	if profName == "" {
		for k, v := range c.RoleProfiles {
			if strings.EqualFold(strings.TrimSpace(k), key) {
				profName = strings.TrimSpace(v)
				break
			}
		}
	}
	if profName == "" {
		return ""
	}
	if _, ok := c.Profiles[profName]; !ok {
		return ""
	}
	return profName
}

// ResolveForRole resolves effective connection settings for a specific role,
// falling back to Resolve(ov) when no role profile is configured or when
// ov.Profile explicitly overrides it.
func (c *Config) ResolveForRole(role string, ov Overrides) Effective {
	if strings.TrimSpace(ov.Profile) == "" {
		if prof := c.ProfileForRole(role); prof != "" {
			ov.Profile = prof
		}
	}
	return c.Resolve(ov)
}

// SetProfile stores a profile and optionally makes it active.
func (c *Config) SetProfile(name string, p Profile, activate bool) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return fmt.Errorf("profile name is required")
	}
	if strings.ContainsAny(name, " \t\n") {
		return fmt.Errorf("profile name must not contain whitespace")
	}
	if c.Profiles == nil {
		c.Profiles = map[string]Profile{}
	}
	c.Profiles[name] = p
	if activate || c.ActiveProfile == "" {
		c.ActiveProfile = name
	}
	return nil
}

// DeleteProfile removes a profile and clears active selection if needed.
func (c *Config) DeleteProfile(name string) error {
	name = strings.TrimSpace(name)
	if _, ok := c.Profiles[name]; !ok {
		return fmt.Errorf("profile %q does not exist", name)
	}
	delete(c.Profiles, name)
	if c.ActiveProfile == name {
		c.ActiveProfile = ""
	}
	return nil
}

// Effective is the fully resolved runtime connection setting.
type Effective struct {
	Provider             string
	ProviderID           string
	Category             string
	BaseURL              string
	APIKey               string
	Model                string
	PromptStyle          string
	ProfileName          string
	ContextWindow        int
	ContextWindowSource  string
	ContextReserveTokens int
	KeepRecentTokens     int
	Fallbacks            []string
	Retry                RetrySettings
}

// Overrides are command-line flag values; empty/zero means unset.
type Overrides struct {
	Profile              string
	Provider             string
	BaseURL              string
	APIKey               string
	Model                string
	PromptStyle          string
	ContextWindow        int
	ContextReserveTokens int
	KeepRecentTokens     int
	Fallbacks            []string
	Retry                *RetrySettings
}

// Resolve applies precedence overrides > environment > active profile > config.
func (c *Config) Resolve(ov Overrides) Effective {
	eff := Effective{
		PromptStyle:          c.PromptStyle,
		ProfileName:          c.ActiveProfile,
		ContextReserveTokens: c.ContextReserveTokens,
		KeepRecentTokens:     c.KeepRecentTokens,
		Retry:                c.Retry,
	}
	if eff.Retry.MaxRetries <= 0 {
		eff.Retry.MaxRetries = 3
	}
	if eff.Retry.BaseDelayMs <= 0 {
		eff.Retry.BaseDelayMs = 2000
	}
	if eff.Retry.MaxAgentDelayMs <= 0 {
		eff.Retry.MaxAgentDelayMs = 60000
	}

	profileName := strings.TrimSpace(ov.Profile)
	if profileName == "" {
		profileName = c.ActiveProfile
	}
	if profileName != "" {
		if p, ok := c.Profiles[profileName]; ok {
			eff.ProfileName = profileName
			eff.Provider = p.Provider
			eff.ProviderID = p.ProviderID
			eff.BaseURL = p.BaseURL
			eff.APIKey = p.APIKey
			eff.Model = p.Model
			eff.Fallbacks = append([]string(nil), p.Fallbacks...)
			if p.PromptStyle != "" {
				eff.PromptStyle = p.PromptStyle
			}
		}
	}

	// Environment layer.
	eff.Provider = firstNonEmpty(os.Getenv("API_PROVIDER"), os.Getenv("LLM_PROVIDER"), os.Getenv("AI_PROVIDER"), eff.Provider)
	eff.BaseURL = firstNonEmpty(eff.BaseURL, os.Getenv("OPENAI_BASE_URL"), os.Getenv("ANTHROPIC_BASE_URL"))
	// API keys are resolved only after the provider is known (see below): a
	// blanket OPENAI/ANTHROPIC fallback here sent one provider's key to another.
	eff.Model = firstNonEmpty(eff.Model, os.Getenv("PWNTERM_MODEL"), os.Getenv("OPENAI_MODEL"))
	if envStyle := os.Getenv("PWNTERM_PROMPT_STYLE"); envStyle != "" {
		eff.PromptStyle = envStyle
	}
	if raw := strings.TrimSpace(os.Getenv("PWNTERM_FALLBACK_PROFILES")); raw != "" {
		eff.Fallbacks = splitCSV(raw)
	}

	// CLI flag layer.
	eff.Provider = firstNonEmpty(ov.Provider, eff.Provider)
	eff.BaseURL = firstNonEmpty(ov.BaseURL, eff.BaseURL)
	eff.APIKey = firstNonEmpty(ov.APIKey, eff.APIKey)
	eff.Model = firstNonEmpty(ov.Model, eff.Model)
	eff.PromptStyle = firstNonEmpty(ov.PromptStyle, eff.PromptStyle)
	if eff.PromptStyle == "" {
		eff.PromptStyle = "auto"
	}
	if len(ov.Fallbacks) > 0 {
		eff.Fallbacks = append([]string(nil), ov.Fallbacks...)
	}
	if ov.Retry != nil {
		eff.Retry = *ov.Retry
	}
	if eff.Retry.MaxRetries < 0 {
		eff.Retry.MaxRetries = 0
	}
	if eff.Retry.BaseDelayMs < 0 {
		eff.Retry.BaseDelayMs = 2000
	}
	if eff.Retry.MaxAgentDelayMs < 0 {
		eff.Retry.MaxAgentDelayMs = 60000
	}
	// Retry environment overrides.
	if v := strings.TrimSpace(os.Getenv("PWNTERM_RETRY_MAX")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			eff.Retry.MaxRetries = n
		}
	}
	if v := strings.TrimSpace(os.Getenv("PWNTERM_RETRY_BASE_DELAY_MS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			eff.Retry.BaseDelayMs = n
		}
	}
	if v := strings.TrimSpace(os.Getenv("PWNTERM_RETRY_MAX_DELAY_MS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			eff.Retry.MaxAgentDelayMs = n
		}
	}
	if v := strings.TrimSpace(os.Getenv("PWNTERM_PROVIDER_MAX_RETRIES")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			eff.Retry.ProviderMaxRetries = n
		}
	}
	if truthy(os.Getenv("PWNTERM_NO_RETRY")) || truthy(os.Getenv("PWNTERM_RETRY_DISABLED")) {
		eff.Retry.Disabled = true
	}

	// If no provider was selected explicitly, infer one in this order:
	//   1. an explicit base URL (custom/local/China endpoints are authoritative);
	//   2. the bare model family (gpt-* -> openai, claude-* -> anthropic,
	//      qwen* -> dashscope, deepseek* -> deepseek, ...);
	//   3. environment API keys (generic first, then provider-specific).
	// A bare model therefore never silently lands on an unrelated provider.
	if eff.Provider == "" {
		if strings.TrimSpace(eff.BaseURL) != "" {
			inferred := provider.InferID("", "", eff.BaseURL, eff.Model)
			if spec, ok := provider.Lookup(inferred); ok {
				eff.Provider = spec.APIProvider
				eff.ProviderID = spec.ID
				if eff.BaseURL == "" {
					eff.BaseURL = spec.BaseURL
				}
				if eff.Model == "" {
					eff.Model = spec.DefaultModel
				}
			} else if strings.Contains(strings.ToLower(eff.BaseURL), "anthropic") || strings.HasPrefix(strings.ToLower(eff.Model), "claude") {
				eff.Provider = "anthropic"
			} else {
				eff.Provider = "openai"
			}
		} else if strings.TrimSpace(eff.Model) != "" {
			if spec, ok := provider.ModelProvider(eff.Model); ok {
				eff.Provider = spec.APIProvider
				eff.ProviderID = spec.ID
				if eff.BaseURL == "" {
					eff.BaseURL = spec.BaseURL
				}
			}
		}
		if eff.Provider == "" {
			switch {
			case strings.TrimSpace(os.Getenv("OPENAI_API_KEY")) != "":
				eff.Provider = "openai"
			case strings.TrimSpace(os.Getenv("ANTHROPIC_API_KEY")) != "":
				eff.Provider = "anthropic"
			default:
				for _, spec := range provider.All() {
					if spec.KeyEnv == "" || spec.KeyEnv == "OPENAI_API_KEY" || spec.KeyEnv == "ANTHROPIC_API_KEY" {
						continue
					}
					if key := strings.TrimSpace(os.Getenv(spec.KeyEnv)); key != "" {
						eff.Provider = spec.APIProvider
						eff.ProviderID = spec.ID
						if eff.BaseURL == "" {
							eff.BaseURL = spec.BaseURL
						}
						if eff.Model == "" {
							eff.Model = spec.DefaultModel
						}
						break
					}
				}
			}
		}
	}

	// Resolve catalog providers (deepseek, moonshot, ...) into underlying API
	// protocol, default endpoint and default model before inference.
	rawProvider := strings.TrimSpace(eff.Provider)
	catalogID := strings.TrimSpace(eff.ProviderID)
	if catalogID == "" && rawProvider != "" {
		if spec, ok := provider.Lookup(rawProvider); ok {
			catalogID = spec.ID
			if spec.ID != "openai" && spec.ID != "anthropic" && spec.ID != "bedrock" && spec.ID != "vertex" && spec.ID != "foundry" {
				eff.Provider = spec.APIProvider
			}
		}
	}
	if spec, ok := provider.Lookup(catalogID); ok {
		eff.ProviderID = spec.ID
		if eff.BaseURL == "" {
			eff.BaseURL = spec.BaseURL
		}
		if eff.Model == "" {
			eff.Model = spec.DefaultModel
		}
	}
	eff.ProviderID = provider.InferID(eff.ProviderID, eff.Provider, eff.BaseURL, eff.Model)
	spec, specOK := provider.Lookup(eff.ProviderID)
	if specOK {
		if eff.BaseURL == "" {
			eff.BaseURL = spec.BaseURL
		}
		if eff.Model == "" {
			eff.Model = spec.DefaultModel
		}
	}
	// Resolve the API key for the *selected* provider only. Never reuse an
	// unrelated provider's key (e.g. an Anthropic key for OpenAI/DeepSeek).
	// Bedrock/Vertex use their SDK credential chains and stay keyless here.
	if eff.APIKey == "" {
		switch {
		case specOK && (spec.ID == "bedrock" || spec.ID == "vertex"):
			// Cloud credential chain (AWS SigV4/bearer, Google ADC/token).
		case specOK && spec.KeyEnv != "" && spec.KeyEnv != "OPENAI_API_KEY" && spec.KeyEnv != "ANTHROPIC_API_KEY":
			eff.APIKey = strings.TrimSpace(os.Getenv(spec.KeyEnv))
		case specOK && spec.KeyEnv != "":
			eff.APIKey = strings.TrimSpace(os.Getenv(spec.KeyEnv))
		default:
			switch strings.ToLower(strings.TrimSpace(eff.Provider)) {
			case "openai":
				eff.APIKey = strings.TrimSpace(os.Getenv("OPENAI_API_KEY"))
			case "anthropic":
				eff.APIKey = strings.TrimSpace(os.Getenv("ANTHROPIC_API_KEY"))
			case "foundry":
				eff.APIKey = strings.TrimSpace(os.Getenv("ANTHROPIC_FOUNDRY_API_KEY"))
			}
		}
	}
	eff.Category = string(provider.Classify(eff.ProviderID, eff.BaseURL, eff.Model))
	if eff.Retry.Disabled {
		eff.Retry.MaxRetries = 0
		eff.Retry.ProviderMaxRetries = 0
	}
	// Ensure effective provider is always a protocol understood by internal/api.
	if eff.Provider != "" {
		switch strings.ToLower(strings.TrimSpace(eff.Provider)) {
		case "openai", "anthropic", "bedrock", "vertex", "foundry":
		default:
			if spec, ok := provider.Lookup(eff.Provider); ok {
				eff.Provider = spec.APIProvider
			}
		}
	}

	// Token-native context budget resolution. Precedence for the window:
	// CLI override > env > config override > model/provider metadata.
	// Existing contextChars values are migrated to tokens by Load().
	autoWindow := provider.ContextWindowFor(eff.ProviderID, eff.BaseURL, eff.Model)
	window := c.ContextWindow
	windowSource := ""
	if window > 0 {
		windowSource = "config"
	}
	if v, ok := tokenEnv("PWNTERM_CONTEXT_WINDOW", "PWNTERM_CONTEXT_TOKENS"); ok {
		window = v
		windowSource = "env"
	} else if v, ok := tokenEnv("PWNTERM_CONTEXT_CHARS"); ok {
		// Deprecated character-budget env from v1.1.4: interpret the value as
		// a token window so existing shell scripts keep an explicit limit, but
		// never let a legacy char budget exceed the model token window.
		window = v
		windowSource = "env (legacy contextChars→tokens)"
		if autoWindow > 0 && window > autoWindow {
			window = autoWindow
			windowSource = "auto (legacy contextChars capped to model window)"
		}
	}
	if ov.ContextWindow > 0 {
		window = ov.ContextWindow
		windowSource = "flag"
	}
	if window <= 0 {
		window = autoWindow
		windowSource = "auto"
	}
	reserve := c.ContextReserveTokens
	if reserve <= 0 {
		reserve = contextbudget.DefaultReserveTokens
	}
	if v, ok := tokenEnv("PWNTERM_CONTEXT_RESERVE_TOKENS"); ok {
		reserve = v
	}
	if ov.ContextReserveTokens > 0 {
		reserve = ov.ContextReserveTokens
	}
	keepRecent := c.KeepRecentTokens
	if keepRecent <= 0 {
		keepRecent = contextbudget.DefaultKeepRecentTokens
	}
	if v, ok := tokenEnv("PWNTERM_KEEP_RECENT_TOKENS"); ok {
		keepRecent = v
	}
	if ov.KeepRecentTokens > 0 {
		keepRecent = ov.KeepRecentTokens
	}
	budget := contextbudget.Resolve(window, reserve, keepRecent)
	eff.ContextWindow = budget.Window
	eff.ContextWindowSource = windowSource
	eff.ContextReserveTokens = budget.Reserve
	eff.KeepRecentTokens = budget.KeepRecent
	return eff
}

func tokenEnv(names ...string) (int, bool) {
	for _, name := range names {
		raw := strings.TrimSpace(os.Getenv(name))
		if raw == "" {
			continue
		}
		if parsed, err := contextbudget.ParseTokens(raw); err == nil {
			return parsed, true
		}
	}
	return 0, false
}

// legacyAutoWindow estimates the model window from the active profile without
// applying CLI/env overrides. It is only used while migrating v1 contextChars.
func legacyAutoWindow(cfg *Config) int {
	profile, ok := cfg.Profiles[cfg.ActiveProfile]
	if !ok && len(cfg.Profiles) == 1 {
		for _, only := range cfg.Profiles {
			profile, ok = only, true
		}
	}
	if ok {
		providerID := profile.ProviderID
		if providerID == "" {
			providerID = profile.Provider
		}
		return provider.ContextWindowFor(providerID, profile.BaseURL, profile.Model)
	}
	return provider.ContextWindowFor("", "", "")
}

func splitCSV(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if item := strings.TrimSpace(part); item != "" {
			out = append(out, item)
		}
	}
	return out
}

func truthy(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

// MaskKey returns a display-safe API key.
func MaskKey(key string) string {
	key = strings.TrimSpace(key)
	if key == "" {
		return "(unset)"
	}
	if len(key) <= 8 {
		return strings.Repeat("*", len(key))
	}
	return key[:4] + "..." + key[len(key)-4:]
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
