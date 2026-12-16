// Package settings stores the CLI configuration and provider profiles in
// <AUTOPENTEST_HOME>/config.json (mode 0600).
package settings

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"autopentest-go/internal/storage"
)

// Profile is one named model endpoint configuration.
type Profile struct {
	Provider    string `json:"provider"`
	BaseURL     string `json:"baseUrl,omitempty"`
	APIKey      string `json:"apiKey,omitempty"`
	Model       string `json:"model"`
	PromptStyle string `json:"promptStyle,omitempty"` // auto | aggressive | guarded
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
	// ContextChars is the provider-agnostic context budget in characters.
	// Automatic compaction triggers when system prompt + history exceed it.
	ContextChars int `json:"contextChars,omitempty"`
}

// Default returns the built-in defaults.
func Default() *Config {
	return &Config{
		Version:        1,
		Profiles:       map[string]Profile{},
		PromptStyle:    "auto",
		Workflow:       "attack",
		PermissionMode: "default",
		MaxTurns:       100,
		Language:       "",
		ContextChars:   300000,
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
	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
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
	if cfg.MaxTurns <= 0 {
		cfg.MaxTurns = 100
	}
	if cfg.ContextChars < 2000 {
		cfg.ContextChars = 300000
	}
	return cfg, nil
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
	cfg.Version = 1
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
	Provider     string
	BaseURL      string
	APIKey       string
	Model        string
	PromptStyle  string
	ProfileName  string
	ContextChars int
}

// Overrides are command-line flag values; empty/zero means unset.
type Overrides struct {
	Profile      string
	Provider     string
	BaseURL      string
	APIKey       string
	Model        string
	PromptStyle  string
	ContextChars int
}

// Resolve applies precedence overrides > environment > active profile > config.
func (c *Config) Resolve(ov Overrides) Effective {
	eff := Effective{PromptStyle: c.PromptStyle, ProfileName: c.ActiveProfile, ContextChars: c.ContextChars}
	if eff.ContextChars < 2000 {
		eff.ContextChars = 300000
	}

	profileName := strings.TrimSpace(ov.Profile)
	if profileName == "" {
		profileName = c.ActiveProfile
	}
	if profileName != "" {
		if p, ok := c.Profiles[profileName]; ok {
			eff.ProfileName = profileName
			eff.Provider = p.Provider
			eff.BaseURL = p.BaseURL
			eff.APIKey = p.APIKey
			eff.Model = p.Model
			if p.PromptStyle != "" {
				eff.PromptStyle = p.PromptStyle
			}
		}
	}

	// Environment layer.
	eff.Provider = firstNonEmpty(os.Getenv("API_PROVIDER"), os.Getenv("LLM_PROVIDER"), os.Getenv("AI_PROVIDER"), eff.Provider)
	eff.BaseURL = firstNonEmpty(eff.BaseURL, os.Getenv("OPENAI_BASE_URL"), os.Getenv("ANTHROPIC_BASE_URL"))
	eff.APIKey = firstNonEmpty(eff.APIKey, os.Getenv("OPENAI_API_KEY"), os.Getenv("ANTHROPIC_API_KEY"))
	eff.Model = firstNonEmpty(eff.Model, os.Getenv("AUTOPENTEST_MODEL"), os.Getenv("OPENAI_MODEL"))
	if envStyle := os.Getenv("AUTOPENTEST_PROMPT_STYLE"); envStyle != "" {
		eff.PromptStyle = envStyle
	}
	if parsed, err := strconv.Atoi(strings.TrimSpace(os.Getenv("AUTOPENTEST_CONTEXT_CHARS"))); err == nil && parsed >= 2000 {
		eff.ContextChars = parsed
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
	if ov.ContextChars > 0 {
		eff.ContextChars = ov.ContextChars
	}
	if eff.ContextChars < 2000 {
		eff.ContextChars = 300000
	}
	return eff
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
