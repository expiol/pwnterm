package main

import (
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/expiol/pwnterm/internal/contextbudget"
	"github.com/expiol/pwnterm/internal/prompt"
	"github.com/expiol/pwnterm/internal/provider"
	"github.com/expiol/pwnterm/internal/settings"
	"github.com/expiol/pwnterm/internal/storage"
)

var (
	cfgProfile        string
	cfgProvider       string
	cfgBaseURL        string
	cfgAPIKey         string
	cfgModel          string
	cfgPromptStyle    string
	cfgWorkflow       string
	cfgPermission     string
	cfgMaxTurns       int
	cfgContextWindow  tokenCountValue
	cfgContextReserve tokenCountValue
	cfgKeepRecent     tokenCountValue
	cfgLanguage       string
	cfgActivate       bool
	cfgFallbacks      string
	cfgNoRetry        bool
	cfgRetryMax       int
	cfgRetryBase      int
	cfgRetryDelay     int
	cfgProvRetries    int
	cfgProxyURL       string
	cfgProxyLLM       bool
	cfgClearProxy     bool
)

var configCmd = &cobra.Command{
	Use:   "config",
	Short: "Manage CLI configuration and provider profiles",
}

var configShowCmd = &cobra.Command{
	Use:   "show",
	Short: "Show effective configuration (API keys masked)",
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := settings.Load()
		if err != nil {
			return err
		}
		prov, mod := resolveProviderAndModelFlags(providerFlag, modelFlag)
		if strings.TrimSpace(prov) != "" && !provider.IsKnownProvider(prov) {
			return fmt.Errorf("unknown provider %q; expected openai, anthropic, bedrock, vertex, foundry or a catalog provider ID", prov)
		}
		eff := cfg.Resolve(settings.Overrides{
			Profile: profileFlag, Provider: prov, BaseURL: baseURLFlag,
			APIKey: apiKeyFlag, Model: mod, PromptStyle: promptFlag,
			ContextWindow:        contextWindowFlag.value,
			ContextReserveTokens: contextReserveFlag.value,
			KeepRecentTokens:     keepRecentFlag.value,
		})
		if strings.TrimSpace(eff.Provider) != "" && !provider.IsKnownProvider(eff.Provider) {
			return fmt.Errorf("unknown provider %q in effective configuration; expected openai, anthropic, bedrock, vertex, foundry or a catalog provider ID", eff.Provider)
		}
		fmt.Printf("config file : %s\n", storage.Current().CLIConfigFile)
		fmt.Printf("profile     : %s\n", eff.ProfileName)
		fmt.Printf("provider    : %s\n", eff.Provider)
		fmt.Printf("provider id : %s\n", eff.ProviderID)
		fmt.Printf("category    : %s\n", provider.Classify(eff.ProviderID, eff.BaseURL, eff.Model))
		fmt.Printf("model       : %s\n", eff.Model)
		fmt.Printf("base URL    : %s\n", eff.BaseURL)
		fmt.Printf("API key     : %s\n", settings.MaskKey(eff.APIKey))
		fmt.Printf("prompt style: %s\n", eff.PromptStyle)
		fmt.Printf("workflow    : %s\n", cfg.Workflow)
		fmt.Printf("permission  : %s\n", cfg.PermissionMode)
		if cfg.MaxTurns <= 0 {
			fmt.Println("max turns   : unlimited")
		} else {
			fmt.Printf("max turns   : %d\n", cfg.MaxTurns)
		}
		fmt.Printf("context     : %s tokens window (%s), auto-compact at %s, reserve %s, keep recent %s\n",
			contextbudget.FormatTokens(eff.ContextWindow), eff.ContextWindowSource,
			contextbudget.FormatTokens(eff.ContextWindow-eff.ContextReserveTokens),
			contextbudget.FormatTokens(eff.ContextReserveTokens), contextbudget.FormatTokens(eff.KeepRecentTokens))
		if strings.TrimSpace(cfg.Proxy.URL) == "" {
			fmt.Println("proxy       : direct (unpinned)")
		} else {
			fmt.Printf("proxy       : %s (include_llm=%v, fail-closed)\n", maskProxyURL(cfg.Proxy.URL), cfg.Proxy.IncludeLLM)
		}
		fmt.Printf("fallbacks   : %s\n", strings.Join(eff.Fallbacks, ", "))
		if eff.Retry.Disabled {
			fmt.Printf("retry       : disabled (provider retries=%d)\n", eff.Retry.ProviderMaxRetries)
		} else {
			fmt.Printf("retry       : max=%d base=%dms max_delay=%dms provider_retries=%d\n",
				eff.Retry.MaxRetries, eff.Retry.BaseDelayMs, eff.Retry.MaxAgentDelayMs, eff.Retry.ProviderMaxRetries)
		}
		names := cfg.ProfileNames()
		if len(names) > 0 {
			fmt.Println("profiles    :")
			for _, name := range names {
				p := cfg.Profiles[name]
				mark := ""
				if name == cfg.ActiveProfile {
					mark = " (active)"
				}
				fmt.Printf("  - %s%s: %s / %s @ %s, key=%s, fallbacks=%s\n", name, mark, profileProviderLabel(p), p.Model, p.BaseURL, settings.MaskKey(p.APIKey), strings.Join(p.Fallbacks, ","))
			}
		}
		return nil
	},
}

var configSetCmd = &cobra.Command{
	Use:   "set",
	Short: "Update global settings and/or a provider profile",
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := settings.Load()
		if err != nil {
			return err
		}
		changed := false
		if cmd.Flags().Changed("provider") {
			raw := strings.TrimSpace(cfgProvider)
			if raw != "" && !provider.IsKnownProvider(raw) {
				return fmt.Errorf("unknown provider %q; expected openai, anthropic, bedrock, vertex, foundry or a catalog provider ID", raw)
			}
		}
		if cmd.Flags().Changed("prompt-style") {
			raw := strings.ToLower(strings.TrimSpace(cfgPromptStyle))
			if raw != "" && raw != "auto" && prompt.NormalizeStyle(raw) == prompt.StyleAuto {
				return fmt.Errorf("unknown prompt style %q; expected auto, aggressive, relaxed or guarded", cfgPromptStyle)
			}
		}
		if cmd.Flags().Changed("workflow") {
			raw := strings.ToLower(strings.TrimSpace(cfgWorkflow))
			if _, ok := prompt.WorkflowModes[raw]; !ok {
				return fmt.Errorf("unknown workflow %q; expected attack, recon, audit, analysis or report", cfgWorkflow)
			}
		}
		if cmd.Flags().Changed("permission-mode") {
			switch strings.ToLower(strings.TrimSpace(cfgPermission)) {
			case "default", "acceptedits", "accept-edits", "bypasspermissions", "bypass-permissions", "yolo", "dontask", "dont-ask", "plan":
			default:
				return fmt.Errorf("unknown permission mode %q; expected default, acceptEdits, bypassPermissions, plan or dontAsk", cfgPermission)
			}
		}

		if cmd.Flags().Changed("prompt-style") {
			cfg.PromptStyle = strings.ToLower(strings.TrimSpace(cfgPromptStyle))
			changed = true
		}
		if cmd.Flags().Changed("workflow") {
			cfg.Workflow = strings.ToLower(strings.TrimSpace(cfgWorkflow))
			changed = true
		}
		if cmd.Flags().Changed("permission-mode") {
			cfg.PermissionMode = strings.TrimSpace(cfgPermission)
			changed = true
		}
		if cmd.Flags().Changed("max-turns") {
			if cfgMaxTurns < 0 {
				return fmt.Errorf("--max-turns must be >= 0 (0 = unlimited)")
			}
			cfg.MaxTurns = cfgMaxTurns
			changed = true
		}
		if cmd.Flags().Changed("context-window") {
			if cfgContextWindow.value > 0 && cfgContextWindow.value < contextbudget.MinWindowTokens {
				return fmt.Errorf("--context-window must be auto or at least %d tokens", contextbudget.MinWindowTokens)
			}
			cfg.ContextWindow = cfgContextWindow.value
			changed = true
		}
		if cmd.Flags().Changed("context-reserve-tokens") {
			if cfgContextReserve.value < 0 {
				return fmt.Errorf("--context-reserve-tokens must be >= 0")
			}
			cfg.ContextReserveTokens = cfgContextReserve.value
			changed = true
		}
		if cmd.Flags().Changed("keep-recent-tokens") {
			if cfgKeepRecent.value < 0 {
				return fmt.Errorf("--keep-recent-tokens must be >= 0")
			}
			cfg.KeepRecentTokens = cfgKeepRecent.value
			changed = true
		}
		if cmd.Flags().Changed("language") {
			cfg.Language = strings.TrimSpace(cfgLanguage)
			changed = true
		}
		if cmd.Flags().Changed("no-retry") {
			cfg.Retry.Disabled = cfgNoRetry
			changed = true
		}
		if cmd.Flags().Changed("retry-max") {
			if cfgRetryMax < 0 {
				return fmt.Errorf("--retry-max must be >= 0")
			}
			if cfgRetryMax == 0 {
				cfg.Retry.Disabled = true
			} else {
				cfg.Retry.Disabled = false
				cfg.Retry.MaxRetries = cfgRetryMax
			}
			changed = true
		}
		if cmd.Flags().Changed("retry-base-ms") {
			if cfgRetryBase < 0 {
				return fmt.Errorf("--retry-base-ms must be >= 0")
			}
			cfg.Retry.BaseDelayMs = cfgRetryBase
			changed = true
		}
		if cmd.Flags().Changed("retry-max-delay-ms") {
			if cfgRetryDelay < 0 {
				return fmt.Errorf("--retry-max-delay-ms must be >= 0")
			}
			cfg.Retry.MaxAgentDelayMs = cfgRetryDelay
			changed = true
		}
		if cmd.Flags().Changed("provider-retries") {
			if cfgProvRetries < 0 {
				return fmt.Errorf("--provider-retries must be >= 0")
			}
			cfg.Retry.ProviderMaxRetries = cfgProvRetries
			changed = true
		}
		if cfgClearProxy {
			cfg.Proxy = settings.ProxySettings{}
			changed = true
		} else {
			if cmd.Flags().Changed("proxy") {
				rawProxy := strings.TrimSpace(cfgProxyURL)
				if rawProxy == "" || strings.EqualFold(rawProxy, "off") || strings.EqualFold(rawProxy, "clear") || strings.EqualFold(rawProxy, "none") {
					cfg.Proxy = settings.ProxySettings{}
				} else {
					parsed, perr := url.Parse(rawProxy)
					if perr != nil || parsed.Host == "" {
						return fmt.Errorf("invalid --proxy URL %q; expected socks5://host:port or http(s)://host:port", rawProxy)
					}
					switch strings.ToLower(parsed.Scheme) {
					case "socks5", "socks5h", "http", "https":
					default:
						return fmt.Errorf("unsupported --proxy scheme %q; expected socks5, socks5h, http or https", parsed.Scheme)
					}
					cfg.Proxy.URL = rawProxy
				}
				changed = true
			}
			if cmd.Flags().Changed("proxy-llm") {
				cfg.Proxy.IncludeLLM = cfgProxyLLM
				changed = true
			}
		}

		profileTouched := cmd.Flags().Changed("provider") || cmd.Flags().Changed("base-url") ||
			cmd.Flags().Changed("api-key") || cmd.Flags().Changed("model") ||
			cmd.Flags().Changed("profile") || cmd.Flags().Changed("fallbacks") || cfgActivate
		if profileTouched {
			name := strings.TrimSpace(cfgProfile)
			if name == "" {
				name = cfg.ActiveProfile
			}
			if name == "" {
				name = "default"
			}
			p, exists := cfg.Profiles[name]
			if !exists && (cfgProvider == "" || cfgModel == "") {
				return fmt.Errorf("new profile %q requires --provider and --model", name)
			}
			if cmd.Flags().Changed("provider") {
				p.Provider = strings.TrimSpace(cfgProvider)
			}
			if cmd.Flags().Changed("base-url") {
				p.BaseURL = strings.TrimSpace(cfgBaseURL)
			}
			if cmd.Flags().Changed("api-key") {
				p.APIKey = strings.TrimSpace(cfgAPIKey)
			}
			if cmd.Flags().Changed("model") {
				p.Model = strings.TrimSpace(cfgModel)
			}
			if cmd.Flags().Changed("prompt-style") {
				p.PromptStyle = strings.ToLower(strings.TrimSpace(cfgPromptStyle))
			}
			if cmd.Flags().Changed("fallbacks") {
				p.Fallbacks = nil
				for _, part := range strings.Split(cfgFallbacks, ",") {
					if item := strings.TrimSpace(part); item != "" {
						p.Fallbacks = append(p.Fallbacks, item)
					}
				}
			}
			if err := cfg.SetProfile(name, p, cfgActivate || cfg.ActiveProfile == ""); err != nil {
				return err
			}
			changed = true
		}
		if !changed {
			return fmt.Errorf("nothing to change; provide flags (see `pwnterm config set --help`)")
		}
		if err := settings.Save(cfg); err != nil {
			return err
		}
		fmt.Println("configuration saved.")
		return nil
	},
}

var configUseCmd = &cobra.Command{
	Use:   "use <profile>",
	Short: "Activate a saved profile",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := settings.Load()
		if err != nil {
			return err
		}
		if _, ok := cfg.Profiles[args[0]]; !ok {
			return fmt.Errorf("profile %q does not exist", args[0])
		}
		cfg.ActiveProfile = args[0]
		if err := settings.Save(cfg); err != nil {
			return err
		}
		fmt.Printf("active profile: %s\n", args[0])
		return nil
	},
}

var configProfilesCmd = &cobra.Command{
	Use:   "profiles",
	Short: "List saved profiles",
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := settings.Load()
		if err != nil {
			return err
		}
		if len(cfg.Profiles) == 0 {
			fmt.Println("No profiles configured.")
			return nil
		}
		for _, name := range cfg.ProfileNames() {
			p := cfg.Profiles[name]
			mark := ""
			if name == cfg.ActiveProfile {
				mark = " (active)"
			}
			fmt.Printf("- %s%s: %s / %s @ %s, prompt=%s, key=%s\n", name, mark, profileProviderLabel(p), p.Model, p.BaseURL, p.PromptStyle, settings.MaskKey(p.APIKey))
		}
		return nil
	},
}

var configDeleteProfileCmd = &cobra.Command{
	Use:   "delete-profile <name>",
	Short: "Delete a saved profile",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := settings.Load()
		if err != nil {
			return err
		}
		if err := cfg.DeleteProfile(args[0]); err != nil {
			return err
		}
		if err := settings.Save(cfg); err != nil {
			return err
		}
		fmt.Printf("deleted profile %s\n", args[0])
		return nil
	},
}

var configPathCmd = &cobra.Command{
	Use:   "path",
	Short: "Print the config file path",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Println(storage.Current().CLIConfigFile)
	},
}

func initConfigCmd() {
	rootCmd.AddCommand(configCmd)
	configCmd.AddCommand(configShowCmd, configSetCmd, configUseCmd, configProfilesCmd, configDeleteProfileCmd, configPathCmd)

	f := configSetCmd.Flags()
	f.StringVar(&cfgProfile, "profile", "", "profile name to create or update")
	f.StringVar(&cfgProvider, "provider", "", "provider (anthropic, openai, bedrock, vertex, foundry)")
	f.StringVar(&cfgBaseURL, "base-url", "", "provider base URL")
	f.StringVar(&cfgAPIKey, "api-key", "", "provider API key")
	f.StringVar(&cfgModel, "model", "", "model id")
	f.StringVar(&cfgPromptStyle, "prompt-style", "", "prompt style: auto | aggressive | relaxed | guarded")
	f.StringVar(&cfgWorkflow, "workflow", "", "workflow: attack | recon | audit | analysis | report")
	f.StringVar(&cfgPermission, "permission-mode", "", "permission mode")
	f.IntVar(&cfgMaxTurns, "max-turns", 0, "default max turns")
	f.Var(&cfgContextWindow, "context-window", "context window in tokens (e.g. 300k, 1m, auto)")
	f.Var(&cfgContextReserve, "context-reserve-tokens", "tokens reserved for model response (default 16384)")
	f.Var(&cfgKeepRecent, "keep-recent-tokens", "recent tokens kept during compaction (default 20000)")
	f.StringVar(&cfgLanguage, "language", "", "preferred response language")
	f.BoolVar(&cfgActivate, "default", false, "make the profile active")
	f.StringVar(&cfgFallbacks, "fallbacks", "", "comma-separated fallback profile names")
	f.BoolVar(&cfgNoRetry, "no-retry", false, "disable agent-level retries")
	f.IntVar(&cfgRetryMax, "retry-max", -1, "max agent retries (0 disables retries)")
	f.IntVar(&cfgRetryBase, "retry-base-ms", -1, "initial retry backoff in ms")
	f.IntVar(&cfgRetryDelay, "retry-max-delay-ms", -1, "max retry delay in ms")
	f.IntVar(&cfgProvRetries, "provider-retries", -1, "provider-level HTTP retries")
	f.StringVar(&cfgProxyURL, "proxy", "", "persist outbound egress proxy URL (socks5://, socks5h://, http://, https://; 'clear' to remove)")
	f.BoolVar(&cfgProxyLLM, "proxy-llm", false, "also route Model API (LLM) traffic through persisted --proxy")
	f.BoolVar(&cfgClearProxy, "clear-proxy", false, "remove persisted outbound proxy from config.json")
	_ = os.Stdout
}

func maskProxyURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.User == nil {
		return strings.TrimSpace(raw)
	}
	user := u.User.Username()
	if _, hasPass := u.User.Password(); hasPass {
		u.User = url.UserPassword(user, "***")
	}
	return u.String()
}

func profileProviderLabel(p settings.Profile) string {
	id := strings.TrimSpace(p.ProviderID)
	if id == "" {
		id = p.Provider
	}
	if p.Provider != "" && p.Provider != id {
		return fmt.Sprintf("%s (%s)", id, p.Provider)
	}
	return id
}
