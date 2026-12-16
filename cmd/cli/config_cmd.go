package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"autopentest-go/internal/settings"
	"autopentest-go/internal/storage"
)

var (
	cfgProfile     string
	cfgProvider    string
	cfgBaseURL     string
	cfgAPIKey      string
	cfgModel       string
	cfgPromptStyle string
	cfgWorkflow    string
	cfgPermission  string
	cfgMaxTurns    int
	cfgContext     int
	cfgLanguage    string
	cfgActivate    bool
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
		eff := cfg.Resolve(settings.Overrides{
			Profile: profileFlag, Provider: providerFlag, BaseURL: baseURLFlag,
			APIKey: apiKeyFlag, Model: modelFlag, PromptStyle: promptFlag,
			ContextChars: contextFlag,
		})
		fmt.Printf("config file : %s\n", storage.Current().CLIConfigFile)
		fmt.Printf("profile     : %s\n", eff.ProfileName)
		fmt.Printf("provider    : %s\n", eff.Provider)
		fmt.Printf("model       : %s\n", eff.Model)
		fmt.Printf("base URL    : %s\n", eff.BaseURL)
		fmt.Printf("API key     : %s\n", settings.MaskKey(eff.APIKey))
		fmt.Printf("prompt style: %s\n", eff.PromptStyle)
		fmt.Printf("workflow    : %s\n", cfg.Workflow)
		fmt.Printf("permission  : %s\n", cfg.PermissionMode)
		fmt.Printf("max turns   : %d\n", cfg.MaxTurns)
		fmt.Printf("context     : %d chars\n", eff.ContextChars)
		names := cfg.ProfileNames()
		if len(names) > 0 {
			fmt.Println("profiles    :")
			for _, name := range names {
				p := cfg.Profiles[name]
				mark := ""
				if name == cfg.ActiveProfile {
					mark = " (active)"
				}
				fmt.Printf("  - %s%s: %s / %s @ %s, key=%s\n", name, mark, p.Provider, p.Model, p.BaseURL, settings.MaskKey(p.APIKey))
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
			if cfgMaxTurns <= 0 {
				return fmt.Errorf("--max-turns must be positive")
			}
			cfg.MaxTurns = cfgMaxTurns
			changed = true
		}
		if cmd.Flags().Changed("context-chars") {
			if cfgContext < 2000 {
				return fmt.Errorf("--context-chars must be at least 2000")
			}
			cfg.ContextChars = cfgContext
			changed = true
		}
		if cmd.Flags().Changed("language") {
			cfg.Language = strings.TrimSpace(cfgLanguage)
			changed = true
		}

		profileTouched := cmd.Flags().Changed("provider") || cmd.Flags().Changed("base-url") ||
			cmd.Flags().Changed("api-key") || cmd.Flags().Changed("model") ||
			cmd.Flags().Changed("profile") || cfgActivate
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
			if err := cfg.SetProfile(name, p, cfgActivate || cfg.ActiveProfile == ""); err != nil {
				return err
			}
			changed = true
		}
		if !changed {
			return fmt.Errorf("nothing to change; provide flags (see `autopentest config set --help`)")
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
			fmt.Printf("- %s%s: %s / %s @ %s, prompt=%s, key=%s\n", name, mark, p.Provider, p.Model, p.BaseURL, p.PromptStyle, settings.MaskKey(p.APIKey))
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
	f.StringVar(&cfgPromptStyle, "prompt-style", "", "prompt style: auto | aggressive | guarded")
	f.StringVar(&cfgWorkflow, "workflow", "", "workflow: attack | recon | audit | analysis | report")
	f.StringVar(&cfgPermission, "permission-mode", "", "permission mode")
	f.IntVar(&cfgMaxTurns, "max-turns", 0, "default max turns")
	f.IntVar(&cfgContext, "context-chars", 0, "context budget in characters (default 300000)")
	f.StringVar(&cfgLanguage, "language", "", "preferred response language")
	f.BoolVar(&cfgActivate, "default", false, "make the profile active")
	_ = os.Stdout
}
