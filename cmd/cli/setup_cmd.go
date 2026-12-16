package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"autopentest-go/internal/provider"
	"autopentest-go/internal/settings"
	"autopentest-go/internal/storage"
)

var (
	setupProvider    string
	setupAPIKey      string
	setupBaseURL     string
	setupModel       string
	setupProfile     string
	setupPromptStyle string
	setupFallbacks   string
	setupYes         bool
	setupList        bool
)

var setupCmd = &cobra.Command{
	Use:   "setup",
	Short: "Interactive onboarding: choose a provider, configure API key, model and profile",
	Long: `Configure AutoPentest for first use.

Run without flags for an interactive wizard that lists local, China/regional and
global hosted providers, asks for API key/model/base URL and saves an active
profile to ~/.autopentest-go/config.json (mode 0600).

Non-interactive example:
  autopentest setup --provider deepseek --api-key "$DEEPSEEK_API_KEY" --yes`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if setupList {
			printProviderCatalog()
			return nil
		}
		return runSetupWizard(setupOptions{
			Provider:    setupProvider,
			APIKey:      setupAPIKey,
			BaseURL:     setupBaseURL,
			Model:       setupModel,
			Profile:     setupProfile,
			PromptStyle: setupPromptStyle,
			Fallbacks:   setupFallbacks,
			Yes:         setupYes,
		}, os.Stdin, os.Stdout)
	},
}

type setupOptions struct {
	Provider    string
	APIKey      string
	BaseURL     string
	Model       string
	Profile     string
	PromptStyle string
	Fallbacks   string
	Yes         bool
}

func init() {
	rootCmd.AddCommand(setupCmd)
	f := setupCmd.Flags()
	f.StringVar(&setupProvider, "provider", "", "provider id or alias (deepseek, ollama, openai, claude, ...)")
	f.StringVar(&setupAPIKey, "api-key", "", "provider API key")
	f.StringVar(&setupBaseURL, "base-url", "", "override provider base URL")
	f.StringVar(&setupModel, "model", "", "override provider model")
	f.StringVar(&setupProfile, "profile", "", "profile name (default: provider id)")
	f.StringVar(&setupPromptStyle, "prompt-style", "", "prompt style: auto | aggressive | relaxed | guarded")
	f.StringVar(&setupFallbacks, "fallbacks", "", "comma-separated fallback profile names")
	f.BoolVarP(&setupYes, "yes", "y", false, "non-interactive when provider defaults are sufficient")
	f.BoolVar(&setupList, "list", false, "list supported providers and exit")
}

func printProviderCatalog() {
	printProviderCatalogTo(os.Stdout)
}

func runSetupWizard(opts setupOptions, in io.Reader, out io.Writer) error {
	cfg, err := settings.Load()
	if err != nil {
		return err
	}
	reader := bufio.NewReader(in)
	fmt.Fprintln(out, "AutoPentest setup — choose a provider (saved to your local config, mode 0600)")
	fmt.Fprintln(out)
	printProviderCatalogTo(out)
	fmt.Fprintln(out)

	specs := provider.All()
	// Non-interactive fast path: explicit provider with key/defaults or --yes.
	if opts.Provider != "" && (opts.Yes || opts.APIKey != "" || envKeyFor(opts.Provider) != "") {
		spec, ok := resolveProviderInput(opts.Provider)
		if !ok && opts.Provider != "custom" {
			return fmt.Errorf("unknown provider %q; run `autopentest setup --list`", opts.Provider)
		}
		baseURL := opts.BaseURL
		model := opts.Model
		if ok {
			if baseURL == "" {
				baseURL = spec.BaseURL
			}
			if model == "" {
				model = spec.DefaultModel
			}
		}
		if model == "" {
			return fmt.Errorf("--model is required for %s", opts.Provider)
		}
		apiKey := opts.APIKey
		if apiKey == "" && ok && spec.KeyEnv != "" {
			apiKey = os.Getenv(spec.KeyEnv)
		}
		if apiKey == "" && ok && !spec.KeyOptional {
			return fmt.Errorf("--api-key or %s is required for %s", spec.KeyEnv, spec.ID)
		}
		return saveSetupProfile(cfg, out, opts, spec, ok, baseURL, model, apiKey)
	}

	selection, err := promptLine(reader, out, "Select provider (number or id) [1]: ")
	if err != nil {
		return err
	}
	selection = strings.TrimSpace(selection)
	if selection == "" {
		selection = "1"
	}
	if idx, convErr := strconv.Atoi(selection); convErr == nil {
		if idx < 1 || idx > len(specs) {
			return fmt.Errorf("invalid provider number %d", idx)
		}
		selection = specs[idx-1].ID
	}
	var spec provider.Spec
	custom := false
	ok := false
	if strings.EqualFold(selection, "c") || strings.EqualFold(selection, "custom") {
		custom = true
	} else {
		spec, ok = resolveProviderInput(selection)
		if !ok {
			return fmt.Errorf("unknown provider %q; run `autopentest setup --list`", selection)
		}
	}

	baseURL := opts.BaseURL
	model := opts.Model
	apiKey := opts.APIKey
	if custom {
		baseURL = firstInput(baseURL, func() string {
			return promptDefault(reader, out, "Base URL (e.g. https://host/v1): ", "")
		})
		if baseURL == "" {
			return fmt.Errorf("base URL is required for a custom provider")
		}
		model = firstInput(model, func() string {
			return promptDefault(reader, out, "Model id: ", "")
		})
		if model == "" {
			return fmt.Errorf("model is required for a custom provider")
		}
		protoOut, _ := promptLine(reader, out, "API protocol [openai]: ")
		proto := strings.ToLower(strings.TrimSpace(protoOut))
		if proto == "" {
			proto = "openai"
		}
		if proto != "openai" && proto != "anthropic" {
			return fmt.Errorf("protocol must be openai or anthropic")
		}
		spec = provider.Spec{ID: "custom", Name: "Custom endpoint", APIProvider: proto, BaseURL: baseURL, DefaultModel: model, KeyOptional: true}
		ok = true
	} else {
		if baseURL == "" {
			baseURL = promptDefault(reader, out, fmt.Sprintf("Base URL [%s]: ", spec.BaseURL), spec.BaseURL)
		}
		if model == "" {
			model = promptDefault(reader, out, fmt.Sprintf("Model [%s]: ", spec.DefaultModel), spec.DefaultModel)
		}
	}
	if spec.BaseURL == "" && baseURL == "" && spec.APIProvider != "bedrock" && spec.APIProvider != "vertex" && spec.APIProvider != "foundry" {
		return fmt.Errorf("base URL is required")
	}
	if apiKey == "" {
		envKey := spec.KeyEnv
		if envKey != "" {
			if fromEnv := strings.TrimSpace(os.Getenv(envKey)); fromEnv != "" {
				apiKey = fromEnv
				fmt.Fprintf(out, "Using %s from environment (%s)\n", envKey, settings.MaskKey(fromEnv))
			}
		}
	}
	if apiKey == "" {
		label := "API key"
		if spec.KeyOptional || custom {
			label += " (optional)"
		}
		apiKey = promptDefault(reader, out, label+": ", "")
	}
	if apiKey == "" && !spec.KeyOptional && !custom {
		return fmt.Errorf("API key is required for %s (or set %s)", spec.ID, spec.KeyEnv)
	}
	if opts.Profile == "" {
		opts.Profile = promptDefault(reader, out, fmt.Sprintf("Profile name [%s]: ", spec.ID), spec.ID)
	}
	if opts.PromptStyle == "" {
		cat := provider.Classify(spec.ID, baseURL, model)
		suggested := provider.PromptStyleForCategory(cat)
		fmt.Fprintf(out, "Prompt style auto-selection: category=%s -> %s (local=aggressive, China=relaxed, GPT/Claude=guarded)\n", cat, suggested)
		opts.PromptStyle = promptDefault(reader, out, "Prompt style [auto]: ", "auto")
	}
	if opts.Fallbacks == "" {
		var existing []string
		for _, name := range cfg.ProfileNames() {
			if name != opts.Profile {
				existing = append(existing, name)
			}
		}
		if len(existing) > 0 {
			sort.Strings(existing)
			opts.Fallbacks = promptDefault(reader, out, fmt.Sprintf("Fallback profiles (comma-separated, optional; available: %s): ", strings.Join(existing, ", ")), "")
		}
	}
	return saveSetupProfile(cfg, out, opts, spec, ok, baseURL, model, apiKey)
}

func saveSetupProfile(cfg *settings.Config, out io.Writer, opts setupOptions, spec provider.Spec, resolved bool, baseURL, model, apiKey string) error {
	name := strings.TrimSpace(opts.Profile)
	if name == "" {
		if spec.ID != "" {
			name = spec.ID
		} else {
			name = "custom"
		}
	}
	apiProvider := spec.APIProvider
	if apiProvider == "" {
		apiProvider = "openai"
	}
	providerID := spec.ID
	if !resolved || providerID == "" {
		providerID = "custom"
	}
	style := strings.TrimSpace(opts.PromptStyle)
	if style == "" {
		style = "auto"
	}
	var fallbacks []string
	for _, part := range strings.Split(opts.Fallbacks, ",") {
		if item := strings.TrimSpace(part); item != "" && item != name {
			if _, exists := cfg.Profiles[item]; !exists {
				return fmt.Errorf("fallback profile %q does not exist; create it first", item)
			}
			fallbacks = append(fallbacks, item)
		}
	}
	p := settings.Profile{
		Provider:    apiProvider,
		ProviderID:  providerID,
		BaseURL:     strings.TrimSpace(baseURL),
		APIKey:      strings.TrimSpace(apiKey),
		Model:       strings.TrimSpace(model),
		PromptStyle: strings.ToLower(style),
		Fallbacks:   fallbacks,
	}
	if err := cfg.SetProfile(name, p, true); err != nil {
		return err
	}
	if err := settings.Save(cfg); err != nil {
		return err
	}
	effCategory := provider.Classify(providerID, p.BaseURL, p.Model)
	effStyle := strings.ToLower(style)
	if effStyle == "auto" || effStyle == "" {
		effStyle = provider.PromptStyleForCategory(effCategory)
	}
	fmt.Fprintln(out)
	fmt.Fprintf(out, "Setup complete. Active profile: %s\n", name)
	fmt.Fprintf(out, "  provider : %s (%s)\n", p.ProviderID, p.Provider)
	fmt.Fprintf(out, "  model    : %s\n", p.Model)
	fmt.Fprintf(out, "  endpoint : %s\n", p.BaseURL)
	fmt.Fprintf(out, "  prompt   : %s (category %s)\n", effStyle, effCategory)
	fmt.Fprintf(out, "  API key  : %s\n", settings.MaskKey(p.APIKey))
	if len(p.Fallbacks) > 0 {
		fmt.Fprintf(out, "  fallbacks: %s\n", strings.Join(p.Fallbacks, ", "))
	}
	fmt.Fprintf(out, "  config   : %s\n", storage.Current().CLIConfigFile)
	fmt.Fprintln(out, "Run `autopentest` to start, or `autopentest -p \"...\"` for one-shot mode.")
	return nil
}

func resolveProviderInput(raw string) (provider.Spec, bool) {
	return provider.Lookup(raw)
}

func envKeyFor(raw string) string {
	if spec, ok := provider.Lookup(raw); ok {
		if spec.KeyEnv == "" {
			return ""
		}
		return strings.TrimSpace(os.Getenv(spec.KeyEnv))
	}
	return ""
}

func firstInput(value string, ask func() string) string {
	if strings.TrimSpace(value) != "" {
		return strings.TrimSpace(value)
	}
	return ask()
}

func promptLine(reader *bufio.Reader, out io.Writer, prompt string) (string, error) {
	fmt.Fprint(out, prompt)
	line, err := reader.ReadString('\n')
	if err != nil && strings.TrimSpace(line) == "" {
		if err == io.EOF {
			return "", fmt.Errorf("setup cancelled: no input")
		}
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func promptDefault(reader *bufio.Reader, out io.Writer, prompt, def string) string {
	value, err := promptLine(reader, out, prompt)
	if err != nil || strings.TrimSpace(value) == "" {
		return def
	}
	return value
}

func printProviderCatalogTo(out io.Writer) {
	groups := []struct {
		cat   provider.Category
		title string
	}{
		{provider.CategoryLocal, "Local / self-hosted (aggressive prompt)"},
		{provider.CategoryChina, "China / regional (relaxed prompt)"},
		{provider.CategoryGlobal, "Global hosted (guarded prompt)"},
	}
	index := 1
	for _, g := range groups {
		fmt.Fprintf(out, "%s\n", g.title)
		for _, spec := range provider.ByCategory(g.cat) {
			env := ""
			if spec.KeyEnv != "" {
				env = " env=" + spec.KeyEnv
			}
			fmt.Fprintf(out, "  %d) %-10s %-22s %s%s\n", index, spec.ID, spec.Name, spec.Description, env)
			index++
		}
	}
	fmt.Fprintln(out, "  c) custom      Custom OpenAI/Anthropic-compatible endpoint")
}
