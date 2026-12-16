package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"autopentest-go/internal/cli"
	"autopentest-go/internal/constants"
	"autopentest-go/internal/provider"
	"autopentest-go/internal/settings"
	"autopentest-go/internal/storage"
	"autopentest-go/internal/update"
)

var (
	version = constants.Version

	debugFlag      bool
	verboseFlag    bool
	printModeFlag  bool
	jsonFlag       bool
	profileFlag    string
	providerFlag   string
	baseURLFlag    string
	apiKeyFlag     string
	modelFlag      string
	promptFlag     string
	workflowFlag   string
	permissionFlag string
	maxTurnsFlag   int
	contextFlag    int
	taskFlag       string
	sessionFlag    string
	cwdFlag        string
	autoYesFlag    bool
	replFlag       bool
	fallbacksFlag  string
	noRetryFlag    bool
	retryMaxFlag   int
	retryBaseFlag  int
	retryDelayFlag int
	providerRetry  int
)

func main() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

var rootCmd = &cobra.Command{
	Use:   "autopentest [flags] [prompt]",
	Short: "AutoPentest Go — red-team automation CLI",
	Long: `AutoPentest Go is a pure-CLI red-team automation agent.

It drives real security tooling through an agent loop, keeps engagement state
(assets, findings, evidence, reports) in a local workspace, and ships an
embedded catalog of tool adapters that can be installed manually or selected
together with the model during a conversation.

Three prompt templates are auto-selected by provider category:
  aggressive  for local / unrestricted models — direct offensive posture
  relaxed     for China/regional models (DeepSeek, Kimi, Qwen, GLM, ...) — direct
              posture with lighter scope/rate/evidence/redaction guidance
  guarded     for GPT/Claude/global hosted models — adds authorization framing
              and protective measures (scope, approval gates, rate limits, redaction)

Run without arguments for an interactive session (first run starts setup),
"autopentest setup" for onboarding, or -p for one-shot.`,
	Version: version,
	Args:    cobra.ArbitraryArgs,
	PersistentPreRun: func(cmd *cobra.Command, args []string) {
		notifyUpdate()
	},
	RunE: runRoot,
}

func init() {
	pf := rootCmd.PersistentFlags()
	pf.BoolVarP(&debugFlag, "debug", "d", false, "enable debug diagnostics")
	pf.BoolVarP(&verboseFlag, "verbose", "v", false, "show tool activity and verbose diagnostics")
	pf.BoolVarP(&printModeFlag, "print", "p", false, "non-interactive print mode")
	pf.BoolVar(&jsonFlag, "json", false, "emit JSON events (print mode) or JSON output")
	pf.StringVar(&profileFlag, "profile", "", "provider profile name")
	pf.StringVar(&providerFlag, "provider", "", "provider id or API protocol (deepseek, ollama, openai, anthropic, bedrock, vertex, foundry)")
	pf.StringVar(&baseURLFlag, "base-url", "", "provider API base URL")
	pf.StringVar(&apiKeyFlag, "api-key", "", "provider API key")
	pf.StringVarP(&modelFlag, "model", "m", "", "model id")
	pf.StringVar(&promptFlag, "prompt-style", "", "prompt template: auto | aggressive | relaxed | guarded")
	pf.StringVar(&workflowFlag, "workflow", "", "workflow posture: attack | recon | audit | analysis | report")
	pf.StringVar(&permissionFlag, "permission-mode", "", "permission mode: default | acceptEdits | bypassPermissions | plan")
	pf.IntVar(&maxTurnsFlag, "max-turns", 0, "maximum model turns per prompt (default 100)")
	pf.IntVar(&contextFlag, "context-chars", 0, "context budget in characters (default 300000, env AUTOPENTEST_CONTEXT_CHARS)")
	pf.StringVar(&taskFlag, "task", "", "bind the session to an engagement task id")
	pf.StringVar(&sessionFlag, "session-id", "", "use a stable session id (for orchestrators)")
	pf.StringVar(&cwdFlag, "cwd", "", "working directory")
	pf.BoolVarP(&autoYesFlag, "yes", "y", false, "auto-approve risky tool confirmations where supported")
	pf.BoolVar(&replFlag, "repl", false, "force interactive REPL even when stdin is piped (scriptable slash input)")
	pf.StringVar(&fallbacksFlag, "fallbacks", "", "comma-separated fallback profile names tried on provider failure")
	pf.BoolVar(&noRetryFlag, "no-retry", false, "disable agent-level automatic retries")
	pf.IntVar(&retryMaxFlag, "retry-max", -1, "max agent retries per failed turn (default 3)")
	pf.IntVar(&retryBaseFlag, "retry-base-ms", -1, "initial retry backoff in milliseconds (default 2000)")
	pf.IntVar(&retryDelayFlag, "retry-max-delay-ms", -1, "max retry delay in milliseconds (default 60000)")
	pf.IntVar(&providerRetry, "provider-retries", -1, "provider-level HTTP retries (default 0)")

	rootCmd.AddCommand(versionCmd)
	initConfigCmd()
	initToolsCmd()
	initWorkspaceCmds()
	initPromptCmd()
	initMCPCmd()
}

func buildConfig() *cli.Config {
	return &cli.Config{
		Debug:           debugFlag,
		Verbose:         verboseFlag,
		PrintMode:       printModeFlag,
		JSON:            jsonFlag,
		Profile:         profileFlag,
		Provider:        providerFlag,
		BaseURL:         baseURLFlag,
		APIKey:          apiKeyFlag,
		Model:           modelFlag,
		PromptStyle:     promptFlag,
		Workflow:        workflowFlag,
		PermissionMode:  permissionFlag,
		Cwd:             cwdFlag,
		MaxTurns:        maxTurnsFlag,
		ContextChars:    contextFlag,
		TaskID:          taskFlag,
		SessionID:       sessionFlag,
		AutoApprove:     autoYesFlag,
		Fallbacks:       fallbacksFlag,
		NoRetry:         noRetryFlag,
		RetryMax:        retryMaxFlag,
		RetryBaseMs:     retryBaseFlag,
		RetryMaxDelayMs: retryDelayFlag,
		ProviderRetries: providerRetry,
	}
}

func runRoot(cmd *cobra.Command, args []string) error {
	promptText := strings.Join(args, " ")
	cfg := buildConfig()

	// If stdin is piped and no prompt argument was given, read the prompt from
	// stdin and treat the run as non-interactive.
	if strings.TrimSpace(promptText) == "" && !printModeFlag && !replFlag {
		if info, err := os.Stdin.Stat(); err == nil && info.Mode()&os.ModeCharDevice == 0 {
			data, _ := io.ReadAll(os.Stdin)
			if strings.TrimSpace(string(data)) != "" {
				promptText = strings.TrimSpace(string(data))
				cfg.PrintMode = true
			}
		}
	}

	if !cfg.PrintMode && isTerminal(os.Stdin) && os.Getenv("AUTOPENTEST_NO_SETUP") == "" && needsSetup(cfg) {
		if err := runSetupWizard(setupOptions{}, os.Stdin, os.Stdout); err != nil {
			return err
		}
	}

	app := cli.NewApp(cfg, version)
	if err := app.Initialize(); err != nil {
		return err
	}
	defer app.Shutdown()
	return app.Run(promptText)
}

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print version information",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Printf("AutoPentest Go v%s\n", version)
	},
}

// notifyUpdate prints a non-blocking update notice to stderr when a newer
// GitHub release is known or discoverable. Network failures are silent; set
// AUTOPENTEST_NO_UPDATE_CHECK=1 to disable checks and notices entirely.
func notifyUpdate() {
	if truthyEnv("AUTOPENTEST_NO_UPDATE_CHECK") || envDisabled("AUTOPENTEST_UPDATE_CHECK") {
		return
	}
	layout := storage.Current()
	result, err := update.Check(context.Background(), update.Options{
		CurrentVersion: version,
		CacheFile:      layout.UpdateCheckFile,
		APIURL:         os.Getenv("AUTOPENTEST_UPDATE_CHECK_URL"),
		Timeout:        update.DefaultTimeout,
	})
	if err != nil || !result.Available {
		return
	}
	fmt.Fprintf(os.Stderr, "\nUpdate available: v%s (current v%s)\n", result.LatestVersion, result.CurrentVersion)
	if result.URL != "" {
		fmt.Fprintf(os.Stderr, "Release: %s\n", result.URL)
	}
	fmt.Fprintln(os.Stderr, "Run `autopentest version` for details or download the latest release.")
}

func truthyEnv(name string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func envDisabled(name string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "0", "false", "off", "no":
		return true
	default:
		return false
	}
}

// needsSetup reports whether no provider/profile, CLI flag or provider
// environment is configured yet.
func needsSetup(cfg *cli.Config) bool {
	if cfg != nil && (strings.TrimSpace(cfg.Profile) != "" || strings.TrimSpace(cfg.Provider) != "" ||
		strings.TrimSpace(cfg.APIKey) != "" || strings.TrimSpace(cfg.BaseURL) != "") {
		return false
	}
	if strings.TrimSpace(os.Getenv("API_PROVIDER")) != "" ||
		strings.TrimSpace(os.Getenv("LLM_PROVIDER")) != "" ||
		strings.TrimSpace(os.Getenv("AI_PROVIDER")) != "" {
		return false
	}
	for _, env := range []string{"OPENAI_API_KEY", "ANTHROPIC_API_KEY"} {
		if strings.TrimSpace(os.Getenv(env)) != "" {
			return false
		}
	}
	for _, spec := range provider.All() {
		if spec.KeyEnv != "" && spec.KeyEnv != "OPENAI_API_KEY" && spec.KeyEnv != "ANTHROPIC_API_KEY" && strings.TrimSpace(os.Getenv(spec.KeyEnv)) != "" {
			return false
		}
	}
	scfg, err := settings.Load()
	if err != nil {
		return false
	}
	if len(scfg.Profiles) == 0 {
		return true
	}
	if _, ok := scfg.Profiles[scfg.ActiveProfile]; !ok {
		return true
	}
	return false
}

func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}
