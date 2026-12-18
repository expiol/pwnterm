package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/expiol/pwnterm/internal/cli"
	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/provider"
	"github.com/expiol/pwnterm/internal/storage"
	"github.com/expiol/pwnterm/internal/update"
)

var (
	version = constants.Version

	debugFlag          bool
	verboseFlag        bool
	printModeFlag      bool
	jsonFlag           bool
	profileFlag        string
	providerFlag       string
	baseURLFlag        string
	apiKeyFlag         string
	modelFlag          string
	promptFlag         string
	workflowFlag       string
	permissionFlag     string
	maxTurnsFlag       int
	contextWindowFlag  tokenCountValue
	contextReserveFlag tokenCountValue
	keepRecentFlag     tokenCountValue
	taskFlag           string
	cwdFlag            string
	autoYesFlag        bool
	replFlag           bool
	proxyFlag          string
	proxyLLMFlag       bool
	resumeFlag         string
	roeFlag            string
	promptProfileFlag  string
)

func main() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(cli.ExitCode(err))
	}
}

var rootCmd = &cobra.Command{
	Use:   "pwnterm [flags] [prompt]",
	Short: "PwnTerm — red-team automation CLI",
	Long: `PwnTerm is a pure-CLI red-team automation agent.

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

Run without arguments to enter the interactive TUI (first run launches guided
model setup automatically). Type /model anytime to switch models or providers,
type / for the command palette, or pass -p for non-interactive one-shot runs.`,
	Version: version,
	Args:    cobra.ArbitraryArgs,
	PersistentPreRun: func(cmd *cobra.Command, args []string) {
		if cmd != nil && (cmd.Name() == "update" || cmd.Name() == "upgrade" || cmd.Name() == "drone") {
			return
		}
		notifyUpdate(cmd)
	},
	RunE: runRoot,
}

func init() {
	pf := rootCmd.PersistentFlags()
	pf.StringVarP(&modelFlag, "model", "m", "", "model or provider/model (e.g. deepseek/deepseek-flash, anthropic/claude-sonnet-4-20250514, ollama/qwen2.5-coder)")
	pf.StringVar(&providerFlag, "provider", "", "provider id (deepseek, anthropic, openai, ollama, openrouter, ...)")
	pf.StringVar(&apiKeyFlag, "api-key", "", "provider API key")
	pf.StringVar(&baseURLFlag, "base-url", "", "custom provider API base URL")
	pf.BoolVarP(&printModeFlag, "print", "p", false, "non-interactive one-shot print mode")
	pf.BoolVar(&jsonFlag, "json", false, "emit machine-readable JSON events")
	pf.StringVar(&taskFlag, "task", "", "bind session to an engagement task id")
	pf.StringVar(&workflowFlag, "workflow", "", "workflow posture: attack | recon | audit | analysis | report")
	pf.IntVar(&maxTurnsFlag, "max-turns", 0, "optional cap on model turns per prompt (0 = unlimited)")
	pf.BoolVarP(&autoYesFlag, "yes", "y", false, "auto-approve risky tool confirmations")
	pf.StringVar(&cwdFlag, "cwd", "", "working directory")
	pf.StringVar(&proxyFlag, "proxy", "", "hard-pin outbound egress proxy (e.g. socks5://127.0.0.1:1080 or http://127.0.0.1:8080; fail-closed kill-switch)")
	pf.BoolVar(&proxyLLMFlag, "proxy-llm", false, "also route Model API (LLM) requests through --proxy")
	pf.StringVar(&resumeFlag, "resume", "", "resume an interrupted durable run by ID or 'last'")
	pf.StringVar(&roeFlag, "roe", "", "path to operator-ratified Rules of Engagement (JSON or YAML)")
	pf.BoolVarP(&verboseFlag, "verbose", "v", false, "show tool activity and verbose diagnostics")
	pf.BoolVarP(&debugFlag, "debug", "d", false, "enable debug diagnostics")

	// Advanced / script-only overrides remain supported without cluttering --help.
	pf.StringVar(&profileFlag, "profile", "", "saved provider profile name")
	pf.StringVar(&promptFlag, "prompt-style", "", "prompt template: auto | aggressive | relaxed | guarded")
	pf.StringVar(&promptProfileFlag, "prompt-profile", "", "L2 model prompt profile: auto | deepseek | claude | openai | gemini | local")
	pf.StringVar(&permissionFlag, "permission-mode", "", "permission mode: default | acceptEdits | bypassPermissions | plan")
	pf.Var(&contextWindowFlag, "context-window", "context window in tokens (e.g. 300k, 1m; default: provider/model metadata)")
	pf.Var(&contextReserveFlag, "context-reserve-tokens", "tokens reserved for model response before auto-compaction (default 16384)")
	pf.Var(&keepRecentFlag, "keep-recent-tokens", "recent conversation tokens kept verbatim during compaction (default 20000)")
	pf.BoolVar(&replFlag, "repl", false, "force line-based REPL when stdin is piped")
	_ = pf.MarkHidden("profile")
	_ = pf.MarkHidden("prompt-style")
	_ = pf.MarkHidden("prompt-profile")
	_ = pf.MarkHidden("permission-mode")
	_ = pf.MarkHidden("context-reserve-tokens")
	_ = pf.MarkHidden("keep-recent-tokens")
	_ = pf.MarkHidden("repl")

	rootCmd.AddCommand(versionCmd)
	rootCmd.AddCommand(updateCmd)
	initConfigCmd()
	initToolsCmd()
	initWorkspaceCmds()
	initPromptCmd()
	initMCPCmd()
	initDaemonCmds()
	initV2Cmds()
	rootCmd.AddCommand(newDroneCommand())
	rootCmd.AddCommand(newNodeCommand())
}

func resolveProviderAndModelFlags(provRaw, modelRaw string) (string, string) {
	prov := strings.TrimSpace(provRaw)
	mod := strings.TrimSpace(modelRaw)
	if prov == "" && mod != "" {
		if p, m, ok := strings.Cut(mod, "/"); ok && strings.TrimSpace(m) != "" {
			if spec, exists := provider.Lookup(p); exists {
				return spec.ID, strings.TrimSpace(m)
			}
		}
		if spec, exists := provider.Lookup(mod); exists {
			return spec.ID, spec.DefaultModel
		}
	}
	return prov, mod
}

func buildConfig() *cli.Config {
	prov, mod := resolveProviderAndModelFlags(providerFlag, modelFlag)
	return &cli.Config{
		Debug:                debugFlag,
		Verbose:              verboseFlag,
		PrintMode:            printModeFlag,
		JSON:                 jsonFlag,
		Profile:              profileFlag,
		Provider:             prov,
		BaseURL:              baseURLFlag,
		APIKey:               apiKeyFlag,
		Model:                mod,
		PromptStyle:          promptFlag,
		Workflow:             workflowFlag,
		PermissionMode:       permissionFlag,
		Cwd:                  cwdFlag,
		MaxTurns:             maxTurnsFlag,
		ContextWindow:        contextWindowFlag.value,
		ContextReserveTokens: contextReserveFlag.value,
		KeepRecentTokens:     keepRecentFlag.value,
		TaskID:               taskFlag,
		AutoApprove:          autoYesFlag,
		RetryMax:             -1,
		RetryBaseMs:          -1,
		RetryMaxDelayMs:      -1,
		ProviderRetries:      -1,
		ProxyURL:             proxyFlag,
		ProxyIncludeLLM:      proxyLLMFlag,
		ResumeRunID:          resumeFlag,
		RoEFile:              roeFlag,
		PromptProfile:        promptProfileFlag,
	}
}

func runRoot(cmd *cobra.Command, args []string) error {
	promptText := strings.Join(args, " ")
	cfg := buildConfig()

	// If stdin is piped and no prompt argument was given, read the prompt from
	// stdin and treat the run as non-interactive.
	if strings.TrimSpace(resumeFlag) != "" && strings.TrimSpace(promptText) == "" && !replFlag {
		cfg.PrintMode = true
	} else if strings.TrimSpace(promptText) == "" && !printModeFlag && !replFlag {
		if info, err := os.Stdin.Stat(); err == nil && info.Mode()&os.ModeCharDevice == 0 {
			data, _ := io.ReadAll(os.Stdin)
			if strings.TrimSpace(string(data)) != "" {
				promptText = strings.TrimSpace(string(data))
				cfg.PrintMode = true
			}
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
		fmt.Printf("PwnTerm v%s\n", version)
	},
}

// notifyUpdate prints a non-blocking update notice to stderr when a newer
// GitHub release is known or discoverable. Interactive TUI launches read only
// the local cache synchronously (instant <15ms cold start) and refresh the
// cache in a background goroutine.
func notifyUpdate(cmd *cobra.Command) {
	if truthyEnv("PWNTERM_NO_UPDATE_CHECK") || envDisabled("PWNTERM_UPDATE_CHECK") {
		return
	}
	// Never issue direct background update checks when an outbound proxy is pinned.
	if strings.TrimSpace(proxyFlag) != "" || strings.TrimSpace(os.Getenv("PWNTERM_EGRESS_PROXY")) != "" {
		return
	}
	layout := storage.Current()
	apiURL := os.Getenv("PWNTERM_UPDATE_CHECK_URL")
	syncNetwork := apiURL != "" || (cmd != nil && cmd.Name() == "version")
	result, err := update.Check(context.Background(), update.Options{
		CurrentVersion: version,
		CacheFile:      layout.UpdateCheckFile,
		APIURL:         apiURL,
		Timeout:        update.DefaultTimeout,
		CacheOnly:      !syncNetwork,
	})
	if !syncNetwork && !result.FromCache {
		go func() {
			_, _ = update.Check(context.Background(), update.Options{
				CurrentVersion: version,
				CacheFile:      layout.UpdateCheckFile,
				Timeout:        update.DefaultTimeout,
			})
		}()
		return
	}
	if err != nil || !result.Available {
		return
	}
	fmt.Fprintf(os.Stderr, "\nUpdate available: v%s (current v%s)\n", result.LatestVersion, result.CurrentVersion)
	if result.URL != "" {
		fmt.Fprintf(os.Stderr, "Release: %s\n", result.URL)
	}
	fmt.Fprintln(os.Stderr, "Run `pwnterm update` or `curl -fsSL https://pwnterm.sh/install.sh | sh` to upgrade.")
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
