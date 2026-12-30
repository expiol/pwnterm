package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/expiol/pwnterm/internal/cli"
	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/provider"
	"github.com/expiol/pwnterm/internal/tools"
	"github.com/expiol/pwnterm/internal/update"
)

var (
	version = constants.Version

	debugFlag             bool
	verboseFlag           bool
	printModeFlag         bool
	jsonFlag              bool
	profileFlag           string
	providerFlag          string
	baseURLFlag           string
	apiKeyFlag            string
	modelFlag             string
	promptFlag            string
	workflowFlag          string
	permissionFlag        string
	maxTurnsFlag          int
	contextWindowFlag     tokenCountValue
	contextReserveFlag    tokenCountValue
	keepRecentFlag        tokenCountValue
	taskFlag              string
	sessionFlag           string
	continueFlag          bool
	forkFlag              bool
	cwdFlag               string
	autoYesFlag           bool
	replFlag              bool
	proxyFlag             string
	proxyLLMFlag          bool
	resumeFlag            string
	roeFlag               string
	promptProfileFlag     string
	readOnlyFlag          bool
	disallowToolsFlag     []string
	sessionContinuousFlag bool
	bashSandboxFlag       string
)

func main() {
	// Silently remove a leftover "<exe>.old" backup produced by a previous
	// Windows self-update. Safe on every platform; must run before any command.
	update.CleanupOldExecutable()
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
	RunE:    runRoot,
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
	pf.StringVar(&sessionFlag, "session", "", "open an existing durable conversation by id (ses_...)")
	pf.BoolVar(&continueFlag, "continue", false, "continue the most recent conversation for the bound engagement (or latest globally)")
	pf.BoolVar(&forkFlag, "fork", false, "start a new conversation under the target engagement seeded with the current messages (the source conversation is kept)")
	pf.StringVar(&workflowFlag, "workflow", "", "workflow posture: attack | recon | audit | analysis | report")
	pf.IntVar(&maxTurnsFlag, "max-turns", 0, "optional cap on model turns per prompt (0 = unlimited)")
	pf.BoolVarP(&autoYesFlag, "yes", "y", false, "auto-approve risky tool confirmations")
	pf.StringVar(&cwdFlag, "cwd", "", "working directory")
	pf.StringVar(&proxyFlag, "proxy", "", "hard-pin outbound egress proxy (e.g. socks5://127.0.0.1:1080 or http://127.0.0.1:8080; fail-closed kill-switch)")
	pf.BoolVar(&proxyLLMFlag, "proxy-llm", false, "also route Model API (LLM) requests through --proxy")
	pf.StringVar(&resumeFlag, "resume", "", "resume an interrupted durable run by ID or 'last'")
	pf.StringVar(&roeFlag, "roe", "", "path to operator-ratified Rules of Engagement (JSON or YAML)")
	pf.BoolVar(&readOnlyFlag, "readonly", false, "restrict session strictly to read-only inspection tools; blocks shell, file writes, and active network mutations even with --yes")
	pf.BoolVar(&sessionContinuousFlag, "session-continuous", false, "deprecated: conversations are preserved by default; maps to --fork semantics across engagement switches")
	pf.StringVar(&bashSandboxFlag, "bash-sandbox", "", "core Bash OS sandbox mode: off | auto | required (default: auto / PWNTERM_BASH_SANDBOX)")
	pf.StringSliceVar(&disallowToolsFlag, "disallow-tools", nil, "comma-separated tool names to remove and block")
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
	// Everyday UX: keep the main help focused on model selection, safety gates
	// and scriptable I/O. These advanced knobs remain functional and are normally
	// configured by the agent or via `pwnterm config set`.
	for _, name := range []string{
		"provider", "api-key", "base-url", "context-window", "workflow",
		"max-turns", "proxy", "proxy-llm", "disallow-tools",
	} {
		_ = pf.MarkHidden(name)
	}

	rootCmd.AddCommand(versionCmd)
	rootCmd.AddCommand(updateCmd)
	initConfigCmd()
	initToolsCmd()
	initWorkspaceCmds()
	initPromptCmd()
	initMCPCmd()
	initDaemonCmds()
	initV2Cmds()
	initProofCmds()
	initPluginCmd()
	initGateCmd()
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
		SessionID:            sessionFlag,
		ContinueSession:      continueFlag,
		ForkSession:          forkFlag,
		OpenExistingSession:  strings.TrimSpace(sessionFlag) != "",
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
		ReadOnly:             readOnlyFlag,
		DisallowedTools:      tools.NormalizeDisallowedTools(disallowToolsFlag),
		SessionContinuous:    sessionContinuousFlag,
		BashSandbox:          bashSandboxFlag,
	}
}

func runRoot(cmd *cobra.Command, args []string) error {
	// Runtime errors (provider failure, interrupt, initialization) are printed
	// once by main. Printing the full command help after every run failure is
	// noise and was visible on interrupted SRC runs; flag/arg parse errors still
	// surface usage because this runs only after Cobra has entered RunE.
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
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
