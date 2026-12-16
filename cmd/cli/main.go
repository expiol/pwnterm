package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"autopentest-go/internal/cli"
	"autopentest-go/internal/constants"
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

Two prompt templates are available:
  aggressive  for local / unrestricted models — direct offensive posture
  guarded     for commercial online models — adds authorization framing and
              protective measures (scope, approval gates, rate limits, redaction)

Run without arguments for an interactive session, or with -p for one-shot.`,
	Version: version,
	Args:    cobra.ArbitraryArgs,
	RunE:    runRoot,
}

func init() {
	pf := rootCmd.PersistentFlags()
	pf.BoolVarP(&debugFlag, "debug", "d", false, "enable debug diagnostics")
	pf.BoolVarP(&verboseFlag, "verbose", "v", false, "show tool activity and verbose diagnostics")
	pf.BoolVarP(&printModeFlag, "print", "p", false, "non-interactive print mode")
	pf.BoolVar(&jsonFlag, "json", false, "emit JSON events (print mode) or JSON output")
	pf.StringVar(&profileFlag, "profile", "", "provider profile name")
	pf.StringVar(&providerFlag, "provider", "", "API provider (anthropic, openai, bedrock, vertex, foundry)")
	pf.StringVar(&baseURLFlag, "base-url", "", "provider API base URL")
	pf.StringVar(&apiKeyFlag, "api-key", "", "provider API key")
	pf.StringVarP(&modelFlag, "model", "m", "", "model id")
	pf.StringVar(&promptFlag, "prompt-style", "", "prompt template: auto | aggressive | guarded")
	pf.StringVar(&workflowFlag, "workflow", "", "workflow posture: attack | recon | audit | analysis | report")
	pf.StringVar(&permissionFlag, "permission-mode", "", "permission mode: default | acceptEdits | bypassPermissions | plan")
	pf.IntVar(&maxTurnsFlag, "max-turns", 0, "maximum model turns per prompt (default 100)")
	pf.IntVar(&contextFlag, "context-chars", 0, "context budget in characters (default 300000, env AUTOPENTEST_CONTEXT_CHARS)")
	pf.StringVar(&taskFlag, "task", "", "bind the session to an engagement task id")
	pf.StringVar(&sessionFlag, "session-id", "", "use a stable session id (for orchestrators)")
	pf.StringVar(&cwdFlag, "cwd", "", "working directory")
	pf.BoolVarP(&autoYesFlag, "yes", "y", false, "auto-approve risky tool confirmations where supported")

	rootCmd.AddCommand(versionCmd)
	initConfigCmd()
	initToolsCmd()
	initWorkspaceCmds()
	initPromptCmd()
	initMCPCmd()
}

func buildConfig() *cli.Config {
	return &cli.Config{
		Debug:          debugFlag,
		Verbose:        verboseFlag,
		PrintMode:      printModeFlag,
		JSON:           jsonFlag,
		Profile:        profileFlag,
		Provider:       providerFlag,
		BaseURL:        baseURLFlag,
		APIKey:         apiKeyFlag,
		Model:          modelFlag,
		PromptStyle:    promptFlag,
		Workflow:       workflowFlag,
		PermissionMode: permissionFlag,
		Cwd:            cwdFlag,
		MaxTurns:       maxTurnsFlag,
		ContextChars:   contextFlag,
		TaskID:         taskFlag,
		SessionID:      sessionFlag,
		AutoApprove:    autoYesFlag,
	}
}

func runRoot(cmd *cobra.Command, args []string) error {
	promptText := strings.Join(args, " ")
	cfg := buildConfig()

	// If stdin is piped and no prompt argument was given, read the prompt from
	// stdin and treat the run as non-interactive.
	if strings.TrimSpace(promptText) == "" && !printModeFlag {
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
		fmt.Printf("AutoPentest Go v%s\n", version)
	},
}
