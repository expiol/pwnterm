package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"autopentest-go/internal/cli"
)

var (
	// Version information
	version = "2.1.88"

	// CLI flags
	debugFlag      bool
	verboseFlag    bool
	printModeFlag  bool
	providerFlag   string
	modelFlag      string
	permissionFlag string
	maxTurnsFlag   int
)

func main() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

var rootCmd = &cobra.Command{
	Use:   "autopentest [flags] [prompt]",
	Short: "AutoPentest Go - AI-powered cybersecurity assistant",
	Long: `AutoPentest Go is an AI-powered cybersecurity assistant for offensive security assessment and red team operations.

Use AutoPentest Go right from your terminal to:
- Perform vulnerability scanning and penetration testing
- Conduct code auditing for security issues
- Execute incident response and triage
- Generate security reports
- And much more!`,
	Version: version,
	Run:     runMain,
	Args:    cobra.ArbitraryArgs,
}

func init() {
	rootCmd.Flags().BoolVarP(&debugFlag, "debug", "d", false, "Enable debug mode")
	rootCmd.Flags().BoolVarP(&verboseFlag, "verbose", "v", false, "Enable verbose output")
	rootCmd.Flags().BoolVarP(&printModeFlag, "print", "p", false, "Print mode (non-interactive)")
	rootCmd.Flags().StringVar(&providerFlag, "provider", "", "API provider to use (anthropic, openai)")
	rootCmd.Flags().StringVarP(&modelFlag, "model", "m", "", "Model to use (e.g., claude-sonnet-4-20250514 or gpt-4o)")
	rootCmd.Flags().StringVar(&permissionFlag, "permission-mode", "", "Permission mode (default, acceptEdits, bypassPermissions)")
	rootCmd.Flags().IntVar(&maxTurnsFlag, "max-turns", 100, "Maximum number of conversation turns")

	// Add subcommands
	rootCmd.AddCommand(versionCmd)
	rootCmd.AddCommand(configCmd)
	rootCmd.AddCommand(mcpCmd)
	rootCmd.AddCommand(doctorCmd)
}

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print version information",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Printf("AutoPentest Go v%s\n", version)
	},
}

var configCmd = &cobra.Command{
	Use:   "config",
	Short: "Manage configuration",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Println("Configuration management")
		// TODO: Implement config management
	},
}

var mcpCmd = &cobra.Command{
	Use:   "mcp",
	Short: "MCP server management",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Println("MCP management")
		// TODO: Implement MCP management
	},
}

var doctorCmd = &cobra.Command{
	Use:   "doctor",
	Short: "Run diagnostics and check system health",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Println("Running diagnostics...")
		// TODO: Implement doctor functionality
	},
}

func runMain(cmd *cobra.Command, args []string) {
	// Create app config
	config := &cli.Config{
		Debug:          debugFlag,
		Verbose:        verboseFlag,
		PrintMode:      printModeFlag,
		Provider:       firstNonEmpty(providerFlag, os.Getenv("API_PROVIDER"), os.Getenv("LLM_PROVIDER"), os.Getenv("AI_PROVIDER")),
		Model:          modelFlag,
		PermissionMode: permissionFlag,
		MaxTurns:       maxTurnsFlag,
	}

	// Create and initialize app
	app := cli.NewApp(config, version)
	if err := app.Initialize(); err != nil {
		fmt.Fprintln(os.Stderr, "Failed to initialize:", err)
		os.Exit(1)
	}
	defer app.Shutdown()

	// Get initial prompt from args
	var initialPrompt string
	if len(args) > 0 {
		initialPrompt = joinArgs(args)
	}

	// Run the app
	if err := app.Run(initialPrompt); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}

// joinArgs joins command line arguments into a single string.
func joinArgs(args []string) string {
	result := ""
	for i, arg := range args {
		if i > 0 {
			result += " "
		}
		result += arg
	}
	return result
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}
