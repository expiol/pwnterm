package main

import (
	"context"
	"fmt"
	"os"
	"sort"

	"github.com/spf13/cobra"

	"autopentest-go/internal/cli"
	"autopentest-go/internal/constants"
	"autopentest-go/internal/services/mcp"
)

var (
	// Version information (single-sourced from constants.Version)
	version = constants.Version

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
	rootCmd.AddCommand(mcpCmd)
	mcpCmd.AddCommand(mcpListCmd)
	mcpCmd.AddCommand(mcpToolsCmd)
}

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print version information",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Printf("AutoPentest Go v%s\n", version)
	},
}

var mcpCmd = &cobra.Command{
	Use:   "mcp",
	Short: "MCP server management",
}

var mcpListCmd = &cobra.Command{
	Use:   "list",
	Short: "List configured MCP servers and their tools",
	RunE: func(cmd *cobra.Command, args []string) error {
		manager := mcp.NewConnectionManager()
		if err := manager.LoadConfig(); err != nil {
			return fmt.Errorf("failed to load MCP config: %w", err)
		}
		connections := manager.GetConnections()
		if len(connections) == 0 {
			fmt.Println("No MCP servers configured.")
			return nil
		}
		names := make([]string, 0, len(connections))
		for name := range connections {
			names = append(names, name)
		}
		sort.Strings(names)
		fmt.Printf("Configured MCP servers (%d):\n", len(names))
		for _, name := range names {
			fmt.Printf("  - %s [%s]\n", name, connections[name].Type)
		}
		return nil
	},
}

var mcpToolsCmd = &cobra.Command{
	Use:   "tools",
	Short: "Connect to MCP servers and list available tools",
	RunE: func(cmd *cobra.Command, args []string) error {
		manager := mcp.NewConnectionManager()
		if err := manager.LoadConfig(); err != nil {
			return fmt.Errorf("failed to load MCP config: %w", err)
		}
		if err := manager.ConnectAll(context.Background()); err != nil {
			fmt.Fprintf(os.Stderr, "warning: %v\n", err)
		}
		defer manager.DisconnectAll()
		mcpTools := manager.GetTools()
		if len(mcpTools) == 0 {
			fmt.Println("No MCP tools available.")
			return nil
		}
		fmt.Printf("Available MCP tools (%d):\n", len(mcpTools))
		for _, tool := range mcpTools {
			fmt.Printf("  - %s: %s\n", tool.Name, tool.Description)
		}
		return nil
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
