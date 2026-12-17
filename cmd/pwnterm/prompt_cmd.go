package main

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/expiol/pwnterm/internal/cli"
	"github.com/expiol/pwnterm/internal/prompt"
	"github.com/expiol/pwnterm/internal/services/mcp"
	"github.com/expiol/pwnterm/internal/storage"
	"github.com/expiol/pwnterm/internal/utils"
)

var promptShowStyle string

var promptCmd = &cobra.Command{
	Use:   "prompt",
	Short: "Inspect the three prompt templates (aggressive / relaxed / guarded)",
}

var promptShowCmd = &cobra.Command{
	Use:   "show",
	Short: "Print the system prompt for the current configuration",
	RunE: func(cmd *cobra.Command, args []string) error {
		app, err := newHeadlessApp(buildConfig())
		if err != nil {
			return err
		}
		eff := app.Effective()
		requested := eff.PromptStyle
		if promptShowStyle != "" {
			requested = promptShowStyle
		}
		providerKey := eff.ProviderID
		if providerKey == "" {
			providerKey = eff.Provider
		}
		style, why := prompt.ResolveStyle(requested, providerKey, eff.BaseURL, eff.Model)
		if promptShowStyle != "" && prompt.NormalizeStyle(promptShowStyle) != prompt.StyleAuto {
			why = "explicit --style"
		}
		workflowName := app.Settings().Workflow
		workflow, ok := prompt.WorkflowModes[workflowName]
		if !ok {
			workflow = prompt.DefaultWorkflow
		}
		layout := storage.Current()
		cwd := app.Config().Cwd
		_, gitErr := utils.FindGitRoot(cwd)
		taskCtx := struct {
			id    string
			goal  string
			scope []string
		}{}
		if task := app.Task(); task != nil {
			taskCtx.id, taskCtx.goal, taskCtx.scope = task.ID, task.Goal, task.Scope
		}
		catalogSummary := ""
		installed := []string{}
		if mgr := app.CatalogManager(); mgr != nil {
			catalogSummary = mgr.Catalog().CatalogSummary()
			installed = mgr.InstalledNames()
		}
		out := prompt.Build(prompt.Options{
			Cwd:            cwd,
			IsGit:          gitErr == nil,
			Platform:       runtime.GOOS,
			Shell:          os.Getenv("SHELL"),
			OSVersion:      runtime.GOOS,
			ModelID:        eff.Model,
			ScratchpadDir:  layout.ScratchpadDir,
			Style:          style,
			Workflow:       workflow,
			TaskID:         taskCtx.id,
			TaskGoal:       taskCtx.goal,
			TaskScope:      taskCtx.scope,
			InstalledTools: installed,
			CatalogSummary: catalogSummary,
		})
		fmt.Printf("// prompt style: %s (%s)\n", style, why)
		fmt.Println(out)
		return nil
	},
}

var promptStylesCmd = &cobra.Command{
	Use:   "styles",
	Short: "Explain the two prompt templates and auto-selection",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Println("aggressive — for local / unrestricted models")
		fmt.Println("  Direct offensive-operator posture, no hedging or disclaimer padding,")
		fmt.Println("  persistent alternative-technique enumeration, evidence-first execution.")
		fmt.Println()
		fmt.Println("relaxed — for China / regional hosted models (DeepSeek, Kimi, Qwen, GLM, ...)")
		fmt.Println("  Direct offensive posture with lighter protective measures: scope/blast-radius")
		fmt.Println("  line before intrusive steps, conservative request rates, reproducible evidence,")
		fmt.Println("  secret redaction and remediation context.")
		fmt.Println()
		fmt.Println("guarded — for GPT/Claude and global hosted models")
		fmt.Println("  Same engagement goals, framed as authorized security testing, with")
		fmt.Println("  protective measures: scope statements, approval gates before intrusive")
		fmt.Println("  steps, conservative request rates, evidence/reproducibility, secret redaction,")
		fmt.Println("  and remediation context alongside exploitation.")
		fmt.Println()
		fmt.Println("auto-selection (prompt-style=auto):")
		fmt.Println("  local/self-hosted endpoints (localhost, ollama, vllm, LM Studio) -> aggressive")
		fmt.Println("  China providers/models (DeepSeek, Moonshot/Kimi, DashScope/Qwen, Zhipu/GLM,")
		fmt.Println("  SiliconFlow, MiniMax, Baichuan; also Qwen/DeepSeek via OpenRouter) -> relaxed")
		fmt.Println("  GPT/Claude/Gemini/Groq/Mistral/Bedrock/Vertex and other hosted models -> guarded")
		fmt.Println("  override with --prompt-style, `pwnterm config set --prompt-style`,")
		fmt.Println("  or /prompt inside the REPL.")
	},
}

var doctorCmd = &cobra.Command{
	Use:   "doctor",
	Short: "Check configuration, workspace, catalog and installed binaries",
	RunE: func(cmd *cobra.Command, args []string) error {
		app, err := newHeadlessApp(buildConfig())
		if err != nil {
			return err
		}
		failed := false
		for _, d := range app.Doctor() {
			fmt.Printf("[%s] %s: %s\n", d.Level, d.Name, d.Detail)
			if d.Level == "fail" {
				failed = true
			}
		}
		if failed {
			return fmt.Errorf("doctor found failures")
		}
		return nil
	},
}

var mcpCmd = &cobra.Command{Use: "mcp", Short: "MCP server management"}
var mcpListCmd = &cobra.Command{
	Use:   "list",
	Short: "List configured MCP servers",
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

func initPromptCmd() {
	rootCmd.AddCommand(promptCmd, doctorCmd)
	promptCmd.AddCommand(promptShowCmd, promptStylesCmd)
	promptShowCmd.Flags().StringVar(&promptShowStyle, "style", "", "preview a specific style: auto | aggressive | relaxed | guarded")
}

func initMCPCmd() {
	rootCmd.AddCommand(mcpCmd)
	mcpCmd.AddCommand(mcpListCmd, mcpToolsCmd)
}

func newHeadlessApp(cfg *cli.Config) (*cli.App, error) {
	app := cli.NewApp(cfg, version)
	if err := app.Initialize(); err != nil {
		return nil, err
	}
	return app, nil
}

var _ = strings.Join
