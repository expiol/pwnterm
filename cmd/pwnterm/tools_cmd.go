package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/expiol/pwnterm/internal/catalog"
	"github.com/expiol/pwnterm/internal/plugin"
	"github.com/expiol/pwnterm/internal/types"
)

var (
	toolsCategory  string
	toolsInstalled bool
	toolsRun       bool
	toolsManager   string
	toolsAILimit   int
	toolsBuiltin   bool
)

var toolsCmd = &cobra.Command{
	Use:   "tools",
	Short: "Browse and install embedded red-team tool adapters",
	Long: `The embedded catalog contains adapter packs for common red-team tools:
metadata, verified install recipes, usage patterns and operating guidance.

Installing a pack writes ~/.pwnterm/skills/<name>/SKILL.md so the agent
can load it with the Skill tool. With --run it also executes the pack's
package-manager recipe. During a chat, tool_catalog remains read-only
(search/list/show); in an interactive session the main agent may propose an
install via tool_install, which requires a live interactive operator [y/N]
approval (--yes cannot bypass). Unreviewed custom catalog.d JSON packs are
ignored in v3.3 — use 'pwnterm plugin install' for hash-pinned plugin packages.`,
}

var toolsListCmd = &cobra.Command{
	Use:   "list [category]",
	Short: "List catalog packs",
	Args:  cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		mgr, err := catalog.NewManager()
		if err != nil {
			return err
		}
		category := strings.ToLower(strings.TrimSpace(toolsCategory))
		if category == "" && len(args) > 0 {
			category = strings.ToLower(strings.TrimSpace(args[0]))
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "PACK\tCATEGORY\tRISK\tSCOPE\tSTATE\tSUMMARY")
		count := 0
		for _, pack := range mgr.Catalog().Packs {
			if category != "" && pack.Category != category {
				continue
			}
			if toolsInstalled && !mgr.Installed(pack.Name) {
				continue
			}
			state := "not-installed"
			if mgr.Installed(pack.Name) {
				state = "installed"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%v\t%s\t%s\n", pack.Name, pack.Category, pack.Risk, pack.RequiresScope, state, pack.Summary)
			count++
		}
		_ = w.Flush()
		if count == 0 {
			fmt.Println("No packs matched.")
		}
		return nil
	},
}

var toolsSearchCmd = &cobra.Command{
	Use:   "search <query>",
	Short: "Search catalog packs by capability or name",
	Args:  cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		mgr, err := catalog.NewManager()
		if err != nil {
			return err
		}
		matches := mgr.Catalog().Search(strings.Join(args, " "))
		if len(matches) == 0 {
			fmt.Println("No packs matched.")
			return nil
		}
		for _, pack := range matches {
			state := "not-installed"
			if mgr.Installed(pack.Name) {
				state = "installed"
			}
			fmt.Printf("- %s [%s|risk=%s|scope=%v|%s]: %s\n", pack.Name, pack.Category, pack.Risk, pack.RequiresScope, state, pack.Summary)
		}
		return nil
	},
}

var toolsShowCmd = &cobra.Command{
	Use:   "show <name>",
	Short: "Show one adapter pack including installed recipes and guidance",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		mgr, err := catalog.NewManager()
		if err != nil {
			return err
		}
		pack, ok := mgr.Catalog().Find(args[0])
		if !ok {
			return fmt.Errorf("pack %q not found; try `pwnterm tools search %s`", args[0], args[0])
		}
		fmt.Print(pack.SkillMarkdown())
		return nil
	},
}

var toolsInstallCmd = &cobra.Command{
	Use:   "install <name...>",
	Short: "Install adapter skills (and optionally run install recipes)",
	Args:  cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		mgr, err := catalog.NewManager()
		if err != nil {
			return err
		}
		var failures []string
		for _, name := range args {
			opts := catalog.InstallOptions{Run: toolsRun, Manager: toolsManager}
			if toolsRun {
				opts.Confirm = func(command string) bool {
					if autoYesFlag {
						return true
					}
					fmt.Printf("Run command for %s?\n  %s\nProceed? [y/N] ", name, command)
					line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
					ans := strings.ToLower(strings.TrimSpace(line))
					return ans == "y" || ans == "yes"
				}
			}
			result, err := mgr.Install(name, opts)
			if err != nil {
				failures = append(failures, fmt.Sprintf("%s: %v", name, err))
				continue
			}
			fmt.Printf("%s: adapter installed at %s\n", result.Name, result.SkillPath)
			if result.RanCommand != "" {
				fmt.Printf("  ran: %s\n", result.RanCommand)
			}
		}
		if len(failures) > 0 {
			return fmt.Errorf("%s", strings.Join(failures, "; "))
		}
		return nil
	},
}

var toolsUninstallCmd = &cobra.Command{
	Use:   "uninstall <name...>",
	Short: "Remove installed adapter skills",
	Args:  cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		mgr, err := catalog.NewManager()
		if err != nil {
			return err
		}
		var failures []string
		for _, name := range args {
			if err := mgr.Uninstall(name); err != nil {
				failures = append(failures, fmt.Sprintf("%s: %v", name, err))
				continue
			}
			fmt.Printf("%s: uninstalled\n", name)
		}
		if len(failures) > 0 {
			return fmt.Errorf("%s", strings.Join(failures, "; "))
		}
		return nil
	},
}

var toolsBuiltinCmd = &cobra.Command{
	Use:   "builtin",
	Short: "List the tools available to the agent (core, host, catalog, workspace, MCP)",
	RunE: func(cmd *cobra.Command, args []string) error {
		app, err := newHeadlessApp(buildConfig())
		if err != nil {
			return err
		}
		defer app.Shutdown()
		list := app.AgentTools()
		sort.Slice(list, func(i, j int) bool { return list[i].Name() < list[j].Name() })
		if toolsBuiltin {
			type info struct {
				Name            string `json:"name"`
				Description     string `json:"description"`
				ReadOnly        bool   `json:"readOnly"`
				ConcurrencySafe bool   `json:"concurrencySafe"`
				Destructive     bool   `json:"destructive"`
			}
			out := make([]info, 0, len(list))
			for _, tool := range list {
				desc, _ := tool.Description(context.Background(), nil, types.ToolOptions{Cwd: app.Config().Cwd})
				out = append(out, info{
					Name:            tool.Name(),
					Description:     desc,
					ReadOnly:        tool.IsReadOnly(nil),
					ConcurrencySafe: tool.IsConcurrencySafe(nil),
					Destructive:     tool.IsDestructive(nil),
				})
			}
			data, err := json.MarshalIndent(out, "", "  ")
			if err != nil {
				return err
			}
			fmt.Println(string(data))
			return nil
		}
		fmt.Printf("Agent tools (%d):\n", len(list))
		for _, tool := range list {
			flags := []string{}
			if tool.IsReadOnly(nil) {
				flags = append(flags, "read-only")
			}
			if tool.IsConcurrencySafe(nil) {
				flags = append(flags, "parallel-safe")
			}
			if tool.IsDestructive(nil) {
				flags = append(flags, "destructive")
			}
			if strings.HasPrefix(tool.Name(), "mcp__") {
				flags = append(flags, "mcp")
			}
			flagText := ""
			if len(flags) > 0 {
				flagText = " [" + strings.Join(flags, ",") + "]"
			}
			fmt.Printf("  - %-22s%s\n", tool.Name(), flagText)
		}
		return nil
	},
}

var toolsAICmd = &cobra.Command{
	Use:   "ai <goal...>",
	Short: "Ask the model to pick catalog packs for an engagement goal",
	Long: `Sends the catalog index to the configured model, asks it to choose a
minimal set of packs for the stated goal, then offers to install the adapters.
Use --run to also execute package-manager recipes.`,
	Args: cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		goal := strings.Join(args, " ")
		return runToolAdvisor(goal, toolsAILimit, toolsRun)
	},
}

func initToolsCmd() {
	rootCmd.AddCommand(toolsCmd)
	// v3.3 operator boundary: adapter-skill install/uninstall and `tools ai`
	// write SKILL.md / run package recipes and are operator-only. Fail closed
	// when invoked from an agent-spawned Bash/session child
	// (PWNTERM_AGENT_SUBPROCESS=1), which closes `sh -c`, `$(which pwnterm)` and
	// scripting-language wrappers around the CLI. Read-only list/search/show stay
	// available.
	toolsAgentGuard := func(cmd *cobra.Command, args []string) error {
		return plugin.RejectAgentSubprocess("pwnterm tools " + cmd.Name())
	}
	toolsInstallCmd.PreRunE = toolsAgentGuard
	toolsUninstallCmd.PreRunE = toolsAgentGuard
	toolsAICmd.PreRunE = toolsAgentGuard
	toolsBuiltinCmd.Flags().BoolVar(&toolsBuiltin, "json", false, "emit JSON with descriptions and metadata")
	toolsCmd.AddCommand(toolsListCmd, toolsSearchCmd, toolsShowCmd, toolsInstallCmd, toolsUninstallCmd, toolsAICmd, toolsBuiltinCmd)

	toolsListCmd.Flags().StringVar(&toolsCategory, "category", "", "filter by category")
	toolsListCmd.Flags().BoolVar(&toolsInstalled, "installed", false, "only show installed adapters")
	toolsInstallCmd.Flags().BoolVar(&toolsRun, "run", false, "also execute the package-manager install recipe")
	toolsInstallCmd.Flags().StringVar(&toolsManager, "manager", "", "preferred install manager (brew, apt, go, pipx)")
	toolsAICmd.Flags().IntVar(&toolsAILimit, "limit", 6, "maximum number of packs to recommend")
	toolsAICmd.Flags().BoolVar(&toolsRun, "run", false, "also execute package-manager recipes")
}
