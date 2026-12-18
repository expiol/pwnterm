package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/storage"
)

var (
	wsTask     string
	wsLimit    int
	wsStatus   string
	wsSeverity string
	wsQuery    string
	wsFormat   string
	wsOut      string
	wsGoal     string
	wsName     string
	wsScope    []string
	wsCategory string
)

var taskCmd = &cobra.Command{Use: "task", Short: "Manage engagement tasks"}
var taskListCmd = &cobra.Command{
	Use:   "list",
	Short: "List tasks",
	RunE: func(cmd *cobra.Command, args []string) error {
		svc, closeDB, err := openWorkspace()
		if err != nil {
			return err
		}
		defer closeDB()
		tasks, err := svc.Store().ListTasks(context.Background(), platform.TaskFilter{Status: wsStatus, Limit: wsLimit})
		if err != nil {
			return err
		}
		if len(tasks) == 0 {
			fmt.Println("No tasks.")
			return nil
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tSTATUS\tFINDINGS\tASSETS\tUPDATED\tNAME")
		for _, task := range tasks {
			fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%s\t%s\n", task.ID, task.Status, task.Stats.Findings, task.Stats.Assets, task.UpdatedAt.Format("2006-01-02 15:04"), task.Name)
		}
		return w.Flush()
	},
}

var taskCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Create an engagement task",
	RunE: func(cmd *cobra.Command, args []string) error {
		if strings.TrimSpace(wsGoal) == "" {
			return fmt.Errorf("--goal is required")
		}
		svc, closeDB, err := openWorkspace()
		if err != nil {
			return err
		}
		defer closeDB()
		task, err := svc.Store().CreateTask(context.Background(), platform.CreateTaskInput{
			Name: wsName, Goal: wsGoal, Scope: wsScope, Category: wsCategory,
		})
		if err != nil {
			return err
		}
		fmt.Printf("Created task %s (%s)\n", task.ID, task.Name)
		fmt.Printf("Bind it with: pwnterm --task %s\n", task.ID)
		return nil
	},
}

var taskShowCmd = &cobra.Command{
	Use:   "show <id>",
	Short: "Show a task",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		svc, closeDB, err := openWorkspace()
		if err != nil {
			return err
		}
		defer closeDB()
		task, err := svc.Store().GetTask(context.Background(), args[0])
		if err != nil {
			return err
		}
		fmt.Printf("%s  %s\n", task.Name, task.ID)
		fmt.Printf("status: %s  category: %s  updated: %s\n", task.Status, task.Category, task.UpdatedAt.Format(time.RFC3339))
		fmt.Printf("goal: %s\n", task.Goal)
		if len(task.Scope) > 0 {
			fmt.Printf("scope: %s\n", strings.Join(task.Scope, ", "))
		}
		fmt.Printf("assets: %d  findings: %d (critical %d / high %d / medium %d / low %d)\n",
			task.Stats.Assets, task.Stats.Findings, task.Stats.Critical, task.Stats.High, task.Stats.Medium, task.Stats.Low)
		return nil
	},
}

var taskScopeCmd = &cobra.Command{
	Use:   "scope <add|set> <task-id> <entry...>",
	Short: "Add or replace a task's authorized scope",
	Args:  cobra.MinimumNArgs(3),
	RunE: func(cmd *cobra.Command, args []string) error {
		svc, closeDB, err := openWorkspace()
		if err != nil {
			return err
		}
		defer closeDB()
		task, err := svc.Store().GetTask(context.Background(), args[1])
		if err != nil {
			return err
		}
		scope := append([]string(nil), task.Scope...)
		if args[0] == "set" {
			scope = nil
		} else if args[0] != "add" {
			return fmt.Errorf("usage: task scope <add|set> <task-id> <entry...>")
		}
		scope = append(scope, args[2:]...)
		updated, err := svc.Store().UpdateTask(context.Background(), task.ID, platform.UpdateTaskInput{Scope: &scope})
		if err != nil {
			return err
		}
		fmt.Printf("scope (%d): %s\n", len(updated.Scope), strings.Join(updated.Scope, ", "))
		return nil
	},
}

var findingCmd = &cobra.Command{Use: "finding", Short: "Inspect findings"}
var findingListCmd = &cobra.Command{
	Use:   "list",
	Short: "List findings",
	RunE: func(cmd *cobra.Command, args []string) error {
		svc, closeDB, err := openWorkspace()
		if err != nil {
			return err
		}
		defer closeDB()
		findings, err := svc.Store().ListFindings(context.Background(), platform.FindingFilter{
			TaskID: wsTask, Severity: wsSeverity, Status: wsStatus, Query: wsQuery, Limit: wsLimit,
		})
		if err != nil {
			return err
		}
		if len(findings) == 0 {
			fmt.Println("No findings.")
			return nil
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tSEVERITY\tSTATUS\tTARGET\tTITLE")
		for _, f := range findings {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", f.ID, f.Severity, f.Status, f.Target, f.Title)
		}
		return w.Flush()
	},
}

var assetCmd = &cobra.Command{Use: "asset", Short: "Inspect assets"}
var assetListCmd = &cobra.Command{
	Use:   "list",
	Short: "List assets",
	RunE: func(cmd *cobra.Command, args []string) error {
		svc, closeDB, err := openWorkspace()
		if err != nil {
			return err
		}
		defer closeDB()
		assets, err := svc.Store().ListAssets(context.Background(), wsTask, wsQuery, wsLimit)
		if err != nil {
			return err
		}
		if len(assets) == 0 {
			fmt.Println("No assets.")
			return nil
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "TYPE\tVALUE\tSTATUS\tTITLE\tLAST SEEN")
		for _, asset := range assets {
			value := asset.Value
			if asset.URL != "" {
				value = asset.URL
			}
			fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%s\n", asset.Type, value, asset.StatusCode, asset.Title, asset.LastSeenAt.Format("2006-01-02 15:04"))
		}
		return w.Flush()
	},
}

var reportCmd = &cobra.Command{Use: "report", Short: "Generate and export engagement reports"}
var reportGenerateCmd = &cobra.Command{
	Use:   "generate <task-id>",
	Short: "Generate a Markdown or HTML report",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		svc, closeDB, err := openWorkspace()
		if err != nil {
			return err
		}
		defer closeDB()
		report, err := svc.GenerateReport(context.Background(), args[0], wsFormat)
		if err != nil {
			return err
		}
		if wsOut != "" {
			if err := os.MkdirAll(filepath.Dir(wsOut), 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(wsOut, []byte(report.Content), 0o600); err != nil {
				return err
			}
			fmt.Printf("Wrote %s (%d findings)\n", wsOut, report.FindingCount)
			return nil
		}
		fmt.Print(report.Content)
		return nil
	},
}

var reportBundleCmd = &cobra.Command{
	Use:   "bundle <task-id>",
	Short: "Export a ZIP evidence bundle (report + traffic + evidence + artifacts + SHA-256 manifest)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		svc, closeDB, err := openWorkspace()
		if err != nil {
			return err
		}
		defer closeDB()
		name, data, err := svc.ExportBundle(context.Background(), args[0])
		if err != nil {
			return err
		}
		path := wsOut
		if path == "" {
			path = name
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			return err
		}
		fmt.Printf("Wrote %s (%d bytes)\n", path, len(data))
		return nil
	},
}

var reportFindingsCSVCmd = &cobra.Command{
	Use:   "findings-csv <task-id>",
	Short: "Export the task's findings as CSV",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		svc, closeDB, err := openWorkspace()
		if err != nil {
			return err
		}
		defer closeDB()
		data, err := svc.FindingsCSV(context.Background(), args[0])
		if err != nil {
			return err
		}
		path := wsOut
		if path == "" {
			path = "findings.csv"
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			return err
		}
		fmt.Printf("Wrote %s (%d bytes)\n", path, len(data))
		return nil
	},
}

var statsCmd = &cobra.Command{
	Use:   "stats",
	Short: "Print workspace counters",
	RunE: func(cmd *cobra.Command, args []string) error {
		svc, closeDB, err := openWorkspace()
		if err != nil {
			return err
		}
		defer closeDB()
		stats, err := svc.Store().Dashboard(context.Background())
		if err != nil {
			return err
		}
		fmt.Printf("tasks: %d (active %d, done %d)\n", stats.Tasks, stats.ActiveTasks, stats.Completed)
		fmt.Printf("assets: %d\n", stats.Assets)
		fmt.Printf("findings: %d (critical %d, high %d, medium %d, low %d, info %d)\n",
			stats.Findings, stats.Critical, stats.High, stats.Medium, stats.Low, stats.Info)
		fmt.Printf("traffic: %d  pending approvals: %d\n", stats.Traffic, stats.Pending)
		return nil
	},
}

func initWorkspaceCmds() {
	rootCmd.AddCommand(taskCmd, findingCmd, assetCmd, reportCmd, statsCmd)
	taskCmd.AddCommand(taskListCmd, taskCreateCmd, taskShowCmd, taskScopeCmd)
	findingCmd.AddCommand(findingListCmd)
	assetCmd.AddCommand(assetListCmd)
	reportCmd.AddCommand(reportGenerateCmd, reportBundleCmd, reportFindingsCSVCmd)

	taskListCmd.Flags().StringVar(&wsStatus, "status", "", "filter by status")
	taskListCmd.Flags().IntVar(&wsLimit, "limit", 100, "max rows")
	taskCreateCmd.Flags().StringVar(&wsGoal, "goal", "", "engagement goal (required)")
	taskCreateCmd.Flags().StringVar(&wsName, "name", "", "task name")
	taskCreateCmd.Flags().StringSliceVar(&wsScope, "scope", nil, "authorized scope entries")
	taskCreateCmd.Flags().StringVar(&wsCategory, "category", "", "task category")
	findingListCmd.Flags().StringVar(&wsTask, "task", "", "filter by task id")
	findingListCmd.Flags().StringVar(&wsSeverity, "severity", "", "filter by severity")
	findingListCmd.Flags().StringVar(&wsStatus, "status", "", "filter by status")
	findingListCmd.Flags().StringVar(&wsQuery, "query", "", "search title/target")
	findingListCmd.Flags().IntVar(&wsLimit, "limit", 500, "max rows")
	assetListCmd.Flags().StringVar(&wsTask, "task", "", "filter by task id")
	assetListCmd.Flags().StringVar(&wsQuery, "query", "", "search assets")
	assetListCmd.Flags().IntVar(&wsLimit, "limit", 500, "max rows")
	reportGenerateCmd.Flags().StringVar(&wsFormat, "format", "markdown", "markdown or html")
	reportGenerateCmd.Flags().StringVar(&wsOut, "out", "", "write to file instead of stdout")
	reportBundleCmd.Flags().StringVar(&wsOut, "out", "", "output ZIP path")
	reportFindingsCSVCmd.Flags().StringVar(&wsOut, "out", "", "output CSV path")
}

func openWorkspace() (*platform.Service, func(), error) {
	layout := storage.Current()
	if err := layout.Ensure(); err != nil {
		return nil, func() {}, err
	}
	store, err := platform.Open(layout.PlatformFile)
	if err != nil {
		return nil, func() {}, fmt.Errorf("open workspace database %s: %w", layout.PlatformFile, err)
	}
	return platform.NewService(store), func() { _ = store.Close() }, nil
}
