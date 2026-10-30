package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"autopentest-go/internal/platform"
	"autopentest-go/internal/storage"

	"github.com/spf13/cobra"
)

// Platform commands operate directly on the workspace database, so they work
// headless (CI, scripts) without starting the desktop shell or the agent.

var platformFlags struct {
	task   string
	limit  int
	status string
	format string
	out    string
}

var taskCmd = &cobra.Command{
	Use:   "task",
	Short: "Manage assessment tasks (engagements)",
}

var taskListCmd = &cobra.Command{
	Use:   "list",
	Short: "List tasks",
	RunE: func(cmd *cobra.Command, args []string) error {
		svc, closeStore, err := openWorkspace()
		if err != nil {
			return err
		}
		defer closeStore()
		tasks, err := svc.Store().ListTasks(context.Background(), platform.TaskFilter{
			Status: platformFlags.status, Limit: platformFlags.limit,
		})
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
			fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%s\t%s\n", task.ID, task.Status,
				task.Stats.Findings, task.Stats.Assets, task.UpdatedAt.Format("2006-01-02 15:04"), task.Name)
		}
		return w.Flush()
	},
}

var taskCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Create a task",
	RunE: func(cmd *cobra.Command, args []string) error {
		goal, _ := cmd.Flags().GetString("goal")
		name, _ := cmd.Flags().GetString("name")
		scope, _ := cmd.Flags().GetStringSlice("scope")
		category, _ := cmd.Flags().GetString("category")
		if strings.TrimSpace(goal) == "" {
			return fmt.Errorf("--goal is required")
		}
		svc, closeStore, err := openWorkspace()
		if err != nil {
			return err
		}
		defer closeStore()
		task, err := svc.Store().CreateTask(context.Background(), platform.CreateTaskInput{
			Name: name, Goal: goal, Scope: scope, Category: category,
		})
		if err != nil {
			return err
		}
		fmt.Printf("Created task %s (%s)\n", task.ID, task.Name)
		return nil
	},
}

var taskShowCmd = &cobra.Command{
	Use:   "show <id>",
	Short: "Show a task with counters",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		svc, closeStore, err := openWorkspace()
		if err != nil {
			return err
		}
		defer closeStore()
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
			task.Stats.Assets, task.Stats.Findings, task.Stats.Critical, task.Stats.High,
			task.Stats.Medium, task.Stats.Low)
		return nil
	},
}

var findingCmd = &cobra.Command{
	Use:   "finding",
	Short: "Inspect findings",
}

var findingListCmd = &cobra.Command{
	Use:   "list",
	Short: "List findings",
	RunE: func(cmd *cobra.Command, args []string) error {
		svc, closeStore, err := openWorkspace()
		if err != nil {
			return err
		}
		defer closeStore()
		findings, err := svc.Store().ListFindings(context.Background(), platform.FindingFilter{
			TaskID: platformFlags.task, Limit: platformFlags.limit,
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
		for _, finding := range findings {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", finding.ID, finding.Severity, finding.Status, finding.Target, finding.Title)
		}
		return w.Flush()
	},
}

var assetCmd = &cobra.Command{
	Use:   "asset",
	Short: "Inspect assets",
}

var assetListCmd = &cobra.Command{
	Use:   "list",
	Short: "List assets",
	RunE: func(cmd *cobra.Command, args []string) error {
		svc, closeStore, err := openWorkspace()
		if err != nil {
			return err
		}
		defer closeStore()
		assets, err := svc.Store().ListAssets(context.Background(), platformFlags.task, "", platformFlags.limit)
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
			fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%s\n", asset.Type, asset.Value, asset.StatusCode, asset.Title,
				asset.LastSeenAt.Format("2006-01-02 15:04"))
		}
		return w.Flush()
	},
}

var reportCmd = &cobra.Command{
	Use:   "report",
	Short: "Generate reports",
}

var reportGenerateCmd = &cobra.Command{
	Use:   "generate <task-id>",
	Short: "Generate a Markdown or HTML report",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		svc, closeStore, err := openWorkspace()
		if err != nil {
			return err
		}
		defer closeStore()
		report, err := svc.GenerateReport(context.Background(), args[0], platformFlags.format)
		if err != nil {
			return err
		}
		if platformFlags.out != "" {
			path := platformFlags.out
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(path, []byte(report.Content), 0o644); err != nil {
				return err
			}
			fmt.Printf("Wrote %s (%d findings)\n", path, report.FindingCount)
			return nil
		}
		fmt.Print(report.Content)
		return nil
	},
}

var reportBundleCmd = &cobra.Command{
	Use:   "bundle <task-id>",
	Short: "Export a ZIP bundle (report.md + findings/assets CSV + JSON)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		svc, closeStore, err := openWorkspace()
		if err != nil {
			return err
		}
		defer closeStore()
		name, data, err := svc.ExportBundle(context.Background(), args[0])
		if err != nil {
			return err
		}
		path := platformFlags.out
		if path == "" {
			path = name
		}
		if err := os.WriteFile(path, data, 0o644); err != nil {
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
		svc, closeStore, err := openWorkspace()
		if err != nil {
			return err
		}
		defer closeStore()
		data, err := svc.FindingsCSV(context.Background(), args[0])
		if err != nil {
			return err
		}
		path := platformFlags.out
		if path == "" {
			path = "findings.csv"
		}
		if err := os.WriteFile(path, data, 0o644); err != nil {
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
		svc, closeStore, err := openWorkspace()
		if err != nil {
			return err
		}
		defer closeStore()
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

func openWorkspace() (*platform.Service, func(), error) {
	layout := storage.Current()
	store, err := platform.Open(layout.PlatformFile)
	if err != nil {
		return nil, func() {}, fmt.Errorf("open workspace database %s: %w", layout.PlatformFile, err)
	}
	return platform.NewService(store), func() { _ = store.Close() }, nil
}

func init() {
	rootCmd.AddCommand(platformCmd)

	platformCmd.AddCommand(taskCmd, findingCmd, assetCmd, reportCmd, statsCmd)
	taskCmd.AddCommand(taskListCmd, taskCreateCmd, taskShowCmd)
	findingCmd.AddCommand(findingListCmd)
	assetCmd.AddCommand(assetListCmd)
	reportCmd.AddCommand(reportGenerateCmd, reportBundleCmd, reportFindingsCSVCmd)

	taskListCmd.Flags().StringVar(&platformFlags.status, "status", "", "filter by status")
	taskListCmd.Flags().IntVar(&platformFlags.limit, "limit", 100, "max rows")
	taskCreateCmd.Flags().String("goal", "", "task goal (required)")
	taskCreateCmd.Flags().String("name", "", "task name")
	taskCreateCmd.Flags().StringSlice("scope", nil, "authorized scope entries")
	taskCreateCmd.Flags().String("category", "", "task category")
	findingListCmd.Flags().StringVar(&platformFlags.task, "task", "", "filter by task id")
	findingListCmd.Flags().IntVar(&platformFlags.limit, "limit", 500, "max rows")
	assetListCmd.Flags().StringVar(&platformFlags.task, "task", "", "filter by task id")
	assetListCmd.Flags().IntVar(&platformFlags.limit, "limit", 500, "max rows")
	reportGenerateCmd.Flags().StringVar(&platformFlags.format, "format", "markdown", "markdown or html")
	reportGenerateCmd.Flags().StringVar(&platformFlags.out, "out", "", "write to file instead of stdout")
	reportBundleCmd.Flags().StringVar(&platformFlags.out, "out", "", "output ZIP path (default: <task>.zip)")
	reportFindingsCSVCmd.Flags().StringVar(&platformFlags.out, "out", "", "output CSV path (default: findings.csv)")
}

var platformCmd = &cobra.Command{
	Use:   "workspace",
	Short: "Inspect the local assessment workspace",
}
