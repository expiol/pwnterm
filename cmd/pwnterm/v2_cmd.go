package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/expiol/pwnterm/internal/cli"
	"github.com/expiol/pwnterm/internal/daemon"
	"github.com/expiol/pwnterm/internal/platform"
)

var (
	v2RunsTask   string
	v2RunsStatus string
	v2RunsLimit  int
	v2RunsJSON   bool
	v2ResumeLast bool
	v2VerifyJSON bool
)

var runsCmd = &cobra.Command{
	Use:   "runs",
	Short: "List durable agent runs and recovery checkpoints",
	RunE: func(cmd *cobra.Command, args []string) error {
		v2RunsStatus = strings.TrimSpace(v2RunsStatus)
		if v2RunsStatus != "" && !platform.IsValidRunStatus(v2RunsStatus) {
			return fmt.Errorf("invalid run status %q (valid: %s)", v2RunsStatus, strings.Join(platform.RunStatuses(), ", "))
		}
		svc, closeDB, err := openWorkspace()
		if err != nil {
			return err
		}
		defer closeDB()
		runs, err := svc.Store().ListRunsFiltered(context.Background(), v2RunsTask, v2RunsStatus, v2RunsLimit)
		if err != nil {
			return err
		}
		if v2RunsJSON || jsonFlag {
			if runs == nil {
				runs = []platform.Run{}
			}
			raw, err := json.MarshalIndent(runs, "", "  ")
			if err != nil {
				return err
			}
			fmt.Println(string(raw))
			return nil
		}
		if len(runs) == 0 {
			fmt.Println("No durable runs.")
			return nil
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "RUN ID\tSTATUS\tSUBTYPE\tMODEL\tTASK\tUPDATED")
		for _, r := range runs {
			sub := r.ResultSubtype
			if sub == "" {
				sub = "-"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n",
				r.ID, r.Status, sub, r.ModelID, r.TaskID, r.UpdatedAt.Format("2006-01-02 15:04:05"))
		}
		return w.Flush()
	},
}

var runsShowCmd = &cobra.Command{
	Use:   "show <run-id>",
	Short: "Show one durable run's transcript projected from RunEvent history",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		svc, closeDB, err := openWorkspace()
		if err != nil {
			return err
		}
		defer closeDB()
		ctx := context.Background()
		store := svc.Store()
		run, err := store.GetRun(ctx, strings.TrimSpace(args[0]))
		if err != nil {
			return err
		}
		events, err := store.ListRunEvents(ctx, run.ID, 1, 0)
		if err != nil {
			return err
		}
		issueKey := ""
		if task, terr := store.GetTask(ctx, run.TaskID); terr == nil {
			issueKey = task.IssueKey
		}
		transcript := daemon.ProjectRunTranscript(events, daemon.TranscriptOptions{
			TaskID: run.TaskID, IssueKey: issueKey,
		})
		if jsonFlag || v2RunsJSON {
			raw, err := json.MarshalIndent(map[string]any{"run": run, "transcript": transcript}, "", "  ")
			if err != nil {
				return err
			}
			fmt.Println(string(raw))
			return nil
		}
		fmt.Printf("run %s · status=%s subtype=%s · task=%s · events=%d transcript=%d\n",
			run.ID, run.Status, run.ResultSubtype, firstNonEmpty(issueKey, run.TaskID, "-"), len(events), len(transcript))
		for _, entry := range transcript {
			label := entry.Kind
			if entry.ToolName != "" {
				label += " " + entry.ToolName
			}
			fmt.Printf("\n[%d] %s\n", entry.Seq, label)
			switch entry.Kind {
			case "tool":
				if entry.ToolInput != "" {
					fmt.Printf("input: %s\n", entry.ToolInput)
				}
				if entry.ToolOutput != "" {
					fmt.Printf("output: %s\n", entry.ToolOutput)
				}
				if entry.IsError {
					fmt.Println("error: true")
				}
			default:
				if entry.Text != "" {
					fmt.Println(entry.Text)
				}
			}
		}
		return nil
	},
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

var resumeCmd = &cobra.Command{
	Use:   "resume [run-id]",
	Short: "Recover and continue an interrupted or paused agent run without replaying mutating tool calls",
	Args:  cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		spec := "last"
		if len(args) == 1 && strings.TrimSpace(args[0]) != "" {
			spec = strings.TrimSpace(args[0])
		} else if !v2ResumeLast && strings.TrimSpace(resumeFlag) != "" {
			spec = strings.TrimSpace(resumeFlag)
		}
		cfg := buildConfig()
		cfg.ResumeRunID = spec
		if !replFlag {
			cfg.PrintMode = true
		}
		app := cli.NewApp(cfg, version)
		if err := app.Initialize(); err != nil {
			return err
		}
		defer app.Shutdown()
		return app.Run("")
	},
}

var verifyBundleCmd = &cobra.Command{
	Use:   "verify-bundle <bundle.zip>",
	Short: "Offline cryptographic & evidence-chain verifier for a PwnTerm 2.0 evidence bundle ZIP",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		report, verifyErr := platform.VerifyBundle(args[0])
		if v2VerifyJSON || jsonFlag {
			raw, _ := json.MarshalIndent(report, "", "  ")
			fmt.Println(string(raw))
		} else {
			status := "VALID"
			if !report.Valid {
				status = "INVALID"
			}
			fmt.Printf("Bundle verification: %s\n", status)
			fmt.Printf("  schema:            %s\n", report.SchemaVersion)
			fmt.Printf("  task:              %s\n", report.TaskID)
			fmt.Printf("  roe_hash:          %s\n", report.RoEHash)
			fmt.Printf("  checked_files:     %d\n", report.CheckedFiles)
			fmt.Printf("  verified_criteria: %d\n", report.VerifiedCriteria)
			for _, w := range report.Warnings {
				fmt.Printf("  warning: %s\n", w)
			}
			for _, e := range report.Errors {
				fmt.Printf("  error:   %s\n", e)
			}
		}
		if !report.Valid {
			if verifyErr != nil {
				return verifyErr
			}
			return fmt.Errorf("bundle verification failed (%d error(s))", len(report.Errors))
		}
		return nil
	},
}

func initV2Cmds() {
	rootCmd.AddCommand(runsCmd, resumeCmd, verifyBundleCmd)
	runsCmd.AddCommand(runsShowCmd)

	runsCmd.Flags().StringVar(&v2RunsTask, "task", "", "filter runs by task id")
	runsCmd.Flags().StringVar(&v2RunsStatus, "status", "", "filter runs by status (running, interrupted, completed, failed)")
	runsCmd.Flags().IntVar(&v2RunsLimit, "limit", 25, "max runs to list")
	runsCmd.Flags().BoolVar(&v2RunsJSON, "json", false, "output JSON")

	resumeCmd.Flags().BoolVar(&v2ResumeLast, "last", false, "resume the most recent durable run")
	verifyBundleCmd.Flags().BoolVar(&v2VerifyJSON, "json", false, "output JSON verification report")
}
