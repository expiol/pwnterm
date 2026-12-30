package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/expiol/pwnterm/internal/cli"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/storage"
)

var (
	wsTask            string
	wsLimit           int
	wsStatus          string
	wsSeverity        string
	wsQuery           string
	wsFormat          string
	wsTemplate        string
	wsOut             string
	wsGoal            string
	wsName            string
	wsMaxTokens       int64
	wsMaxLLMTurns     int
	wsMaxIntentTokens int64
	wsMaxIntentTurns  int
	wsMaxCostUSD      float64
	wsMaxCostCNY      float64
	wsScope           []string
	wsCategory        string

	wsEvidenceTask        string
	wsEvidenceID          string
	wsEvidenceResult      string
	wsEvidenceNote        string
	wsEvidenceJSON        bool
	wsOverrideReason      string
	wsOverrideNote        string
	wsOverrideBy          string
	wsOverrideClear       bool
	wsAdjudication        string
	wsAdjReason           string
	wsAdjNote             string
	wsAdjBy               string
	wsAdjClear            bool
	wsRetestIdentities    string
	wsRetestRuns          int
	wsRetestConfirmWrites bool

	wsTargetTask string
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
		if jsonFlag {
			if tasks == nil {
				tasks = []platform.Task{}
			}
			raw, err := json.MarshalIndent(tasks, "", "  ")
			if err != nil {
				return err
			}
			fmt.Println(string(raw))
			return nil
		}
		if len(tasks) == 0 {
			fmt.Println("No tasks.")
			return nil
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tSTATUS\tVERIFIED FINDINGS\tASSETS\tUPDATED\tNAME")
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
		input := platform.CreateTaskInput{
			Name: wsName, Goal: wsGoal, Scope: wsScope, Category: wsCategory,
		}
		if wsMaxTokens > 0 || wsMaxLLMTurns > 0 || wsMaxIntentTokens > 0 || wsMaxIntentTurns > 0 || wsMaxCostUSD > 0 || wsMaxCostCNY > 0 {
			input.Budget = &platform.TaskBudget{
				MaxTokens: wsMaxTokens, MaxLLMTurns: wsMaxLLMTurns,
				MaxIntentTokens: wsMaxIntentTokens, MaxIntentTurns: wsMaxIntentTurns,
				MaxCostUSD: wsMaxCostUSD, MaxCostCNY: wsMaxCostCNY,
			}
		}
		task, err := svc.Store().CreateTask(context.Background(), input)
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
		if jsonFlag {
			raw, err := json.MarshalIndent(task, "", "  ")
			if err != nil {
				return err
			}
			fmt.Println(string(raw))
			return nil
		}
		fmt.Printf("%s  %s\n", task.Name, task.ID)
		fmt.Printf("status: %s  category: %s  updated: %s\n", task.Status, task.Category, task.UpdatedAt.Format(time.RFC3339))
		fmt.Printf("goal: %s\n", task.Goal)
		if len(task.Scope) > 0 {
			fmt.Printf("scope: %s\n", strings.Join(task.Scope, ", "))
		}
		fmt.Printf("assets: %d  verified findings: %d (critical %d / high %d / medium %d / low %d)\n",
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

var taskExplorationCmd = &cobra.Command{
	Use:   "exploration <task-ref>",
	Short: "Show the read-only exploration projection for a task",
	Long: "Derive the read-only exploration graph (goal, intents, facts, findings, hints) " +
		"from a task's hypotheses, findings, evidence, and assets. Accepts a tsk_* id or " +
		"PWN-N issue key. Use --json for the full pwnterm.exploration-projection/1 document.",
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		svc, closeDB, err := openWorkspace()
		if err != nil {
			return err
		}
		defer closeDB()
		proj, err := svc.Store().BuildExplorationProjection(context.Background(), args[0])
		if err != nil {
			return err
		}
		if jsonFlag {
			raw, err := json.MarshalIndent(proj, "", "  ")
			if err != nil {
				return err
			}
			fmt.Println(string(raw))
			return nil
		}
		header := proj.TaskID
		if proj.IssueKey != "" {
			header = proj.IssueKey + " (" + proj.TaskID + ")"
		}
		fmt.Printf("task: %s\n", header)
		fmt.Printf("schema: %s  nodes: %d  edges: %d  anchors: %d\n",
			proj.SchemaVersion, len(proj.Nodes), len(proj.Edges), len(proj.Anchors))

		fmt.Println("NODES")
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "KIND\tID\tSTATUS\tTITLE")
		for _, n := range proj.Nodes {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", n.Kind, n.ID, n.Status, n.Title)
		}
		if err := w.Flush(); err != nil {
			return err
		}

		fmt.Println("EDGES")
		w = tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "RELATION\tSRC\tDST")
		for _, e := range proj.Edges {
			fmt.Fprintf(w, "%s\t%s\t%s\n", e.Relation, e.Src, e.Dst)
		}
		if err := w.Flush(); err != nil {
			return err
		}

		fmt.Println("ANCHORS")
		w = tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "NODE\tASSET\tTYPE")
		for _, a := range proj.Anchors {
			fmt.Fprintf(w, "%s\t%s\t%s\n", a.NodeID, a.AssetID, a.AssetType)
		}
		return w.Flush()
	},
}

var findingCmd = &cobra.Command{Use: "finding", Short: "Inspect findings"}
var findingListCmd = &cobra.Command{
	Use:   "list",
	Short: "List findings",
	RunE: func(cmd *cobra.Command, args []string) error {
		wsSeverity = strings.ToLower(strings.TrimSpace(wsSeverity))
		if wsSeverity != "" && !platform.ValidSeverity(wsSeverity) {
			return fmt.Errorf("invalid severity %q (valid: %s)", wsSeverity, strings.Join(platform.Severities(), ", "))
		}
		wsStatus = strings.ToLower(strings.TrimSpace(wsStatus))
		if wsStatus != "" && !platform.IsValidFindingStatus(wsStatus) {
			return fmt.Errorf("invalid finding status %q (valid: %s)", wsStatus, strings.Join(platform.FindingStatuses(), ", "))
		}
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
		if jsonFlag {
			if findings == nil {
				findings = []platform.Finding{}
			}
			raw, err := json.MarshalIndent(findings, "", "  ")
			if err != nil {
				return err
			}
			fmt.Println(string(raw))
			return nil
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

var findingAuditCmd = &cobra.Command{
	Use:   "audit --task <task>",
	Short: "Summarize finding proof levels and quote/control coverage",
	RunE: func(cmd *cobra.Command, args []string) error {
		if strings.TrimSpace(wsTask) == "" {
			return fmt.Errorf("--task is required (task id or issue key)")
		}
		svc, closeDB, err := openWorkspace()
		if err != nil {
			return err
		}
		defer closeDB()
		task, err := svc.Store().GetTask(context.Background(), wsTask)
		if err != nil {
			return err
		}
		summary, err := svc.Store().EvidenceSufficiencySummary(context.Background(), task.ID)
		if err != nil {
			return err
		}
		if jsonFlag {
			raw, err := json.MarshalIndent(summary, "", "  ")
			if err != nil {
				return err
			}
			fmt.Println(string(raw))
			return nil
		}
		fmt.Printf("task %s (%s): findings=%d verified=%d candidates=%d\n", task.Name, task.ID, summary.TotalFindings, summary.Verified, summary.Candidates)
		fmt.Printf("proof levels: none=%d single=%d quote=%d control=%d quote+control=%d\n",
			summary.ProofLevels[platform.ProofLevelNone], summary.ProofLevels[platform.ProofLevelSingleEvidence],
			summary.ProofLevels[platform.ProofLevelQuoteBound], summary.ProofLevels[platform.ProofLevelControlBound],
			summary.ProofLevels[platform.ProofLevelQuoteAndControl])
		fmt.Printf("quoteVerified=%d controlVerified=%d verifiedWithoutQuote=%d verifiedWithoutControl=%d\n",
			summary.QuoteVerified, summary.ControlVerified, summary.VerifiedWithoutQuote, summary.VerifiedWithoutControl)
		fmt.Printf("authz findings=%d verified=%d verifiedWithControl=%d\n", summary.AuthzFindings, summary.AuthzVerified, summary.AuthzVerifiedWithControl)
		fmt.Printf("adjudicated=%d supported=%d unsupportedWithQuote=%d ESR=%.1f%% UBQ=%.1f%%\n",
			summary.Adjudicated, summary.SupportedFindings, summary.UnsupportedWithQuote, summary.ESR, summary.UBQ)
		fmt.Printf("tokens=%d costUsd=%.6f costCny=%.6f costToVerifiedUsd=%.6f costToVerifiedCny=%.6f tokensToVerified=%d\n",
			summary.TotalTokens, summary.TotalCostUSD, summary.TotalCostCNY,
			summary.CostToVerifiedUSD, summary.CostToVerifiedCNY, summary.TokensToVerified)
		if len(summary.Rows) == 0 {
			return nil
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tSEVERITY\tVERIFY\tPROOF\tQUOTE\tCONTROL\tTITLE")
		for _, row := range summary.Rows {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%t\t%t\t%s\n", row.FindingID, row.Severity, row.Verification, row.ProofLevel, row.QuoteVerified, row.ControlVerified, row.Title)
		}
		return w.Flush()
	},
}

var findingOverrideContradictionCmd = &cobra.Command{
	Use:   "override-contradiction <finding-id>",
	Short: "Operator-only override of a trusted contradiction on a finding",
	Long: "Record or clear an operator override for a trusted contradiction on a finding. " +
		"This command is local CLI-only and is never exposed as an agent tool. " +
		"The override is stored with operator, reason and timestamp and is surfaced in finding verification.",
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		svc, closeDB, err := openWorkspace()
		if err != nil {
			return err
		}
		defer closeDB()
		updated, err := svc.Store().SetFindingContradictionOverride(
			context.Background(), args[0], wsOverrideBy, wsOverrideReason, wsOverrideNote, !wsOverrideClear,
		)
		if err != nil {
			return err
		}
		if jsonFlag {
			raw, err := json.MarshalIndent(updated, "", "  ")
			if err != nil {
				return err
			}
			fmt.Println(string(raw))
			return nil
		}
		if wsOverrideClear {
			fmt.Printf("cleared contradiction override for %s\n", updated.ID)
		} else {
			fmt.Printf("recorded contradiction override for %s by=%s reason=%s\n", updated.ID, updated.ContradictionOverrideBy, updated.ContradictionOverrideReason)
		}
		return nil
	},
}

var findingAdjudicateCmd = &cobra.Command{
	Use:   "adjudicate <finding-id>",
	Short: "Operator-only adjudication of a finding's validity/support",
	Long: "Record or clear an operator adjudication used for evidence-quality metrics " +
		"(ESR/UBQ). This command is local CLI-only and is never exposed as an agent tool. " +
		"The verdict, operator, reason and timestamp are stored in the finding supplemental note and activity audit.",
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		svc, closeDB, err := openWorkspace()
		if err != nil {
			return err
		}
		defer closeDB()
		updated, err := svc.Store().SetFindingAdjudication(
			context.Background(), args[0], wsAdjudication, wsAdjBy, wsAdjReason, wsAdjNote, wsAdjClear,
		)
		if err != nil {
			return err
		}
		if jsonFlag {
			raw, err := json.MarshalIndent(updated, "", "  ")
			if err != nil {
				return err
			}
			fmt.Println(string(raw))
			return nil
		}
		if wsAdjClear {
			fmt.Printf("cleared adjudication for %s\n", updated.ID)
		} else {
			fmt.Printf("recorded adjudication for %s verdict=%s by=%s\n", updated.ID, updated.Adjudication, updated.AdjudicationBy)
		}
		return nil
	},
}

var findingRetestCmd = &cobra.Command{
	Use:   "retest <finding-id>",
	Short: "Re-export and replay a finding's proof capsule, recording a retest",
	Long: "Deterministic retester: build the latest proof capsule for a verified finding, " +
		"replay its recorded exchange through the scope/RoE-enforcing egress gateway, and record " +
		"AddRetest plus redacted replay traffic. No evidence or verification rows are created or promoted.",
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx := context.Background()
		svc, closeDB, err := openWorkspace()
		if err != nil {
			return err
		}
		defer closeDB()
		capsule, err := cli.BuildProofCapsule(ctx, svc.Store(), args[0])
		if err != nil {
			return err
		}
		report, replayErr := cli.ReplayProofCapsule(ctx, svc.Store(), capsule, cli.ProofReplayOptions{
			Runs:           wsRetestRuns,
			ConfirmWrites:  wsRetestConfirmWrites,
			Record:         true,
			IdentitiesFile: wsRetestIdentities,
		})
		if report == nil {
			return replayErr
		}
		if jsonFlag {
			raw, err := json.MarshalIndent(report, "", "  ")
			if err != nil {
				return err
			}
			fmt.Println(string(raw))
			return replayErr
		}
		if report.Record != nil {
			fmt.Printf("Retest %s: outcome=%s findingStatus=%s traffic=%d\n", report.Record.RetestID, report.Outcome, report.Record.FindingStatus, len(report.Record.TrafficIDs))
		} else {
			fmt.Printf("Retest outcome=%s (no retest recorded): %s\n", report.Outcome, report.Reason)
		}
		return replayErr
	},
}

var evidenceCmd = &cobra.Command{
	Use:   "evidence",
	Short: "Operator-only evidence verification (promotes genuinely evidenced findings)",
}
var evidenceVerifyCmd = &cobra.Command{
	Use:   "verify",
	Short: "Record an operator verification for one evidence item and reconcile finding status",
	Long: "Operator-only manual review. Records VerifiedBy=operator for the evidence item, " +
		"promotes linked findings to confirmed only when the evidence supports them, and " +
		"demotes linked confirmed findings when the operator contradicts or fails to verify " +
		"their evidence. This command is local CLI-only and is not exposed as an agent tool.",
	RunE: func(cmd *cobra.Command, args []string) error {
		if strings.TrimSpace(wsEvidenceTask) == "" || strings.TrimSpace(wsEvidenceID) == "" {
			return fmt.Errorf("--task and --evidence are required")
		}
		if strings.TrimSpace(wsEvidenceResult) == "" {
			return fmt.Errorf("--result is required (verified|contradicted|partial|insufficient)")
		}
		svc, closeDB, err := openWorkspace()
		if err != nil {
			return err
		}
		defer closeDB()
		outcome, err := svc.VerifyEvidenceAsOperator(context.Background(), wsEvidenceTask, wsEvidenceID, wsEvidenceResult, wsEvidenceNote)
		if err != nil {
			return err
		}
		if wsEvidenceJSON || jsonFlag {
			raw, err := json.MarshalIndent(outcome, "", "  ")
			if err != nil {
				return err
			}
			fmt.Println(string(raw))
			return nil
		}
		fmt.Printf("Recorded operator verification: verification_id=%s evidence=%s result=%s verified_by=%s\n",
			outcome.Verification.ID, outcome.Verification.EvidenceID, outcome.Verification.Result, outcome.Verification.VerifiedBy)
		if len(outcome.Findings) == 0 {
			fmt.Println("No linked finding workflow status changed.")
		} else {
			for _, tr := range outcome.Findings {
				fmt.Printf("Finding %s (%s): status %s -> %s (verification=%s verified=%v)\n",
					tr.FindingID, tr.Title, tr.PreviousStatus, tr.Status, tr.Verification, tr.Verified)
			}
		}
		for _, tr := range outcome.Criteria {
			fmt.Printf("Criterion %s (%s): status %s -> %s\n", tr.CriterionID, tr.Statement, tr.PreviousStatus, tr.Status)
		}
		return nil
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
		if jsonFlag {
			if assets == nil {
				assets = []platform.Asset{}
			}
			raw, err := json.MarshalIndent(assets, "", "  ")
			if err != nil {
				return err
			}
			fmt.Println(string(raw))
			return nil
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
	Short: "Generate a Markdown, HTML, or SARIF 2.1.0 report",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		svc, closeDB, err := openWorkspace()
		if err != nil {
			return err
		}
		defer closeDB()
		if strings.EqualFold(strings.TrimSpace(wsFormat), "sarif") {
			data, serr := svc.ExportSARIF(context.Background(), args[0])
			if serr != nil {
				return serr
			}
			if wsOut != "" {
				if err := os.MkdirAll(filepath.Dir(wsOut), 0o755); err != nil {
					return err
				}
				if err := os.WriteFile(wsOut, data, 0o600); err != nil {
					return err
				}
				verified, candidates := 0, 0
				resolvedID := args[0]
				if tk, terr := svc.Store().GetTask(context.Background(), args[0]); terr == nil {
					resolvedID = tk.ID
				}
				if counts, cerr := svc.Store().FindingCounts(context.Background(), resolvedID); cerr == nil {
					verified, candidates = counts.Verified, counts.Candidates
				}
				fmt.Fprintf(cmd.OutOrStdout(), "Wrote %s (%d verified findings, %d unverified candidates in run.properties; format=sarif)\n", wsOut, verified, candidates)
				return nil
			}
			fmt.Fprintln(cmd.OutOrStdout(), string(data))
			return nil
		}
		report, err := svc.GenerateReportWithOptions(context.Background(), args[0], wsFormat, platform.ReportOptions{Template: wsTemplate})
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
			candidates := 0
			if counts, cerr := svc.Store().FindingCounts(context.Background(), report.TaskID); cerr == nil {
				candidates = counts.Candidates
			}
			templateName := strings.ToLower(strings.TrimSpace(wsTemplate))
			if templateName == "" {
				templateName = platform.ReportTemplateStandard
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Wrote %s (%d verified findings, %d unverified candidates in appendix; template=%s)\n", wsOut, report.FindingCount, candidates, templateName)
			return nil
		}
		fmt.Fprint(cmd.OutOrStdout(), report.Content)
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
		if jsonFlag {
			raw, err := json.MarshalIndent(stats, "", "  ")
			if err != nil {
				return err
			}
			fmt.Println(string(raw))
			return nil
		}
		fmt.Printf("tasks: %d (active %d, done %d)\n", stats.Tasks, stats.ActiveTasks, stats.Completed)
		fmt.Printf("assets: %d\n", stats.Assets)
		fmt.Printf("verified findings: %d (critical %d, high %d, medium %d, low %d, info %d)\n",
			stats.Findings, stats.Critical, stats.High, stats.Medium, stats.Low, stats.Info)
		fmt.Printf("traffic: %d  pending approvals: %d\n", stats.Traffic, stats.Pending)
		return nil
	},
}

// ---------------------------------------------------------------------------
// Operator target approval gate (P1-B). Approve/deny are operator-only CLI
// actions; no agent-callable approval tool exists.

var targetCmd = &cobra.Command{
	Use:   "target",
	Short: "Operator approval gate for newly discovered target hosts",
}
var targetListCmd = &cobra.Command{
	Use:   "list --task <task>",
	Short: "List target approval gate hosts (pending/approved/denied)",
	RunE: func(cmd *cobra.Command, args []string) error {
		if strings.TrimSpace(wsTargetTask) == "" {
			return fmt.Errorf("--task is required (task id or issue key)")
		}
		svc, closeDB, err := openWorkspace()
		if err != nil {
			return err
		}
		defer closeDB()
		ctx := context.Background()
		task, err := svc.Store().GetTask(ctx, wsTargetTask)
		if err != nil {
			return err
		}
		rows, err := svc.Store().ListTargetApprovals(ctx, task.ID)
		if err != nil {
			return err
		}
		if jsonFlag {
			if rows == nil {
				rows = []platform.TargetApproval{}
			}
			payload := struct {
				TaskID            string                    `json:"taskId"`
				IssueKey          string                    `json:"issueKey"`
				TargetGateEnabled bool                      `json:"targetGateEnabled"`
				Targets           []platform.TargetApproval `json:"targets"`
			}{TaskID: task.ID, IssueKey: task.IssueKey, TargetGateEnabled: task.TargetGateEnabled, Targets: rows}
			raw, err := json.MarshalIndent(payload, "", "  ")
			if err != nil {
				return err
			}
			fmt.Println(string(raw))
			return nil
		}
		gate := "ON"
		if !task.TargetGateEnabled {
			gate = "OFF (operator-disabled; scope/RoE still enforced)"
		}
		key := task.IssueKey
		if key == "" {
			key = task.ID
		}
		fmt.Printf("task %s (%s) target gate: %s\n", key, task.ID, gate)
		if len(rows) == 0 {
			fmt.Println("No target hosts recorded yet. Newly discovered hosts are auto-approved when known or explicitly enumerated in the exact include scope; otherwise they start pending.")
			return nil
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "STATE\tHOST\tSOURCE\tDECIDED BY\tDECIDED AT\tFEEDBACK")
		for _, row := range rows {
			decidedAt := "-"
			if row.DecidedAt != nil {
				decidedAt = row.DecidedAt.Format("2006-01-02 15:04")
			}
			decidedBy := row.DecidedBy
			if decidedBy == "" {
				decidedBy = "-"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", row.State, row.Host, row.Source, decidedBy, decidedAt, row.Feedback)
		}
		return w.Flush()
	},
}

var targetApproveCmd = &cobra.Command{
	Use:   "approve <task> <host> [feedback...]",
	Short: "Approve a discovered target host for egress (operator-only; never widens scope)",
	Args:  cobra.MinimumNArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runTargetDecision(args, true)
	},
}

var targetDenyCmd = &cobra.Command{
	Use:   "deny <task> <host> [feedback...]",
	Short: "Deny a target host (sticky; rediscovery never re-approves it)",
	Args:  cobra.MinimumNArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runTargetDecision(args, false)
	},
}

func runTargetDecision(args []string, approve bool) error {
	svc, closeDB, err := openWorkspace()
	if err != nil {
		return err
	}
	defer closeDB()
	ctx := context.Background()
	task, err := svc.Store().GetTask(ctx, args[0])
	if err != nil {
		return err
	}
	host := platform.TargetHost(args[1])
	if host == "" {
		return fmt.Errorf("a host (hostname, URL, or IP) is required")
	}
	feedback := strings.Join(args[2:], " ")
	var row platform.TargetApproval
	if approve {
		row, err = svc.Store().ApproveTarget(ctx, task.ID, host, "operator:cli", feedback)
	} else {
		row, err = svc.Store().DenyTarget(ctx, task.ID, host, "operator:cli", feedback)
	}
	if err != nil {
		return err
	}
	action := "approved"
	if !approve {
		action = "denied"
	}
	fmt.Printf("Target %s: %s (task=%s, decided_by=%s). Scope/RoE enforcement is unchanged; approving a target never widens scope.\n",
		action, row.Host, task.ID, row.DecidedBy)
	return nil
}

func initWorkspaceCmds() {
	rootCmd.AddCommand(taskCmd, findingCmd, evidenceCmd, assetCmd, reportCmd, statsCmd, targetCmd)
	taskCmd.AddCommand(taskListCmd, taskCreateCmd, taskShowCmd, taskScopeCmd, taskExplorationCmd)
	targetCmd.AddCommand(targetListCmd, targetApproveCmd, targetDenyCmd)
	findingCmd.AddCommand(findingListCmd, findingAuditCmd, findingOverrideContradictionCmd, findingAdjudicateCmd, findingRetestCmd)
	evidenceCmd.AddCommand(evidenceVerifyCmd)
	assetCmd.AddCommand(assetListCmd)
	reportCmd.AddCommand(reportGenerateCmd, reportBundleCmd, reportFindingsCSVCmd)

	taskListCmd.Flags().StringVar(&wsStatus, "status", "", "filter by status")
	taskListCmd.Flags().IntVar(&wsLimit, "limit", 100, "max rows")
	taskCreateCmd.Flags().StringVar(&wsGoal, "goal", "", "engagement goal (required)")
	taskCreateCmd.Flags().StringVar(&wsName, "name", "", "task name")
	taskCreateCmd.Flags().StringSliceVar(&wsScope, "scope", nil, "authorized scope entries")
	taskCreateCmd.Flags().StringVar(&wsCategory, "category", "", "task category")
	taskCreateCmd.Flags().Int64Var(&wsMaxTokens, "max-tokens", 0, "task-wide token budget (0 = unlimited)")
	taskCreateCmd.Flags().IntVar(&wsMaxLLMTurns, "max-llm-turns", 0, "task-wide LLM turn budget (0 = unlimited)")
	taskCreateCmd.Flags().Int64Var(&wsMaxIntentTokens, "max-intent-tokens", 0, "per-intent/worker token budget (0 = unlimited)")
	taskCreateCmd.Flags().IntVar(&wsMaxIntentTurns, "max-intent-turns", 0, "per-intent/worker turn budget (0 = unlimited)")
	taskCreateCmd.Flags().Float64Var(&wsMaxCostUSD, "max-cost-usd", 0, "task-wide USD budget (0 = unlimited)")
	taskCreateCmd.Flags().Float64Var(&wsMaxCostCNY, "max-cost-cny", 0, "task-wide CNY budget (0 = unlimited)")
	findingListCmd.Flags().StringVar(&wsTask, "task", "", "filter by task id")
	findingListCmd.Flags().StringVar(&wsSeverity, "severity", "", "filter by severity")
	findingListCmd.Flags().StringVar(&wsStatus, "status", "", "filter by status")
	findingListCmd.Flags().StringVar(&wsQuery, "query", "", "search title/target")
	findingListCmd.Flags().IntVar(&wsLimit, "limit", 500, "max rows")
	findingAuditCmd.Flags().StringVar(&wsTask, "task", "", "task id or issue key (required)")
	findingOverrideContradictionCmd.Flags().StringVar(&wsOverrideReason, "reason", "", "operator reason for overriding the trusted contradiction (required unless --clear)")
	findingOverrideContradictionCmd.Flags().StringVar(&wsOverrideNote, "note", "", "optional audit note")
	findingOverrideContradictionCmd.Flags().StringVar(&wsOverrideBy, "by", "operator", "operator identity recorded with the override")
	findingOverrideContradictionCmd.Flags().BoolVar(&wsOverrideClear, "clear", false, "clear the contradiction override")
	findingAdjudicateCmd.Flags().StringVar(&wsAdjudication, "verdict", "", "adjudication verdict: true_positive | true_positive_extra | weak | debatable | false_positive | unsupported")
	findingAdjudicateCmd.Flags().StringVar(&wsAdjReason, "reason", "", "operator reason (required unless --clear)")
	findingAdjudicateCmd.Flags().StringVar(&wsAdjNote, "note", "", "optional audit note")
	findingAdjudicateCmd.Flags().StringVar(&wsAdjBy, "by", "operator", "operator identity recorded with the adjudication")
	findingAdjudicateCmd.Flags().BoolVar(&wsAdjClear, "clear", false, "clear the adjudication")
	findingRetestCmd.Flags().StringVar(&wsRetestIdentities, "identities-file", "", "JSON role->credentials file for proof replay (default: $PWNTERM_PROOF_IDENTITIES_FILE)")
	findingRetestCmd.Flags().IntVar(&wsRetestRuns, "runs", 2, "replay runs that must agree on verdict/status matrix (1..5)")
	findingRetestCmd.Flags().BoolVar(&wsRetestConfirmWrites, "confirm-writes", false, "allow replaying a capsule with write methods (forces runs=1)")
	evidenceVerifyCmd.Flags().StringVar(&wsEvidenceTask, "task", "", "task id (or issue key) owning the evidence")
	evidenceVerifyCmd.Flags().StringVar(&wsEvidenceID, "evidence", "", "evidence id (evd_...) to verify")
	evidenceVerifyCmd.Flags().StringVar(&wsEvidenceResult, "result", "", "operator result: verified|contradicted|partial|insufficient (required)")
	evidenceVerifyCmd.Flags().StringVar(&wsEvidenceNote, "note", "", "audit note / reason for the operator decision")
	evidenceVerifyCmd.Flags().BoolVar(&wsEvidenceJSON, "json", false, "output the recorded verification and finding transitions as JSON")
	assetListCmd.Flags().StringVar(&wsTask, "task", "", "filter by task id")
	assetListCmd.Flags().StringVar(&wsQuery, "query", "", "search assets")
	assetListCmd.Flags().IntVar(&wsLimit, "limit", 500, "max rows")
	targetListCmd.Flags().StringVar(&wsTargetTask, "task", "", "task id or issue key (required)")
	reportGenerateCmd.Flags().StringVar(&wsFormat, "format", "markdown", "markdown, html, or sarif")
	reportGenerateCmd.Flags().StringVar(&wsTemplate, "template", platform.ReportTemplateStandard,
		"report template: "+strings.Join(platform.AllowedReportTemplates(), ", "))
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
