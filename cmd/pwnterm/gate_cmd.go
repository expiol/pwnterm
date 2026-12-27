package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/expiol/pwnterm/internal/cli"
	"github.com/expiol/pwnterm/internal/platform"
)

const ExitGateThresholdExceeded = 10

type gateFindingItem struct {
	ID           string `json:"id"`
	Title        string `json:"title"`
	Severity     string `json:"severity"`
	Target       string `json:"target,omitempty"`
	URL          string `json:"url,omitempty"`
	Verification string `json:"verification"`
	Verified     bool   `json:"verified"`
}

type gateEvaluationReport struct {
	Passed                bool              `json:"passed"`
	Status                string            `json:"status"`
	ExitCode              int               `json:"exitCode"`
	TaskID                string            `json:"taskId,omitempty"`
	IssueKey              string            `json:"issueKey,omitempty"`
	TaskName              string            `json:"taskName,omitempty"`
	FailOn                string            `json:"failOn"`
	VerifiedOnly          bool              `json:"verifiedOnly"`
	VerifiedFindingCount  int               `json:"verifiedFindingCount"`
	CandidateFindingCount int               `json:"candidateFindingCount"`
	BlockingCount         int               `json:"blockingCount"`
	BlockingFindings      []gateFindingItem `json:"blockingFindings,omitempty"`
	Error                 string            `json:"error,omitempty"`
}

func gateSeverityRank(sev string) (int, string, error) {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical", "crit":
		return 4, platform.SeverityCritical, nil
	case "high":
		return 3, platform.SeverityHigh, nil
	case "medium", "med":
		return 2, platform.SeverityMedium, nil
	case "low":
		return 1, platform.SeverityLow, nil
	default:
		return 0, "", fmt.Errorf("invalid --fail-on threshold %q (allowed: critical, high, medium, low)", sev)
	}
}

func findingSeverityRank(sev string) int {
	switch platform.NormalizeSeverity(sev) {
	case platform.SeverityCritical:
		return 4
	case platform.SeverityHigh:
		return 3
	case platform.SeverityMedium:
		return 2
	case platform.SeverityLow:
		return 1
	default:
		return 0
	}
}

func newGateCommand() *cobra.Command {
	var (
		gateTask         string
		gateFailOn       string
		gateVerifiedOnly bool
		gateJSON         bool
	)

	cmd := &cobra.Command{
		Use:           "gate",
		Short:         "Evaluate CI/CD security gate against an engagement task's findings",
		Long:          "Evaluates a task's findings against a severity threshold for CI/CD pipelines. Fails closed (exit 1) when the task cannot be loaded, exits 10 when any evaluated finding meets or exceeds --fail-on, and exits 0 otherwise.",
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ref := strings.TrimSpace(gateTask)
			if ref == "" {
				ref = strings.TrimSpace(taskFlag)
			}
			emitJSON := gateJSON || jsonFlag
			return executeGate(cmd.Context(), cmd.OutOrStdout(), ref, gateFailOn, gateVerifiedOnly, emitJSON)
		},
	}

	cmd.Flags().StringVar(&gateTask, "task", "", "task id or issue key (required)")
	cmd.Flags().StringVar(&gateFailOn, "fail-on", platform.SeverityHigh, "severity threshold that fails the gate: critical|high|medium|low")
	cmd.Flags().BoolVar(&gateVerifiedOnly, "verified-only", true, "evaluate only server-verified findings (excludes unverified candidates)")
	cmd.Flags().BoolVar(&gateJSON, "json", false, "output structured JSON gate verdict")
	return cmd
}

func executeGate(ctx context.Context, out io.Writer, taskRef, failOnRaw string, verifiedOnly, emitJSON bool) error {
	if ctx == nil {
		ctx = context.Background()
	}
	failClosed := func(err error) error {
		if emitJSON {
			rep := gateEvaluationReport{
				Passed:       false,
				Status:       "error",
				ExitCode:     cli.ExitInternal,
				FailOn:       strings.ToLower(strings.TrimSpace(failOnRaw)),
				VerifiedOnly: verifiedOnly,
				Error:        err.Error(),
			}
			if raw, merr := json.MarshalIndent(rep, "", "  "); merr == nil {
				fmt.Fprintln(out, string(raw))
			}
		}
		return cli.WithExitCode(cli.ExitInternal, err)
	}

	thresholdRank, thresholdName, terr := gateSeverityRank(failOnRaw)
	if terr != nil {
		return failClosed(terr)
	}
	if strings.TrimSpace(taskRef) == "" {
		return failClosed(fmt.Errorf("gate fail-closed: --task is required"))
	}

	svc, closeDB, err := openWorkspace()
	if err != nil {
		return failClosed(fmt.Errorf("gate fail-closed: %w", err))
	}
	defer closeDB()

	task, err := svc.Store().GetTask(ctx, taskRef)
	if err != nil {
		return failClosed(fmt.Errorf("gate fail-closed: load task %q: %w", taskRef, err))
	}

	findings, err := svc.Store().ListFindings(ctx, platform.FindingFilter{TaskID: task.ID, Limit: 2000})
	if err != nil {
		return failClosed(fmt.Errorf("gate fail-closed: list findings: %w", err))
	}
	findings = platform.FilterDuplicates(findings)
	sections, err := svc.Store().SplitFindingsByVerification(ctx, task.ID, findings)
	if err != nil {
		return failClosed(fmt.Errorf("gate fail-closed: evaluate finding verification: %w", err))
	}

	evaluated := make([]platform.Finding, 0, len(sections.Verified)+len(sections.Candidates))
	evaluated = append(evaluated, platform.SortFindingsBySeverity(sections.Verified)...)
	if !verifiedOnly {
		evaluated = append(evaluated, platform.SortFindingsBySeverity(sections.Candidates)...)
	}

	blocking := make([]gateFindingItem, 0)
	for _, f := range evaluated {
		sev := platform.NormalizeSeverity(f.Severity)
		if findingSeverityRank(sev) < thresholdRank {
			continue
		}
		truth := sections.Truths[f.ID]
		level := truth.Level
		if level == "" {
			level = platform.VerificationCandidate
		}
		blocking = append(blocking, gateFindingItem{
			ID:           f.ID,
			Title:        f.Title,
			Severity:     sev,
			Target:       f.Target,
			URL:          f.URL,
			Verification: level,
			Verified:     truth.Verified,
		})
	}

	passed := len(blocking) == 0
	status := "passed"
	code := cli.ExitSuccess
	if !passed {
		status = "failed"
		code = ExitGateThresholdExceeded
	}

	report := gateEvaluationReport{
		Passed:                passed,
		Status:                status,
		ExitCode:              code,
		TaskID:                task.ID,
		IssueKey:              task.IssueKey,
		TaskName:              task.Name,
		FailOn:                thresholdName,
		VerifiedOnly:          verifiedOnly,
		VerifiedFindingCount:  len(sections.Verified),
		CandidateFindingCount: len(sections.Candidates),
		BlockingCount:         len(blocking),
		BlockingFindings:      blocking,
	}

	if emitJSON {
		raw, merr := json.MarshalIndent(report, "", "  ")
		if merr != nil {
			return failClosed(merr)
		}
		fmt.Fprintln(out, string(raw))
	} else {
		key := task.IssueKey
		if key == "" {
			key = task.ID
		}
		if passed {
			fmt.Fprintf(out, "GATE PASSED: task=%s fail_on=%s verified_only=%v (verified=%d, candidates=%d, blocking=0)\n",
				key, thresholdName, verifiedOnly, len(sections.Verified), len(sections.Candidates))
		} else {
			fmt.Fprintf(out, "GATE FAILED: task=%s fail_on=%s verified_only=%v (%d blocking finding(s); verified=%d, candidates=%d)\n",
				key, thresholdName, verifiedOnly, len(blocking), len(sections.Verified), len(sections.Candidates))
			for _, b := range blocking {
				fmt.Fprintf(out, "  - [%s/%s] %s (%s)\n", strings.ToUpper(b.Severity), b.Verification, b.Title, b.ID)
			}
		}
	}

	if !passed {
		return cli.WithExitCode(ExitGateThresholdExceeded,
			fmt.Errorf("CI security gate failed: %d finding(s) meet or exceed %s", len(blocking), thresholdName))
	}
	return nil
}

func initGateCmd() {
	rootCmd.AddCommand(newGateCommand())
}
