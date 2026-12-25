package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/verify"
)

var (
	reviewJSON     bool
	reviewExitCode bool
	reviewTaskID   string
)

const reviewLongHelp = `Adversarially review findings that no deterministic oracle can decide.

PwnTerm's built-in oracles (bola-diff, unauth-exposure, auth-boundary) settle
claims that reduce to a structural comparison of HTTP responses. Everything
else - business-logic abuse, race conditions, SSRF chains, second-order
injection, "the agent says it got domain admin" - has no oracle, so such a
finding currently reaches the report on the strength of the agent's own account
of what happened.

"review" is the missing second opinion. It runs deterministic skepticism rules
over each finding's own material and returns one of:

  refuted         the finding contradicts itself, rests only on the target's own
                  self-description, or asserts an internal outcome it cannot
                  have observed. Must NOT be reported as verified.
  needs_evidence  the claim may be true but the finding does not carry the
                  artefact a third party would need to check it.
  upheld          the required artefact is present and no rule fired. This is
                  NOT a verification - use a deterministic oracle for that.

Reviewer never executes anything, never calls a model, and never upgrades a
finding: it can only refute or ask for more. A finding that already carries a
positive deterministic oracle receipt is skipped, because the oracle decided it.

Input is a JSON array of findings (or an object with a "findings" array). Fields
recognised per finding: title, category, severity, target, url, description,
impact, reproduction, request, response, evidenceBodies, oracleReceipts.

EXIT CODES:
  0  every finding was upheld (or skipped because an oracle decided it)
  10 at least one finding was refuted
  20 at least one finding needs more evidence (but none refuted)
  40 invalid input JSON
  1  internal error

Use --exit-code to make the process exit code reflect the verdict (useful in CI).
`

var reviewCmd = &cobra.Command{
	Use:   "review [findings.json]",
	Short: "Adversarially review findings no deterministic oracle can decide",
	Long:  reviewLongHelp,
	Args:  cobra.MaximumNArgs(1),
	RunE:  runReview,
}

func init() {
	reviewCmd.Flags().BoolVar(&reviewJSON, "json", false, "emit the full review result as JSON")
	reviewCmd.Flags().BoolVar(&reviewExitCode, "exit-code", false, "exit non-zero when a finding is refuted or needs evidence")
	reviewCmd.Flags().StringVar(&reviewTaskID, "task", "", "review every finding of an engagement task from the local workspace instead of reading JSON")
	rootCmd.AddCommand(reviewCmd)
}

// reviewPayload accepts either a bare array or {"findings": [...]}.
type reviewPayload struct {
	Findings []verify.ReviewInput `json:"findings"`
}

func runReview(cmd *cobra.Command, args []string) error {
	if strings.TrimSpace(reviewTaskID) != "" {
		if len(args) > 0 {
			return fmt.Errorf("--task reads findings from the workspace; do not also pass a findings file")
		}
		return runReviewTask(cmd, reviewTaskID)
	}
	var raw []byte
	var err error
	if len(args) == 1 && args[0] != "-" {
		raw, err = os.ReadFile(args[0])
		if err != nil {
			return fmt.Errorf("read findings: %w", err)
		}
	} else {
		raw, err = io.ReadAll(cmd.InOrStdin())
		if err != nil {
			return fmt.Errorf("read findings from stdin: %w", err)
		}
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return fmt.Errorf("no findings supplied on stdin or as an argument")
	}

	inputs, err := decodeReviewInputs(raw)
	if err != nil {
		cmd.SilenceUsage = true
		return err
	}
	if len(inputs) == 0 {
		return fmt.Errorf("no findings to review")
	}

	results, counts := verify.ReviewFindings(inputs)

	if reviewJSON {
		out := map[string]any{
			"results": results,
			"counts":  counts,
		}
		enc := json.NewEncoder(cmd.OutOrStdout())
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			return err
		}
	} else {
		printReviewSummary(cmd.OutOrStdout(), inputs, results, counts)
	}

	if !reviewExitCode {
		return nil
	}
	switch {
	case counts[verify.ReviewRefuted] > 0:
		os.Exit(10)
	case counts[verify.ReviewNeedsEvidence] > 0:
		os.Exit(20)
	}
	return nil
}

func decodeReviewInputs(raw []byte) ([]verify.ReviewInput, error) {
	trimmed := strings.TrimSpace(string(raw))
	if strings.HasPrefix(trimmed, "[") {
		var inputs []verify.ReviewInput
		if err := json.Unmarshal(raw, &inputs); err != nil {
			return nil, fmt.Errorf("invalid findings JSON: %w", err)
		}
		return inputs, nil
	}
	var payload reviewPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, fmt.Errorf("invalid findings JSON: %w", err)
	}
	return payload.Findings, nil
}

func printReviewSummary(w io.Writer, inputs []verify.ReviewInput, results []verify.ReviewResult, counts map[verify.ReviewVerdict]int) {
	for i, result := range results {
		title := "(untitled)"
		if i < len(inputs) && strings.TrimSpace(inputs[i].Title) != "" {
			title = inputs[i].Title
		}
		marker := map[verify.ReviewVerdict]string{
			verify.ReviewUpheld:        "OK      ",
			verify.ReviewNeedsEvidence: "EVIDENCE",
			verify.ReviewRefuted:       "REFUTED ",
		}[result.Verdict]
		suffix := ""
		if result.Skipped {
			suffix = "  (deterministic oracle already decided this)"
		}
		fmt.Fprintf(w, "%s  %s%s\n", marker, title, suffix)
		for _, issue := range result.Issues {
			fmt.Fprintf(w, "            - [%s] %s\n", issue.Rule, issue.Detail)
			fmt.Fprintf(w, "              fix: %s\n", issue.Question)
		}
	}
	fmt.Fprintf(w, "\n%d finding(s): %d upheld, %d need evidence, %d refuted\n",
		len(results), counts[verify.ReviewUpheld], counts[verify.ReviewNeedsEvidence], counts[verify.ReviewRefuted])
	if counts[verify.ReviewRefuted] > 0 {
		fmt.Fprintln(w, "Refuted findings must not be reported as verified.")
	}
}

// runReviewTask reviews every finding stored for one engagement task.
//
// This is the integration that makes the reviewer part of the workflow rather
// than a standalone helper: it reads the findings, their evidence and their
// oracle receipts from the local workspace, applies the same deterministic
// skepticism rules, and reports which findings must not be delivered as
// verified.
func runReviewTask(cmd *cobra.Command, taskID string) error {
	svc, closeFn, err := openWorkspace()
	if err != nil {
		return err
	}
	defer closeFn()

	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	store := svc.Store()
	task, err := store.GetTask(ctx, taskID)
	if err != nil {
		return fmt.Errorf("load task %s: %w", taskID, err)
	}
	findings, err := store.ListFindings(ctx, platform.FindingFilter{TaskID: task.ID, Limit: 1000})
	if err != nil {
		return fmt.Errorf("list findings: %w", err)
	}
	if len(findings) == 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "task %s (%s) has no findings to review\n", task.ID, task.Name)
		return nil
	}
	// The workspace already derives, from evidence, whether a finding is
	// verified and by what. A finding the platform considers verified has been
	// decided by something stronger than the reviewer's heuristics, so the
	// reviewer abstains on it and only audits the rest.
	split, splitErr := store.SplitFindingsByVerification(ctx, task.ID, findings)
	if splitErr != nil {
		return fmt.Errorf("derive verification state: %w", splitErr)
	}

	inputs := make([]verify.ReviewInput, 0, len(findings))
	ids := make([]string, 0, len(findings))
	titles := make([]string, 0, len(findings))
	severities := make([]string, 0, len(findings))
	statuses := make([]string, 0, len(findings))
	for _, finding := range findings {
		evidence, evErr := store.ListEvidence(ctx, task.ID, finding.ID, 200)
		if evErr != nil {
			evidence = nil
		}
		var receipts []string
		if truth, ok := split.Truths[finding.ID]; ok && truth.Verified {
			reason := truth.Reason
			if reason == "" {
				reason = "verified by the workspace verification ledger"
			}
			receipts = []string{reason}
		}
		inputs = append(inputs, verify.ReviewFindingRecord(finding, evidence, receipts))
		ids = append(ids, finding.ID)
		titles = append(titles, finding.Title)
		severities = append(severities, finding.Severity)
		statuses = append(statuses, finding.Status)
	}

	summary := verify.ReviewTask(task.ID, inputs, ids, titles, severities, statuses)

	if reviewJSON {
		enc := json.NewEncoder(cmd.OutOrStdout())
		enc.SetIndent("", "  ")
		if err := enc.Encode(summary); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(cmd.OutOrStdout(), "task %s (%s) - %d finding(s)\n\n", task.ID, task.Name, len(summary.Results))
		for _, row := range summary.Results {
			marker := map[verify.ReviewVerdict]string{
				verify.ReviewUpheld:        "OK      ",
				verify.ReviewNeedsEvidence: "EVIDENCE",
				verify.ReviewRefuted:       "REFUTED ",
			}[row.Result.Verdict]
			label := row.Title
			if label == "" {
				label = row.FindingID
			}
			suffix := ""
			if row.Result.Skipped {
				suffix = "  (deterministic oracle already decided this)"
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%s  %s [%s]%s\n", marker, label, row.Severity, suffix)
			for _, issue := range row.Result.Issues {
				fmt.Fprintf(cmd.OutOrStdout(), "            - [%s] %s\n", issue.Rule, issue.Detail)
				fmt.Fprintf(cmd.OutOrStdout(), "              fix: %s\n", issue.Question)
			}
		}
		fmt.Fprintf(cmd.OutOrStdout(), "\n%d upheld, %d need evidence, %d refuted\n",
			summary.Counts[verify.ReviewUpheld],
			summary.Counts[verify.ReviewNeedsEvidence],
			summary.Counts[verify.ReviewRefuted])
		if summary.Blocking() {
			fmt.Fprintf(cmd.OutOrStdout(), "\nRefuted findings must not be delivered as verified: %s\n",
				strings.Join(summary.Untrusted, ", "))
		}
	}

	if !reviewExitCode {
		return nil
	}
	switch {
	case summary.Counts[verify.ReviewRefuted] > 0:
		os.Exit(10)
	case summary.Counts[verify.ReviewNeedsEvidence] > 0:
		os.Exit(20)
	}
	return nil
}
