package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/expiol/pwnterm/internal/verify"
)

var (
	reviewJSON     bool
	reviewExitCode bool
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
	rootCmd.AddCommand(reviewCmd)
}

// reviewPayload accepts either a bare array or {"findings": [...]}.
type reviewPayload struct {
	Findings []verify.ReviewInput `json:"findings"`
}

func runReview(cmd *cobra.Command, args []string) error {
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
