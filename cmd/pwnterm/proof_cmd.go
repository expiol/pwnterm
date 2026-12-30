package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/expiol/pwnterm/internal/cli"
	"github.com/expiol/pwnterm/internal/verify"
)

var (
	proofExportOut  string
	proofExportJSON bool

	proofReplayIdentities    string
	proofReplayRuns          int
	proofReplayJSON          bool
	proofReplayReceiptOut    string
	proofReplayRecord        bool
	proofReplayConfirmWrites bool
	proofReplayCleanRoom     bool
)

const proofLongHelp = `Proof Capsules v1: portable, redacted, deterministic proof for a verified finding.

A capsule (schemaVersion "pwnterm.proof-capsule/1") records the built-in oracle
that verified a finding (bola-diff or unauth-exposure v1), its normalized
parameters, the exact positive + negative-control request sequence, assertions,
verdict and baseline response hashes, the target/scope snapshot, the active RoE
version+hash, and the task/finding/evidence/verification ids. Only the two
finding-proof oracles can be exported; candidates, operator-verified evidence,
auth-boundary control evidence and custom/model checks are refused.

SECRETS: a capsule stores ROLE NAMES ONLY. It never stores Authorization,
Cookie or other credential headers, tokens, cookies, response bodies, or live
sensitive query values. Every URL satisfies platform.RedactURL(url) == url;
sensitive query values are stored as the literal REDACTED and the affected
parameter names are recorded as redactedQueryKeys. At replay the operator
supplies credentials from an identities file (values may be ${ENV} references);
redacted query parameters are supplied from that file's "query" map. Unresolved
or missing values abort BEFORE any request is sent and values are never echoed.

Identities file (--identities-file or PWNTERM_PROOF_IDENTITIES_FILE):
  {
    "admin":   {"headers": {"Authorization": "Bearer ${ADMIN_TOKEN}"}},
    "analyst": {"headers": {"Authorization": "Bearer ${ANALYST_TOKEN}"}},
    "query":   {"token": "${PROOF_QUERY_TOKEN}"}
  }
A wrapper {"roles": {...}, "query": {...}} is also accepted, as are an inline
headers object ({"admin": {"Authorization": "..."}}) and a string shorthand
(Authorization value). "unauth" is implicit and never needs or receives creds.

DIGEST: capsuleDigest is the SHA-256 of the compact capsule JSON with the
capsuleDigest field omitted (fixed field order as emitted, map keys sorted).
capsuleId is "pcap_" + the first 24 hex chars of the same hash computed with
capsuleId and capsuleDigest omitted. Validation recomputes and compares both;
resealing a modified capsule still requires the live scope/RoE checks to pass.

EXIT CODES (proof replay):
  0   PASS          the verified vulnerable verdict still reproduces; all runs agree
  10  FIXED         vulnerable assertions no longer hold AND the negative control passes
  20  INCONCLUSIVE  runs disagree, negative control failed, transport/server error
  30  SCOPE         capsule scope snapshot/current scope/active RoE/kill-switch denial
  40  INVALID       malformed/tampered capsule, unsupported oracle, missing/unresolved creds
  1   internal error

Replay validates the capsule digest, oracle whitelist, the capsule scope snapshot
against the current task scope and the active RoE version+hash, and every URL
against both scopes BEFORE sending any request. Requests use a standalone
egress.New gateway fixed to the capsule task with enforce=true; redirects are
scope-rechecked and never followed; there is no direct-dial fallback. The
recorded negative-control nonce/URL is reused (no fresh random nonce). GET, HEAD
and OPTIONS replay automatically; any manually crafted write request requires
--confirm-writes and forces --runs 1. Nothing is written to the workspace unless
--record is passed (AddRetest + redacted replay traffic); replay never creates or
promotes evidence/verification rows.`

var proofCmd = &cobra.Command{
	Use:   "proof",
	Short: "Export and replay redacted Proof Capsules v1 for verified findings",
	Long:  proofLongHelp,
}

var proofExportCmd = &cobra.Command{
	Use:   "export <finding-id>",
	Short: "Export a Proof Capsule v1 for a currently verified finding",
	Long: `Export a pwnterm.proof-capsule/1 document for a finding that is currently
verified by the latest trusted built-in oracle receipt (bola-diff or
unauth-exposure v1). Candidate/unverified findings, operator-verified evidence,
auth-boundary control evidence and custom/model checks are refused.

The capsule is written atomically (0600) to --out and re-validated after write.
Use --out - to write the capsule JSON to stdout (then --json is ignored: the
capsule is the output). With a file, --json prints the export summary as JSON.
Only GET/HEAD/OPTIONS proofs can be exported. Exit codes: 0 exported, 30
scope/RoE unavailable, 40 refused (candidate/unverified/not a finding proof),
1 internal.`,
	Args: cobra.ExactArgs(1),
	RunE: runProofExport,
}

var proofReplayCmd = &cobra.Command{
	Use:   "replay <capsule.json>",
	Short: "Replay a Proof Capsule through the scope/RoE-enforcing egress gateway",
	Long: `Replay a proof capsule against the live target using the recorded negative
control nonce and the built-in oracle assertions (same deterministic checks that
produced the capsule). Default --runs 2 requires the verdict and per-request
status matrix to agree across runs.

Before the first request, replay validates the capsule digest and oracle
whitelist, requires the capsule task to exist, requires the capsule scope
snapshot to match the current task scope, requires the active RoE version+hash to
match the capsule, requires every capsule URL to pass both the capsule scope
snapshot and the current task scope, and resolves all identities/redacted query
secrets. Scope/RoE refusals exit 30; tampered/invalid capsules and missing or
unresolved credentials exit 40 -- all with zero requests sent.

Requests go through a standalone egress gateway (enforce=true, fixed to the
capsule task); redirects are scope-rechecked and not followed; time windows,
kill-switch and WAF circuit state are enforced by the gateway. GET/HEAD/OPTIONS
replay automatically; a manually crafted capsule containing POST/PUT/PATCH/DELETE
is refused unless --confirm-writes is passed, which forces --runs 1. Export
never produces write capsules. --record writes an AddRetest row (still_vulnerable
for PASS, fixed for FIXED, inconclusive for INCONCLUSIVE) plus redacted replay
traffic rows; replay never creates or promotes evidence/verification rows and
never writes to the workspace without --record.

Exit codes: 0 PASS | 10 FIXED | 20 INCONCLUSIVE | 30 SCOPE | 40 INVALID | 1 internal.`,
	Args: cobra.ExactArgs(1),
	RunE: runProofReplay,
}

func initProofCmds() {
	proofExportCmd.Flags().StringVar(&proofExportOut, "out", "", "output capsule file path ('-' for stdout)")
	proofExportCmd.Flags().BoolVar(&proofExportJSON, "json", false, "print the export summary as JSON")
	_ = proofExportCmd.MarkFlagRequired("out")

	proofReplayCmd.Flags().StringVar(&proofReplayIdentities, "identities-file", "", "JSON role->credentials file (default: $PWNTERM_PROOF_IDENTITIES_FILE)")
	proofReplayCmd.Flags().IntVar(&proofReplayRuns, "runs", 2, "replay runs that must agree on verdict/status matrix (1..5; write capsules are forced to 1)")
	proofReplayCmd.Flags().BoolVar(&proofReplayJSON, "json", false, "print the replay receipt as JSON to stdout")
	proofReplayCmd.Flags().StringVar(&proofReplayReceiptOut, "receipt-out", "", "also write the replay receipt JSON to this file")
	proofReplayCmd.Flags().BoolVar(&proofReplayRecord, "record", false, "record the result (AddRetest + redacted replay traffic); default is read-only")
	proofReplayCmd.Flags().BoolVar(&proofReplayConfirmWrites, "confirm-writes", false, "allow manually crafted capsules with write methods (forces --runs 1)")
	proofReplayCmd.Flags().BoolVar(&proofReplayCleanRoom, "clean-room", false, "claim-blind replay: do not load finding/claim data, refuse --record, and withhold finding/evidence/verification ids from the receipt")

	// Coded outcomes are normal results: keep stderr to the single error line
	// printed by main (no cobra usage dump for exit 10/20/30/40).
	proofCmd.SilenceUsage = true
	proofCmd.SilenceErrors = true
	proofExportCmd.SilenceUsage = true
	proofExportCmd.SilenceErrors = true
	proofReplayCmd.SilenceUsage = true
	proofReplayCmd.SilenceErrors = true

	proofCmd.AddCommand(proofExportCmd, proofReplayCmd)
	rootCmd.AddCommand(proofCmd)
}

// proofErrorJSON prints a machine-readable error object for --json invocations
// so stdout stays valid JSON even on refusal (export) or invalid capsule
// (replay before a report exists).
func proofErrorJSON(command, outcome string, err error) {
	payload := map[string]any{
		"command":   command,
		"outcome":   outcome,
		"exitCode":  cli.ExitCode(err),
		"error":     err.Error(),
		"exitCodes": "0=PASS 10=FIXED 20=INCONCLUSIVE 30=SCOPE 40=INVALID 1=internal",
	}
	raw, merr := json.MarshalIndent(payload, "", "  ")
	if merr != nil {
		return
	}
	fmt.Println(string(raw))
}

func runProofExport(cmd *cobra.Command, args []string) error {
	jsonMode := proofExportJSON || jsonFlag
	svc, closeDB, err := openWorkspace()
	if err != nil {
		err = cli.WithExitCode(cli.ExitInternal, err)
		if jsonMode {
			proofErrorJSON("export", "REFUSED", err)
		}
		return err
	}
	defer closeDB()

	res, err := cli.ExportProofCapsule(context.Background(), svc.Store(), strings.TrimSpace(args[0]), proofExportOut, os.Stdout)
	if err != nil {
		if jsonMode {
			proofErrorJSON("export", "REFUSED", err)
		}
		return err
	}
	if proofExportOut == "-" {
		if !jsonMode {
			fmt.Fprintf(os.Stderr, "exported proof capsule %s (%s) for finding %s to stdout\n", res.CapsuleID, res.CapsuleDigest, res.FindingID)
		}
		return nil
	}
	if jsonMode {
		raw, merr := json.MarshalIndent(res, "", "  ")
		if merr != nil {
			return cli.WithExitCode(cli.ExitInternal, fmt.Errorf("marshal export summary: %w", merr))
		}
		fmt.Println(string(raw))
		return nil
	}
	fmt.Printf("Exported proof capsule: %s\n", res.CapsuleID)
	fmt.Printf("  finding:      %s\n", res.FindingID)
	fmt.Printf("  task:         %s\n", res.TaskID)
	fmt.Printf("  evidence:     %s\n", res.EvidenceID)
	fmt.Printf("  verification: %s\n", res.VerificationID)
	fmt.Printf("  oracle:       %s v1\n", res.OracleID)
	fmt.Printf("  digest:       %s\n", res.CapsuleDigest)
	fmt.Printf("  out:          %s\n", res.Out)
	return nil
}

func printProofReplayHuman(report *verify.ReplayReport) {
	fmt.Printf("Proof replay: %s (exit %d)\n", report.Outcome, report.ExitCode)
	if report.CapsuleID != "" {
		fmt.Printf("  capsule:      %s\n", report.CapsuleID)
		fmt.Printf("  digest:       %s\n", report.CapsuleDigest)
	}
	if report.TaskID != "" {
		fmt.Printf("  task:         %s\n", report.TaskID)
		fmt.Printf("  finding:      %s\n", report.FindingID)
		fmt.Printf("  evidence:     %s\n", report.EvidenceID)
		fmt.Printf("  verification: %s\n", report.VerificationID)
	}
	if report.OracleID != "" {
		fmt.Printf("  oracle:       %s v%d target=%s\n", report.OracleID, report.OracleVersion, report.Target)
	}
	if report.Runs > 0 {
		state := ""
		if report.RunsForced {
			state = " (forced to 1 by --confirm-writes)"
		} else if report.Runs > 1 {
			if report.Deterministic {
				state = " (consistent)"
			} else {
				state = " (DISAGREE)"
			}
		}
		fmt.Printf("  runs:         %d%s\n", report.Runs, state)
	}
	for i, r := range report.Receipts {
		pass := 0
		for _, a := range r.Assertions {
			if a.Pass {
				pass++
			}
		}
		fmt.Printf("  run %d:        verdict=%s assertions=%d/%d\n", i+1, r.Verdict, pass, len(r.Assertions))
	}
	if nc := report.NegativeControl; nc != nil {
		fmt.Printf("  negative control: %s nonce=%s status=%d pass=%t\n", nc.RequestID, nc.Nonce, nc.Status, nc.Pass)
	}
	for _, d := range report.BaselineDrift {
		fmt.Printf("  baseline drift: %s status %d->%d bodyChanged=%t\n", d.RequestID, d.StatusBefore, d.StatusAfter, d.BodyChanged)
	}
	if report.Reason != "" {
		fmt.Printf("  result:       %s\n", report.Reason)
	}
	if report.Record != nil {
		fmt.Printf("  recorded:     retest=%s retestStatus=%s findingStatus=%s\n", report.Record.RetestID, report.Record.RetestStatus, report.Record.FindingStatus)
	}
	for _, w := range report.Warnings {
		fmt.Printf("  warning:      %s\n", w)
	}
}

func emitProofReplayReport(report *verify.ReplayReport, jsonMode bool) {
	if report == nil {
		return
	}
	if jsonMode {
		raw, err := cli.ProofReceiptJSON(report)
		if err != nil {
			fmt.Fprintf(os.Stderr, "proof replay: marshal report: %v\n", err)
			return
		}
		_, _ = os.Stdout.Write(raw)
		return
	}
	printProofReplayHuman(report)
}

func runProofReplay(cmd *cobra.Command, args []string) error {
	jsonMode := proofReplayJSON || jsonFlag
	ctx := context.Background()
	if proofReplayRuns < 1 || proofReplayRuns > 5 {
		err := cli.WithExitCode(cli.ExitInternal, fmt.Errorf("--runs must be between 1 and 5 (got %d)", proofReplayRuns))
		if jsonMode {
			proofErrorJSON("replay", "INVALID", err)
		}
		return err
	}
	svc, closeDB, err := openWorkspace()
	if err != nil {
		err = cli.WithExitCode(cli.ExitInternal, err)
		if jsonMode {
			proofErrorJSON("replay", "INVALID", err)
		}
		return err
	}
	defer closeDB()

	capPath := strings.TrimSpace(args[0])
	data, rerr := os.ReadFile(capPath)
	if rerr != nil {
		report := verify.ReplayFailureReport(nil, verify.OutcomeInvalid, fmt.Sprintf("read capsule %q: %v", capPath, rerr))
		emitProofReplayReport(report, jsonMode)
		if proofReplayReceiptOut != "" {
			_ = cli.WriteProofReceipt(proofReplayReceiptOut, report)
		}
		return cli.WithExitCode(cli.ExitInvalid, errors.New(report.Reason))
	}
	capsule, perr := verify.ParseCapsule(data)
	if perr != nil {
		report := verify.ReplayFailureReport(nil, verify.OutcomeInvalid, perr.Error())
		emitProofReplayReport(report, jsonMode)
		if proofReplayReceiptOut != "" {
			_ = cli.WriteProofReceipt(proofReplayReceiptOut, report)
		}
		return cli.WithExitCode(cli.ExitInvalid, errors.New(report.Reason))
	}

	report, replayErr := cli.ReplayProofCapsule(ctx, svc.Store(), capsule, cli.ProofReplayOptions{
		Runs:           proofReplayRuns,
		ConfirmWrites:  proofReplayConfirmWrites,
		Record:         proofReplayRecord,
		CleanRoom:      proofReplayCleanRoom,
		IdentitiesFile: proofReplayIdentities,
	})
	if report == nil {
		report = verify.NewReplayReport(capsule)
	}
	emitProofReplayReport(report, jsonMode)

	if proofReplayReceiptOut != "" {
		if werr := cli.WriteProofReceipt(proofReplayReceiptOut, report); werr != nil {
			if replayErr == nil {
				return cli.WithExitCode(cli.ExitInternal, fmt.Errorf("write receipt %q: %w", proofReplayReceiptOut, werr))
			}
			fmt.Fprintf(os.Stderr, "warning: could not write receipt %q: %v\n", proofReplayReceiptOut, werr)
		}
	}
	return replayErr
}
