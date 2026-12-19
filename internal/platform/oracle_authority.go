package platform

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// =============================================================================
// Built-in deterministic oracle authority (v3.2 P0)
//
// The only `deterministic_rule` verification methods the server trusts are the
// three built-in, non-LLM HTTP oracles below (version 1). Model-defined checks
// (for example a "custom-http" oracle) are NOT trusted: only these exact method
// strings may produce a trusted deterministic_rule row, and their Details must
// carry the oracle receipt with a matching oracleId/version/verdict. This is
// enforced in Store.RecordEvidenceVerification and therefore also in
// Service.RecordTrustedEvidenceVerification. There is intentionally no agent
// tool that records arbitrary evidence_verifications rows.
//
// Operator rows (VerifiedBy="operator") are not method-restricted: the local
// operator CLI may record manual reviews under any method name.
// =============================================================================

// Built-in oracle ids (version 1). These are the single source of truth for
// the method whitelist; internal/verify aliases them.
const (
	OracleBolaDiff       = "bola-diff"
	OracleUnauthExposure = "unauth-exposure"
	OracleAuthBoundary   = "auth-boundary"

	OracleReceiptVersion = 1
)

// Oracle verdicts. Vulnerability oracles emit vulnerable|insufficient; the
// auth-boundary oracle emits boundary_enforced|bypass_observed|insufficient.
const (
	OracleVerdictVulnerable       = "vulnerable"
	OracleVerdictInsufficient     = "insufficient"
	OracleVerdictBoundaryEnforced = "boundary_enforced"
	OracleVerdictBypassObserved   = "bypass_observed"
)

// OracleSourcePrefix is the Evidence.SourceTool / Traffic.Source prefix used by
// the run_oracle tool: "run_oracle:<oracle-id>" for evidence, "oracle:<id>" for
// traffic.
const (
	OracleEvidenceSourcePrefix = "run_oracle:"
	OracleTrafficSourcePrefix  = "oracle:"
)

// BuiltinOracleIDs returns the sorted built-in oracle ids.
func BuiltinOracleIDs() []string {
	return []string{OracleBolaDiff, OracleUnauthExposure, OracleAuthBoundary}
}

// OracleMethod returns the canonical trusted method string for a built-in
// oracle id: oracle:<id>:v1.
func OracleMethod(oracleID string) string {
	return "oracle:" + strings.TrimSpace(oracleID) + ":v1"
}

// OracleMethodWhitelist returns the exact deterministic_rule methods the server
// trusts, in stable order.
func OracleMethodWhitelist() []string {
	return []string{
		OracleMethod(OracleBolaDiff),
		OracleMethod(OracleUnauthExposure),
		OracleMethod(OracleAuthBoundary),
	}
}

// oracleIDFromTrustedMethod extracts the oracle id from a whitelisted method.
func oracleIDFromTrustedMethod(method string) (string, bool) {
	switch strings.TrimSpace(method) {
	case OracleMethod(OracleBolaDiff):
		return OracleBolaDiff, true
	case OracleMethod(OracleUnauthExposure):
		return OracleUnauthExposure, true
	case OracleMethod(OracleAuthBoundary):
		return OracleAuthBoundary, true
	}
	return "", false
}

// oracleVerdictAllowed reports whether verdict is a valid verdict for the
// oracle and whether that verdict is a positive (claim established) verdict.
func oracleVerdictAllowed(oracleID, verdict string) (allowed, positive bool) {
	switch oracleID {
	case OracleBolaDiff, OracleUnauthExposure:
		switch verdict {
		case OracleVerdictVulnerable:
			return true, true
		case OracleVerdictInsufficient:
			return true, false
		}
	case OracleAuthBoundary:
		switch verdict {
		case OracleVerdictBoundaryEnforced:
			return true, true
		case OracleVerdictBypassObserved, OracleVerdictInsufficient:
			return true, false
		}
	}
	return false, false
}

// oracleReceiptStamp is the minimal portion of an oracle receipt JSON that the
// authority whitelist validates (the full receipt lives in internal/verify).
type oracleReceiptStamp struct {
	OracleID string `json:"oracleId"`
	Version  int    `json:"version"`
	Verdict  string `json:"verdict"`
}

// ValidateOracleVerification enforces the deterministic_rule method whitelist
// and receipt consistency. It returns nil for non-deterministic_rule rows
// (operator rows are validated elsewhere; advisory verifier_agent rows are
// allowed to use any method because they never carry authority). For
// deterministic_rule rows it requires:
//
//   - Method is exactly one of oracle:bola-diff:v1, oracle:unauth-exposure:v1 or
//     oracle:auth-boundary:v1 (custom-http / unknown methods are rejected);
//   - Details is a JSON oracle receipt whose oracleId matches the method, whose
//     version is 1, and whose verdict is valid for that oracle;
//   - Result is consistent with the verdict: "verified" only for a positive
//     (vulnerable / boundary_enforced) verdict, and insufficient/partial/
//     contradicted only for a non-positive verdict.
func ValidateOracleVerification(v EvidenceVerification) error {
	if !strings.EqualFold(strings.TrimSpace(v.VerifiedBy), VerifierDeterministicRule) {
		return nil
	}
	method := strings.TrimSpace(v.Method)
	oracleID, ok := oracleIDFromTrustedMethod(method)
	if !ok {
		return fmt.Errorf("deterministic_rule method %q is not a built-in oracle (allowed: %s); custom or model-defined checks cannot be trusted",
			method, strings.Join(OracleMethodWhitelist(), ", "))
	}
	details := strings.TrimSpace(v.Details)
	if details == "" {
		return fmt.Errorf("deterministic_rule method %q requires the JSON oracle receipt in verification details", method)
	}
	if len(details) > 64*1024 {
		return fmt.Errorf("deterministic_rule method %q details exceed the 64KiB oracle receipt limit", method)
	}
	var stamp oracleReceiptStamp
	if err := json.Unmarshal([]byte(details), &stamp); err != nil {
		return fmt.Errorf("deterministic_rule method %q details must be the JSON oracle receipt: %w", method, err)
	}
	if stamp.OracleID != oracleID {
		return fmt.Errorf("deterministic_rule method %q receipt oracleId = %q (want %q)", method, stamp.OracleID, oracleID)
	}
	if stamp.Version != OracleReceiptVersion {
		return fmt.Errorf("deterministic_rule method %q receipt version = %d (want %d)", method, stamp.Version, OracleReceiptVersion)
	}
	allowed, positive := oracleVerdictAllowed(oracleID, stamp.Verdict)
	if !allowed {
		return fmt.Errorf("deterministic_rule method %q receipt verdict %q is not valid for oracle %s", method, stamp.Verdict, oracleID)
	}
	result := strings.ToLower(strings.TrimSpace(v.Result))
	switch result {
	case "verified":
		if !positive {
			return fmt.Errorf("deterministic_rule method %q result=verified requires a positive oracle verdict (got %q)", method, stamp.Verdict)
		}
	case "insufficient", "partial", "contradicted":
		if positive {
			return fmt.Errorf("deterministic_rule method %q result=%s conflicts with positive oracle verdict %q", method, result, stamp.Verdict)
		}
	default:
		return fmt.Errorf("deterministic_rule method %q has unsupported result %q", method, v.Result)
	}
	return nil
}

// TrustedVerificationRow reports whether a persisted verification row carries
// trusted authority at read time: operator rows always do; deterministic_rule
// rows only when the method is a whitelisted built-in oracle and the Details
// carry a consistent oracle receipt. Advisory verifier_agent / unknown
// authorities never count. Applying the same whitelist on read also protects the
// live ledger and offline evidence bundles from forged/legacy custom-http
// deterministic_rule rows.
func TrustedVerificationRow(v EvidenceVerification) bool {
	if !TrustedVerificationAuthority(v.VerifiedBy) {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(v.VerifiedBy), VerifierDeterministicRule) {
		return ValidateOracleVerification(v) == nil
	}
	return true
}

// OracleEvidenceID returns the deterministic evidence id for one oracle run
// keyed by (task, finding, oracle, method, target url). Rerunning the same
// oracle for the same finding/target reuses this evidence row so the latest
// trusted verification supersedes the earlier one (a fixed target demotes the
// finding instead of leaving stale verified evidence behind). Auth-boundary
// control evidence has an empty finding id and is keyed by task+target only.
func OracleEvidenceID(taskID, findingID, oracleID, method, rawURL string) string {
	h := sha256.New()
	_, _ = h.Write([]byte("pwnterm.oracle-evidence/v1"))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(strings.TrimSpace(taskID)))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(strings.TrimSpace(findingID)))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(strings.TrimSpace(oracleID)))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(strings.ToUpper(strings.TrimSpace(method))))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(strings.TrimSpace(rawURL)))
	sum := h.Sum(nil)
	return "evd_or_" + hex.EncodeToString(sum[:12])
}

// UpsertOracleEvidence inserts a deterministic-oracle evidence row, or updates
// the existing row when the caller-provided deterministic id already exists in
// the same task. Evidence links are preserved (they are keyed by the evidence
// id), while verification rows stay append-only in evidence_verifications: the
// latest trusted row wins at read time. Reruns therefore reuse one evidence
// item per (task, finding, oracle, target) instead of duplicating or poisoning
// verification history.
func (s *Store) UpsertOracleEvidence(ctx context.Context, evidence Evidence) (Evidence, error) {
	evidence.ID = strings.TrimSpace(evidence.ID)
	evidence.TaskID = strings.TrimSpace(evidence.TaskID)
	if evidence.TaskID == "" {
		return Evidence{}, fmt.Errorf("evidence task is required")
	}
	if evidence.ID == "" {
		return Evidence{}, fmt.Errorf("oracle evidence id is required")
	}
	if evidence.Kind == "" {
		evidence.Kind = EvidenceAuthMatrix
	}
	if cat := NormalizeEvidenceCategory(evidence.Category); cat != "" {
		evidence.Category = cat
	} else {
		evidence.Category = EvidenceCategorySurfaceProof
	}
	if evidence.Trust == "" {
		evidence.Trust = TrustTarget
	}
	if evidence.RedactionState == "" {
		evidence.RedactionState = "redacted"
	}
	if evidence.VerificationStatus == "" {
		evidence.VerificationStatus = "unverified"
	}
	now := time.Now().UTC()
	if evidence.CapturedAt.IsZero() {
		evidence.CapturedAt = now
	}
	evidence.BlobRef = ""
	if evidence.Content != "" {
		raw := []byte(evidence.Content)
		if evidence.SHA256 == "" {
			sum := sha256.Sum256(raw)
			evidence.SHA256 = hex.EncodeToString(sum[:])
		}
		if evidence.Size == 0 {
			evidence.Size = int64(len(raw))
		}
		if len(raw) > InlineBlobMaxBytes {
			blobRef, shaHex, err := s.PutBlob(ctx, raw)
			if err != nil {
				return Evidence{}, err
			}
			evidence.BlobRef = blobRef
			evidence.SHA256 = shaHex
			evidence.Content = truncateRunes(evidence.Content, 4096)
		}
	}

	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var existingTask string
		var existingCreated int64
		qerr := tx.QueryRowContext(ctx, `SELECT task_id, created_at FROM evidence WHERE id = ?`, evidence.ID).
			Scan(&existingTask, &existingCreated)
		if qerr != nil && !errors.Is(qerr, sql.ErrNoRows) {
			return qerr
		}
		if errors.Is(qerr, sql.ErrNoRows) {
			if evidence.CreatedAt.IsZero() {
				evidence.CreatedAt = now
			}
			_, ierr := tx.ExecContext(ctx, `INSERT INTO evidence
				(id, task_id, finding_id, run_id, session_id, artifact_id, blob_ref, kind, category, title,
				 claim, repro_cmd, content, meta_json, path, sha256, size, source_tool, host, trust,
				 redaction_state, verification_status, verifier_run_id, runtime_id, via_runtime_id, captured_at, created_at)
				VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
				evidence.ID, evidence.TaskID, evidence.FindingID, evidence.RunID, evidence.SessionID,
				evidence.ArtifactID, evidence.BlobRef, evidence.Kind, evidence.Category, evidence.Title,
				evidence.Claim, evidence.ReproCmd, evidence.Content, marshalEvidenceMeta(evidence.Meta),
				evidence.Path, evidence.SHA256, evidence.Size, evidence.SourceTool, evidence.Host,
				evidence.Trust, evidence.RedactionState, evidence.VerificationStatus,
				evidence.VerifierRunID, evidence.RuntimeID, evidence.ViaRuntimeID,
				ms(evidence.CapturedAt), ms(evidence.CreatedAt))
			return ierr
		}
		if strings.TrimSpace(existingTask) != evidence.TaskID {
			return fmt.Errorf("evidence %s belongs to another task", evidence.ID)
		}
		// Preserve the original creation time so evidence ordering stays stable
		// across reruns; content/meta are refreshed to the latest receipt.
		if existingCreated > 0 {
			evidence.CreatedAt = fromMS(existingCreated)
		}
		_, uerr := tx.ExecContext(ctx, `UPDATE evidence SET
			finding_id = ?, run_id = ?, session_id = ?, artifact_id = ?, blob_ref = ?, kind = ?, category = ?,
			title = ?, claim = ?, repro_cmd = ?, content = ?, meta_json = ?, path = ?, sha256 = ?, size = ?,
			source_tool = ?, host = ?, trust = ?, redaction_state = ?, runtime_id = ?, via_runtime_id = ?,
			captured_at = ?
			WHERE id = ? AND task_id = ?`,
			evidence.FindingID, evidence.RunID, evidence.SessionID, evidence.ArtifactID, evidence.BlobRef,
			evidence.Kind, evidence.Category, evidence.Title, evidence.Claim, evidence.ReproCmd,
			evidence.Content, marshalEvidenceMeta(evidence.Meta), evidence.Path, evidence.SHA256, evidence.Size,
			evidence.SourceTool, evidence.Host, evidence.Trust, evidence.RedactionState,
			evidence.RuntimeID, evidence.ViaRuntimeID, ms(evidence.CapturedAt), evidence.ID, evidence.TaskID)
		return uerr
	})
	if err != nil {
		return Evidence{}, err
	}
	return evidence, nil
}
