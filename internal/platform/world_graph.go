package platform

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// =============================================================================
// Identities (Multi-role Credential & Header Pool)
// =============================================================================

const identitySelectColumns = `id, task_id, role_name, tenant, kind, headers_json, cookies_raw,
	canary_url, expected_status, expected_marker, renewal_recipe_json, session_version, last_verified_at,
	note, valid, source, created_at, updated_at`

// UpsertIdentity creates or updates a named authentication role for a task.
// Omitted/empty optional fields preserve previously stored values on conflict so
// legacy callers updating credentials do not erase lifecycle/canary metadata.
func (s *Store) UpsertIdentity(ctx context.Context, ident Identity) (Identity, error) {
	ident.TaskID = strings.TrimSpace(ident.TaskID)
	ident.RoleName = strings.TrimSpace(ident.RoleName)
	if ident.TaskID == "" || ident.RoleName == "" {
		return Identity{}, fmt.Errorf("identity task_id and role_name are required")
	}
	if ident.ID == "" {
		ident.ID = NewID("idn")
	}
	rawKind := strings.TrimSpace(ident.Kind)
	if ident.Kind == "" {
		ident.Kind = "header_set"
	} else {
		ident.Kind = rawKind
	}
	ident.Tenant = strings.TrimSpace(ident.Tenant)
	ident.CanaryURL = strings.TrimSpace(ident.CanaryURL)
	ident.ExpectedMarker = strings.TrimSpace(ident.ExpectedMarker)
	rawRenewal := strings.TrimSpace(ident.RenewalRecipeJSON)
	if rawRenewal == "" {
		rawRenewal = "{}"
	}
	explicitSessionVer := ident.SessionVersion
	insertSessionVer := explicitSessionVer
	if insertSessionVer <= 0 {
		insertSessionVer = 1
	}
	now := time.Now()
	if ident.CreatedAt.IsZero() {
		ident.CreatedAt = now
	}
	ident.UpdatedAt = now
	headersJSON := "{}"
	if len(ident.Headers) > 0 {
		raw, err := json.Marshal(ident.Headers)
		if err != nil {
			return Identity{}, err
		}
		headersJSON = string(raw)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO identities
		(id, task_id, role_name, tenant, kind, headers_json, cookies_raw,
		 canary_url, expected_status, expected_marker, renewal_recipe_json, session_version, last_verified_at,
		 note, valid, source, created_at, updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(task_id, role_name) DO UPDATE SET
			tenant = CASE WHEN excluded.tenant != '' THEN excluded.tenant ELSE identities.tenant END,
			kind = CASE WHEN ? != '' THEN excluded.kind ELSE identities.kind END,
			headers_json = CASE WHEN excluded.headers_json != '{}' THEN excluded.headers_json ELSE identities.headers_json END,
			cookies_raw = CASE WHEN excluded.cookies_raw != '' THEN excluded.cookies_raw ELSE identities.cookies_raw END,
			canary_url = CASE WHEN excluded.canary_url != '' THEN excluded.canary_url ELSE identities.canary_url END,
			expected_status = CASE WHEN excluded.expected_status > 0 THEN excluded.expected_status ELSE identities.expected_status END,
			expected_marker = CASE WHEN excluded.expected_marker != '' THEN excluded.expected_marker ELSE identities.expected_marker END,
			renewal_recipe_json = CASE WHEN excluded.renewal_recipe_json != '' AND excluded.renewal_recipe_json != '{}' THEN excluded.renewal_recipe_json ELSE identities.renewal_recipe_json END,
			session_version = CASE WHEN ? > 0 THEN ? WHEN identities.session_version > 0 THEN identities.session_version ELSE 1 END,
			last_verified_at = CASE WHEN excluded.last_verified_at > 0 THEN excluded.last_verified_at ELSE identities.last_verified_at END,
			note = CASE WHEN excluded.note != '' THEN excluded.note ELSE identities.note END,
			valid = excluded.valid,
			source = CASE WHEN excluded.source != '' THEN excluded.source ELSE identities.source END,
			updated_at = excluded.updated_at`,
		ident.ID, ident.TaskID, ident.RoleName, ident.Tenant, ident.Kind, headersJSON, ident.CookiesRaw,
		ident.CanaryURL, ident.ExpectedStatus, ident.ExpectedMarker, rawRenewal, insertSessionVer, ms(ident.LastVerifiedAt),
		ident.Note, boolInt(ident.Valid), ident.Source, ms(ident.CreatedAt), ms(now),
		rawKind, explicitSessionVer, explicitSessionVer)
	if err != nil {
		return Identity{}, err
	}
	return s.GetIdentityByRole(ctx, ident.TaskID, ident.RoleName)
}

// RecordIdentityCheck updates an identity's liveness status, stamps last_verified_at,
// and optionally increments session_version after a session renewal.
func (s *Store) RecordIdentityCheck(ctx context.Context, taskID, roleName string, valid bool, bumpSession bool) (Identity, error) {
	taskID = strings.TrimSpace(taskID)
	roleName = strings.TrimSpace(roleName)
	if taskID == "" || roleName == "" {
		return Identity{}, fmt.Errorf("identity task_id and role_name are required")
	}
	nowMS := ms(time.Now().UTC())
	sessionExpr := `CASE WHEN session_version <= 0 THEN 1 ELSE session_version END`
	if bumpSession {
		sessionExpr = `CASE WHEN session_version <= 0 THEN 2 ELSE session_version + 1 END`
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE identities SET valid = ?, last_verified_at = ?, updated_at = ?, session_version = `+sessionExpr+` WHERE task_id = ? AND role_name = ?`,
		boolInt(valid), nowMS, nowMS, taskID, roleName)
	if err != nil {
		return Identity{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return Identity{}, ErrNotFound
	}
	return s.GetIdentityByRole(ctx, taskID, roleName)
}

// VerifyFactProvenance resolves a task-owned evidence reference (trf_*, art_*, evd_*),
// computes the SHA-256 of its backing payload, and optionally verifies that
// observedLiteral appears verbatim in the backing record.
func (s *Store) VerifyFactProvenance(ctx context.Context, taskID, evidenceRef, observedLiteral string) (trustTier string, canonicalRef string, contentSHA256 string, err error) {
	taskID = strings.TrimSpace(taskID)
	evidenceRef = strings.TrimSpace(evidenceRef)
	if evidenceRef == "" {
		return "unverified_claim", "", "", nil
	}
	if taskID == "" {
		return "", "", "", fmt.Errorf("task_id is required to verify provenance of %s", evidenceRef)
	}

	var backingText string
	switch {
	case strings.HasPrefix(evidenceRef, "trf_"):
		tr, terr := s.GetTraffic(ctx, evidenceRef)
		if terr != nil {
			return "", "", "", fmt.Errorf("resolve traffic %s: %w", evidenceRef, terr)
		}
		if strings.TrimSpace(tr.TaskID) != taskID {
			return "", "", "", fmt.Errorf("traffic %s does not belong to task %s", evidenceRef, taskID)
		}
		backingText = CanonicalHTTPProofContent(tr)

	case strings.HasPrefix(evidenceRef, "art_"):
		art, aerr := s.GetArtifact(ctx, evidenceRef)
		if aerr != nil {
			return "", "", "", fmt.Errorf("resolve artifact %s: %w", evidenceRef, aerr)
		}
		if strings.TrimSpace(art.TaskID) != taskID {
			return "", "", "", fmt.Errorf("artifact %s does not belong to task %s", evidenceRef, taskID)
		}
		backingText, err = s.readArtifactBackingText(ctx, art)
		if err != nil {
			return "", "", "", fmt.Errorf("read artifact %s payload: %w", evidenceRef, err)
		}

	case strings.HasPrefix(evidenceRef, "evd_"):
		ev, eerr := s.GetEvidence(ctx, evidenceRef)
		if eerr != nil {
			return "", "", "", fmt.Errorf("resolve evidence %s: %w", evidenceRef, eerr)
		}
		if strings.TrimSpace(ev.TaskID) != taskID {
			return "", "", "", fmt.Errorf("evidence %s does not belong to task %s", evidenceRef, taskID)
		}
		backingText, err = s.readEvidenceBackingText(ctx, ev)
		if err != nil {
			return "", "", "", fmt.Errorf("read evidence %s payload: %w", evidenceRef, err)
		}

	default:
		return "", "", "", fmt.Errorf("unsupported evidence_ref %q: expected trf_*, art_*, or evd_*", evidenceRef)
	}

	if observedLiteral != "" && !strings.Contains(backingText, observedLiteral) {
		return "", "", "", fmt.Errorf("observed literal %q not found in referenced record %s", observedLiteral, evidenceRef)
	}
	sum := sha256.Sum256([]byte(backingText))
	return "verified_fact", evidenceRef, hex.EncodeToString(sum[:]), nil
}

func (s *Store) readArtifactBackingText(ctx context.Context, art Artifact) (string, error) {
	if strings.TrimSpace(art.BlobPath) != "" {
		if raw, err := os.ReadFile(art.BlobPath); err == nil {
			return string(raw), nil
		} else if strings.TrimSpace(art.SHA256) == "" {
			return "", err
		}
	}
	if strings.TrimSpace(art.SHA256) != "" && art.ByteSize > 0 {
		if raw, err := s.GetBlob(ctx, art.SHA256); err == nil {
			return string(raw), nil
		} else if strings.TrimSpace(art.BlobPath) != "" {
			return "", err
		}
	}
	return art.DistilledSummary, nil
}

func (s *Store) readEvidenceBackingText(ctx context.Context, ev Evidence) (string, error) {
	if strings.TrimSpace(ev.BlobRef) != "" {
		raw, err := s.GetBlob(ctx, ev.BlobRef)
		if err != nil {
			return "", err
		}
		return string(raw), nil
	}
	if ev.Content != "" {
		return ev.Content, nil
	}
	if metaText := marshalEvidenceMeta(ev.Meta); metaText != "" && metaText != "{}" {
		return metaText, nil
	}
	return strings.TrimSpace(ev.Title + "\n" + ev.Claim), nil
}

// GetIdentityByRole fetches one identity by (task_id, role_name).
func (s *Store) GetIdentityByRole(ctx context.Context, taskID, roleName string) (Identity, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+identitySelectColumns+`
		FROM identities WHERE task_id = ? AND role_name = ?`, strings.TrimSpace(taskID), strings.TrimSpace(roleName))
	ident, err := scanIdentity(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Identity{}, ErrNotFound
	}
	return ident, err
}

// ListIdentities returns all authentication identities recorded for a task.
func (s *Store) ListIdentities(ctx context.Context, taskID string) ([]Identity, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+identitySelectColumns+`
		FROM identities WHERE task_id = ? ORDER BY updated_at DESC`, strings.TrimSpace(taskID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Identity
	for rows.Next() {
		item, err := scanIdentity(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// DeleteIdentity deletes an identity by ID or (taskID, roleName).
func (s *Store) DeleteIdentity(ctx context.Context, taskID, roleName string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM identities WHERE task_id = ? AND role_name = ?`,
		strings.TrimSpace(taskID), strings.TrimSpace(roleName))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func scanIdentity(sc scanner) (Identity, error) {
	var id Identity
	var headersRaw string
	var valid int
	var lastVerified, created, updated int64
	if err := sc.Scan(&id.ID, &id.TaskID, &id.RoleName, &id.Tenant, &id.Kind, &headersRaw, &id.CookiesRaw,
		&id.CanaryURL, &id.ExpectedStatus, &id.ExpectedMarker, &id.RenewalRecipeJSON, &id.SessionVersion, &lastVerified,
		&id.Note, &valid, &id.Source, &created, &updated); err != nil {
		return Identity{}, err
	}
	id.Valid = valid != 0
	if id.SessionVersion <= 0 {
		id.SessionVersion = 1
	}
	if headersRaw != "" && headersRaw != "{}" {
		_ = json.Unmarshal([]byte(headersRaw), &id.Headers)
	}
	id.LastVerifiedAt = fromMS(lastVerified)
	id.CreatedAt, id.UpdatedAt = fromMS(created), fromMS(updated)
	return id, nil
}

// =============================================================================
// Hypotheses (Exploration / Attack Tree & Non-blocking Approval Freeze)
// =============================================================================

// CreateHypothesis inserts a new exploration branch node into the task tree.
func (s *Store) CreateHypothesis(ctx context.Context, h Hypothesis) (Hypothesis, error) {
	h.TaskID = strings.TrimSpace(h.TaskID)
	h.Title = strings.TrimSpace(h.Title)
	if h.TaskID == "" || h.Title == "" {
		return Hypothesis{}, fmt.Errorf("hypothesis task_id and title are required")
	}
	if h.ID == "" {
		h.ID = NewID("hyp")
	}
	if h.Domain == "" {
		h.Domain = "web"
	}
	if h.Status == "" {
		h.Status = HypothesisPending
	}
	if h.Priority == 0 {
		h.Priority = 50
	}
	if h.RiskLevel == "" {
		h.RiskLevel = RiskL1LowActive
	}
	if h.MaxTurns < 0 {
		h.MaxTurns = 0
	}
	now := time.Now()
	h.CreatedAt, h.UpdatedAt = now, now
	cpJSON := "{}"
	if len(h.Checkpoint) > 0 {
		if raw, err := json.Marshal(h.Checkpoint); err == nil {
			cpJSON = string(raw)
		}
	}
	// depends_on is validated and inserted atomically with the row: dedupe, no
	// self, max 16, same-task existing deps, no dependency cycle. It is
	// immutable afterwards (UpdateHypothesis never writes depends_on_json).
	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		if verr := validateHypothesisDependencies(ctx, tx, &h); verr != nil {
			return verr
		}
		depsJSON, merr := json.Marshal(normalizeHypothesisDependencyList(h.DependsOn))
		if merr != nil {
			return merr
		}
		if string(depsJSON) == "null" {
			depsJSON = []byte("[]")
		}
		_, xerr := tx.ExecContext(ctx, `INSERT INTO hypotheses
			(id, task_id, parent_id, domain, target_asset_id, target_value, title, rationale, status,
			 priority, risk_level, attempts, max_turns, stagnant_turns, source_loc, conclusion,
			 approval_id, checkpoint_json, finding_id, depends_on_json, created_at, updated_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			h.ID, h.TaskID, h.ParentID, h.Domain, h.TargetAssetID, h.TargetValue, h.Title, h.Rationale,
			h.Status, h.Priority, h.RiskLevel, h.Attempts, h.MaxTurns, h.StagnantTurns, h.SourceLoc,
			h.Conclusion, h.ApprovalID, cpJSON, h.FindingID, string(depsJSON), ms(now), ms(now))
		return xerr
	})
	if err != nil {
		return Hypothesis{}, err
	}
	return h, nil
}

// GetHypothesis loads a hypothesis by ID.
func (s *Store) GetHypothesis(ctx context.Context, id string) (Hypothesis, error) {
	row := s.db.QueryRowContext(ctx, `SELECT id, task_id, parent_id, domain, target_asset_id, target_value,
		title, rationale, status, priority, risk_level, attempts, max_turns, stagnant_turns,
		source_loc, conclusion, approval_id, checkpoint_json, finding_id, depends_on_json, created_at, updated_at
		FROM hypotheses WHERE id = ?`, strings.TrimSpace(id))
	h, err := scanHypothesis(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Hypothesis{}, ErrNotFound
	}
	return h, err
}

// ListHypotheses returns hypotheses for a task filtered by optional status.
func (s *Store) ListHypotheses(ctx context.Context, taskID, status string, limit int) ([]Hypothesis, error) {
	limit = clampLimit(limit, 500)
	clauses := []string{"task_id = ?"}
	args := []any{strings.TrimSpace(taskID)}
	if s := strings.TrimSpace(status); s != "" && s != "all" {
		clauses = append(clauses, "status = ?")
		args = append(args, s)
	}
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, `SELECT id, task_id, parent_id, domain, target_asset_id, target_value,
		title, rationale, status, priority, risk_level, attempts, max_turns, stagnant_turns,
		source_loc, conclusion, approval_id, checkpoint_json, finding_id, depends_on_json, created_at, updated_at
		FROM hypotheses WHERE `+strings.Join(clauses, " AND ")+` ORDER BY priority DESC, created_at ASC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Hypothesis
	for rows.Next() {
		item, err := scanHypothesis(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// ClaimNextHypothesis atomically claims the highest-priority READY pending
// hypothesis for a worker goroutine so parallel workers never execute the same
// branch. Claim is the only dispatch gate:
//
//   - hypotheses with unmet prerequisites are skipped (a dependency must be
//     status=verified AND trusted-evidence-backed);
//   - hypotheses whose target host is pending/denied by the target gate are
//     skipped as well.
//
// The status transition is a conditional UPDATE (WHERE status='pending'), so
// two concurrent claimers can never both take the same hypothesis.
func (s *Store) ClaimNextHypothesis(ctx context.Context, taskID string) (Hypothesis, bool, error) {
	taskID = strings.TrimSpace(taskID)
	hyps, err := s.ListHypotheses(ctx, taskID, "all", 500)
	if err != nil {
		return Hypothesis{}, false, err
	}
	auth, err := s.loadHypothesisAuthority(ctx, taskID, hyps)
	if err != nil {
		return Hypothesis{}, false, err
	}
	byID := make(map[string]Hypothesis, len(hyps))
	for _, h := range hyps {
		byID[h.ID] = h
	}
	for _, h := range hyps {
		if !strings.EqualFold(h.Status, HypothesisPending) {
			continue
		}
		if blockers, _ := dependencyBlockersFor(h, byID, auth.truths); len(blockers) > 0 {
			continue
		}
		blocked, _, gerr := s.TargetGateBlocksHypothesis(ctx, taskID, h.TargetValue)
		if gerr != nil {
			return Hypothesis{}, false, gerr
		}
		if blocked {
			continue
		}
		now := ms(time.Now())
		res, uerr := s.db.ExecContext(ctx, `UPDATE hypotheses
			SET status = ?, attempts = attempts + 1, updated_at = ?
			WHERE id = ? AND status = ?`, HypothesisRunning, now, h.ID, HypothesisPending)
		if uerr != nil {
			return Hypothesis{}, false, uerr
		}
		if n, _ := res.RowsAffected(); n == 0 {
			// Lost a race to another claimer; try the next ready candidate.
			continue
		}
		claimed, gerr := s.GetHypothesis(ctx, h.ID)
		if gerr != nil {
			return Hypothesis{}, false, gerr
		}
		return claimed, true, nil
	}
	return Hypothesis{}, false, nil
}

// UpdateHypothesis updates mutable progress fields on a hypothesis node.
func (s *Store) UpdateHypothesis(ctx context.Context, h Hypothesis) (Hypothesis, error) {
	if strings.TrimSpace(h.ID) == "" {
		return Hypothesis{}, fmt.Errorf("hypothesis id is required")
	}
	cpJSON := "{}"
	if len(h.Checkpoint) > 0 {
		if raw, err := json.Marshal(h.Checkpoint); err == nil {
			cpJSON = string(raw)
		}
	}
	now := ms(time.Now())
	res, err := s.db.ExecContext(ctx, `UPDATE hypotheses SET
		status = ?, priority = ?, risk_level = ?, max_turns = ?, stagnant_turns = ?,
		conclusion = ?, approval_id = ?, checkpoint_json = ?, finding_id = ?, updated_at = ?
		WHERE id = ?`,
		h.Status, h.Priority, h.RiskLevel, h.MaxTurns, h.StagnantTurns,
		h.Conclusion, h.ApprovalID, cpJSON, h.FindingID, now, h.ID)
	if err != nil {
		return Hypothesis{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return Hypothesis{}, ErrNotFound
	}
	return s.GetHypothesis(ctx, h.ID)
}

// FreezeHypothesisForApproval atomically records a pending Approval and places
// the hypothesis branch into WAITING_APPROVAL with its serialized checkpoint,
// freeing the worker pool to continue exploring other branches.
func (s *Store) FreezeHypothesisForApproval(ctx context.Context, hypID string, checkpoint map[string]any, approval Approval) (Hypothesis, Approval, error) {
	hyp, err := s.GetHypothesis(ctx, hypID)
	if err != nil {
		return Hypothesis{}, Approval{}, err
	}
	approval.TaskID = hyp.TaskID
	createdApp, err := s.CreateApproval(ctx, approval)
	if err != nil {
		return Hypothesis{}, Approval{}, err
	}
	hyp.Status = HypothesisWaitingApproval
	hyp.ApprovalID = createdApp.ID
	hyp.Checkpoint = checkpoint
	updatedHyp, err := s.UpdateHypothesis(ctx, hyp)
	if err != nil {
		return Hypothesis{}, Approval{}, err
	}
	return updatedHyp, createdApp, nil
}

// ResolveHypothesisApproval applies an operator's approve/deny decision to both
// the Approval record and any frozen Hypothesis waiting on it.
func (s *Store) ResolveHypothesisApproval(ctx context.Context, approvalID, decision, decidedBy, feedback string) (Approval, *Hypothesis, error) {
	app, err := s.DecideApproval(ctx, approvalID, decision, decidedBy, feedback)
	if err != nil {
		return Approval{}, nil, err
	}
	row := s.db.QueryRowContext(ctx, `SELECT id, task_id, parent_id, domain, target_asset_id, target_value,
		title, rationale, status, priority, risk_level, attempts, max_turns, stagnant_turns,
		source_loc, conclusion, approval_id, checkpoint_json, finding_id, depends_on_json, created_at, updated_at
		FROM hypotheses WHERE approval_id = ? LIMIT 1`, app.ID)
	hyp, herr := scanHypothesis(row)
	if errors.Is(herr, sql.ErrNoRows) {
		return app, nil, nil
	}
	if herr != nil {
		return app, nil, herr
	}
	if decision == ApprovalApproved {
		// Re-queue at boosted priority so an available worker resumes it immediately.
		hyp.Status = HypothesisPending
		if hyp.Priority < 90 {
			hyp.Priority = 90
		}
		if hyp.Checkpoint == nil {
			hyp.Checkpoint = map[string]any{}
		}
		hyp.Checkpoint["operator_approved"] = true
		hyp.Checkpoint["approved_tool_use_id"] = app.ToolUseID
		hyp.Checkpoint["operator_feedback"] = feedback
	} else {
		hyp.Status = HypothesisFalsified
		reason := "operator denied high-risk action"
		if strings.TrimSpace(feedback) != "" {
			reason += ": " + strings.TrimSpace(feedback)
		}
		hyp.Conclusion = reason
	}
	updated, uerr := s.UpdateHypothesis(ctx, hyp)
	if uerr != nil {
		return app, nil, uerr
	}
	return app, &updated, nil
}

func scanHypothesis(sc scanner) (Hypothesis, error) {
	var h Hypothesis
	var cpRaw, depsRaw string
	var created, updated int64
	if err := sc.Scan(&h.ID, &h.TaskID, &h.ParentID, &h.Domain, &h.TargetAssetID, &h.TargetValue,
		&h.Title, &h.Rationale, &h.Status, &h.Priority, &h.RiskLevel, &h.Attempts, &h.MaxTurns,
		&h.StagnantTurns, &h.SourceLoc, &h.Conclusion, &h.ApprovalID, &cpRaw, &h.FindingID, &depsRaw,
		&created, &updated); err != nil {
		return Hypothesis{}, err
	}
	if cpRaw != "" && cpRaw != "{}" {
		_ = json.Unmarshal([]byte(cpRaw), &h.Checkpoint)
	}
	h.DependsOn = parseHypothesisDependencies(depsRaw)
	h.CreatedAt, h.UpdatedAt = fromMS(created), fromMS(updated)
	return h, nil
}

// =============================================================================
// Artifacts (Cold/Hot Separation for Large Tool Outputs)
// =============================================================================

// SaveArtifact persists raw tool output into a content-addressed blob file
// beside platform.db and records metadata + distilled summary in SQLite.
func (s *Store) SaveArtifact(ctx context.Context, art Artifact, rawData []byte) (Artifact, error) {
	art.TaskID = strings.TrimSpace(art.TaskID)
	if art.TaskID == "" {
		return Artifact{}, fmt.Errorf("artifact task_id is required")
	}
	if art.ID == "" {
		art.ID = NewID("art")
	}
	if art.Kind == "" {
		art.Kind = "raw_output"
	}
	sum := sha256.Sum256(rawData)
	art.SHA256 = hex.EncodeToString(sum[:])
	art.ByteSize = int64(len(rawData))
	if art.CreatedAt.IsZero() {
		art.CreatedAt = time.Now()
	}
	if len(rawData) > 0 && art.BlobPath == "" {
		blobRef, shaHex, err := s.PutBlob(ctx, rawData)
		if err != nil {
			return Artifact{}, fmt.Errorf("write artifact CAS blob: %w", err)
		}
		art.SHA256 = shaHex
		if p, perr := s.blobFilePath(blobRef); perr == nil {
			art.BlobPath = p
		}
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO artifacts
		(id, task_id, hypothesis_id, tool_name, kind, blob_path, sha256, byte_size, distilled_summary, runtime_id, via_runtime_id, created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
		art.ID, art.TaskID, art.HypothesisID, art.ToolName, art.Kind, art.BlobPath,
		art.SHA256, art.ByteSize, art.DistilledSummary, art.RuntimeID, art.ViaRuntimeID, ms(art.CreatedAt))
	if err != nil {
		return Artifact{}, err
	}
	return art, nil
}

// GetArtifact loads artifact metadata by ID.
func (s *Store) GetArtifact(ctx context.Context, id string) (Artifact, error) {
	var a Artifact
	var created int64
	err := s.db.QueryRowContext(ctx, `SELECT id, task_id, hypothesis_id, tool_name, kind, blob_path, sha256, byte_size, distilled_summary, runtime_id, via_runtime_id, created_at
		FROM artifacts WHERE id = ?`, strings.TrimSpace(id)).
		Scan(&a.ID, &a.TaskID, &a.HypothesisID, &a.ToolName, &a.Kind, &a.BlobPath, &a.SHA256, &a.ByteSize, &a.DistilledSummary, &a.RuntimeID, &a.ViaRuntimeID, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return Artifact{}, ErrNotFound
	}
	a.CreatedAt = fromMS(created)
	return a, err
}

// ReadArtifactSlice reads a bounded byte slice from a cold-stored artifact blob.
func (s *Store) ReadArtifactSlice(ctx context.Context, id string, offset int64, maxBytes int) (string, Artifact, error) {
	art, err := s.GetArtifact(ctx, id)
	if err != nil {
		return "", Artifact{}, err
	}
	if art.BlobPath == "" {
		return art.DistilledSummary, art, nil
	}
	if maxBytes <= 0 || maxBytes > 64*1024 {
		maxBytes = 16 * 1024
	}
	if offset < 0 {
		offset = 0
	}
	f, err := os.Open(art.BlobPath)
	if err != nil {
		return "", art, err
	}
	defer f.Close()
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return "", art, err
	}
	buf, err := io.ReadAll(io.LimitReader(f, int64(maxBytes)))
	if err != nil {
		return "", art, err
	}
	return string(buf), art, nil
}

// =============================================================================
// Steering Inbox (Mid-flight Operator Directives from TUI / Web / Telegram)
// =============================================================================

// PushSteering appends a new mid-flight operator instruction for a task.
func (s *Store) PushSteering(ctx context.Context, taskID, source, author, instruction string) (SteeringMessage, error) {
	taskID = strings.TrimSpace(taskID)
	instruction = strings.TrimSpace(instruction)
	if taskID == "" || instruction == "" {
		return SteeringMessage{}, fmt.Errorf("steering task_id and instruction are required")
	}
	if source == "" {
		source = "cli"
	}
	now := time.Now()
	res, err := s.db.ExecContext(ctx, `INSERT INTO steering_inbox
		(task_id, source, author, instruction, consumed_at, created_at) VALUES(?,?,?,?,0,?)`,
		taskID, source, strings.TrimSpace(author), instruction, ms(now))
	if err != nil {
		return SteeringMessage{}, err
	}
	seq, _ := res.LastInsertId()
	return SteeringMessage{
		Seq:         seq,
		TaskID:      taskID,
		Source:      source,
		Author:      author,
		Instruction: instruction,
		CreatedAt:   now,
	}, nil
}

// ConsumePendingSteering atomically fetches and marks unconsumed steering instructions.
func (s *Store) ConsumePendingSteering(ctx context.Context, taskID string) ([]SteeringMessage, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.QueryContext(ctx, `SELECT seq, task_id, source, author, instruction, created_at
		FROM steering_inbox WHERE task_id = ? AND consumed_at = 0 ORDER BY seq ASC`, strings.TrimSpace(taskID))
	if err != nil {
		return nil, err
	}
	var out []SteeringMessage
	for rows.Next() {
		var m SteeringMessage
		var created int64
		if err := rows.Scan(&m.Seq, &m.TaskID, &m.Source, &m.Author, &m.Instruction, &created); err != nil {
			_ = rows.Close()
			return nil, err
		}
		m.CreatedAt = fromMS(created)
		out = append(out, m)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, nil
	}
	now := time.Now()
	if _, err := tx.ExecContext(ctx, `UPDATE steering_inbox SET consumed_at = ? WHERE task_id = ? AND consumed_at = 0`,
		ms(now), strings.TrimSpace(taskID)); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	for i := range out {
		t := now
		out[i].ConsumedAt = &t
	}
	return out, nil
}

// =============================================================================
// Live Situation Board Snapshot
// =============================================================================

// BuildSituationBoard compiles a compact world-state snapshot for dynamic prompt
// injection, Web dashboards, and IM status briefings.
func (s *Store) BuildSituationBoard(ctx context.Context, taskID string) (SituationBoard, error) {
	task, err := s.GetTask(ctx, taskID)
	if err != nil {
		return SituationBoard{}, err
	}
	board := SituationBoard{
		TaskID:           task.ID,
		IssueKey:         task.IssueKey,
		BoardStatus:      task.BoardStatus,
		Goal:             task.Goal,
		IncludeScope:     task.ScopePolicy.Include,
		ExcludeScope:     task.ScopePolicy.Exclude,
		HypothesisCounts: map[string]int{},
	}
	if cov, cerr := s.TaskCoverage(ctx, taskID); cerr == nil {
		board.TotalAssets = cov.Total
		board.TestedAssets = cov.Tested
		if len(cov.UntestedAssets) > 5 {
			board.UntestedTop = cov.UntestedAssets[:5]
		} else {
			board.UntestedTop = cov.UntestedAssets
		}
	}
	if idents, ierr := s.ListIdentities(ctx, taskID); ierr == nil {
		for _, id := range idents {
			if id.Valid {
				board.IdentityRoles = append(board.IdentityRoles, fmt.Sprintf("%s(%s)", id.RoleName, id.Kind))
			}
		}
	}
	if hyps, herr := s.ListHypotheses(ctx, taskID, "all", 200); herr == nil {
		for _, h := range hyps {
			board.HypothesisCounts[h.Status]++
			switch h.Status {
			case HypothesisRunning, HypothesisPending:
				if len(board.ActiveHypotheses) < 6 {
					board.ActiveHypotheses = append(board.ActiveHypotheses, h)
				}
			case HypothesisWaitingApproval:
				board.WaitingApprovals = append(board.WaitingApprovals, h)
			case HypothesisFalsified, HypothesisStalled:
				if len(board.FalsifiedDeadEnd) < 8 {
					board.FalsifiedDeadEnd = append(board.FalsifiedDeadEnd, h)
				}
			}
		}
	}
	if findings, ferr := s.ListFindings(ctx, FindingFilter{TaskID: taskID, Limit: 8}); ferr == nil {
		board.FindingsSummary = findings
	}
	_ = s.ReadDB().QueryRowContext(ctx, `SELECT COUNT(*) FROM evidence WHERE task_id = ?`, taskID).Scan(&board.EvidenceCount)
	if evds, eerr := s.ListEvidence(ctx, taskID, "", 6); eerr == nil {
		board.RecentEvidence = evds
	}
	if roeVer, rerr := s.GetActiveRoE(ctx, taskID); rerr == nil {
		board.RoEVersion = roeVer.Version
		board.RoEHash = roeVer.Hash
		board.IncludeScope = roeVer.RoE.Targets.Include
		board.ExcludeScope = roeVer.RoE.Targets.Exclude
	}
	if obj, oerr := s.GetObjective(ctx, taskID); oerr == nil {
		board.ObjectiveText = obj.Statement
	}
	if crits, cerr := s.ListCriteria(ctx, taskID); cerr == nil {
		board.Criteria = crits
	}
	if sess, serr := s.ListStoredSessions(ctx, taskID); serr == nil {
		for _, item := range sess {
			if item.Status == "running" || item.Status == "operator_takeover" {
				board.ActiveSessions = append(board.ActiveSessions, item)
			}
		}
	}
	if atts, aerr := s.ListAttempts(ctx, taskID, 8); aerr == nil {
		board.RecentAttempts = atts
	}
	if paths, perr := s.QueryAttackPaths(ctx, taskID, "", "", 5, 5); perr == nil {
		board.AttackPaths = paths
	}
	_ = s.ReadDB().QueryRowContext(ctx, `SELECT COUNT(*) FROM steering_inbox WHERE task_id = ? AND consumed_at = 0`, taskID).
		Scan(&board.PendingSteering)
	return board, nil
}
