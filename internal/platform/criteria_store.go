package platform

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Criterion status constants.
const (
	CriterionUnmet     = "unmet"
	CriterionPartial   = "partial"
	CriterionVerified  = "verified"
	CriterionFalsified = "falsified"
)

// Criterion check modes.
const (
	CriterionCheckEvidence = "evidence"
	CriterionCheckRegex    = "regex"
	CriterionCheckCommand  = "command"
	CriterionCheckVerifier = "verifier"
)

// Evidence link relations.
const (
	EvidenceRelSupports    = "supports"
	EvidenceRelContradicts = "contradicts"
	EvidenceRelReproduces  = "reproduces"
)

// ErrCriterionUnverified is returned when attempting to mark a criterion
// verified or complete goal_met without valid supporting evidence.
var ErrCriterionUnverified = errors.New("criterion lacks verified supporting evidence")

// Objective is the top-level structured engagement goal (`objectives` table).
type Objective struct {
	ID               string    `json:"id"`
	TaskID           string    `json:"taskId"`
	Statement        string    `json:"statement"`
	AuthorizationRef string    `json:"authorizationRef,omitempty"`
	RoEVersionID     string    `json:"roeVersionId,omitempty"`
	CreatedAt        time.Time `json:"createdAt"`
	UpdatedAt        time.Time `json:"updatedAt"`
}

// Criterion is one verifiable acceptance condition (`criteria` table).
type Criterion struct {
	ID                    string    `json:"id"`
	TaskID                string    `json:"taskId"`
	Statement             string    `json:"statement"`
	CheckMode             string    `json:"checkMode"`
	CheckConfigJSON       string    `json:"checkConfigJson,omitempty"`
	RequiredEvidenceKinds []string  `json:"requiredEvidenceKinds,omitempty"`
	Required              bool      `json:"required"`
	Status                string    `json:"status"`
	Confidence            float64   `json:"confidence"`
	Blocker               string    `json:"blocker,omitempty"`
	VerifierRunID         string    `json:"verifierRunId,omitempty"`
	EvidenceIDs           []string  `json:"evidenceIds,omitempty"`
	CreatedAt             time.Time `json:"createdAt"`
	UpdatedAt             time.Time `json:"updatedAt"`
}

// EvidenceLink binds an evidence item to a criterion, finding, hypothesis, attempt, or graph edge.
type EvidenceLink struct {
	EvidenceID string    `json:"evidenceId"`
	TargetKind string    `json:"targetKind"` // criterion | finding | hypothesis | attempt | edge
	TargetID   string    `json:"targetId"`
	Relation   string    `json:"relation"` // supports | contradicts | reproduces
	Confidence float64   `json:"confidence"`
	CreatedBy  string    `json:"createdBy"`
	CreatedAt  time.Time `json:"createdAt"`
}

// EvidenceVerification records an independent verifier or operator check (`evidence_verifications`).
type EvidenceVerification struct {
	ID            string `json:"id"`
	TaskID        string `json:"taskId"`
	EvidenceID    string `json:"evidenceId,omitempty"`
	CriterionID   string `json:"criterionId,omitempty"`
	VerifierRunID string `json:"verifierRunId,omitempty"`
	// VerifiedBy: operator | deterministic_rule are trusted authorities.
	// verifier_agent (or unknown/empty) rows are advisory records only: they
	// never change authoritative status or verification truth.
	VerifiedBy string    `json:"verifiedBy"` // verifier_agent | deterministic_rule | operator
	Method     string    `json:"method"`
	Result     string    `json:"result"` // verified | partial | contradicted | insufficient
	Details    string    `json:"details,omitempty"`
	CreatedAt  time.Time `json:"createdAt"`
}

// GoalGateVerdict summarizes whether goal_met is permitted and what remains unmet.
type GoalGateVerdict struct {
	Allowed           bool        `json:"allowed"`
	RecommendedStatus string      `json:"recommendedStatus"` // verified | partial | blocked | falsified
	TotalRequired     int         `json:"totalRequired"`
	VerifiedRequired  int         `json:"verifiedRequired"`
	Remaining         []Criterion `json:"remaining,omitempty"`
	Blockers          []string    `json:"blockers,omitempty"`
}

// PayloadRecord stores a deduplicated probe/exploit payload (`payloads` table).
type PayloadRecord struct {
	ID        string    `json:"id"`
	TaskID    string    `json:"taskId"`
	Kind      string    `json:"kind"`
	SHA256    string    `json:"sha256"`
	BlobRef   string    `json:"blobRef,omitempty"`
	Preview   string    `json:"preview,omitempty"`
	Notes     string    `json:"notes,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
}

// AttemptRecord stores a structured action attempt (`attempts` table).
type AttemptRecord struct {
	ID            string    `json:"id"`
	TaskID        string    `json:"taskId"`
	RunID         string    `json:"runId,omitempty"`
	HypothesisID  string    `json:"hypothesisId,omitempty"`
	TargetAssetID string    `json:"targetAssetId,omitempty"`
	TargetAddr    string    `json:"targetAddr,omitempty"`
	Technique     string    `json:"technique,omitempty"`
	Tool          string    `json:"tool"`
	InputHash     string    `json:"inputHash"`
	PayloadID     string    `json:"payloadId,omitempty"`
	SessionID     string    `json:"sessionId,omitempty"`
	ArtifactID    string    `json:"artifactId,omitempty"`
	Result        string    `json:"result"` // pending | success | failed | blocked | detected | unknown
	NoiseLevel    string    `json:"noiseLevel"`
	StartedAt     time.Time `json:"startedAt"`
	EndedAt       time.Time `json:"endedAt,omitempty"`
}

// CleanupItem tracks an operational artifact requiring post-engagement cleanup (`cleanup_items`).
type CleanupItem struct {
	ID         string    `json:"id"`
	TaskID     string    `json:"taskId"`
	AttemptID  string    `json:"attemptId,omitempty"`
	SessionID  string    `json:"sessionId,omitempty"`
	ListenerID string    `json:"listenerId,omitempty"`
	Kind       string    `json:"kind"` // file | process | session | listener | account | config_change
	Target     string    `json:"target"`
	Detail     string    `json:"detail,omitempty"`
	CleanupCmd string    `json:"cleanupCmd,omitempty"`
	Status     string    `json:"status"` // open | approved | cleaned | failed | skipped
	EvidenceID string    `json:"evidenceId,omitempty"`
	CreatedAt  time.Time `json:"createdAt"`
	UpdatedAt  time.Time `json:"updatedAt"`
}

// DetectionSignal records an observable blue-team/WAF/rate-limit signal (`detection_signals`).
type DetectionSignal struct {
	ID         string    `json:"id"`
	TaskID     string    `json:"taskId"`
	AttemptID  string    `json:"attemptId,omitempty"`
	Source     string    `json:"source"` // waf | rate_limit | ids | edr | siem_log | injection_guard | operator
	Signal     string    `json:"signal"`
	Target     string    `json:"target,omitempty"`
	Confidence float64   `json:"confidence"`
	NoiseLevel string    `json:"noiseLevel"`
	EvidenceID string    `json:"evidenceId,omitempty"`
	ObservedAt time.Time `json:"observedAt"`
}

// MemoryNote stores cross-day durable hints (`memory_notes` table).
type MemoryNote struct {
	ID             string    `json:"id"`
	TaskID         string    `json:"taskId"`
	RunID          string    `json:"runId,omitempty"`
	Kind           string    `json:"kind"` // fact | decision | dead_end | constraint
	Text           string    `json:"text"`
	Refs           []string  `json:"refs,omitempty"`
	Importance     int       `json:"importance"`
	SourceEventSeq int64     `json:"sourceEventSeq,omitempty"`
	CreatedAt      time.Time `json:"createdAt"`
	ExpiresAt      time.Time `json:"expiresAt,omitempty"`
}

// =============================================================================
// Criteria (with Hard Evidence-Verification Invariant)
// =============================================================================

func (s *Store) UpsertCriterion(ctx context.Context, c Criterion, linkedBy string) (Criterion, error) {
	c.TaskID = strings.TrimSpace(c.TaskID)
	c.Statement = strings.TrimSpace(c.Statement)
	if c.TaskID == "" || c.Statement == "" {
		return Criterion{}, fmt.Errorf("criterion task_id and statement are required")
	}
	if c.ID == "" {
		c.ID = NewID("crt")
	}
	if c.CheckMode == "" {
		c.CheckMode = CriterionCheckEvidence
	}
	if c.CheckConfigJSON == "" {
		c.CheckConfigJSON = "{}"
	}
	if c.Status == "" {
		c.Status = CriterionUnmet
	}
	switch c.Status {
	case CriterionUnmet, CriterionPartial, CriterionVerified, CriterionFalsified:
	default:
		return Criterion{}, fmt.Errorf("invalid criterion status %q", c.Status)
	}
	if strings.TrimSpace(linkedBy) == "" {
		linkedBy = "model"
	}
	kindsJSON, err := marshalStrings(c.RequiredEvidenceKinds)
	if err != nil {
		return Criterion{}, err
	}
	now := time.Now().UTC()

	// HARD INVARIANT (write-side): status=verified requires at least one
	// supporting evidence item that the read-time authority ledger considers
	// verified by a trusted authority (deterministic_rule/operator). Existence of
	// model-authored text evidence alone is never enough. Existing criterion
	// links are included so previously linked trusted evidence keeps working.
	if c.Status == CriterionVerified {
		ledger, lerr := s.loadVerificationLedger(ctx, c.TaskID)
		if lerr != nil {
			return Criterion{}, lerr
		}
		candidateIDs := append([]string(nil), c.EvidenceIDs...)
		if links, lerr := s.ListEvidenceLinksForTarget(ctx, "criterion", c.ID); lerr == nil {
			for _, link := range links {
				if link.Relation == EvidenceRelSupports || link.Relation == EvidenceRelReproduces {
					candidateIDs = append(candidateIDs, link.EvidenceID)
				}
			}
		}
		trustedEvidence := false
		for _, rawID := range candidateIDs {
			if st := ledger.evidenceTruth(rawID); st.Verified {
				trustedEvidence = true
				break
			}
		}
		if !trustedEvidence {
			return Criterion{}, fmt.Errorf("%w: criterion %s cannot be marked verified without at least one supporting evidence item verified by deterministic_rule or operator", ErrCriterionUnverified, c.ID)
		}
	}

	err = s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		// Attach any provided evidence_ids first so the verification check below sees them.
		for _, evID := range c.EvidenceIDs {
			evID = strings.TrimSpace(evID)
			if evID == "" {
				continue
			}
			var exists int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM evidence WHERE id = ? AND task_id = ?`, evID, c.TaskID).Scan(&exists); err != nil {
				return err
			}
			if exists == 0 {
				return fmt.Errorf("%w: evidence %s does not exist in task %s", ErrCriterionUnverified, evID, c.TaskID)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO evidence_links
				(evidence_id, target_kind, target_id, relation, confidence, created_by, created_at)
				VALUES(?,?,?,?,?,?,?)
				ON CONFLICT(evidence_id, target_kind, target_id, relation) DO UPDATE SET
					confidence = excluded.confidence`,
				evID, "criterion", c.ID, EvidenceRelSupports, maxFloat(c.Confidence, 0.8), linkedBy, ms(now)); err != nil {
				return err
			}
		}

		// HARD INVARIANT (defence in depth inside the transaction): status=verified
		// is impossible without >=1 supporting/reproducing evidence link. The
		// trusted-authority and contradiction rules were enforced above against
		// the read-time evidence ledger: untrusted verifier_agent rows never
		// block, and per-evidence semantics mean one verified supporting item is
		// sufficient. Criterion-level verification rows are records; a trusted
		// contradiction demotes the status via RecordEvidenceVerification and the
		// operator reconciliation path rather than vetoing forever here.
		if c.Status == CriterionVerified {
			var supportCount int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM evidence_links l
				JOIN evidence e ON e.id = l.evidence_id
				WHERE l.target_kind = 'criterion' AND l.target_id = ?
				  AND l.relation IN ('supports', 'reproduces')
				  AND e.task_id = ?`, c.ID, c.TaskID).Scan(&supportCount); err != nil {
				return err
			}
			if supportCount == 0 {
				return fmt.Errorf("%w: criterion %s cannot be marked verified with 0 supporting evidence links", ErrCriterionUnverified, c.ID)
			}
		}

		_, err := tx.ExecContext(ctx, `INSERT INTO criteria
			(id, task_id, statement, check_mode, check_config_json, required_evidence_kinds,
			 required, status, confidence, blocker, verifier_run_id, created_at, updated_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(id) DO UPDATE SET
				statement = excluded.statement,
				check_mode = excluded.check_mode,
				check_config_json = excluded.check_config_json,
				required_evidence_kinds = excluded.required_evidence_kinds,
				required = excluded.required,
				status = excluded.status,
				confidence = excluded.confidence,
				blocker = excluded.blocker,
				verifier_run_id = CASE WHEN excluded.verifier_run_id != '' THEN excluded.verifier_run_id ELSE criteria.verifier_run_id END,
				updated_at = excluded.updated_at`,
			c.ID, c.TaskID, c.Statement, c.CheckMode, c.CheckConfigJSON, kindsJSON,
			boolInt(c.Required), c.Status, c.Confidence, c.Blocker, c.VerifierRunID, ms(now), ms(now))
		return err
	})
	if err != nil {
		return Criterion{}, err
	}
	return s.GetCriterion(ctx, c.ID)
}

func (s *Store) GetCriterion(ctx context.Context, id string) (Criterion, error) {
	var c Criterion
	var kindsRaw string
	var reqInt int
	var created, updated int64
	err := s.ReadDB().QueryRowContext(ctx, `SELECT id, task_id, statement, check_mode, check_config_json,
		required_evidence_kinds, required, status, confidence, blocker, verifier_run_id, created_at, updated_at
		FROM criteria WHERE id = ?`, strings.TrimSpace(id)).
		Scan(&c.ID, &c.TaskID, &c.Statement, &c.CheckMode, &c.CheckConfigJSON,
			&kindsRaw, &reqInt, &c.Status, &c.Confidence, &c.Blocker, &c.VerifierRunID, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return Criterion{}, ErrNotFound
	}
	if err != nil {
		return Criterion{}, err
	}
	_ = json.Unmarshal([]byte(kindsRaw), &c.RequiredEvidenceKinds)
	c.Required = reqInt != 0
	c.CreatedAt, c.UpdatedAt = fromMS(created), fromMS(updated)
	links, _ := s.ListEvidenceLinksForTarget(ctx, "criterion", c.ID)
	for _, l := range links {
		if l.Relation == EvidenceRelSupports || l.Relation == EvidenceRelReproduces {
			c.EvidenceIDs = appendUniqueString(c.EvidenceIDs, l.EvidenceID)
		}
	}
	return c, nil
}

func (s *Store) ListCriteria(ctx context.Context, taskID string) ([]Criterion, error) {
	rows, err := s.ReadDB().QueryContext(ctx, `SELECT id, task_id, statement, check_mode, check_config_json,
		required_evidence_kinds, required, status, confidence, blocker, verifier_run_id, created_at, updated_at
		FROM criteria WHERE task_id = ? ORDER BY created_at ASC`, strings.TrimSpace(taskID))
	if err != nil {
		return nil, err
	}
	var out []Criterion
	for rows.Next() {
		var c Criterion
		var kindsRaw string
		var reqInt int
		var created, updated int64
		if err := rows.Scan(&c.ID, &c.TaskID, &c.Statement, &c.CheckMode, &c.CheckConfigJSON,
			&kindsRaw, &reqInt, &c.Status, &c.Confidence, &c.Blocker, &c.VerifierRunID, &created, &updated); err != nil {
			_ = rows.Close()
			return nil, err
		}
		_ = json.Unmarshal([]byte(kindsRaw), &c.RequiredEvidenceKinds)
		c.Required = reqInt != 0
		c.CreatedAt, c.UpdatedAt = fromMS(created), fromMS(updated)
		out = append(out, c)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	for i := range out {
		links, _ := s.ListEvidenceLinksForTarget(ctx, "criterion", out[i].ID)
		for _, l := range links {
			if l.Relation == EvidenceRelSupports || l.Relation == EvidenceRelReproduces {
				out[i].EvidenceIDs = appendUniqueString(out[i].EvidenceIDs, l.EvidenceID)
			}
		}
	}
	return out, nil
}

func (s *Store) LinkEvidence(ctx context.Context, link EvidenceLink) error {
	link.EvidenceID = strings.TrimSpace(link.EvidenceID)
	link.TargetKind = strings.TrimSpace(link.TargetKind)
	link.TargetID = strings.TrimSpace(link.TargetID)
	if link.EvidenceID == "" || link.TargetKind == "" || link.TargetID == "" {
		return fmt.Errorf("evidence_id, target_kind, and target_id are required")
	}
	if link.Relation == "" {
		link.Relation = EvidenceRelSupports
	}
	if link.Confidence <= 0 {
		link.Confidence = 1.0
	}
	if link.CreatedBy == "" {
		link.CreatedBy = "host_auto"
	}
	now := time.Now().UTC()
	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO evidence_links
			(evidence_id, target_kind, target_id, relation, confidence, created_by, created_at)
			VALUES(?,?,?,?,?,?,?)
			ON CONFLICT(evidence_id, target_kind, target_id, relation) DO UPDATE SET
				confidence = excluded.confidence,
				created_by = excluded.created_by`,
			link.EvidenceID, link.TargetKind, link.TargetID, link.Relation, link.Confidence, link.CreatedBy, ms(now))
		return err
	})
	if err == nil {
		_ = s.SyncEvidenceDocument(ctx, "", link.EvidenceID)
	}
	return err
}

func (s *Store) ListEvidenceLinksForTarget(ctx context.Context, targetKind, targetID string) ([]EvidenceLink, error) {
	rows, err := s.ReadDB().QueryContext(ctx, `SELECT evidence_id, target_kind, target_id, relation, confidence, created_by, created_at
		FROM evidence_links WHERE target_kind = ? AND target_id = ? ORDER BY created_at ASC`,
		strings.TrimSpace(targetKind), strings.TrimSpace(targetID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EvidenceLink
	for rows.Next() {
		var l EvidenceLink
		var created int64
		if err := rows.Scan(&l.EvidenceID, &l.TargetKind, &l.TargetID, &l.Relation, &l.Confidence, &l.CreatedBy, &created); err != nil {
			return nil, err
		}
		l.CreatedAt = fromMS(created)
		out = append(out, l)
	}
	return out, rows.Err()
}

func (s *Store) RecordEvidenceVerification(ctx context.Context, v EvidenceVerification) (EvidenceVerification, error) {
	v.TaskID = strings.TrimSpace(v.TaskID)
	v.EvidenceID = strings.TrimSpace(v.EvidenceID)
	v.CriterionID = strings.TrimSpace(v.CriterionID)
	v.VerifiedBy = strings.TrimSpace(v.VerifiedBy)
	v.Result = strings.ToLower(strings.TrimSpace(v.Result))
	if v.TaskID == "" || v.Result == "" {
		return EvidenceVerification{}, fmt.Errorf("verification task_id and result are required")
	}
	if v.EvidenceID == "" && v.CriterionID == "" {
		return EvidenceVerification{}, fmt.Errorf("verification requires evidence_id or criterion_id")
	}
	if v.ID == "" {
		v.ID = NewID("ver")
	}
	if v.VerifiedBy == "" {
		v.VerifiedBy = "verifier_agent"
	}
	if v.Method == "" {
		v.Method = "cross_artifact_check"
	}
	// P0 Oracle authority: only the three built-in deterministic oracle methods
	// may carry trusted deterministic_rule authority. Model-defined or unknown
	// methods (e.g. oracle:custom-http:v1) are rejected here, before any row is
	// written, so they can never promote evidence/findings. Operator rows are
	// not method-restricted; verifier_agent rows stay advisory.
	if strings.EqualFold(v.VerifiedBy, VerifierDeterministicRule) {
		if verr := ValidateOracleVerification(v); verr != nil {
			return EvidenceVerification{}, verr
		}
	}
	now := time.Now().UTC()
	v.CreatedAt = now
	// Only trusted authorities (deterministic_rule/operator) may change
	// authoritative state (evidence.verification_status, criteria.status).
	// verifier_agent and unknown authorities are recorded as advisory rows only.
	trusted := TrustedVerificationRow(v)
	var preVerifiedHyps map[string]bool
	if trusted && v.Result == "contradicted" && v.EvidenceID != "" {
		preVerifiedHyps = s.snapshotVerifiedHypotheses(ctx, v.TaskID)
	}
	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		// Never write through across tasks: both the evidence/criterion row and
		// the verification row must belong to v.TaskID.
		if v.EvidenceID != "" {
			var evidenceTask string
			qerr := tx.QueryRowContext(ctx, `SELECT task_id FROM evidence WHERE id = ?`, v.EvidenceID).Scan(&evidenceTask)
			if errors.Is(qerr, sql.ErrNoRows) {
				return fmt.Errorf("evidence %s not found", v.EvidenceID)
			}
			if qerr != nil {
				return qerr
			}
			if strings.TrimSpace(evidenceTask) != v.TaskID {
				return fmt.Errorf("evidence %s does not belong to task %s", v.EvidenceID, v.TaskID)
			}
		}
		if v.CriterionID != "" {
			var criterionTask string
			qerr := tx.QueryRowContext(ctx, `SELECT task_id FROM criteria WHERE id = ?`, v.CriterionID).Scan(&criterionTask)
			if errors.Is(qerr, sql.ErrNoRows) {
				return fmt.Errorf("criterion %s not found", v.CriterionID)
			}
			if qerr != nil {
				return qerr
			}
			if strings.TrimSpace(criterionTask) != v.TaskID {
				return fmt.Errorf("criterion %s does not belong to task %s", v.CriterionID, v.TaskID)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO evidence_verifications
			(id, task_id, evidence_id, criterion_id, verifier_run_id, verified_by, method, result, details, created_at)
			VALUES(?,?,?,?,?,?,?,?,?,?)`,
			v.ID, v.TaskID, v.EvidenceID, v.CriterionID, v.VerifierRunID, v.VerifiedBy, v.Method, v.Result, v.Details, ms(now)); err != nil {
			return err
		}
		if v.EvidenceID != "" && trusted {
			status := "unverified"
			if v.Result == "verified" {
				status = "verified"
			} else if v.Result == "contradicted" {
				status = "contradicted"
			}
			if _, err := tx.ExecContext(ctx, `UPDATE evidence SET verification_status = ?, verifier_run_id = ?
				WHERE id = ? AND task_id = ?`, status, v.VerifierRunID, v.EvidenceID, v.TaskID); err != nil {
				return err
			}
		}
		// A trusted contradiction demotes a previously verified criterion to
		// partial. Untrusted verifier_agent rows remain records only.
		if v.CriterionID != "" && v.Result == "contradicted" && trusted {
			if _, err := tx.ExecContext(ctx, `UPDATE criteria SET status = ?, blocker = ?, updated_at = ?
				WHERE id = ? AND task_id = ? AND status = ?`,
				CriterionPartial, "verification contradicted: "+v.Details, ms(now), v.CriterionID, v.TaskID, CriterionVerified); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil && v.EvidenceID != "" {
		if trusted && v.Result == "contradicted" {
			_ = s.cascadeContradictedHypothesisDependents(ctx, v, preVerifiedHyps)
		}
		_ = s.SyncEvidenceDocument(ctx, v.TaskID, v.EvidenceID)
		_, _ = s.RecordTopologyMutation(ctx, TopologyMutationEvent{
			TaskID:     v.TaskID,
			Kind:       "evidence_verified",
			EvidenceID: v.EvidenceID,
			Summary:    v.VerifiedBy + ":" + v.Result,
		})
	}
	return v, err
}

// EvaluateGoalGate checks whether all required criteria for taskID are verified
// with valid evidence links, returning a structured verdict for goal_met.
//
// Authority is read-time: a criterion marked verified counts only when at least
// one of its linked evidence items is verified by a trusted authority
// (deterministic_rule/operator) in the task ledger. With no criteria, at least
// one trusted-verified evidence item is required; model-authored text evidence
// alone never allows a verified goal verdict.
func (s *Store) EvaluateGoalGate(ctx context.Context, taskID string) (GoalGateVerdict, error) {
	criteria, err := s.ListCriteria(ctx, taskID)
	if err != nil {
		return GoalGateVerdict{}, err
	}
	ledger, err := s.loadVerificationLedger(ctx, taskID)
	if err != nil {
		return GoalGateVerdict{}, err
	}
	if len(criteria) == 0 {
		// Completing without criteria requires at least one evidence item whose
		// authority state is trusted-verified (or, equivalently, a verified
		// finding). Recording arbitrary model text as evidence is not enough.
		trustedEvidence := false
		for id := range ledger.evidence {
			if ledger.evidenceTruth(id).Verified {
				trustedEvidence = true
				break
			}
		}
		if !trustedEvidence {
			return GoalGateVerdict{
				Allowed:           false,
				RecommendedStatus: ResultSubtypePartial,
				Blockers:          []string{"no acceptance criteria or trusted-verified supporting evidence recorded (needs deterministic_rule or operator verification)"},
			}, nil
		}
		return GoalGateVerdict{
			Allowed:           true,
			RecommendedStatus: ResultSubtypeVerified,
		}, nil
	}

	verdict := GoalGateVerdict{}
	falsifiedReq := 0
	partialAny := false
	for _, c := range criteria {
		if !c.Required {
			continue
		}
		verdict.TotalRequired++
		if c.Status == CriterionVerified {
			trustedEvidence := false
			for _, evID := range c.EvidenceIDs {
				if ledger.evidenceTruth(evID).Verified {
					trustedEvidence = true
					break
				}
			}
			if trustedEvidence {
				verdict.VerifiedRequired++
				partialAny = true
				continue
			}
			// Status column says verified but the evidence ledger does not back
			// it (legacy data, direct DB writes, deleted/contradicted evidence).
			// Report it as remaining rather than counting it as verified.
			note := "status=verified requires at least one linked evidence item verified by deterministic_rule or operator"
			if strings.TrimSpace(c.Blocker) != "" {
				note = c.Blocker + "; " + note
			}
			c.Blocker = note
		}
		if c.Status == CriterionPartial {
			partialAny = true
		}
		if c.Status == CriterionFalsified {
			falsifiedReq++
		}
		verdict.Remaining = append(verdict.Remaining, c)
		if strings.TrimSpace(c.Blocker) != "" {
			verdict.Blockers = append(verdict.Blockers, fmt.Sprintf("[%s] %s", c.ID, c.Blocker))
		}
	}

	if verdict.TotalRequired > 0 && verdict.VerifiedRequired == verdict.TotalRequired {
		verdict.Allowed = true
		verdict.RecommendedStatus = ResultSubtypeVerified
		return verdict, nil
	}
	verdict.Allowed = false
	switch {
	case falsifiedReq > 0 && !partialAny:
		verdict.RecommendedStatus = ResultSubtypeFalsified
	case len(verdict.Blockers) > 0 && !partialAny:
		verdict.RecommendedStatus = ResultSubtypeBlocked
	default:
		verdict.RecommendedStatus = ResultSubtypePartial
	}
	return verdict, nil
}

// =============================================================================
// Attempts & Detection Signals (Per-Engagement JSONL Streams)
// =============================================================================

func foldAttemptRecords(lines []AttemptRecord) []AttemptRecord {
	if len(lines) == 0 {
		return nil
	}
	out := make([]AttemptRecord, 0, len(lines))
	idxByID := make(map[string]int, len(lines))
	for _, a := range lines {
		if a.ID == "" {
			out = append(out, a)
			continue
		}
		if idx, ok := idxByID[a.ID]; ok {
			prev := &out[idx]
			if a.RunID != "" {
				prev.RunID = a.RunID
			}
			if a.HypothesisID != "" {
				prev.HypothesisID = a.HypothesisID
			}
			if a.TargetAssetID != "" {
				prev.TargetAssetID = a.TargetAssetID
			}
			if a.TargetAddr != "" {
				prev.TargetAddr = a.TargetAddr
			}
			if a.Technique != "" {
				prev.Technique = a.Technique
			}
			if a.Tool != "" {
				prev.Tool = a.Tool
			}
			if a.InputHash != "" {
				prev.InputHash = a.InputHash
			}
			if a.PayloadID != "" {
				prev.PayloadID = a.PayloadID
			}
			if a.SessionID != "" {
				prev.SessionID = a.SessionID
			}
			if a.ArtifactID != "" {
				prev.ArtifactID = a.ArtifactID
			}
			if a.Result != "" {
				prev.Result = a.Result
			}
			if a.NoiseLevel != "" {
				prev.NoiseLevel = a.NoiseLevel
			}
			if prev.StartedAt.IsZero() && !a.StartedAt.IsZero() {
				prev.StartedAt = a.StartedAt
			}
			if !a.EndedAt.IsZero() {
				prev.EndedAt = a.EndedAt
			}
			continue
		}
		idxByID[a.ID] = len(out)
		out = append(out, a)
	}
	return out
}

func (s *Store) readFoldedAttempts(ctx context.Context, taskID string) ([]AttemptRecord, error) {
	resolvedID, _ := s.resolveEngagementTask(ctx, taskID)
	if resolvedID == "" {
		return nil, nil
	}
	dir, err := s.EngagementDir(ctx, resolvedID)
	if err != nil {
		return nil, err
	}
	lines, err := readJSONLines[AttemptRecord](s, filepath.Join(dir, "attempts.jsonl"))
	if err != nil {
		return nil, err
	}
	return foldAttemptRecords(lines), nil
}

func (s *Store) RecordAttempt(ctx context.Context, att AttemptRecord) (AttemptRecord, error) {
	att.TaskID = strings.TrimSpace(att.TaskID)
	if att.TaskID == "" || strings.TrimSpace(att.Tool) == "" {
		return AttemptRecord{}, fmt.Errorf("attempt task_id and tool are required")
	}
	resolvedID, _ := s.resolveEngagementTask(ctx, att.TaskID)
	att.TaskID = resolvedID
	if att.ID == "" {
		att.ID = NewID("att")
	}
	if att.Result == "" {
		att.Result = "pending"
	}
	if att.NoiseLevel == "" {
		att.NoiseLevel = "low"
	}
	if att.InputHash == "" {
		sum := sha256.Sum256([]byte(att.Tool + "|" + att.TargetAddr + "|" + att.PayloadID))
		att.InputHash = hex.EncodeToString(sum[:])
	}
	now := time.Now().UTC()
	if att.StartedAt.IsZero() {
		att.StartedAt = now
	}
	dir, err := s.EnsureEngagementDir(ctx, att.TaskID)
	if err != nil {
		return AttemptRecord{}, err
	}
	path := filepath.Join(dir, "attempts.jsonl")
	mu := s.lockForPath(path)
	mu.Lock()
	defer mu.Unlock()

	if lines, rerr := readJSONLinesUnlocked[AttemptRecord](path); rerr == nil {
		for _, prev := range foldAttemptRecords(lines) {
			if prev.ID == att.ID {
				merged := foldAttemptRecords([]AttemptRecord{prev, att})
				if len(merged) == 1 {
					att = merged[0]
				}
				break
			}
		}
	}
	if err := appendJSONLineUnlocked(path, att); err != nil {
		return AttemptRecord{}, err
	}
	return att, nil
}

// AttemptExists reports whether attemptID exists in taskID's attempt ledger.
func (s *Store) AttemptExists(ctx context.Context, taskID, attemptID string) (bool, error) {
	attemptID = strings.TrimSpace(attemptID)
	if strings.TrimSpace(taskID) == "" || attemptID == "" {
		return false, nil
	}
	items, err := s.readFoldedAttempts(ctx, taskID)
	if err != nil {
		return false, err
	}
	for _, a := range items {
		if a.ID == attemptID {
			return true, nil
		}
	}
	return false, nil
}

// PriorFailedAttempts checks whether an identical (task, target_addr, technique, input_hash)
// has already failed, been blocked, or triggered detection.
func (s *Store) PriorFailedAttempts(ctx context.Context, taskID, targetAddr, technique, inputHash string) (int, string, error) {
	items, err := s.readFoldedAttempts(ctx, taskID)
	if err != nil {
		return 0, "", err
	}
	targetAddr = strings.TrimSpace(targetAddr)
	technique = strings.TrimSpace(technique)
	inputHash = strings.TrimSpace(inputHash)

	var count int
	var lastResult string
	for _, a := range items {
		if a.TargetAddr != targetAddr || a.Technique != technique || a.InputHash != inputHash {
			continue
		}
		switch a.Result {
		case "failed", "blocked", "detected":
			count++
			if a.Result > lastResult {
				lastResult = a.Result
			}
		}
	}
	return count, lastResult, nil
}

func (s *Store) ListAttempts(ctx context.Context, taskID string, limit int) ([]AttemptRecord, error) {
	limit = clampLimit(limit, 200)
	if strings.TrimSpace(taskID) == "" {
		return nil, nil
	}
	out, err := s.readFoldedAttempts(ctx, taskID)
	if err != nil {
		return nil, err
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].StartedAt.After(out[j].StartedAt)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s *Store) RecordDetectionSignal(ctx context.Context, sig DetectionSignal) (DetectionSignal, error) {
	sig.TaskID = strings.TrimSpace(sig.TaskID)
	if sig.TaskID == "" || strings.TrimSpace(sig.Signal) == "" {
		return DetectionSignal{}, fmt.Errorf("detection task_id and signal are required")
	}
	resolvedID, _ := s.resolveEngagementTask(ctx, sig.TaskID)
	sig.TaskID = resolvedID
	if sig.ID == "" {
		sig.ID = NewID("det")
	}
	if sig.Source == "" {
		sig.Source = "waf"
	}
	if sig.Confidence <= 0 {
		sig.Confidence = 0.8
	}
	if sig.NoiseLevel == "" {
		sig.NoiseLevel = "medium"
	}
	if sig.ObservedAt.IsZero() {
		sig.ObservedAt = time.Now().UTC()
	}
	dir, err := s.EnsureEngagementDir(ctx, sig.TaskID)
	if err != nil {
		return DetectionSignal{}, err
	}
	if err := s.appendJSONLine(filepath.Join(dir, "detections.jsonl"), sig); err != nil {
		return DetectionSignal{}, err
	}
	return sig, nil
}

func (s *Store) ListDetectionSignals(ctx context.Context, taskID string, limit int) ([]DetectionSignal, error) {
	limit = clampLimit(limit, 200)
	resolvedID, _ := s.resolveEngagementTask(ctx, taskID)
	if resolvedID == "" {
		return nil, nil
	}
	dir, err := s.EngagementDir(ctx, resolvedID)
	if err != nil {
		return nil, err
	}
	out, err := readJSONLines[DetectionSignal](s, filepath.Join(dir, "detections.jsonl"))
	if err != nil {
		return nil, err
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].ObservedAt.After(out[j].ObservedAt)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func maxFloat(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}
