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
	ID            string    `json:"id"`
	TaskID        string    `json:"taskId"`
	EvidenceID    string    `json:"evidenceId,omitempty"`
	CriterionID   string    `json:"criterionId,omitempty"`
	VerifierRunID string    `json:"verifierRunId,omitempty"`
	VerifiedBy    string    `json:"verifiedBy"` // verifier_agent | deterministic_rule | operator
	Method        string    `json:"method"`
	Result        string    `json:"result"` // verified | partial | contradicted | insufficient
	Details       string    `json:"details,omitempty"`
	CreatedAt     time.Time `json:"createdAt"`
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
// Objectives & Criteria (with Hard Evidence-Verification Invariant)
// =============================================================================

func (s *Store) UpsertObjective(ctx context.Context, obj Objective) (Objective, error) {
	obj.TaskID = strings.TrimSpace(obj.TaskID)
	obj.Statement = strings.TrimSpace(obj.Statement)
	if obj.TaskID == "" || obj.Statement == "" {
		return Objective{}, fmt.Errorf("objective task_id and statement are required")
	}
	if obj.ID == "" {
		obj.ID = NewID("obj")
	}
	now := time.Now().UTC()
	obj.CreatedAt, obj.UpdatedAt = now, now
	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO objectives
			(id, task_id, statement, authorization_ref, roe_version_id, created_at, updated_at)
			VALUES(?,?,?,?,?,?,?)
			ON CONFLICT(task_id) DO UPDATE SET
				statement = excluded.statement,
				authorization_ref = CASE WHEN excluded.authorization_ref != '' THEN excluded.authorization_ref ELSE objectives.authorization_ref END,
				roe_version_id = CASE WHEN excluded.roe_version_id != '' THEN excluded.roe_version_id ELSE objectives.roe_version_id END,
				updated_at = excluded.updated_at`,
			obj.ID, obj.TaskID, obj.Statement, obj.AuthorizationRef, obj.RoEVersionID, ms(now), ms(now))
		return err
	})
	if err != nil {
		return Objective{}, err
	}
	return s.GetObjective(ctx, obj.TaskID)
}

func (s *Store) GetObjective(ctx context.Context, taskID string) (Objective, error) {
	var o Objective
	var created, updated int64
	err := s.ReadDB().QueryRowContext(ctx, `SELECT id, task_id, statement, authorization_ref, roe_version_id, created_at, updated_at
		FROM objectives WHERE task_id = ?`, strings.TrimSpace(taskID)).
		Scan(&o.ID, &o.TaskID, &o.Statement, &o.AuthorizationRef, &o.RoEVersionID, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return Objective{}, ErrNotFound
	}
	o.CreatedAt, o.UpdatedAt = fromMS(created), fromMS(updated)
	return o, err
}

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

		// HARD INVARIANT: status=verified is impossible without >=1 supporting/reproducing
		// evidence link AND 0 unresolved contradicted verifications!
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
			var contradictedCount int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM evidence_verifications
				WHERE criterion_id = ? AND result = 'contradicted'`, c.ID).Scan(&contradictedCount); err != nil {
				return err
			}
			if contradictedCount > 0 {
				return fmt.Errorf("%w: criterion %s has contradicted verification records", ErrCriterionUnverified, c.ID)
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
	return s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO evidence_links
			(evidence_id, target_kind, target_id, relation, confidence, created_by, created_at)
			VALUES(?,?,?,?,?,?,?)
			ON CONFLICT(evidence_id, target_kind, target_id, relation) DO UPDATE SET
				confidence = excluded.confidence,
				created_by = excluded.created_by`,
			link.EvidenceID, link.TargetKind, link.TargetID, link.Relation, link.Confidence, link.CreatedBy, ms(now))
		return err
	})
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
	if v.TaskID == "" || strings.TrimSpace(v.Result) == "" {
		return EvidenceVerification{}, fmt.Errorf("verification task_id and result are required")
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
	now := time.Now().UTC()
	v.CreatedAt = now
	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO evidence_verifications
			(id, task_id, evidence_id, criterion_id, verifier_run_id, verified_by, method, result, details, created_at)
			VALUES(?,?,?,?,?,?,?,?,?,?)`,
			v.ID, v.TaskID, v.EvidenceID, v.CriterionID, v.VerifierRunID, v.VerifiedBy, v.Method, v.Result, v.Details, ms(now)); err != nil {
			return err
		}
		if v.EvidenceID != "" {
			status := "unverified"
			if v.Result == "verified" {
				status = "verified"
			} else if v.Result == "contradicted" {
				status = "contradicted"
			}
			_, _ = tx.ExecContext(ctx, `UPDATE evidence SET verification_status = ?, verifier_run_id = ? WHERE id = ?`,
				status, v.VerifierRunID, v.EvidenceID)
		}
		// If a verification contradicts a previously verified criterion, automatically demote it to partial!
		if v.CriterionID != "" && v.Result == "contradicted" {
			_, _ = tx.ExecContext(ctx, `UPDATE criteria SET status = ?, blocker = ?, updated_at = ? WHERE id = ? AND status = ?`,
				CriterionPartial, "verification contradicted: "+v.Details, ms(now), v.CriterionID, CriterionVerified)
		}
		return nil
	})
	return v, err
}

// EvaluateGoalGate checks whether all required criteria for taskID are verified
// with valid evidence links, returning a structured verdict for goal_met.
func (s *Store) EvaluateGoalGate(ctx context.Context, taskID string) (GoalGateVerdict, error) {
	criteria, err := s.ListCriteria(ctx, taskID)
	if err != nil {
		return GoalGateVerdict{}, err
	}
	if len(criteria) == 0 {
		// In 2.0, completing without criteria requires at least one recorded evidence
		// or confirmed finding, otherwise it reports partial rather than unverified success.
		evs, _ := s.ListEvidence(ctx, taskID, "", 1)
		if len(evs) == 0 {
			return GoalGateVerdict{
				Allowed:           false,
				RecommendedStatus: ResultSubtypePartial,
				Blockers:          []string{"no acceptance criteria or supporting evidence recorded"},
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
		if c.Status == CriterionVerified && len(c.EvidenceIDs) > 0 {
			verdict.VerifiedRequired++
			partialAny = true
			continue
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
// Attempts, Deduplicated Payloads, Cleanup Manifest, Detection Signals & Memory
// =============================================================================

func (s *Store) SavePayload(ctx context.Context, taskID, kind string, raw []byte, notes string) (PayloadRecord, error) {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return PayloadRecord{}, fmt.Errorf("payload task_id is required")
	}
	if kind == "" {
		kind = "generic"
	}
	blobRef, shaHex, err := s.PutBlob(ctx, raw)
	if err != nil {
		return PayloadRecord{}, err
	}
	preview := truncateRunes(string(raw), 200)
	now := time.Now().UTC()
	id := NewID("pay")
	err = s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO payloads
			(id, task_id, kind, sha256, blob_ref, preview, notes, created_at)
			VALUES(?,?,?,?,?,?,?,?)
			ON CONFLICT(task_id, sha256) DO UPDATE SET
				notes = CASE WHEN excluded.notes != '' THEN excluded.notes ELSE payloads.notes END`,
			id, taskID, kind, shaHex, blobRef, preview, notes, ms(now))
		return err
	})
	if err != nil {
		return PayloadRecord{}, err
	}
	var out PayloadRecord
	var created int64
	err = s.ReadDB().QueryRowContext(ctx, `SELECT id, task_id, kind, sha256, blob_ref, preview, notes, created_at
		FROM payloads WHERE task_id = ? AND sha256 = ?`, taskID, shaHex).
		Scan(&out.ID, &out.TaskID, &out.Kind, &out.SHA256, &out.BlobRef, &out.Preview, &out.Notes, &created)
	out.CreatedAt = fromMS(created)
	return out, err
}

func (s *Store) RecordAttempt(ctx context.Context, att AttemptRecord) (AttemptRecord, error) {
	att.TaskID = strings.TrimSpace(att.TaskID)
	if att.TaskID == "" || strings.TrimSpace(att.Tool) == "" {
		return AttemptRecord{}, fmt.Errorf("attempt task_id and tool are required")
	}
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
	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO attempts
			(id, task_id, run_id, hypothesis_id, target_asset_id, target_addr, technique, tool,
			 input_hash, payload_id, session_id, artifact_id, result, noise_level, started_at, ended_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(id) DO UPDATE SET
				artifact_id = CASE WHEN excluded.artifact_id != '' THEN excluded.artifact_id ELSE attempts.artifact_id END,
				result = excluded.result,
				ended_at = excluded.ended_at`,
			att.ID, att.TaskID, att.RunID, att.HypothesisID, att.TargetAssetID, att.TargetAddr,
			att.Technique, att.Tool, att.InputHash, att.PayloadID, att.SessionID, att.ArtifactID,
			att.Result, att.NoiseLevel, ms(att.StartedAt), ms(att.EndedAt))
		return err
	})
	return att, err
}

// PriorFailedAttempts checks whether an identical (task, target_addr, technique, input_hash)
// has already failed, been blocked, or triggered detection.
func (s *Store) PriorFailedAttempts(ctx context.Context, taskID, targetAddr, technique, inputHash string) (int, string, error) {
	var count int
	var lastResult string
	err := s.ReadDB().QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(MAX(result), '')
		FROM attempts
		WHERE task_id = ? AND target_addr = ? AND technique = ? AND input_hash = ?
		  AND result IN ('failed', 'blocked', 'detected')`,
		strings.TrimSpace(taskID), strings.TrimSpace(targetAddr), strings.TrimSpace(technique), strings.TrimSpace(inputHash)).
		Scan(&count, &lastResult)
	return count, lastResult, err
}

func (s *Store) ListAttempts(ctx context.Context, taskID string, limit int) ([]AttemptRecord, error) {
	limit = clampLimit(limit, 200)
	rows, err := s.ReadDB().QueryContext(ctx, `SELECT id, task_id, run_id, hypothesis_id, target_asset_id,
		target_addr, technique, tool, input_hash, payload_id, session_id, artifact_id,
		result, noise_level, started_at, ended_at
		FROM attempts WHERE task_id = ? ORDER BY started_at DESC LIMIT ?`,
		strings.TrimSpace(taskID), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AttemptRecord
	for rows.Next() {
		var a AttemptRecord
		var started, ended int64
		if err := rows.Scan(&a.ID, &a.TaskID, &a.RunID, &a.HypothesisID, &a.TargetAssetID,
			&a.TargetAddr, &a.Technique, &a.Tool, &a.InputHash, &a.PayloadID, &a.SessionID,
			&a.ArtifactID, &a.Result, &a.NoiseLevel, &started, &ended); err != nil {
			return nil, err
		}
		a.StartedAt, a.EndedAt = fromMS(started), fromMS(ended)
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) AddCleanupItem(ctx context.Context, item CleanupItem) (CleanupItem, error) {
	item.TaskID = strings.TrimSpace(item.TaskID)
	item.Target = strings.TrimSpace(item.Target)
	if item.TaskID == "" || item.Target == "" {
		return CleanupItem{}, fmt.Errorf("cleanup task_id and target are required")
	}
	if item.ID == "" {
		item.ID = NewID("cln")
	}
	if item.Kind == "" {
		item.Kind = "file"
	}
	if item.Status == "" {
		item.Status = "open"
	}
	now := time.Now().UTC()
	item.CreatedAt, item.UpdatedAt = now, now
	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO cleanup_items
			(id, task_id, attempt_id, session_id, listener_id, kind, target, detail, cleanup_cmd, status, evidence_id, created_at, updated_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			item.ID, item.TaskID, item.AttemptID, item.SessionID, item.ListenerID, item.Kind,
			item.Target, item.Detail, item.CleanupCmd, item.Status, item.EvidenceID, ms(now), ms(now))
		return err
	})
	return item, err
}

func (s *Store) ListCleanupItems(ctx context.Context, taskID, status string) ([]CleanupItem, error) {
	query := `SELECT id, task_id, attempt_id, session_id, listener_id, kind, target, detail, cleanup_cmd, status, evidence_id, created_at, updated_at
		FROM cleanup_items WHERE task_id = ?`
	args := []any{strings.TrimSpace(taskID)}
	if st := strings.TrimSpace(status); st != "" && st != "all" {
		query += ` AND status = ?`
		args = append(args, st)
	}
	query += ` ORDER BY created_at ASC`
	rows, err := s.ReadDB().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CleanupItem
	for rows.Next() {
		var c CleanupItem
		var created, updated int64
		if err := rows.Scan(&c.ID, &c.TaskID, &c.AttemptID, &c.SessionID, &c.ListenerID, &c.Kind,
			&c.Target, &c.Detail, &c.CleanupCmd, &c.Status, &c.EvidenceID, &created, &updated); err != nil {
			return nil, err
		}
		c.CreatedAt, c.UpdatedAt = fromMS(created), fromMS(updated)
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) RecordDetectionSignal(ctx context.Context, sig DetectionSignal) (DetectionSignal, error) {
	sig.TaskID = strings.TrimSpace(sig.TaskID)
	if sig.TaskID == "" || strings.TrimSpace(sig.Signal) == "" {
		return DetectionSignal{}, fmt.Errorf("detection task_id and signal are required")
	}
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
	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO detection_signals
			(id, task_id, attempt_id, source, signal, target, confidence, noise_level, evidence_id, observed_at)
			VALUES(?,?,?,?,?,?,?,?,?,?)`,
			sig.ID, sig.TaskID, sig.AttemptID, sig.Source, sig.Signal, sig.Target,
			sig.Confidence, sig.NoiseLevel, sig.EvidenceID, ms(sig.ObservedAt))
		return err
	})
	return sig, err
}

func (s *Store) ListDetectionSignals(ctx context.Context, taskID string, limit int) ([]DetectionSignal, error) {
	limit = clampLimit(limit, 200)
	rows, err := s.ReadDB().QueryContext(ctx, `SELECT id, task_id, attempt_id, source, signal, target, confidence, noise_level, evidence_id, observed_at
		FROM detection_signals WHERE task_id = ? ORDER BY observed_at DESC LIMIT ?`,
		strings.TrimSpace(taskID), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DetectionSignal
	for rows.Next() {
		var d DetectionSignal
		var obs int64
		if err := rows.Scan(&d.ID, &d.TaskID, &d.AttemptID, &d.Source, &d.Signal, &d.Target,
			&d.Confidence, &d.NoiseLevel, &d.EvidenceID, &obs); err != nil {
			return nil, err
		}
		d.ObservedAt = fromMS(obs)
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) SaveMemoryNote(ctx context.Context, note MemoryNote) (MemoryNote, error) {
	note.TaskID = strings.TrimSpace(note.TaskID)
	note.Text = strings.TrimSpace(note.Text)
	if note.TaskID == "" || note.Text == "" {
		return MemoryNote{}, fmt.Errorf("memory note task_id and text are required")
	}
	if note.ID == "" {
		note.ID = NewID("mem")
	}
	if note.Kind == "" {
		note.Kind = "fact"
	}
	if note.Importance <= 0 {
		note.Importance = 1
	}
	refsJSON, err := marshalStrings(note.Refs)
	if err != nil {
		return MemoryNote{}, err
	}
	now := time.Now().UTC()
	note.CreatedAt = now
	err = s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO memory_notes
			(id, task_id, run_id, kind, text, refs_json, importance, source_event_seq, created_at, expires_at)
			VALUES(?,?,?,?,?,?,?,?,?,?)`,
			note.ID, note.TaskID, note.RunID, note.Kind, note.Text, refsJSON,
			note.Importance, note.SourceEventSeq, ms(now), ms(note.ExpiresAt))
		return err
	})
	return note, err
}

func (s *Store) ListActiveMemoryNotes(ctx context.Context, taskID, kind string, now time.Time, limit int) ([]MemoryNote, error) {
	limit = clampLimit(limit, 50)
	if now.IsZero() {
		now = time.Now().UTC()
	}
	query := `SELECT id, task_id, run_id, kind, text, refs_json, importance, source_event_seq, created_at, expires_at
		FROM memory_notes WHERE task_id = ? AND (expires_at = 0 OR expires_at > ?)`
	args := []any{strings.TrimSpace(taskID), ms(now)}
	if k := strings.TrimSpace(kind); k != "" && k != "all" {
		query += ` AND kind = ?`
		args = append(args, k)
	}
	query += ` ORDER BY importance DESC, created_at DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.ReadDB().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MemoryNote
	for rows.Next() {
		var m MemoryNote
		var refsRaw string
		var created, exp int64
		if err := rows.Scan(&m.ID, &m.TaskID, &m.RunID, &m.Kind, &m.Text, &refsRaw,
			&m.Importance, &m.SourceEventSeq, &created, &exp); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(refsRaw), &m.Refs)
		m.CreatedAt, m.ExpiresAt = fromMS(created), fromMS(exp)
		out = append(out, m)
	}
	return out, rows.Err()
}

func maxFloat(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}
