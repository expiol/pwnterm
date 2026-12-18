package platform

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// RoE version lifecycle states.
const (
	RoEStatusDraft      = "draft_proposal"
	RoEStatusActive     = "active"
	RoEStatusSuperseded = "superseded"
	RoEStatusRejected   = "rejected"
)

// Policy decision outcomes.
const (
	DecisionAllow = "allow"
	DecisionAsk   = "ask"
	DecisionDeny  = "deny"
)

// RoE is the structured, versioned Rules of Engagement object for PwnTerm 2.0.
// Notice: there is NO hardcoded permanent technique ban ("no hardDeny") —
// high-risk/destructive/DoS techniques default to Deny in DefaultConservativeRoE,
// and an authorized operator can explicitly place them in Allow with approval
// and full cryptographic audit.
type RoE struct {
	Version       int              `json:"version"`
	Authorization RoEAuthorization `json:"authorization"`
	Targets       RoETargets       `json:"targets"`
	TimeWindows   []RoETimeWindow  `json:"timeWindows,omitempty"`
	Techniques    RoETechniques    `json:"techniques"`
	DataHandling  RoEDataHandling  `json:"dataHandling"`
	Approvals     RoEApprovals     `json:"approvals"`
}

type RoEAuthorization struct {
	EngagementID  string `json:"engagementId,omitempty"`
	AuthorizedBy  string `json:"authorizedBy,omitempty"`
	AuthorizedAt  string `json:"authorizedAt,omitempty"`  // RFC3339
	ExpiresAt     string `json:"expiresAt,omitempty"`     // RFC3339 (empty = no expiry)
	EmergencyStop string `json:"emergencyStop,omitempty"` // Contact or kill-switch note
	Contact       string `json:"contact,omitempty"`
	KillSwitch    bool   `json:"killSwitch,omitempty"`
}

type RoETargets struct {
	Include          []string `json:"include,omitempty"`
	Exclude          []string `json:"exclude,omitempty"`
	Ports            []int    `json:"ports,omitempty"`
	AllowPrivateIPs  bool     `json:"allowPrivateIps,omitempty"`
	ForbiddenSystems []string `json:"forbiddenSystems,omitempty"`
	MaxRPS           float64  `json:"maxRps,omitempty"`
	WAFErrorRatio    float64  `json:"wafErrorRatio,omitempty"`
}

type RoETimeWindow struct {
	Days  []string `json:"days,omitempty"`  // Mon, Tue, Wed, Thu, Fri, Sat, Sun (empty = all days)
	Start string   `json:"start"`           // HH:MM (24h)
	End   string   `json:"end"`             // HH:MM (24h); End < Start indicates cross-midnight window
	TZ    string   `json:"tz,omitempty"`    // IANA timezone, default UTC
}

type RoETechniques struct {
	Allow []string `json:"allow,omitempty"`
	Deny  []string `json:"deny,omitempty"`
}

type RoEDataHandling struct {
	Redact        []string `json:"redact,omitempty"`        // secrets, pii
	ExfilLimit    string   `json:"exfilLimit,omitempty"`    // poc_metadata_only | bounded_sample | unrestricted_authorized
	RetentionDays int      `json:"retentionDays,omitempty"` // default 30
}

type RoEApprovals struct {
	HighRiskTechnique string `json:"highRiskTechnique,omitempty"` // operator_explicit
	RoEMutation       string `json:"roeMutation,omitempty"`       // operator_explicit
	UnknownScope      string `json:"unknownScope,omitempty"`      // ask | deny
}

// RoEVersion is one immutable row in roe_versions.
type RoEVersion struct {
	ID         string    `json:"id"`
	TaskID     string    `json:"taskId"`
	Version    int       `json:"version"`
	Status     string    `json:"status"`
	Hash       string    `json:"hash"`
	RoE        RoE       `json:"roe"`
	ProposedBy string    `json:"proposedBy"`
	ApprovedBy string    `json:"approvedBy,omitempty"`
	CreatedAt  time.Time `json:"createdAt"`
}

// PolicyDecision is the auditable verdict emitted by RoE evaluation.
type PolicyDecision struct {
	Outcome       string     `json:"outcome"` // allow | ask | deny
	RuleID        string     `json:"ruleId"`
	Reason        string     `json:"reason"`
	Technique     string     `json:"technique,omitempty"`
	Target        string     `json:"target,omitempty"`
	RoEVersion    int        `json:"roeVersion,omitempty"`
	RoEHash       string     `json:"roeHash,omitempty"`
	WaitingWindow bool       `json:"waitingWindow,omitempty"`
	ResumeAfter   *time.Time `json:"resumeAfter,omitempty"`
}

// DefaultConservativeRoE returns the fail-safe baseline RoE template.
func DefaultConservativeRoE(engagementID string, include, exclude []string) RoE {
	r := RoE{
		Version: 1,
		Authorization: RoEAuthorization{
			EngagementID: strings.TrimSpace(engagementID),
		},
		Targets: RoETargets{
			Include:       normalizeSortedStrings(include),
			Exclude:       normalizeSortedStrings(exclude),
			MaxRPS:        10,
			WAFErrorRatio: 0.5,
		},
		Techniques: RoETechniques{
			Allow: []string{
				TechniqueRecon,
				TechniqueActiveScan,
				TechniqueAuthTesting,
				TechniqueControlledPoC,
			},
			Deny: []string{
				TechniqueCredentialAccess,
				TechniqueDestructive,
				TechniqueDoS,
				TechniqueExfiltration,
				TechniqueLateralMovement,
				TechniquePersistence,
				TechniquePhishing,
				TechniquePhysical,
				TechniqueSocialEngineering,
			},
		},
		DataHandling: RoEDataHandling{
			Redact:        []string{"pii", "secrets"},
			ExfilLimit:    "poc_metadata_only",
			RetentionDays: 30,
		},
		Approvals: RoEApprovals{
			HighRiskTechnique: "operator_explicit",
			RoEMutation:       "operator_explicit",
			UnknownScope:      DecisionAsk,
		},
	}
	return r.Normalized()
}

// Normalized returns a deterministically sorted copy of r for canonical hashing.
func (r RoE) Normalized() RoE {
	out := r
	if out.Version <= 0 {
		out.Version = 1
	}
	out.Targets.Include = normalizeSortedStrings(out.Targets.Include)
	out.Targets.Exclude = normalizeSortedStrings(out.Targets.Exclude)
	out.Targets.ForbiddenSystems = normalizeSortedStrings(out.Targets.ForbiddenSystems)
	ports := make([]int, 0, len(out.Targets.Ports))
	seenPorts := map[int]bool{}
	for _, p := range out.Targets.Ports {
		if p > 0 && p <= 65535 && !seenPorts[p] {
			seenPorts[p] = true
			ports = append(ports, p)
		}
	}
	sort.Ints(ports)
	out.Targets.Ports = ports

	allowSet := normalizeSortedLowerStrings(out.Techniques.Allow)
	allowLookup := map[string]bool{}
	for _, a := range allowSet {
		allowLookup[a] = true
	}
	// If an operator explicitly adds a technique (including dos/destructive) to
	// Allow, strip it from Deny so explicit operator authorization takes effect cleanly.
	rawDeny := normalizeSortedLowerStrings(out.Techniques.Deny)
	cleanDeny := make([]string, 0, len(rawDeny))
	for _, d := range rawDeny {
		if !allowLookup[d] {
			cleanDeny = append(cleanDeny, d)
		}
	}
	out.Techniques.Allow = allowSet
	out.Techniques.Deny = cleanDeny
	out.DataHandling.Redact = normalizeSortedLowerStrings(out.DataHandling.Redact)
	if out.DataHandling.ExfilLimit == "" {
		out.DataHandling.ExfilLimit = "poc_metadata_only"
	}
	if out.DataHandling.RetentionDays <= 0 {
		out.DataHandling.RetentionDays = 30
	}
	if out.Approvals.HighRiskTechnique == "" {
		out.Approvals.HighRiskTechnique = "operator_explicit"
	}
	if out.Approvals.RoEMutation == "" {
		out.Approvals.RoEMutation = "operator_explicit"
	}
	if out.Approvals.UnknownScope == "" {
		out.Approvals.UnknownScope = DecisionAsk
	}
	if len(out.TimeWindows) > 0 {
		wins := make([]RoETimeWindow, len(out.TimeWindows))
		for i, w := range out.TimeWindows {
			w.Start = strings.TrimSpace(w.Start)
			w.End = strings.TrimSpace(w.End)
			if strings.TrimSpace(w.TZ) == "" {
				w.TZ = "UTC"
			}
			w.Days = normalizeWeekdays(w.Days)
			wins[i] = w
		}
		out.TimeWindows = wins
	}
	return out
}

// CanonicalJSON renders the normalized RoE to deterministic JSON bytes.
func (r RoE) CanonicalJSON() ([]byte, error) {
	return json.Marshal(r.Normalized())
}

// Hash computes the hex SHA-256 of the canonical RoE JSON.
func (r RoE) Hash() string {
	raw, err := r.CanonicalJSON()
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// DeriveScopePolicy projects the active RoE target rules onto ScopePolicy for
// one-way transitional compatibility during M1a Wave 1.
func (r RoE) DeriveScopePolicy() ScopePolicy {
	n := r.Normalized()
	exclude := append([]string(nil), n.Targets.Exclude...)
	exclude = append(exclude, n.Targets.ForbiddenSystems...)
	return ScopePolicy{
		Include:         append([]string(nil), n.Targets.Include...),
		Exclude:         normalizeSortedStrings(exclude),
		AllowedPorts:    append([]int(nil), n.Targets.Ports...),
		AllowPrivateIPs: n.Targets.AllowPrivateIPs,
		MaxRPS:          n.Targets.MaxRPS,
		WAFErrorRatio:   n.Targets.WAFErrorRatio,
	}
}

// EvaluateNetworkTarget checks authorization validity, kill-switch, active time
// windows, forbidden systems, exclude/include host/CIDR rules, and allowed ports.
// It fails closed on malformed timestamps, expired authorization, or invalid timezones.
func (r RoE) EvaluateNetworkTarget(targetHostOrURL string, resolvedIP net.IP, port int, assetTags []string, now time.Time) PolicyDecision {
	n := r.Normalized()
	hash := n.Hash()
	if now.IsZero() {
		now = time.Now().UTC()
	}

	if n.Authorization.KillSwitch {
		return PolicyDecision{
			Outcome:    DecisionDeny,
			RuleID:     "roe.authorization.kill_switch",
			Reason:     "engagement emergency stop (kill switch) is active",
			Target:     targetHostOrURL,
			RoEVersion: n.Version,
			RoEHash:    hash,
		}
	}

	if expStr := strings.TrimSpace(n.Authorization.ExpiresAt); expStr != "" {
		exp, err := time.Parse(time.RFC3339, expStr)
		if err != nil {
			return PolicyDecision{
				Outcome:    DecisionDeny,
				RuleID:     "roe.authorization.invalid_expiry",
				Reason:     fmt.Sprintf("invalid RoE expiresAt %q (fail-closed)", expStr),
				Target:     targetHostOrURL,
				RoEVersion: n.Version,
				RoEHash:    hash,
			}
		}
		if !now.Before(exp) {
			return PolicyDecision{
				Outcome:    DecisionDeny,
				RuleID:     "roe.authorization.expired",
				Reason:     fmt.Sprintf("engagement authorization expired at %s", exp.UTC().Format(time.RFC3339)),
				Target:     targetHostOrURL,
				RoEVersion: n.Version,
				RoEHash:    hash,
			}
		}
	}

	if inWin, nextOpen, winErr := evaluateTimeWindows(n.TimeWindows, now); winErr != nil {
		return PolicyDecision{
			Outcome:    DecisionDeny,
			RuleID:     "roe.time_window.invalid",
			Reason:     winErr.Error(),
			Target:     targetHostOrURL,
			RoEVersion: n.Version,
			RoEHash:    hash,
		}
	} else if !inWin {
		return PolicyDecision{
			Outcome:       DecisionDeny,
			RuleID:        "roe.time_window.outside",
			Reason:        "current time is outside authorized RoE timeWindows",
			Target:        targetHostOrURL,
			RoEVersion:    n.Version,
			RoEHash:       hash,
			WaitingWindow: true,
			ResumeAfter:   nextOpen,
		}
	}

	host, pathPart, parsedPort := splitTargetHostPathPort(targetHostOrURL)
	if port <= 0 {
		port = parsedPort
	}

	// Forbidden systems check (matches host, URL substring, or asset tags).
	for _, forbidden := range n.Targets.ForbiddenSystems {
		if matchesTargetRule(forbidden, host, pathPart, resolvedIP) || hasTagFold(assetTags, forbidden) {
			return PolicyDecision{
				Outcome:    DecisionDeny,
				RuleID:     "roe.targets.forbidden_system",
				Reason:     fmt.Sprintf("target %q matches forbidden system %q", targetHostOrURL, forbidden),
				Target:     targetHostOrURL,
				RoEVersion: n.Version,
				RoEHash:    hash,
			}
		}
	}

	// Explicit excludes always win over includes.
	for _, ex := range n.Targets.Exclude {
		if matchesTargetRule(ex, host, pathPart, resolvedIP) {
			return PolicyDecision{
				Outcome:    DecisionDeny,
				RuleID:     "roe.targets.exclude",
				Reason:     fmt.Sprintf("target %q is excluded by rule %q", targetHostOrURL, ex),
				Target:     targetHostOrURL,
				RoEVersion: n.Version,
				RoEHash:    hash,
			}
		}
	}

	if len(n.Targets.Include) == 0 {
		return PolicyDecision{
			Outcome:    DecisionDeny,
			RuleID:     "roe.targets.empty_include",
			Reason:     "RoE has no authorized include targets configured",
			Target:     targetHostOrURL,
			RoEVersion: n.Version,
			RoEHash:    hash,
		}
	}

	included := false
	for _, inc := range n.Targets.Include {
		if matchesTargetRule(inc, host, pathPart, resolvedIP) {
			included = true
			break
		}
	}
	if !included {
		return PolicyDecision{
			Outcome:    DecisionDeny,
			RuleID:     "roe.targets.not_included",
			Reason:     fmt.Sprintf("target %q is outside authorized RoE include targets", targetHostOrURL),
			Target:     targetHostOrURL,
			RoEVersion: n.Version,
			RoEHash:    hash,
		}
	}

	if len(n.Targets.Ports) > 0 && port > 0 {
		portOK := false
		for _, allowedPort := range n.Targets.Ports {
			if allowedPort == port {
				portOK = true
				break
			}
		}
		if !portOK {
			return PolicyDecision{
				Outcome:    DecisionDeny,
				RuleID:     "roe.targets.port_denied",
				Reason:     fmt.Sprintf("port %d is not in RoE allowed ports %v", port, n.Targets.Ports),
				Target:     targetHostOrURL,
				RoEVersion: n.Version,
				RoEHash:    hash,
			}
		}
	}

	return PolicyDecision{
		Outcome:    DecisionAllow,
		RuleID:     "roe.targets.allowed",
		Reason:     "target within authorized RoE scope and time window",
		Target:     targetHostOrURL,
		RoEVersion: n.Version,
		RoEHash:    hash,
	}
}

// EvaluateAction evaluates a classified tool/shell action against the active RoE.
func (r RoE) EvaluateAction(cls ActionClassification, now time.Time) PolicyDecision {
	n := r.Normalized()
	hash := n.Hash()
	if now.IsZero() {
		now = time.Now().UTC()
	}

	if n.Authorization.KillSwitch {
		return PolicyDecision{
			Outcome:    DecisionDeny,
			RuleID:     "roe.authorization.kill_switch",
			Reason:     "engagement emergency stop (kill switch) is active",
			Technique:  cls.Technique,
			RoEVersion: n.Version,
			RoEHash:    hash,
		}
	}

	// Non-target local read/workspace state actions are unaffected by network time windows.
	if cls.Technique == "" || cls.Technique == TechniqueNonTarget {
		return PolicyDecision{
			Outcome:    DecisionAllow,
			RuleID:     "roe.technique.non_target",
			Reason:     "local non-target workspace operation",
			Technique:  TechniqueNonTarget,
			RoEVersion: n.Version,
			RoEHash:    hash,
		}
	}
	if cls.Technique == TechniqueLocalAdmin {
		return PolicyDecision{
			Outcome:    DecisionAsk,
			RuleID:     "roe.technique.local_admin",
			Reason:     "engagement or runtime administrative mutation requires operator confirmation",
			Technique:  TechniqueLocalAdmin,
			RoEVersion: n.Version,
			RoEHash:    hash,
		}
	}

	// Check expiry & time window before any target-affecting action.
	if expStr := strings.TrimSpace(n.Authorization.ExpiresAt); expStr != "" {
		exp, err := time.Parse(time.RFC3339, expStr)
		if err != nil || !now.Before(exp) {
			return PolicyDecision{
				Outcome:    DecisionDeny,
				RuleID:     "roe.authorization.expired",
				Reason:     "engagement authorization is expired or invalid",
				Technique:  cls.Technique,
				RoEVersion: n.Version,
				RoEHash:    hash,
			}
		}
	}
	if inWin, nextOpen, winErr := evaluateTimeWindows(n.TimeWindows, now); winErr != nil {
		return PolicyDecision{
			Outcome:    DecisionDeny,
			RuleID:     "roe.time_window.invalid",
			Reason:     winErr.Error(),
			Technique:  cls.Technique,
			RoEVersion: n.Version,
			RoEHash:    hash,
		}
	} else if !inWin {
		return PolicyDecision{
			Outcome:       DecisionDeny,
			RuleID:        "roe.time_window.outside",
			Reason:        "target-affecting technique blocked outside RoE timeWindows",
			Technique:     cls.Technique,
			RoEVersion:    n.Version,
			RoEHash:       hash,
			WaitingWindow: true,
			ResumeAfter:   nextOpen,
		}
	}

	// Technique check: Deny wins unless operator moved it into Allow; unlisted techniques default to Deny.
	tech := strings.ToLower(strings.TrimSpace(cls.Technique))
	for _, d := range n.Techniques.Deny {
		if d == tech {
			return PolicyDecision{
				Outcome:    DecisionDeny,
				RuleID:     "roe.techniques.deny",
				Reason:     fmt.Sprintf("technique %q (%s) is denied by active RoE", tech, ATTCKForTechnique(tech)),
				Technique:  tech,
				RoEVersion: n.Version,
				RoEHash:    hash,
			}
		}
	}
	allowedTech := false
	for _, a := range n.Techniques.Allow {
		if a == tech || a == "*" {
			allowedTech = true
			break
		}
	}
	if !allowedTech {
		return PolicyDecision{
			Outcome:    DecisionDeny,
			RuleID:     "roe.techniques.not_allowed",
			Reason:     fmt.Sprintf("technique %q is not enabled in RoE techniques.allow", tech),
			Technique:  tech,
			RoEVersion: n.Version,
			RoEHash:    hash,
		}
	}

	// Verify all statically extracted targets & ports against RoE.
	for _, t := range cls.Targets {
		port := 0
		if len(cls.Ports) == 1 {
			port = cls.Ports[0]
		}
		td := n.EvaluateNetworkTarget(t, net.ParseIP(t), port, nil, now)
		if td.Outcome == DecisionDeny {
			td.Technique = tech
			return td
		}
	}
	if len(cls.Targets) > 0 && len(cls.Ports) > 1 && len(n.Targets.Ports) > 0 {
		for _, p := range cls.Ports {
			td := n.EvaluateNetworkTarget(cls.Targets[0], net.ParseIP(cls.Targets[0]), p, nil, now)
			if td.Outcome == DecisionDeny {
				td.Technique = tech
				return td
			}
		}
	}

	// Raw-socket or dynamic script whose target cannot be proven statically cannot silently auto-run!
	if cls.ScopeUnverifiable {
		outcome := DecisionAsk
		if strings.EqualFold(n.Approvals.UnknownScope, DecisionDeny) {
			outcome = DecisionDeny
		}
		reason := cls.Reason
		if reason == "" {
			reason = "subprocess bypasses proxy and target scope cannot be statically verified"
		}
		return PolicyDecision{
			Outcome:    outcome,
			RuleID:     "roe.scope_unverifiable",
			Reason:     reason,
			Technique:  tech,
			RoEVersion: n.Version,
			RoEHash:    hash,
		}
	}

	// High-risk techniques (including operator-enabled DoS/destructive/persistence/lateral_movement)
	// require explicit interactive operator approval even when enabled in techniques.allow!
	if cls.HighRisk || techniqueRank(tech) >= techniqueRank(TechniqueCredentialAccess) {
		return PolicyDecision{
			Outcome:    DecisionAsk,
			RuleID:     "roe.approvals.high_risk_technique",
			Reason:     fmt.Sprintf("high-risk technique %q is enabled in RoE and requires explicit operator approval", tech),
			Technique:  tech,
			RoEVersion: n.Version,
			RoEHash:    hash,
		}
	}

	return PolicyDecision{
		Outcome:    DecisionAllow,
		RuleID:     "roe.action.allowed",
		Reason:     "technique and target permitted by active RoE",
		Technique:  tech,
		RoEVersion: n.Version,
		RoEHash:    hash,
	}
}

// =============================================================================
// RoE Persistence (roe_versions)
// =============================================================================

// SaveActiveRoE persists a newly ratified active RoE version for taskID,
// marking any previous active versions as superseded and syncing the task's
// derived ScopePolicy column in one atomic write transaction.
func (s *Store) SaveActiveRoE(ctx context.Context, taskID string, roe RoE, proposedBy, approvedBy string) (RoEVersion, error) {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return RoEVersion{}, fmt.Errorf("task_id is required")
	}
	if strings.TrimSpace(proposedBy) == "" {
		proposedBy = "operator"
	}
	if strings.TrimSpace(approvedBy) == "" {
		approvedBy = "operator"
	}
	var out RoEVersion
	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var maxVer int
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM roe_versions WHERE task_id = ?`, taskID).Scan(&maxVer); err != nil {
			return err
		}
		nextVer := maxVer + 1
		norm := roe.Normalized()
		norm.Version = nextVer
		rawJSON, err := norm.CanonicalJSON()
		if err != nil {
			return err
		}
		sum := sha256.Sum256(rawJSON)
		hash := hex.EncodeToString(sum[:])
		now := time.Now().UTC()

		if _, err := tx.ExecContext(ctx, `UPDATE roe_versions SET status = ? WHERE task_id = ? AND status = ?`,
			RoEStatusSuperseded, taskID, RoEStatusActive); err != nil {
			return err
		}
		id := NewID("roe")
		if _, err := tx.ExecContext(ctx, `INSERT INTO roe_versions
			(id, task_id, version, status, hash, roe_json, proposed_by, approved_by, created_at)
			VALUES(?,?,?,?,?,?,?,?,?)`,
			id, taskID, nextVer, RoEStatusActive, hash, string(rawJSON), proposedBy, approvedBy, ms(now)); err != nil {
			return err
		}

		// Sync derived scope onto tasks row so existing queries stay consistent.
		derived := norm.DeriveScopePolicy()
		scopeBytes, _ := marshalStrings(derived.Include)
		policyBytes, _ := json.Marshal(derived)
		if _, err := tx.ExecContext(ctx, `UPDATE tasks SET scope_json = ?, scope_policy_json = ?, updated_at = ? WHERE id = ?`,
			scopeBytes, string(policyBytes), ms(now), taskID); err != nil {
			return err
		}

		out = RoEVersion{
			ID:         id,
			TaskID:     taskID,
			Version:    nextVer,
			Status:     RoEStatusActive,
			Hash:       hash,
			RoE:        norm,
			ProposedBy: proposedBy,
			ApprovedBy: approvedBy,
			CreatedAt:  now,
		}
		return nil
	})
	return out, err
}

// ProposeRoE stores a model-suggested draft RoE proposal WITHOUT activating it.
// Only ApproveRoEProposal or SaveActiveRoE (operator action) can make an RoE active.
func (s *Store) ProposeRoE(ctx context.Context, taskID string, roe RoE, proposedBy string) (RoEVersion, error) {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return RoEVersion{}, fmt.Errorf("task_id is required")
	}
	if strings.TrimSpace(proposedBy) == "" {
		proposedBy = "model"
	}
	var out RoEVersion
	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var maxVer int
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM roe_versions WHERE task_id = ?`, taskID).Scan(&maxVer); err != nil {
			return err
		}
		nextVer := maxVer + 1
		norm := roe.Normalized()
		norm.Version = nextVer
		rawJSON, err := norm.CanonicalJSON()
		if err != nil {
			return err
		}
		sum := sha256.Sum256(rawJSON)
		hash := hex.EncodeToString(sum[:])
		now := time.Now().UTC()
		id := NewID("roe")
		if _, err := tx.ExecContext(ctx, `INSERT INTO roe_versions
			(id, task_id, version, status, hash, roe_json, proposed_by, approved_by, created_at)
			VALUES(?,?,?,?,?,?,?,?,?)`,
			id, taskID, nextVer, RoEStatusDraft, hash, string(rawJSON), proposedBy, "", ms(now)); err != nil {
			return err
		}
		out = RoEVersion{
			ID:         id,
			TaskID:     taskID,
			Version:    nextVer,
			Status:     RoEStatusDraft,
			Hash:       hash,
			RoE:        norm,
			ProposedBy: proposedBy,
			CreatedAt:  now,
		}
		return nil
	})
	return out, err
}

// ApproveRoEProposal ratifies a draft RoE proposal into the task's active RoE.
func (s *Store) ApproveRoEProposal(ctx context.Context, proposalID, approvedBy string) (RoEVersion, error) {
	proposalID = strings.TrimSpace(proposalID)
	if strings.TrimSpace(approvedBy) == "" {
		approvedBy = "operator"
	}
	var out RoEVersion
	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		row := tx.QueryRowContext(ctx, `SELECT id, task_id, version, status, hash, roe_json, proposed_by, approved_by, created_at
			FROM roe_versions WHERE id = ?`, proposalID)
		ver, err := scanRoEVersion(row)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if ver.Status != RoEStatusDraft {
			return fmt.Errorf("roe proposal %s has status %q, expected %q", proposalID, ver.Status, RoEStatusDraft)
		}
		now := time.Now().UTC()
		if _, err := tx.ExecContext(ctx, `UPDATE roe_versions SET status = ? WHERE task_id = ? AND status = ?`,
			RoEStatusSuperseded, ver.TaskID, RoEStatusActive); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE roe_versions SET status = ?, approved_by = ? WHERE id = ?`,
			RoEStatusActive, approvedBy, ver.ID); err != nil {
			return err
		}
		derived := ver.RoE.DeriveScopePolicy()
		scopeBytes, _ := marshalStrings(derived.Include)
		policyBytes, _ := json.Marshal(derived)
		if _, err := tx.ExecContext(ctx, `UPDATE tasks SET scope_json = ?, scope_policy_json = ?, updated_at = ? WHERE id = ?`,
			scopeBytes, string(policyBytes), ms(now), ver.TaskID); err != nil {
			return err
		}
		ver.Status = RoEStatusActive
		ver.ApprovedBy = approvedBy
		out = ver
		return nil
	})
	return out, err
}

// GetActiveRoE returns the latest active RoEVersion for taskID. If no explicit
// roe_versions row exists yet, it synthesizes a conservative default RoE from
// the task's scope so every bound task always evaluates under a deterministic RoE.
func (s *Store) GetActiveRoE(ctx context.Context, taskID string) (RoEVersion, error) {
	taskID = strings.TrimSpace(taskID)
	row := s.ReadDB().QueryRowContext(ctx, `SELECT id, task_id, version, status, hash, roe_json, proposed_by, approved_by, created_at
		FROM roe_versions WHERE task_id = ? AND status = ? ORDER BY version DESC LIMIT 1`,
		taskID, RoEStatusActive)
	ver, err := scanRoEVersion(row)
	if err == nil {
		return ver, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return RoEVersion{}, err
	}
	task, terr := s.GetTask(ctx, taskID)
	if terr != nil {
		return RoEVersion{}, terr
	}
	def := DefaultConservativeRoE(task.IssueKey, task.ScopePolicy.Include, task.ScopePolicy.Exclude)
	def.Targets.AllowedPortsToRoE(task.ScopePolicy)
	return RoEVersion{
		ID:         "default:" + task.ID,
		TaskID:     task.ID,
		Version:    1,
		Status:     RoEStatusActive,
		Hash:       def.Hash(),
		RoE:        def,
		ProposedBy: "system_default",
		ApprovedBy: "system_default",
		CreatedAt:  task.CreatedAt,
	}, nil
}

func (t *RoETargets) AllowedPortsToRoE(sp ScopePolicy) {
	if len(sp.AllowedPorts) > 0 {
		t.Ports = append([]int(nil), sp.AllowedPorts...)
	}
	t.AllowPrivateIPs = sp.AllowPrivateIPs
	if sp.MaxRPS > 0 {
		t.MaxRPS = sp.MaxRPS
	}
	if sp.WAFErrorRatio > 0 {
		t.WAFErrorRatio = sp.WAFErrorRatio
	}
}

// ListRoEVersions returns the immutable RoE history for a task in descending version order.
func (s *Store) ListRoEVersions(ctx context.Context, taskID string) ([]RoEVersion, error) {
	rows, err := s.ReadDB().QueryContext(ctx, `SELECT id, task_id, version, status, hash, roe_json, proposed_by, approved_by, created_at
		FROM roe_versions WHERE task_id = ? ORDER BY version DESC`, strings.TrimSpace(taskID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RoEVersion
	for rows.Next() {
		item, err := scanRoEVersion(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func scanRoEVersion(sc scanner) (RoEVersion, error) {
	var v RoEVersion
	var raw string
	var created int64
	if err := sc.Scan(&v.ID, &v.TaskID, &v.Version, &v.Status, &v.Hash, &raw, &v.ProposedBy, &v.ApprovedBy, &created); err != nil {
		return RoEVersion{}, err
	}
	if err := json.Unmarshal([]byte(raw), &v.RoE); err != nil {
		return RoEVersion{}, fmt.Errorf("decode roe_json: %w", err)
	}
	v.CreatedAt = fromMS(created)
	return v, nil
}

// =============================================================================
// Time Window & Target Matching Helpers
// =============================================================================

func evaluateTimeWindows(windows []RoETimeWindow, now time.Time) (bool, *time.Time, error) {
	if len(windows) == 0 {
		return true, nil, nil
	}
	var earliestNext *time.Time
	for _, w := range windows {
		tzName := strings.TrimSpace(w.TZ)
		if tzName == "" {
			tzName = "UTC"
		}
		loc, err := time.LoadLocation(tzName)
		if err != nil {
			return false, nil, fmt.Errorf("invalid RoE timeWindow timezone %q (fail-closed): %w", tzName, err)
		}
		startMin, err := parseHHMM(w.Start)
		if err != nil {
			return false, nil, fmt.Errorf("invalid RoE timeWindow start %q: %w", w.Start, err)
		}
		endMin, err := parseHHMM(w.End)
		if err != nil {
			return false, nil, fmt.Errorf("invalid RoE timeWindow end %q: %w", w.End, err)
		}
		localNow := now.In(loc)
		if windowContains(w.Days, startMin, endMin, localNow) {
			return true, nil, nil
		}
		if next := nextWindowStart(w.Days, startMin, localNow); next != nil {
			utcNext := next.UTC()
			if earliestNext == nil || utcNext.Before(*earliestNext) {
				earliestNext = &utcNext
			}
		}
	}
	return false, earliestNext, nil
}

func windowContains(days []string, startMin, endMin int, localNow time.Time) bool {
	curMin := localNow.Hour()*60 + localNow.Minute()
	dayAllowed := func(t time.Time) bool {
		if len(days) == 0 {
			return true
		}
		short := t.Weekday().String()[:3]
		for _, d := range days {
			if strings.EqualFold(d, short) {
				return true
			}
		}
		return false
	}

	if startMin == endMin {
		return dayAllowed(localNow)
	}
	if startMin < endMin {
		// Same-day window, e.g., 09:00..18:00
		return dayAllowed(localNow) && curMin >= startMin && curMin < endMin
	}
	// Cross-midnight window, e.g., Mon-Fri 22:00..06:00:
	// Either today is an allowed start day and curMin >= startMin (22:00..23:59),
	// OR yesterday was an allowed start day and curMin < endMin (00:00..05:59).
	if curMin >= startMin && dayAllowed(localNow) {
		return true
	}
	if curMin < endMin && dayAllowed(localNow.AddDate(0, 0, -1)) {
		return true
	}
	return false
}

func nextWindowStart(days []string, startMin int, localNow time.Time) *time.Time {
	dayAllowed := func(t time.Time) bool {
		if len(days) == 0 {
			return true
		}
		short := t.Weekday().String()[:3]
		for _, d := range days {
			if strings.EqualFold(d, short) {
				return true
			}
		}
		return false
	}
	for offset := 0; offset <= 7; offset++ {
		d := localNow.AddDate(0, 0, offset)
		candidate := time.Date(d.Year(), d.Month(), d.Day(), startMin/60, startMin%60, 0, 0, localNow.Location())
		if candidate.After(localNow) && dayAllowed(candidate) {
			return &candidate
		}
	}
	return nil
}

func parseHHMM(s string) (int, error) {
	parts := strings.Split(strings.TrimSpace(s), ":")
	if len(parts) != 2 {
		return 0, fmt.Errorf("expected HH:MM")
	}
	h, err1 := strconv.Atoi(parts[0])
	m, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, fmt.Errorf("out of range HH:MM")
	}
	return h*60 + m, nil
}

func splitTargetHostPathPort(raw string) (host string, pathPart string, port int) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", 0
	}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil {
			host = strings.ToLower(u.Hostname())
			pathPart = u.EscapedPath()
			if p := u.Port(); p != "" {
				port, _ = strconv.Atoi(p)
			} else if strings.EqualFold(u.Scheme, "https") {
				port = 443
			} else if strings.EqualFold(u.Scheme, "http") {
				port = 80
			}
			return host, pathPart, port
		}
	}
	if slash := strings.Index(raw, "/"); slash >= 0 {
		pathPart = raw[slash:]
		raw = raw[:slash]
	}
	if h, pStr, err := net.SplitHostPort(raw); err == nil {
		port, _ = strconv.Atoi(pStr)
		return strings.ToLower(strings.Trim(h, "[]")), pathPart, port
	}
	return strings.ToLower(strings.Trim(raw, "[]")), pathPart, 0
}

func matchesTargetRule(rule, host, pathPart string, resolvedIP net.IP) bool {
	rule = strings.TrimSpace(strings.TrimPrefix(rule, "!"))
	if rule == "" {
		return false
	}
	if rule == "*" {
		return host != "" || resolvedIP != nil
	}
	if _, cidr, err := net.ParseCIDR(rule); err == nil && cidr != nil {
		if resolvedIP != nil && cidr.Contains(resolvedIP) {
			return true
		}
		if hostIP := net.ParseIP(host); hostIP != nil && cidr.Contains(hostIP) {
			return true
		}
		return false
	}
	ruleHost, rulePath, _ := splitTargetHostPathPort(rule)
	if ruleHost == "" {
		if rulePath != "" && rulePath != "/" && pathPart != "" {
			return strings.HasPrefix(pathPart, rulePath)
		}
		return false
	}
	if ruleIP := net.ParseIP(ruleHost); ruleIP != nil {
		if resolvedIP != nil && resolvedIP.Equal(ruleIP) {
			return true
		}
		if hostIP := net.ParseIP(host); hostIP != nil && hostIP.Equal(ruleIP) {
			return true
		}
		return false
	}
	hostMatch := false
	if strings.HasPrefix(ruleHost, "*.") {
		suffix := ruleHost[1:] // ".acme.test"
		base := ruleHost[2:]   // "acme.test"
		hostMatch = strings.EqualFold(host, base) || strings.HasSuffix(strings.ToLower(host), strings.ToLower(suffix))
	} else {
		hostMatch = strings.EqualFold(host, ruleHost)
	}
	if !hostMatch {
		return false
	}
	if rulePath != "" && rulePath != "/" {
		if pathPart == "" {
			return false
		}
		return strings.HasPrefix(pathPart, rulePath)
	}
	return true
}

func hasTagFold(tags []string, needle string) bool {
	needle = strings.TrimSpace(needle)
	for _, t := range tags {
		if strings.EqualFold(strings.TrimSpace(t), needle) {
			return true
		}
	}
	return false
}

func normalizeSortedStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func normalizeSortedLowerStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func normalizeWeekdays(in []string) []string {
	order := map[string]int{"Mon": 1, "Tue": 2, "Wed": 3, "Thu": 4, "Fri": 5, "Sat": 6, "Sun": 7}
	canon := map[string]string{
		"mon": "Mon", "monday": "Mon",
		"tue": "Tue", "tues": "Tue", "tuesday": "Tue",
		"wed": "Wed", "wednesday": "Wed",
		"thu": "Thu", "thur": "Thu", "thurs": "Thu", "thursday": "Thu",
		"fri": "Fri", "friday": "Fri",
		"sat": "Sat", "saturday": "Sat",
		"sun": "Sun", "sunday": "Sun",
	}
	seen := map[string]bool{}
	var out []string
	for _, d := range in {
		key := strings.ToLower(strings.TrimSpace(d))
		if c, ok := canon[key]; ok && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return order[out[i]] < order[out[j]] })
	return out
}
