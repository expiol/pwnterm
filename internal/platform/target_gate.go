package platform

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// =============================================================================
// Target approval gate (P1-B)
//
// The gate is task- and host-scoped. It gates NEWLY DISCOVERED hosts behind an
// operator decision; it never widens scope and never replaces the scope/RoE
// gate (which still runs first and fails closed).
//
//   - The first non-endpoint asset for a host creates a target_approvals row.
//     A host that was already known (another asset existed before this insert)
//     or that is explicitly enumerated as an exact host in ScopePolicy.Include
//     is auto-approved. A wildcard scope (*.example.com) does NOT auto-approve a
//     newly discovered subdomain: it starts pending (intended).
//   - Rediscovery/update never changes state (INSERT OR IGNORE). A denied host
//     stays denied.
//   - No target record means "not discovered/registered" and the gate fails
//     closed: only a host explicitly enumerated as an exact include (or an
//     operator-approved host) may be reached. Wildcard/CIDR/path patterns do
//     not authorize a first contact; the host must be approved first.
//   - Only the operator can approve/deny (CLI `pwnterm target ...` or slash
//     `/targets`, `/target approve|deny`). No agent-callable approval tool
//     exists. Disabling the whole gate through configure_engagement requires
//     interactive-only confirmation (the CLI permission precheck enforces it).
// =============================================================================

// Target approval states stored in target_approvals.state.
const (
	TargetStatePending  = "pending"
	TargetStateApproved = "approved"
	TargetStateDenied   = "denied"
)

// Derived target gate states that are not stored in target_approvals.
const (
	// TargetGateUnregistered means no target record exists and the host is not
	// explicitly enumerated in exact scope: the gate blocks until approval.
	TargetGateUnregistered = "unregistered"
	// TargetGateDisabled means the task disabled the gate; discovery still
	// records rows but the gate never blocks.
	TargetGateDisabled = "disabled"
)

// Sources recorded for target_approvals.source.
const (
	TargetSourceDiscovery    = "discovery"
	TargetSourceKnownHost    = "known_host"
	TargetSourceScopeInclude = "scope_include"
	TargetSourceOperator     = "operator"
)

// TargetApproval is one operator decision (or auto-approval) for a discovered
// target host inside a task. The primary key is (task_id, host): several asset
// rows (domain/url/ip/service) can share one host.
type TargetApproval struct {
	TaskID    string     `json:"taskId"`
	Host      string     `json:"host"`
	State     string     `json:"state"`
	Source    string     `json:"source,omitempty"`
	CreatedAt time.Time  `json:"createdAt"`
	DecidedAt *time.Time `json:"decidedAt,omitempty"`
	DecidedBy string     `json:"decidedBy,omitempty"`
	Feedback  string     `json:"feedback,omitempty"`
}

// TargetGateDecision is the read-time target gate state for one egress target.
type TargetGateDecision struct {
	TaskID   string `json:"taskId"`
	Host     string `json:"host"`
	State    string `json:"state"` // approved|pending|denied|unregistered|disabled
	Allowed  bool   `json:"allowed"`
	Source   string `json:"source,omitempty"`
	Feedback string `json:"feedback,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

// TargetHost normalizes a URL, host:port, hostname or IP to the lower-case
// host key used by target_approvals. It returns "" when no host can be found.
func TargetHost(raw string) string {
	host := strings.ToLower(strings.TrimSpace(hostOf(strings.TrimSpace(raw))))
	host = strings.TrimSuffix(host, ".")
	host = strings.Trim(host, "[]")
	return host
}

// assetTargetHost extracts the target-gate host for a discovered asset. Endpoint
// assets are deliberately skipped (per-URL approval is out of scope), and
// wildcard pseudo-hosts never create a target record.
func assetTargetHost(a Asset) string {
	if strings.EqualFold(strings.TrimSpace(a.Type), AssetEndpoint) {
		return ""
	}
	for _, candidate := range []string{a.Value, a.URL, a.IP} {
		host := TargetHost(candidate)
		if host == "" || strings.Contains(host, "*") {
			continue
		}
		return host
	}
	return ""
}

// isCIDREntry reports whether entry is a bare CIDR range.
func isCIDREntry(entry string) bool {
	if strings.Contains(entry, "://") {
		return false
	}
	_, _, err := net.ParseCIDR(entry)
	return err == nil
}

// scopeNamesHost reports whether a scope include entry explicitly names the
// host. A URL or path-scoped include such as "https://api.example.test/v1"
// names the host explicitly; wildcard and CIDR entries do not. This is used for
// both first-contact target-gate decisions and discovered-asset auto-approval.
func scopeNamesHost(policy ScopePolicy, host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	for _, raw := range policy.Include {
		entry := strings.TrimSpace(raw)
		if entry == "" || entry == "*" {
			continue
		}
		if strings.HasPrefix(entry, "!") || strings.HasPrefix(entry, "-") {
			continue
		}
		if isCIDREntry(entry) {
			continue
		}
		entryHost := TargetHost(entry)
		if entryHost == "" || strings.Contains(entryHost, "*") {
			continue
		}
		if entryHost == host {
			return true
		}
	}
	return false
}

// CheckTargetGate resolves the target gate state for one egress target. It never
// widens scope: callers must keep scope/RoE enforcement first and fail-closed.
// An unregistered host is denied unless it is explicitly enumerated as an exact
// host in ScopePolicy.Include.
func (s *Store) CheckTargetGate(ctx context.Context, taskID, target string) (TargetGateDecision, error) {
	taskID = strings.TrimSpace(taskID)
	host := TargetHost(target)
	dec := TargetGateDecision{TaskID: taskID, Host: host, State: TargetGateUnregistered}
	if taskID == "" || host == "" {
		dec.Allowed = true
		dec.Reason = "no task/host bound; target gate not applicable"
		return dec, nil
	}
	task, err := s.GetTask(ctx, taskID)
	if err != nil {
		return dec, fmt.Errorf("target gate: load task: %w", err)
	}
	if !task.TargetGateEnabled {
		dec.State = TargetGateDisabled
		dec.Allowed = true
		dec.Reason = "target gate disabled for task"
		return dec, nil
	}
	var state, source, feedback, decidedBy string
	var decidedAt int64
	err = s.ReadDB().QueryRowContext(ctx, `SELECT state, source, feedback, decided_by, decided_at
		FROM target_approvals WHERE task_id = ? AND host = ?`, taskID, host).
		Scan(&state, &source, &feedback, &decidedBy, &decidedAt)
	if errors.Is(err, sql.ErrNoRows) {
		if scopeNamesHost(task.ScopePolicy, host) {
			dec.State = TargetStateApproved
			dec.Allowed = true
			dec.Source = TargetSourceScopeInclude
			dec.Reason = "target explicitly enumerated in scope"
			return dec, nil
		}
		dec.State = TargetGateUnregistered
		dec.Allowed = false
		dec.Reason = "target is not registered or explicitly enumerated; operator approval required"
		return dec, nil
	}
	if err != nil {
		return dec, err
	}
	dec.State = state
	dec.Source = source
	dec.Feedback = feedback
	switch state {
	case TargetStateApproved:
		dec.Allowed = true
		dec.Reason = "target approved"
	case TargetStatePending:
		dec.Allowed = false
		dec.Reason = fmt.Sprintf("target %s is pending operator approval", host)
	case TargetStateDenied:
		dec.Allowed = false
		dec.Reason = fmt.Sprintf("target %s was denied by the operator", host)
	default:
		// Unknown/corrupt state fails closed.
		dec.Allowed = false
		dec.Reason = fmt.Sprintf("target %s has unknown gate state %q", host, state)
	}
	if feedback != "" {
		dec.Reason += ": " + feedback
	}
	return dec, nil
}

// TargetGateBlocksHypothesis reports whether the scheduler must skip a
// hypothesis because its target host is pending/denied. A blank target or an
// unregistered host is never blocked (scope/RoE only).
func (s *Store) TargetGateBlocksHypothesis(ctx context.Context, taskID, target string) (bool, string, error) {
	dec, err := s.CheckTargetGate(ctx, taskID, target)
	if err != nil {
		return false, "", err
	}
	if dec.Allowed {
		return false, "", nil
	}
	return true, dec.Reason, nil
}

// ListTargetApprovals returns the target gate rows for a task (or all tasks when
// taskID is empty), ordered pending first then host.
func (s *Store) ListTargetApprovals(ctx context.Context, taskID string) ([]TargetApproval, error) {
	query := `SELECT task_id, host, state, source, created_at, decided_at, decided_by, feedback FROM target_approvals`
	var args []any
	if t := strings.TrimSpace(taskID); t != "" {
		query += ` WHERE task_id = ?`
		args = append(args, t)
	}
	query += ` ORDER BY CASE state WHEN 'pending' THEN 0 WHEN 'denied' THEN 1 ELSE 2 END, host ASC, task_id ASC`
	rows, err := s.ReadDB().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TargetApproval
	for rows.Next() {
		var item TargetApproval
		var created, decided int64
		if err := rows.Scan(&item.TaskID, &item.Host, &item.State, &item.Source, &created, &decided,
			&item.DecidedBy, &item.Feedback); err != nil {
			return nil, err
		}
		item.CreatedAt = fromMS(created)
		if decided > 0 {
			t := fromMS(decided)
			item.DecidedAt = &t
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// GetTargetApproval loads one target gate row.
func (s *Store) GetTargetApproval(ctx context.Context, taskID, host string) (TargetApproval, error) {
	host = TargetHost(host)
	var item TargetApproval
	var created, decided int64
	err := s.ReadDB().QueryRowContext(ctx, `SELECT task_id, host, state, source, created_at, decided_at, decided_by, feedback
		FROM target_approvals WHERE task_id = ? AND host = ?`, strings.TrimSpace(taskID), host).
		Scan(&item.TaskID, &item.Host, &item.State, &item.Source, &created, &decided, &item.DecidedBy, &item.Feedback)
	if errors.Is(err, sql.ErrNoRows) {
		return TargetApproval{}, ErrNotFound
	}
	if err != nil {
		return TargetApproval{}, err
	}
	item.CreatedAt = fromMS(created)
	if decided > 0 {
		t := fromMS(decided)
		item.DecidedAt = &t
	}
	return item, nil
}

// decideTarget records an operator approve/deny decision for a task host. It is
// the only writer that can move a target to approved/denied (discovery only
// inserts pending/auto-approved rows and never changes existing state).
func (s *Store) decideTarget(ctx context.Context, taskID, host, state, decidedBy, feedback string) (TargetApproval, error) {
	taskID = strings.TrimSpace(taskID)
	host = TargetHost(host)
	decidedBy = strings.TrimSpace(decidedBy)
	feedback = strings.TrimSpace(feedback)
	if taskID == "" || host == "" {
		return TargetApproval{}, fmt.Errorf("target task_id and host are required")
	}
	if state != TargetStateApproved && state != TargetStateDenied {
		return TargetApproval{}, fmt.Errorf("invalid target decision %q", state)
	}
	if _, err := s.GetTask(ctx, taskID); err != nil {
		return TargetApproval{}, err
	}
	if decidedBy == "" {
		decidedBy = "operator"
	}
	now := time.Now()
	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO target_approvals
			(task_id, host, state, source, created_at, decided_at, decided_by, feedback)
			VALUES(?,?,?,?,?,?,?,?)
			ON CONFLICT(task_id, host) DO UPDATE SET
				state = excluded.state,
				decided_at = excluded.decided_at,
				decided_by = excluded.decided_by,
				feedback = excluded.feedback,
				source = CASE WHEN target_approvals.source = '' THEN excluded.source ELSE target_approvals.source END`,
			taskID, host, state, TargetSourceOperator, ms(now), ms(now), decidedBy, feedback)
		return err
	})
	if err != nil {
		return TargetApproval{}, err
	}
	title := fmt.Sprintf("目标审批 (%s): %s", state, host)
	detail := fmt.Sprintf("host=%s state=%s decided_by=%s", host, state, decidedBy)
	if feedback != "" {
		detail += " feedback=" + feedback
	}
	_, _ = s.AppendActivity(ctx, Activity{
		TaskID:    taskID,
		Kind:      ActivityTarget,
		Title:     title,
		Detail:    detail,
		Payload:   map[string]any{"host": host, "state": state, "decidedBy": decidedBy},
		CreatedAt: now,
	})
	_, _ = s.RecordTopologyMutation(ctx, TopologyMutationEvent{
		TaskID:  taskID,
		Kind:    "target_gate_decided",
		NodeID:  host,
		Summary: title,
		Attrs:   map[string]any{"host": host, "state": state, "decidedBy": decidedBy},
	})
	return s.GetTargetApproval(ctx, taskID, host)
}

// ApproveTarget records the operator's approval of a task host. Pre-approving a
// not-yet-discovered host is allowed; discovery keeps the approved state.
func (s *Store) ApproveTarget(ctx context.Context, taskID, host, decidedBy, feedback string) (TargetApproval, error) {
	return s.decideTarget(ctx, taskID, host, TargetStateApproved, decidedBy, feedback)
}

// DenyTarget records the operator's denial of a task host. Denial is sticky:
// rediscovery never changes it. Pre-denying an undiscovered host is allowed.
func (s *Store) DenyTarget(ctx context.Context, taskID, host, decidedBy, feedback string) (TargetApproval, error) {
	return s.decideTarget(ctx, taskID, host, TargetStateDenied, decidedBy, feedback)
}

// registerTargetForAsset is the single discovery hook for the target gate. It
// runs inside the UpsertAsset write transaction, BEFORE the asset row is
// inserted, so "already known host" means an asset for the same host existed
// before this insert. Existing target rows (approved or denied) are never
// changed: INSERT OR IGNORE makes rediscovery a no-op.
func registerTargetForAsset(ctx context.Context, tx *sql.Tx, asset Asset) error {
	host := assetTargetHost(asset)
	if host == "" {
		return nil
	}
	// Fast path: an existing target row (pending, approved or denied) is never
	// changed by discovery, so rediscovery does not need to scan assets.
	var existing int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM target_approvals WHERE task_id = ? AND host = ?`, asset.TaskID, host).Scan(&existing); err != nil {
		return err
	}
	if existing > 0 {
		return nil
	}
	priorKnown := false
	rows, err := tx.QueryContext(ctx, `SELECT type, value, url, ip FROM assets WHERE task_id = ?`, asset.TaskID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var typ, value, rawURL, ip string
		if serr := rows.Scan(&typ, &value, &rawURL, &ip); serr != nil {
			_ = rows.Close()
			return serr
		}
		if assetTargetHost(Asset{Type: typ, Value: value, URL: rawURL, IP: ip}) == host {
			priorKnown = true
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()

	var policyRaw string
	if err := tx.QueryRowContext(ctx, `SELECT scope_policy_json FROM tasks WHERE id = ?`, asset.TaskID).Scan(&policyRaw); err != nil {
		return err
	}
	var policy ScopePolicy
	if strings.TrimSpace(policyRaw) != "" {
		_ = json.Unmarshal([]byte(policyRaw), &policy)
	}

	state := TargetStatePending
	source := TargetSourceDiscovery
	decidedBy := ""
	decidedAt := int64(0)
	switch {
	case priorKnown:
		state = TargetStateApproved
		source = TargetSourceKnownHost
		decidedBy = "system"
		decidedAt = ms(time.Now())
	case scopeNamesHost(policy, host):
		state = TargetStateApproved
		source = TargetSourceScopeInclude
		decidedBy = "system"
		decidedAt = ms(time.Now())
	}
	_, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO target_approvals
		(task_id, host, state, source, created_at, decided_at, decided_by, feedback)
		VALUES(?,?,?,?,?,?,?,?)`,
		asset.TaskID, host, state, source, ms(time.Now()), decidedAt, decidedBy, "")
	return err
}
