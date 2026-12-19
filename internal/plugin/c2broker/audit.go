package c2broker

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/expiol/pwnterm/internal/platform"
)

// C2AuditRunEventType is the append-only RunEvent type written for every C2
// action decision / state transition. It is meta-only (never folded into
// model-visible messages) and carries no raw command text or C2 secrets.
const C2AuditRunEventType = "c2_action"

// auditRecord is one durable audit entry. Every field is safe to persist:
// command text is represented only by CommandHash, and adapter error messages
// are already sanitized/truncated by the caller.
type auditRecord struct {
	TaskID         string
	Tool           string
	Operation      string
	PluginID       string
	PluginVersion  string
	ManifestSHA256 string
	Provider       string
	ActionRowID    string
	ActionID       string
	ProviderTaskID string
	SessionID      string
	Target         string
	CommandHash    string
	ApprovalID     string
	Status         string
	ErrorCode      string
	ErrorMessage   string
	Decision       string // approved | denied | none
	ArtifactID     string
	EvidenceID     string
}

// audit writes one Activity row (task timeline) and one meta-only RunEvent
// (append-only audit log) for a C2 action. Both carry the operator actor, the
// approval id, the plugin id/version/manifest hash, the provider, the
// session/target and the canonical command hash.
func (b *Broker) audit(ctx context.Context, r auditRecord) {
	if b == nil || b.store == nil || strings.TrimSpace(r.TaskID) == "" {
		return
	}
	actor := "operator"
	payload := map[string]any{
		"actor":                actor,
		"tool":                 r.Tool,
		"operation":            r.Operation,
		"plugin":               r.PluginID,
		"pluginVersion":        r.PluginVersion,
		"pluginManifestSha256": r.ManifestSHA256,
		"provider":             r.Provider,
		"approvalId":           r.ApprovalID,
		"decision":             r.Decision,
		"sessionId":            r.SessionID,
		"target":               r.Target,
		"commandHash":          r.CommandHash,
		"status":               r.Status,
	}
	if r.ActionRowID != "" {
		payload["c2ActionId"] = r.ActionRowID
	}
	if r.ActionID != "" {
		payload["actionId"] = r.ActionID
	}
	if r.ProviderTaskID != "" {
		payload["providerTaskId"] = r.ProviderTaskID
	}
	if r.ErrorCode != "" {
		payload["errorCode"] = r.ErrorCode
	}
	if r.ArtifactID != "" {
		payload["artifactId"] = r.ArtifactID
	}
	if r.EvidenceID != "" {
		payload["evidenceId"] = r.EvidenceID
	}

	title := fmt.Sprintf("C2 %s %s — %s@%s", r.Operation, r.Status, r.PluginID, r.PluginVersion)
	detail := fmt.Sprintf("actor=%s plugin=%s@%s provider=%s op=%s session=%s target=%s command_hash=%s approval=%s status=%s",
		actor, r.PluginID, r.PluginVersion, r.Provider, r.Operation, r.SessionID, r.Target, r.CommandHash, r.ApprovalID, r.Status)
	if r.ErrorCode != "" {
		detail += " error=" + r.ErrorCode
	}
	act := platform.Activity{
		TaskID: r.TaskID, SessionID: b.sessionID, Kind: platform.ActivityTool,
		Title: title, Detail: detail, Payload: payload,
	}
	if b.service != nil {
		_, _ = b.service.RecordActivity(ctx, act)
	} else {
		_, _ = b.store.AppendActivity(ctx, act)
	}

	runID := ""
	if b.runID != nil {
		runID = b.runID(ctx)
	}
	if strings.TrimSpace(runID) == "" {
		return
	}
	data, _ := json.Marshal(payload)
	decisionCtx, _ := json.Marshal(map[string]any{
		"decision": r.Decision, "approvalId": r.ApprovalID, "actor": actor,
		"plugin": r.PluginID, "pluginVersion": r.PluginVersion, "commandHash": r.CommandHash,
	})
	ev := platform.RunEvent{
		RunID: runID, Type: C2AuditRunEventType, Trust: platform.TrustOperator,
		Tool: r.Tool, InputHash: r.CommandHash, IdempotencyKey: r.ActionID,
		SurfaceOp: platform.SurfaceOpMetaOnly, DecisionContext: string(decisionCtx), Data: string(data),
	}
	if r.ArtifactID != "" {
		ev.ResultRefs = append(ev.ResultRefs, r.ArtifactID)
	}
	if r.EvidenceID != "" {
		ev.ResultRefs = append(ev.ResultRefs, r.EvidenceID)
	}
	_, _ = b.store.AppendRunEvent(ctx, ev)
}
