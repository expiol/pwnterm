package cli

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"

	"github.com/expiol/pwnterm/internal/fleet"
	"github.com/expiol/pwnterm/internal/platform"
)

// recordDeniedRelayPrecheck makes a pre-execution RoE denial visible in the
// same relay_audit feed used by the coordinator's post-connect checks.
//
// FleetManager records allowed and post-connect denied attempts in
// onStreamOpen / validateRelayTarget, but an http_request that is rejected by
// canUseTool never reaches the stream. Without this hook operators see the
// policy_audit record but the Fleet UI's Relay Audit panel silently omits the
// denied cross-node attempt.
func (a *App) recordDeniedRelayPrecheck(
	ctx context.Context,
	taskID, toolName string,
	input json.RawMessage,
	rv platform.RoEVersion,
	verdict platform.PolicyDecision,
) {
	if a == nil || a.platform == nil || taskID == "" || toolName != "http_request" {
		return
	}
	var req struct {
		URL  string `json:"url"`
		Node string `json:"node"`
		Via  string `json:"via"`
	}
	if json.Unmarshal(input, &req) != nil || strings.TrimSpace(req.URL) == "" {
		return
	}

	viaRef := strings.TrimSpace(req.Via)
	srcRef := strings.TrimSpace(req.Node)
	var srcID, viaID string
	nodes, _ := a.fleetBridge().ListNodes(ctx)
	if strings.TrimSpace(srcRef) != "" {
		if node, ok := fleet.ResolveNode(nodes, srcRef); ok {
			srcID = node.ID
			if viaRef == "" {
				// mirror the route selection used by http_request: a healthy
				// default relay on the target node turns the request into a
				// cross-node relay even when the caller omitted "via".
				viaRef = strings.TrimSpace(node.DefaultVia)
			}
		} else {
			srcID = fleet.CleanNodeRef(srcRef)
		}
	}
	if viaRef == "" || strings.EqualFold(viaRef, "none") || strings.EqualFold(viaRef, "direct") {
		return
	}
	if node, ok := fleet.ResolveNode(nodes, viaRef); ok {
		viaID = node.ID
	} else {
		viaID = fleet.CleanNodeRef(viaRef)
	}
	if viaID == "" {
		return
	}

	target := strings.TrimSpace(req.URL)
	if parsed, err := url.Parse(req.URL); err == nil && parsed.Host != "" {
		target = strings.ToLower(parsed.Host)
	}
	reason := strings.TrimSpace(verdict.Reason)
	if reason == "" {
		reason = verdict.RuleID
	}
	_, _ = a.platform.Store().RecordRelayAudit(ctx, platform.RelayAuditRecord{
		TaskID: taskID, SrcRuntimeID: srcID, ViaRuntimeID: viaID, Target: target,
		RoEHash: rv.Hash, Outcome: "denied", Reason: reason,
	})
}
