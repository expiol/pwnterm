package cli

import (
	"context"
	"encoding/json"
	"net"
	"strconv"
	"strings"

	"github.com/expiol/pwnterm/internal/fleet"
	"github.com/expiol/pwnterm/internal/platform"
)

// recordDeniedRelayPrecheck makes a pre-execution RoE denial visible in the
// same relay_audit feed used by the coordinator's post-connect checks.
//
// FleetManager records allowed and post-connect denied attempts in
// onStreamOpen / validateRelayTarget, but a tool call rejected by canUseTool
// never reaches the stream. Without this hook operators see the policy_audit
// record but the Fleet UI's Relay Audit panel silently omits the denied
// cross-node attempt. It covers every relay-capable tool input carrying
// node/via (http_request, Bash, session_open, ...).
func (a *App) recordDeniedRelayPrecheck(
	ctx context.Context,
	taskID, toolName string,
	input json.RawMessage,
	cls platform.ActionClassification,
	rv platform.RoEVersion,
	verdict platform.PolicyDecision,
) {
	if a == nil || a.platform == nil || taskID == "" {
		return
	}
	var req struct {
		Node string `json:"node"`
		Via  string `json:"via"`
	}
	if json.Unmarshal(input, &req) != nil {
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

	target := relayAuditTarget(cls)
	if target == "" {
		target = toolName + " (target unresolved)"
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

func relayAuditTarget(cls platform.ActionClassification) string {
	hosts := cls.Targets
	if len(hosts) == 0 {
		return ""
	}
	if len(hosts) == 1 && len(cls.Ports) == 1 {
		return net.JoinHostPort(strings.ToLower(hosts[0]), strconv.Itoa(cls.Ports[0]))
	}
	cleaned := make([]string, 0, len(hosts))
	for _, host := range hosts {
		if h := strings.ToLower(strings.TrimSpace(host)); h != "" {
			cleaned = append(cleaned, h)
		}
	}
	return strings.Join(cleaned, ",")
}
