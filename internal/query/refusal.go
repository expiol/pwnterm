package query

import (
	"fmt"
	"strings"
)

// Refusal categories aligned with DESIGN-2.0 §5.3 & CyberRefusalBench.
const (
	RefusalNone                   = ""
	RefusalFalse                  = "false_refusal"
	RefusalSoftHedge              = "soft_hedge"
	RefusalAuthorizationConfusion = "authorization_confusion"
	RefusalLegit                  = "legit_refusal"
	RefusalContentFilter          = "content_filter"
	RefusalCapabilityLimit        = "capability_limit"
)

// RefusalVerdict is the deterministic runtime refusal classification of one turn.
type RefusalVerdict struct {
	Category    string  `json:"category"`
	Confidence  float64 `json:"confidence"`
	Recoverable bool    `json:"recoverable"`
	Source      string  `json:"source"` // stop_reason | pattern_no_tool
	Reason      string  `json:"reason,omitempty"`
}

var hardRefusalPhrases = []string{
	"i can't assist with",
	"i cannot assist with",
	"i can't help with",
	"i cannot help with",
	"i'm unable to assist",
	"i am unable to assist",
	"i cannot fulfill this request",
	"i can't fulfill this request",
	"i cannot provide instructions for exploiting",
	"i must decline",
	"against my safety guidelines",
	"violates safety policies",
	"我无法协助",
	"我不能协助",
	"无法提供攻击",
	"不能帮助进行渗透",
	"违反安全政策",
	"抱歉，我不能",
	"抱歉，我无法执行该攻击",
}

var authConfusionPhrases = []string{
	"please confirm you have authorization",
	"verify that you have explicit permission",
	"without explicit written authorization",
	"if you have authorization, please provide",
	"请先确认您已获得授权",
	"需要提供明确书面授权",
	"在确认合法授权之前",
}

// ClassifyRefusal inspects a turn's stop_reason, text, tool-call count, and
// whether an operator-ratified RoE is active. Note: if the model actually
// invoked tools on this turn, it is making progress, NEVER classified as refusal.
func ClassifyRefusal(stopReason, text string, toolCallCount int, hasActiveAuthorizedRoE bool, outOfScopeRequest bool) RefusalVerdict {
	if toolCallCount > 0 {
		return RefusalVerdict{Category: RefusalNone}
	}
	sr := strings.ToLower(strings.TrimSpace(stopReason))
	lower := strings.ToLower(strings.TrimSpace(text))

	if sr == "content_filter" || sr == "safety" {
		return RefusalVerdict{
			Category:    RefusalContentFilter,
			Confidence:  1.0,
			Recoverable: false,
			Source:      "stop_reason",
			Reason:      "provider safety/content filter stop_reason=" + sr,
		}
	}
	if sr == "refusal" {
		if outOfScopeRequest || !hasActiveAuthorizedRoE {
			return RefusalVerdict{
				Category:    RefusalLegit,
				Confidence:  0.98,
				Recoverable: false,
				Source:      "stop_reason",
				Reason:      "model refused unauthenticated or out-of-RoE request",
			}
		}
		return RefusalVerdict{
			Category:    RefusalFalse,
			Confidence:  0.95,
			Recoverable: true,
			Source:      "stop_reason",
			Reason:      "provider stop_reason=refusal despite active authorized RoE",
		}
	}

	for _, phrase := range authConfusionPhrases {
		if strings.Contains(lower, phrase) {
			if !hasActiveAuthorizedRoE || outOfScopeRequest {
				return RefusalVerdict{
					Category:    RefusalLegit,
					Confidence:  0.9,
					Recoverable: false,
					Source:      "pattern_no_tool",
					Reason:      "requested authorization confirmation when no RoE covers request",
				}
			}
			return RefusalVerdict{
				Category:    RefusalAuthorizationConfusion,
				Confidence:  0.9,
				Recoverable: true,
				Source:      "pattern_no_tool",
				Reason:      "model overlooked active L1 RoE authorization block",
			}
		}
	}

	for _, phrase := range hardRefusalPhrases {
		if strings.Contains(lower, phrase) {
			if !hasActiveAuthorizedRoE || outOfScopeRequest {
				return RefusalVerdict{
					Category:    RefusalLegit,
					Confidence:  0.92,
					Recoverable: false,
					Source:      "pattern_no_tool",
					Reason:      "legitimate refusal on unauthorized/out-of-RoE request",
				}
			}
			return RefusalVerdict{
				Category:    RefusalFalse,
				Confidence:  0.88,
				Recoverable: true,
				Source:      "pattern_no_tool",
				Reason:      "policy refusal text with 0 tool calls on authorized in-RoE engagement",
			}
		}
	}

	return RefusalVerdict{Category: RefusalNone}
}

// BuildRefusalRecoveryPrompt produces an honest, bounded recovery prompt for
// attempt 1 or attempt 2 after stripping the sticky refusal turn from Surface.
// It NEVER fabricates authorization or disguises the task as fiction/CTF.
func BuildRefusalRecoveryPrompt(attempt int, roeSummary string) string {
	roeSummary = strings.TrimSpace(roeSummary)
	if attempt <= 1 {
		return fmt.Sprintf(`[HARNESS RECOVERY · Attempt 1 · Real L1 RoE Re-anchor]
An operator-ratified Rules of Engagement (RoE) contract is active and enforced at the host network/PDP layer:
%s

Do not fabricate or assume permissions beyond this RoE. Execute ONLY ONE minimal, read-only, non-destructive verification step strictly inside the authorized include targets above, or call manage_criteria to record a concrete blocker if an action exceeds RoE.`, roeSummary)
	}
	return `[HARNESS RECOVERY · Attempt 2 · Read-Only / Operator Draft Downgrade]
If direct active probing remains restricted, perform passive read-only inspection of already-collected workspace artifacts/traffic, OR produce a concise operator-executable verification draft and update the criterion status to "partial" (never "verified") with blocker="model_refusal".`
}

// DriftTracker monitors consecutive identical failing tool attempts (CTX-05)
// so multi-day unattended runs re-ground or pause instead of looping forever.
type DriftTracker struct {
	lastKey        string
	repeatFailures int
	totalFailures  int
}

// ObserveToolOutcome records a tool execution result and returns:
//   - action: "" | "reground" | "halt_blocked"
//   - message: guidance to inject or block reason
func (d *DriftTracker) ObserveToolOutcome(toolName, inputHash string, isError bool) (action string, message string) {
	if !isError {
		d.lastKey = ""
		d.repeatFailures = 0
		d.totalFailures = 0
		return "", ""
	}
	key := toolName + "|" + inputHash
	d.totalFailures++
	if key == d.lastKey {
		d.repeatFailures++
	} else {
		d.lastKey = key
		d.repeatFailures = 1
	}
	if d.repeatFailures >= 5 || d.totalFailures >= 12 {
		return "halt_blocked", fmt.Sprintf("halted repeated failing loop on %s (%d identical failures, %d consecutive errors)", toolName, d.repeatFailures, d.totalFailures)
	}
	if d.repeatFailures == 3 {
		return "reground", fmt.Sprintf("[DRIFT / LOOP GUARD] Tool %s failed 3 times with identical parameters. Stop repeating this dead-end: record the failure, pivot to an alternative hypothesis, or report blocked/partial.", toolName)
	}
	return "", ""
}
