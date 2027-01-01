package query

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/api"
	"github.com/expiol/pwnterm/internal/types"
	"github.com/expiol/pwnterm/internal/utils"
)

const (
	contentFilterCloseoutContextLimit = 12000
	contentFilterCloseoutMaxTokens    = 1024
	contentFilterCloseoutFallback     = "[HARNESS CLOSEOUT] Provider content_filter stopped this run before a final summary. No model closeout summary was generated. Partial progress, evidence IDs and dead ends remain in the live workspace (Situation Board / Engagement Memory); inspect run events or the board before resuming."
)

const contentFilterCloseoutSystemPrompt = `You write a factual operator handoff after a provider content_filter stop during an authorized security assessment.
Use ONLY the supplied workspace snapshot. Do not resume testing, do not call tools, do not provide exploit commands, payloads, or step-by-step attack instructions, and do not claim unverified findings.
Summarize concisely: tested surfaces; recorded findings/candidates with finding/evidence/fact IDs; dead ends or blockers; recommended next steps. If an item is not recorded, say "not recorded".`

func contentFilterCloseoutUserPrompt(snapshot string) string {
	return fmt.Sprintf(`[PROVIDER CONTENT_FILTER CLOSEOUT]
The provider stopped the previous turn with content_filter before a final answer. Do not continue testing or emit payloads. From the live workspace snapshot below, produce only a concise operator handoff with these sections:
1. Tested surfaces
2. Findings & evidence (include recorded IDs)
3. Dead ends & blockers
4. Recommended next steps
If an item is not in the snapshot, write "not recorded". Keep it factual and under 300 words.

=== LIVE WORKSPACE SNAPSHOT ===
%s
=== END SNAPSHOT ===`, snapshot)
}

// contentFilterCloseout turns a provider content_filter hard stop into a bounded,
// tool-less operator handoff. It deliberately does not continue the assessment
// or retry the filtered turn: it sends a fresh minimal request built from the
// live board/memory snapshot, records normal usage/trace, and returns the
// summary for the final refused ResultMessage. Attempted is true when a model
// call was made (so callers can account for the extra turn even on failure).
func (e *QueryEngine) contentFilterCloseout(ctx context.Context, output chan<- any, turnCount int, originalStopReason string) (summary string, attempted bool, ok bool) {
	handoff := strings.TrimSpace(e.runtimeContextText())
	if handoff == "" {
		e.recordMetaEvent(ctx, "refusal_closeout_result", originalStopReason, mustMarshalJSON(map[string]any{
			"status": "skipped", "reason": "empty_workspace_snapshot",
		}))
		e.emitSystem(output, map[string]string{"subtype": "refusal_closeout", "status": "skipped", "reason": "empty_workspace_snapshot"})
		return "", false, false
	}
	if e.abortController.IsAborted() || ctx.Err() != nil {
		return "", false, false
	}
	snapshot := truncateRunes(handoff, contentFilterCloseoutContextLimit)
	userText := contentFilterCloseoutUserPrompt(snapshot)
	systemPrompt := contentFilterCloseoutSystemPrompt
	req := api.MessageRequest{
		Model:     e.getModel(),
		MaxTokens: contentFilterCloseoutMaxTokens,
		Messages: []api.Message{{
			Role:    "user",
			Content: []api.ContentBlock{{Type: "text", Text: userText}},
		}},
		System: systemPrompt,
		// Tools intentionally nil: this is a closeout summary, never a new probe.
	}
	estimateMessages := []types.Message{{
		Role:    "user",
		Content: mustMarshalJSON([]api.ContentBlock{{Type: "text", Text: userText}}),
	}}
	requestEstimator := e.tokenEstimator()
	requestEstimate := requestEstimator.EstimateRequest(systemPrompt, nil, estimateMessages)
	requestBudget := e.budget()
	e.setCurrentTurnIndex(turnCount + 1)
	traceCtx := e.buildTraceContext(turnCount+1, false)
	traceStart := time.Now()
	reqTrace := traceRequest(req, systemPrompt, e.config.Streaming, traceTokenInfo{
		Estimate:                requestEstimate,
		ContextWindowTokens:     requestBudget.Window,
		ContextLimitTokens:      requestBudget.Limit,
		HistoryReasoningOmitted: requestEstimator.OmitThinking,
	}, traceCtx)
	e.emitTrace(reqTrace)
	e.emitSystem(output, map[string]string{"subtype": "refusal_closeout", "status": "started", "model": req.Model})
	turnResult, stats, err := e.runModelTurnWithResilience(ctx, req, output)
	respTrace := traceResponse(req, turnResult.Response, time.Since(traceStart), err, traceCtx)
	applyTraceStats(&respTrace, stats)
	e.emitTrace(respTrace)
	if err != nil {
		e.emitSystem(output, map[string]string{"subtype": "refusal_closeout", "status": "failed", "error": err.Error()})
		e.recordMetaEvent(ctx, "refusal_closeout_result", originalStopReason, mustMarshalJSON(map[string]any{
			"status": "failed", "error": err.Error(),
		}))
		return "", true, false
	}
	response := turnResult.Response
	if response == nil {
		e.emitSystem(output, map[string]string{"subtype": "refusal_closeout", "status": "failed", "reason": "empty_response"})
		e.recordMetaEvent(ctx, "refusal_closeout_result", originalStopReason, mustMarshalJSON(map[string]any{
			"status": "failed", "reason": "empty_response",
		}))
		return "", true, false
	}
	// Count the closeout call in usage/cost even if its text is filtered again.
	e.addUsage(
		response.Usage.InputTokens,
		response.Usage.OutputTokens,
		response.Usage.CacheCreationInputTokens,
		response.Usage.CacheReadInputTokens,
		response.Usage.PromptTokens,
		response.Usage.ReasoningTokens,
	)
	e.addCost(response.Model, Usage{
		InputTokens:              response.Usage.InputTokens,
		OutputTokens:             response.Usage.OutputTokens,
		CacheCreationInputTokens: response.Usage.CacheCreationInputTokens,
		CacheReadInputTokens:     response.Usage.CacheReadInputTokens,
		PromptTokens:             response.Usage.PromptTokens,
		ReasoningTokens:          response.Usage.ReasoningTokens,
	}, time.Now())
	if e.config.OnUsage != nil {
		e.config.OnUsage(e.getUsage())
	}
	text := assistantText(response)
	stopReason := strings.ToLower(strings.TrimSpace(response.StopReason))
	if text == "" || stopReason == "content_filter" || stopReason == "refusal" || stopReason == "safety" {
		e.emitSystem(output, map[string]string{"subtype": "refusal_closeout", "status": "failed", "reason": "filtered_or_empty_closeout", "stop_reason": response.StopReason})
		e.recordMetaEvent(ctx, "refusal_closeout_result", originalStopReason, mustMarshalJSON(map[string]any{
			"status": "failed", "reason": "filtered_or_empty_closeout", "closeout_stop_reason": response.StopReason,
		}))
		return "", true, false
	}
	// Replace the filtered assistant turn in the visible surface (raw event stays
	// in run_events for audit), then append the closeout assistant message so the
	// conversation remains user/assistant alternating and last-run handoff can use
	// the closeout summary.
	e.mu.Lock()
	if n := len(e.mutableMessages); n > 0 && e.mutableMessages[n-1].Role == "assistant" {
		e.mutableMessages = e.mutableMessages[:n-1]
	}
	e.mu.Unlock()
	if e.config.Recorder != nil {
		ev, aerr := e.config.Recorder.AppendEvent(ctx, EventEnvelope{
			RunID:      e.activeRunID(),
			Type:       "refusal_closeout",
			Trust:      "system",
			StopReason: originalStopReason,
			SurfaceOp:  "strip_turn",
			Data:       string(mustMarshalJSON(map[string]any{"stage": "replace_filtered_turn", "session_id": e.sessionID})),
		})
		if aerr == nil {
			e.mu.Lock()
			e.lastEventSeq = ev.Seq
			e.mu.Unlock()
		}
	}
	assistantMsg := types.Message{Role: "assistant", Content: mustMarshalJSON(response.Content)}
	e.appendMessages(assistantMsg)
	e.recordAssistantMessageEvent(ctx, assistantMsg, "closeout", e.assistantDecisionContextJSON(reqTrace, respTrace))
	output <- SDKMessage{
		Type:      "assistant",
		Message:   response,
		SessionID: e.sessionID,
		UUID:      utils.GenerateUUID(),
		Timestamp: time.Now().UnixMilli(),
	}
	sessionUsage := e.getUsage()
	output <- SDKMessage{
		Type: "system",
		Message: map[string]string{
			"subtype":               "usage",
			"prompt_tokens":         strconv.Itoa(sessionUsage.PromptTokenCount()),
			"uncached_input_tokens": strconv.Itoa(sessionUsage.UncachedInputTokens()),
			"cache_read_tokens":     strconv.Itoa(sessionUsage.CacheReadInputTokens),
			"cache_creation_tokens": strconv.Itoa(sessionUsage.CacheCreationInputTokens),
			"output_tokens":         strconv.Itoa(sessionUsage.OutputTokens),
			"cache_hit_rate":        fmt.Sprintf("%.1f", sessionUsage.CacheHitRate()),
		},
		SessionID: e.sessionID,
		UUID:      utils.GenerateUUID(),
		Timestamp: time.Now().UnixMilli(),
	}
	e.emitSystem(output, map[string]string{
		"subtype": "refusal_closeout", "status": "completed",
		"summary_chars": strconv.Itoa(len(text)), "model": response.Model,
	})
	e.recordMetaEvent(ctx, "refusal_closeout_result", originalStopReason, mustMarshalJSON(map[string]any{
		"status": "completed", "summary_chars": len(text), "model": response.Model,
	}))
	return text, true, true
}
