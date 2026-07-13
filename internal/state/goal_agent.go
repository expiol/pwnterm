package state

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// GoalAssessmentRequest is handed to an agent evaluator to judge, from the
// conversation so far, whether the active goal has actually been accomplished.
type GoalAssessmentRequest struct {
	Goal       string
	Transcript string
	SessionID  string
	// Attempt is 1 for the first stop check, 2 for the next, and so on. It lets
	// an evaluator (or its prompt) become more lenient as attempts accumulate.
	Attempt int
}

// GoalAssessment is the structured verdict returned by an agent evaluator.
type GoalAssessment struct {
	Complete   bool    `json:"complete"`
	Confidence float64 `json:"confidence"`
	Reason     string  `json:"reason"`
	NextStep   string  `json:"next_step"`
}

// GoalEvaluatorFunc judges goal completion, typically by calling an LLM. It is
// injected into the GoalManager so the state package stays free of any provider
// or api dependency (dependency inversion).
type GoalEvaluatorFunc func(ctx context.Context, req GoalAssessmentRequest) (GoalAssessment, error)

// maxGoalTranscriptRunes bounds how much of the (potentially huge) transcript is
// handed to the evaluator; the most recent activity is the most relevant to a
// completion judgement, so we keep the tail.
const maxGoalTranscriptRunes = 8000

// BuildGoalAssessmentMessages renders the system and user prompts used to ask an
// LLM whether the goal is complete. It is a pure function so both hosts (desktop
// and CLI) share identical wording and it can be unit-tested without a provider.
func BuildGoalAssessmentMessages(req GoalAssessmentRequest) (system string, user string) {
	system = strings.TrimSpace(`You are the completion judge for an autonomous security assistant running in "goal mode".
The assistant keeps working until its stated goal is genuinely accomplished. Your job is to decide, strictly from the conversation transcript, whether the goal is now COMPLETE.

Judge conservatively and evidence-based:
- Mark complete ONLY when the transcript shows concrete evidence the goal was achieved (results produced, checks passed, artifacts/findings reported), not merely that the assistant intends to or claims it without support.
- If the goal is only partially done, or the assistant stopped early, or it hit an unresolved blocker, mark it NOT complete and describe the single most useful next step.
- A genuine external blocker that the assistant cannot resolve (missing credentials, unreachable targets, engagement-scope boundaries, user input required) counts as complete=false but should be called out in the reason.

Respond with ONLY a JSON object, no prose, no code fences:
{"complete": <true|false>, "confidence": <0.0-1.0>, "reason": "<one or two sentences>", "next_step": "<the smallest concrete next action, or empty if complete>"}`)

	transcript := tailRunes(strings.TrimSpace(req.Transcript), maxGoalTranscriptRunes)
	if transcript == "" {
		transcript = "(no assistant output yet)"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "GOAL:\n%s\n\n", strings.TrimSpace(req.Goal))
	if req.Attempt > 0 {
		fmt.Fprintf(&b, "This is completion check attempt #%d.\n\n", req.Attempt)
	}
	fmt.Fprintf(&b, "TRANSCRIPT (most recent activity):\n%s\n\nReturn the JSON verdict now.", transcript)
	return system, b.String()
}

// ParseGoalAssessment extracts a GoalAssessment from a model response, tolerating
// code fences and surrounding prose by locating the outermost JSON object.
func ParseGoalAssessment(raw string) (GoalAssessment, error) {
	jsonText := extractJSONObject(raw)
	if jsonText == "" {
		return GoalAssessment{}, fmt.Errorf("no JSON object in goal assessment response")
	}
	var assessment GoalAssessment
	if err := json.Unmarshal([]byte(jsonText), &assessment); err != nil {
		return GoalAssessment{}, fmt.Errorf("parse goal assessment: %w", err)
	}
	assessment.Reason = strings.TrimSpace(assessment.Reason)
	assessment.NextStep = strings.TrimSpace(assessment.NextStep)
	if assessment.Confidence < 0 {
		assessment.Confidence = 0
	}
	if assessment.Confidence > 1 {
		assessment.Confidence = 1
	}
	return assessment, nil
}

func extractJSONObject(raw string) string {
	raw = strings.TrimSpace(raw)
	start := strings.Index(raw, "{")
	end := strings.LastIndex(raw, "}")
	if start < 0 || end < 0 || end < start {
		return ""
	}
	return raw[start : end+1]
}

func tailRunes(s string, max int) string {
	if max <= 0 {
		return s
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return "...(truncated)...\n" + string(runes[len(runes)-max:])
}
