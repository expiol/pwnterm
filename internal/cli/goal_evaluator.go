package cli

import (
	"context"
	"fmt"
	"strings"

	"github.com/expiol/pwnterm/internal/api"
	"github.com/expiol/pwnterm/internal/state"
)

// evaluateGoalCompletion is the agent evaluator wired into the CLI goal manager
// for GoalModeAgent goals. It reuses the CLI's configured API client to ask the
// model whether the goal has actually been accomplished.
func (a *App) evaluateGoalCompletion(ctx context.Context, req state.GoalAssessmentRequest) (state.GoalAssessment, error) {
	if a.apiClient == nil {
		return state.GoalAssessment{}, fmt.Errorf("api client is not configured for goal evaluation")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	system, user := state.BuildGoalAssessmentMessages(req)
	resp, err := a.apiClient.CreateMessage(ctx, api.MessageRequest{
		Model:     a.effective.Model,
		MaxTokens: 500,
		System:    system,
		Messages: []api.Message{
			{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: user}}},
		},
	})
	if err != nil {
		return state.GoalAssessment{}, err
	}
	return state.ParseGoalAssessment(goalResponseText(resp))
}

func goalResponseText(resp *api.MessageResponse) string {
	if resp == nil {
		return ""
	}
	var parts []string
	for _, block := range resp.Content {
		if block.Type == "text" && strings.TrimSpace(block.Text) != "" {
			parts = append(parts, block.Text)
		}
	}
	return strings.Join(parts, "\n")
}
