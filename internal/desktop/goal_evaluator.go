package desktop

import (
	"context"
	"fmt"
	"strings"

	"autopentest-go/internal/api"
	"autopentest-go/internal/state"
)

// evaluateGoalCompletion is the agent evaluator wired into the goal manager for
// GoalModeAgent goals. It asks the configured model to judge, from the run
// transcript, whether the goal has actually been accomplished.
func (a *Service) evaluateGoalCompletion(ctx context.Context, req state.GoalAssessmentRequest) (state.GoalAssessment, error) {
	normalized := a.withResolvedDefaults(a.GetSettings())
	if strings.TrimSpace(normalized.APIKey) == "" {
		return state.GoalAssessment{}, fmt.Errorf("no API key configured for goal evaluation")
	}
	client := api.NewClient(api.Config{
		Provider: normalized.Provider,
		APIKey:   normalized.APIKey,
		BaseURL:  normalized.BaseURL,
	})
	if ctx == nil {
		ctx = context.Background()
	}

	system, user := state.BuildGoalAssessmentMessages(req)
	resp, err := client.CreateMessage(ctx, api.MessageRequest{
		Model:     normalized.Model,
		MaxTokens: 500,
		System:    system,
		Messages: []api.Message{
			{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: user}}},
		},
	})
	if err != nil {
		return state.GoalAssessment{}, err
	}
	return state.ParseGoalAssessment(responseText(resp))
}
