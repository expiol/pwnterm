package memory

import (
	"context"
	"strings"

	"autopentest-go/internal/api"
)

type defaultContextPreparer struct {
	settings  Settings
	retriever MemoryRetriever
	builder   ContextBuilder
	counter   TokenCounter
}

func newContextPreparer(settings Settings, retriever MemoryRetriever, builder ContextBuilder, counter TokenCounter) *defaultContextPreparer {
	if counter == nil {
		counter = roughTokenCounter{}
	}
	return &defaultContextPreparer{
		settings:  NormalizeSettings(settings),
		retriever: retriever,
		builder:   builder,
		counter:   counter,
	}
}

func (p *defaultContextPreparer) Prepare(ctx context.Context, req PrepareContextRequest) (PreparedContext, error) {
	messages := stripManagedContextMessages(req.Messages)
	if len(messages) == 0 {
		return PreparedContext{Messages: messages, Rules: req.Rules, Digest: req.RunDigest}, nil
	}
	current := messages[len(messages)-1]
	prefix := messages[:len(messages)-1]
	control := make([]api.Message, 0, 2)
	if p.settings.UseHumanRules && strings.TrimSpace(req.Rules.Text) != "" {
		control = append(control, api.Message{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: req.Rules.Text}}})
	}
	if strings.TrimSpace(req.RunDigest.Text) != "" {
		control = append(control, api.Message{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: req.RunDigest.Text}}})
	}
	combined := make([]api.Message, 0, len(prefix)+len(control)+1)
	combined = append(combined, control...)
	combined = append(combined, prefix...)
	combined = append(combined, current)

	var candidates []RankedMemory
	if p.settings.Enabled && p.settings.UseMemories && p.retriever != nil && ValidSessionID(req.SessionID) {
		hits, err := p.retriever.Retrieve(ctx, RetrieveRequest{
			SessionID: req.SessionID,
			Query:     req.Query,
			Cwd:       req.Cwd,
			Mode:      req.Mode,
			Goal:      req.Goal,
			Limit:     30,
		})
		if err != nil {
			return PreparedContext{
				Messages: combined,
				Context:  ContextBundle{SessionID: req.SessionID, Degraded: true, DegradedReason: err.Error()},
				Rules:    req.Rules,
				Digest:   req.RunDigest,
			}, nil
		}
		candidates = hits
	}
	if p.builder == nil {
		return PreparedContext{Messages: combined, Rules: req.Rules, Digest: req.RunDigest}, nil
	}
	bundle, prepared, err := p.builder.Build(ctx, BuildContextRequest{
		SessionID: req.SessionID,
		Query:     req.Query,
		Cwd:       req.Cwd,
		Mode:      req.Mode,
		Goal:      req.Goal,
		Messages:  combined,
		Budget:    req.Budget,
	}, candidates)
	if err != nil {
		return PreparedContext{}, err
	}
	return PreparedContext{Messages: prepared, Context: bundle, Rules: req.Rules, Digest: req.RunDigest}, nil
}

func stripManagedContextMessages(messages []api.Message) []api.Message {
	out := make([]api.Message, 0, len(messages))
	for _, message := range messages {
		if isManagedContextMessage(message) {
			continue
		}
		out = append(out, message)
	}
	return out
}

func isManagedContextMessage(message api.Message) bool {
	if strings.ToLower(strings.TrimSpace(message.Role)) != "user" {
		return false
	}
	for _, block := range message.Content {
		text := strings.TrimSpace(block.Text)
		if text == "" {
			if value, ok := block.Content.(string); ok {
				text = strings.TrimSpace(value)
			}
		}
		if strings.HasPrefix(text, "<memory_context>") ||
			strings.HasPrefix(text, "<human_rules>") ||
			strings.HasPrefix(text, "<run_state>") {
			return true
		}
	}
	return false
}

func (s *Service) LoadRules(ctx context.Context, req RuleLoadRequest) (RuleBundle, error) {
	if s == nil || s.ruleStore == nil || !s.settings.UseHumanRules {
		return RuleBundle{}, nil
	}
	if strings.TrimSpace(req.InlineRules) == "" {
		req.InlineRules = s.settings.HumanRules
	}
	return s.ruleStore.LoadRules(ctx, req)
}

func (s *Service) StartTaskRun(ctx context.Context, req StartRunRequest) (TaskRun, error) {
	if s == nil || s.runManager == nil {
		return TaskRun{}, nil
	}
	return s.runManager.StartRun(ctx, req)
}

func (s *Service) AddRunObservation(ctx context.Context, runID string, obs RunObservation) error {
	if s == nil || s.runManager == nil || strings.TrimSpace(runID) == "" {
		return nil
	}
	return s.runManager.AddObservation(ctx, runID, obs)
}

func (s *Service) BuildRunDigest(ctx context.Context, runID string) (TaskRunDigest, error) {
	if s == nil || s.runManager == nil || strings.TrimSpace(runID) == "" {
		return TaskRunDigest{}, nil
	}
	return s.runManager.BuildDigest(ctx, runID)
}

func (s *Service) CompleteTaskRun(ctx context.Context, runID string, finalAnswer string) error {
	if s == nil || s.runManager == nil || strings.TrimSpace(runID) == "" {
		return nil
	}
	return s.runManager.CompleteRun(ctx, runID, finalAnswer)
}

func (s *Service) PrepareContext(ctx context.Context, req PrepareContextRequest) (PreparedContext, error) {
	if s == nil || s.contextPreparer == nil {
		return PreparedContext{Messages: req.Messages, Rules: req.Rules, Digest: req.RunDigest}, nil
	}
	return s.contextPreparer.Prepare(ctx, req)
}
