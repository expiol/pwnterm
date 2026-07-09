package memory

import (
	"context"
	"strings"

	"autopentest-go/internal/api"
)

func (s *Service) BuildContextBundle(ctx context.Context, req BuildContextRequest) (ContextBundle, error) {
	if s == nil || !s.settings.Enabled || !s.settings.UseMemories {
		return ContextBundle{SessionID: req.SessionID}, nil
	}
	if !ValidSessionID(req.SessionID) {
		return ContextBundle{SessionID: req.SessionID}, nil
	}
	if len(req.Messages) == 0 {
		prior, err := s.loadAPIMessages(req.SessionID)
		if err != nil {
			return ContextBundle{}, err
		}
		req.Messages = prior
		if strings.TrimSpace(req.Query) != "" {
			req.Messages = append(req.Messages, api.Message{
				Role:    "user",
				Content: []api.ContentBlock{{Type: "text", Text: req.Query}},
			})
		}
	}
	var candidates []RankedMemory
	if s.retriever != nil {
		hits, err := s.retriever.Retrieve(ctx, RetrieveRequest{
			SessionID: req.SessionID,
			Query:     req.Query,
			Cwd:       req.Cwd,
			Mode:      req.Mode,
			Goal:      req.Goal,
			Paths:     req.Paths,
			Tools:     req.Tools,
			Limit:     30,
		})
		if err != nil {
			return ContextBundle{SessionID: req.SessionID, Degraded: true, DegradedReason: err.Error()}, nil
		}
		candidates = hits
	}
	if s.builder == nil {
		return ContextBundle{SessionID: req.SessionID}, nil
	}
	bundle, _, err := s.builder.Build(ctx, req, candidates)
	return bundle, err
}
