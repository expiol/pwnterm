package memory

import (
	"context"
	"fmt"
	"strings"
	"time"

	"autopentest-go/internal/api"
)

type memoryCoordinator struct {
	settings Settings
	sessions SessionStore
	memories MemoryStore
	writer   MemoryWriter
	retrieve MemoryRetriever
	build    ContextBuilder
	extract  func(ctx context.Context, sessionID string, cwd string) error
}

func newMemoryCoordinator(settings Settings, sessions SessionStore, memories MemoryStore, writer MemoryWriter, retriever MemoryRetriever, builder ContextBuilder, extractor func(context.Context, string, string) error) *memoryCoordinator {
	return &memoryCoordinator{
		settings: NormalizeSettings(settings),
		sessions: sessions,
		memories: memories,
		writer:   writer,
		retrieve: retriever,
		build:    builder,
		extract:  extractor,
	}
}

func (c *memoryCoordinator) BeginTurn(ctx context.Context, req BeginTurnRequest) (BeginTurnResult, error) {
	if strings.TrimSpace(req.SessionID) == "" {
		req.SessionID = NewSessionID()
	}
	if !ValidSessionID(req.SessionID) {
		return BeginTurnResult{}, fmtInvalidSession()
	}
	now := time.Now().UnixMilli()
	if err := c.sessions.EnsureSession(ctx, req.SessionID, now); err != nil {
		return BeginTurnResult{}, err
	}
	prior := append([]api.Message(nil), req.Messages...)
	if len(prior) == 0 {
		loaded, err := c.sessions.LoadAPIMessages(ctx, req.SessionID)
		if err != nil {
			return BeginTurnResult{}, err
		}
		prior = loaded
	}
	if req.PersistUserTurn {
		historyMessage := req.HistoryMessage
		if len(historyMessage.Content) == 0 {
			historyMessage = req.CurrentMessage
		}
		if err := c.sessions.AppendAPIMessages(ctx, req.SessionID, historyMessage); err != nil {
			return BeginTurnResult{}, err
		}
	}
	current := req.CurrentMessage
	if len(current.Content) == 0 {
		current = api.Message{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: req.UserText}}}
	}
	messages := append(prior, current)
	contextReq := BuildContextRequest{
		SessionID: req.SessionID,
		Query:     req.UserText,
		Cwd:       req.Cwd,
		Mode:      req.Mode,
		Goal:      req.Goal,
		Paths:     req.Paths,
		Tools:     req.Tools,
		Messages:  messages,
		Budget:    req.Budget,
	}
	var candidates []RankedMemory
	var bundle ContextBundle
	if c.settings.Enabled && c.settings.UseMemories && c.retrieve != nil {
		hits, err := c.retrieve.Retrieve(ctx, RetrieveRequest{
			SessionID: req.SessionID,
			Query:     req.UserText,
			Cwd:       req.Cwd,
			Mode:      req.Mode,
			Goal:      req.Goal,
			Paths:     req.Paths,
			Tools:     req.Tools,
			Limit:     30,
		})
		if err != nil {
			bundle = ContextBundle{SessionID: req.SessionID, Degraded: true, DegradedReason: err.Error()}
		} else {
			candidates = hits
		}
	}
	if c.build == nil {
		return BeginTurnResult{SessionID: req.SessionID, Messages: messages, Context: bundle}, nil
	}
	built, builtMessages, err := c.build.Build(ctx, contextReq, candidates)
	if err != nil {
		bundle.Degraded = true
		bundle.DegradedReason = appendReason(bundle.DegradedReason, err.Error())
		return BeginTurnResult{SessionID: req.SessionID, Messages: messages, Context: bundle}, nil
	}
	built.Degraded = built.Degraded || bundle.Degraded
	built.DegradedReason = appendReason(built.DegradedReason, bundle.DegradedReason)
	c.sessions.SetCurrentSessionID(req.SessionID)
	return BeginTurnResult{SessionID: req.SessionID, Messages: builtMessages, Context: built}, nil
}

func (c *memoryCoordinator) AppendAssistantTurn(ctx context.Context, req AppendTurnRequest) error {
	if !ValidSessionID(req.SessionID) {
		return fmtInvalidSession()
	}
	return c.sessions.AppendAPIMessages(ctx, req.SessionID, req.Messages...)
}

func (c *memoryCoordinator) ExtractAsync(sessionID string, cwd string) {
	if c == nil || !c.settings.Enabled || !c.settings.AutoGenerate || c.extract == nil || !ValidSessionID(sessionID) {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_ = c.extract(ctx, sessionID, cwd)
	}()
}

func (c *memoryCoordinator) ListMemories(ctx context.Context, sessionID string) ([]Entry, error) {
	if c == nil || c.memories == nil {
		return nil, nil
	}
	return c.memories.ListMemories(ctx, sessionID)
}

func fmtInvalidSession() error {
	return fmt.Errorf("invalid session id")
}
