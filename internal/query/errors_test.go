package query

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/api"
)

type failingCaller struct{ err error }

func (c failingCaller) CreateMessage(context.Context, api.MessageRequest) (*api.MessageResponse, error) {
	return nil, c.err
}

func (c failingCaller) StreamChunks(context.Context, api.MessageRequest, func(api.StreamChunk) error) error {
	return nil
}

func TestQueryEngineEmitsStructuredErrorResult(t *testing.T) {
	engine := NewQueryEngine(QueryEngineConfig{Cwd: t.TempDir()})
	engine.caller = failingCaller{err: errors.New("mock upstream exploded")}
	output := make(chan any, 32)
	go func() {
		defer close(output)
		engine.executeQueryLoop(context.Background(), output)
	}()

	var result *ResultMessage
	sawErrorEvent := false
	for event := range output {
		switch msg := event.(type) {
		case ResultMessage:
			copy := msg
			result = &copy
		case SDKMessage:
			if msg.Type == "system" {
				if m, ok := msg.Message.(map[string]string); ok && m["subtype"] == "error" && strings.Contains(m["error"], "mock upstream exploded") {
					sawErrorEvent = true
				}
			}
		}
	}
	if result == nil {
		t.Fatal("engine emitted no ResultMessage on model error")
	}
	if !result.IsError || result.Subtype != "error" || !strings.Contains(result.Result, "mock upstream exploded") {
		t.Fatalf("error ResultMessage = %+v, want IsError/subtype=error/result detail", *result)
	}
	if !sawErrorEvent {
		t.Fatal("missing system error event")
	}
}

func TestRunToCompletionReturnsErrorForModelFailure(t *testing.T) {
	engine := NewQueryEngine(QueryEngineConfig{Cwd: t.TempDir()})
	engine.caller = failingCaller{err: errors.New("provider unavailable")}
	_, err := engine.RunToCompletion(context.Background(), "hi")
	if err == nil || !strings.Contains(err.Error(), "provider unavailable") {
		t.Fatalf("RunToCompletion error = %v, want provider unavailable", err)
	}
}
