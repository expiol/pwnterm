package c2ref

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/plugin/c2protocol"
)

// The c2-mock adapter is a deterministic, STATELESS reference implementation.
// Each adapter process serves exactly one operation (the broker spawns a fresh
// handshake+call process per request), so all state is derived from the
// broker-injected task/action identity and the canonical command hash:
//
//	task_execute  → providerTaskId "mock:<actionId>:<commandHash>", status accepted
//	task_output   → rebuilds providerTaskId from actionId+commandHash when the
//	                broker lost it (unknown_crash reconciliation) → completed
//	task_stop     → status stopped
//
// Command-driven test behaviours (also useful for manual operator drills):
//
//	mock:crash          → exit without replying (EOF → broker unknown_crash)
//	mock:slow           → sleep 5s before accepting (RPC timeout → unknown_crash)
//	mock:slow:<ms>      → sleep ms before accepting
//	mock:reject         → explicit JSON-RPC adapter error (broker failed, no crash)
//
// Everything else is accepted and produces a deterministic output line.

const (
	mockDefaultSlowMS = 5000
	mockSessionOne    = "mock-sess-1"
	mockSessionTwo    = "mock-sess-2"
)

type mockAdapter struct{ id string }

func newMockAdapter(pluginID string) *mockAdapter { return &mockAdapter{id: pluginID} }

func (m *mockAdapter) ID() string       { return m.id }
func (m *mockAdapter) Provider() string { return "mock" }
func (m *mockAdapter) Version() string  { return AdapterVersion }
func (m *mockAdapter) Operations() []string {
	return append([]string(nil), c2protocol.Operations()...)
}

func mockSessions() []c2protocol.Session {
	return []c2protocol.Session{
		{ID: mockSessionOne, Target: "mock-host-1.invalid", Session: mockSessionOne, Status: "alive",
			LastSeen: "2026-01-01T00:00:00Z", Provider: "mock", Platform: "linux", Hostname: "mock-host-1", Username: "mock-user", Group: "mock"},
		{ID: mockSessionTwo, Target: "mock-host-2.invalid", Session: mockSessionTwo, Status: "alive",
			LastSeen: "2026-01-01T00:00:00Z", Provider: "mock", Platform: "windows", Hostname: "mock-host-2", Username: "mock-admin", Group: "mock"},
	}
}

func mockListeners() []c2protocol.Listener {
	return []c2protocol.Listener{
		{ID: "mock-listener-http", Target: "mock-host-0.invalid", Address: "mock-listener-http.invalid:8443", Protocol: "http", Status: "mock"},
		{ID: "mock-listener-tcp", Target: "mock-host-0.invalid", Address: "mock-listener-tcp.invalid:9443", Protocol: "tcp", Status: "mock"},
	}
}

func mockOperations() []c2protocol.Operation {
	return []c2protocol.Operation{
		{ID: "mock-op-1", Name: "mock operation", Status: "completed", Target: "mock-host-1.invalid",
			SessionID: mockSessionOne, StartedAt: "2026-01-01T00:00:00Z", CompletedAt: "2026-01-01T00:01:00Z"},
	}
}

func mockSessionByID(id string) (c2protocol.Session, bool) {
	for _, s := range mockSessions() {
		if s.ID == id || s.Session == id || s.Target == id {
			return s, true
		}
	}
	return c2protocol.Session{}, false
}

func mockProviderTaskID(actionID, commandHash string) string {
	return "mock:" + actionID + ":" + commandHash
}

func (m *mockAdapter) Handle(ctx context.Context, method string, params json.RawMessage) (c2protocol.Envelope, *c2protocol.RPCError) {
	switch method {
	case c2protocol.MethodListSessions:
		var p c2protocol.ListParams
		if err := json.Unmarshal(params, &p); err != nil {
			return c2protocol.Envelope{}, invalidParams("list_sessions params are not valid JSON")
		}
		return listEnvelope(p, c2protocol.ListSessionsData{Sessions: limitSlice(mockSessions(), p.Limit)}), nil
	case c2protocol.MethodListListeners:
		var p c2protocol.ListParams
		if err := json.Unmarshal(params, &p); err != nil {
			return c2protocol.Envelope{}, invalidParams("list_listeners params are not valid JSON")
		}
		return listEnvelope(p, c2protocol.ListListenersData{Listeners: limitSlice(mockListeners(), p.Limit)}), nil
	case c2protocol.MethodListOperations:
		var p c2protocol.ListParams
		if err := json.Unmarshal(params, &p); err != nil {
			return c2protocol.Envelope{}, invalidParams("list_operations params are not valid JSON")
		}
		return listEnvelope(p, c2protocol.ListOperationsData{Operations: limitSlice(mockOperations(), p.Limit)}), nil
	case c2protocol.MethodTaskExecute:
		return m.taskExecute(ctx, params)
	case c2protocol.MethodTaskOutput:
		return m.taskOutput(params)
	case c2protocol.MethodTaskStop:
		return m.taskStop(params)
	default:
		return c2protocol.Envelope{}, c2protocol.NewRPCError(c2protocol.CodeMethodNotFound, "method_not_found", "unknown method")
	}
}

func listEnvelope(p c2protocol.ListParams, data any) c2protocol.Envelope {
	raw, _ := json.Marshal(data)
	return c2protocol.Envelope{TaskID: p.PwntermTaskID, ActionID: p.ActionID, Status: c2protocol.StatusOK, Data: raw}
}

func limitSlice[T any](in []T, limit int) []T {
	if limit > 0 && limit < len(in) {
		return append([]T(nil), in[:limit]...)
	}
	return append([]T(nil), in...)
}

func invalidParams(msg string) *c2protocol.RPCError {
	return c2protocol.NewRPCError(c2protocol.CodeInvalidParams, "invalid_params", msg)
}

func (m *mockAdapter) taskExecute(ctx context.Context, params json.RawMessage) (c2protocol.Envelope, *c2protocol.RPCError) {
	var p c2protocol.TaskExecuteParams
	if err := json.Unmarshal(params, &p); err != nil {
		return c2protocol.Envelope{}, invalidParams("task_execute params are not valid JSON")
	}
	if err := c2protocol.ValidateExecute(&p); err != nil {
		return c2protocol.Envelope{}, invalidParams(err.Error())
	}
	session, ok := mockSessionByID(p.SessionID)
	if !ok {
		return c2protocol.Envelope{}, c2protocol.NewRPCError(c2protocol.CodeInvalidParams, "session_not_found",
			"no mock session with id "+c2protocol.SanitizeSingleLine(p.SessionID, 128))
	}
	command := strings.TrimSpace(p.Command)
	switch {
	case command == "mock:crash" || strings.HasPrefix(command, "mock:crash "):
		// Die without a response: the broker has already written the frame
		// and must record unknown_crash / never auto-retry.
		return c2protocol.Envelope{}, &c2protocol.RPCError{Code: c2protocol.CodeInternalError, Message: "simulated crash",
			Data: &c2protocol.ErrorData{ErrorCode: ErrorCodeSimulatedCrash}}
	case command == "mock:slow" || strings.HasPrefix(command, "mock:slow:"):
		ms := mockDefaultSlowMS
		if rest, ok := strings.CutPrefix(command, "mock:slow:"); ok {
			if n, err := strconv.Atoi(strings.TrimSpace(rest)); err == nil && n >= 0 && n <= 60000 {
				ms = n
			}
		}
		select {
		case <-ctx.Done():
			return c2protocol.Envelope{}, c2protocol.NewRPCError(c2protocol.CodeTimeout, "adapter_cancelled", "adapter context cancelled")
		case <-time.After(time.Duration(ms) * time.Millisecond):
		}
	case command == "mock:reject" || strings.HasPrefix(command, "mock:reject "):
		return c2protocol.Envelope{}, c2protocol.NewRPCError(c2protocol.CodeAdapterError, "mock_rejected",
			"mock adapter rejected the command before accepting it")
	}
	acceptedAt := time.Now().UTC().Format(time.RFC3339)
	providerTaskID := mockProviderTaskID(p.ActionID, p.CommandHash)
	data, _ := json.Marshal(c2protocol.TaskExecuteData{
		ProviderTaskID: providerTaskID,
		Status:         c2protocol.StatusAccepted,
		AcceptedAt:     acceptedAt,
		Retryable:      false,
		CommandHash:    p.CommandHash,
		SessionID:      session.ID,
		Target:         session.Target,
	})
	return c2protocol.Envelope{
		TaskID:     p.PwntermTaskID,
		ActionID:   p.ActionID,
		Status:     c2protocol.StatusAccepted,
		AcceptedAt: acceptedAt,
		Data:       data,
	}, nil
}

func mockParseProviderTaskID(providerTaskID, actionID, commandHash string) (string, string, bool) {
	if providerTaskID == "" {
		if actionID == "" || commandHash == "" {
			return "", "", false
		}
		return actionID, commandHash, true
	}
	rest, ok := strings.CutPrefix(providerTaskID, "mock:")
	if !ok {
		return "", "", false
	}
	parts := strings.SplitN(rest, ":", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", false
	}
	if actionID != "" && actionID != parts[0] {
		return "", "", false
	}
	return parts[0], parts[1], true
}

func (m *mockAdapter) taskOutput(params json.RawMessage) (c2protocol.Envelope, *c2protocol.RPCError) {
	var p c2protocol.TaskOutputParams
	if err := json.Unmarshal(params, &p); err != nil {
		return c2protocol.Envelope{}, invalidParams("task_output params are not valid JSON")
	}
	if strings.TrimSpace(p.PwntermTaskID) == "" || strings.TrimSpace(p.ActionID) == "" {
		return c2protocol.Envelope{}, invalidParams("pwntermTaskId and actionId are required")
	}
	actionID, commandHash, ok := mockParseProviderTaskID(p.ProviderTaskID, p.ActionID, p.CommandHash)
	if !ok {
		return c2protocol.Envelope{}, c2protocol.NewRPCError(c2protocol.CodeInvalidParams, "provider_task_not_found",
			"mock task_output needs providerTaskId or actionId+commandHash")
	}
	providerTaskID := mockProviderTaskID(actionID, commandHash)
	completedAt := time.Now().UTC().Format(time.RFC3339)
	output := fmt.Sprintf("[c2-mock] action %s completed; command sha256 %s\n", actionID, commandHash)
	data, _ := json.Marshal(c2protocol.TaskOutputData{
		ProviderTaskID: providerTaskID,
		Status:         c2protocol.StatusCompleted,
		Output:         output,
		CompletedAt:    completedAt,
		Retryable:      false,
	})
	return c2protocol.Envelope{
		TaskID:   p.PwntermTaskID,
		ActionID: p.ActionID,
		Status:   c2protocol.StatusCompleted,
		Data:     data,
	}, nil
}

func (m *mockAdapter) taskStop(params json.RawMessage) (c2protocol.Envelope, *c2protocol.RPCError) {
	var p c2protocol.TaskStopParams
	if err := json.Unmarshal(params, &p); err != nil {
		return c2protocol.Envelope{}, invalidParams("task_stop params are not valid JSON")
	}
	if strings.TrimSpace(p.PwntermTaskID) == "" || strings.TrimSpace(p.ActionID) == "" {
		return c2protocol.Envelope{}, invalidParams("pwntermTaskId and actionId are required")
	}
	if strings.TrimSpace(p.ProviderTaskID) == "" {
		return c2protocol.Envelope{}, c2protocol.NewRPCError(c2protocol.CodeInvalidParams, "provider_task_not_found",
			"mock task_stop requires providerTaskId")
	}
	stoppedAt := time.Now().UTC().Format(time.RFC3339)
	data, _ := json.Marshal(c2protocol.TaskStopData{
		ProviderTaskID: p.ProviderTaskID,
		Status:         c2protocol.StatusStopped,
		StoppedAt:      stoppedAt,
	})
	return c2protocol.Envelope{
		TaskID:   p.PwntermTaskID,
		ActionID: p.ActionID,
		Status:   c2protocol.StatusStopped,
		Data:     data,
	}, nil
}
