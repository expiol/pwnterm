package hooks

import (
	"context"
	"errors"
	"testing"
)

func TestRegistryExecuteRunsRegisteredHandlers(t *testing.T) {
	reg := NewRegistry()
	calls := 0
	reg.Register(HookEventStop, func(ctx context.Context, in HookInput) (HookOutput, error) {
		calls++
		return HookOutput{Continue: true}, nil
	})

	outputs, err := reg.Execute(context.Background(), HookInput{EventName: HookEventStop})
	if err != nil {
		t.Fatalf("Execute err: %v", err)
	}
	if calls != 1 || len(outputs) != 1 {
		t.Fatalf("calls=%d outputs=%d, want 1/1", calls, len(outputs))
	}
}

func TestRegistryExecuteNoHandlersReturnsNil(t *testing.T) {
	reg := NewRegistry()
	outputs, err := reg.Execute(context.Background(), HookInput{EventName: HookEventStop})
	if err != nil || outputs != nil {
		t.Fatalf("empty registry: outputs=%v err=%v", outputs, err)
	}
}

func TestRegistryExecuteStopsAtFirstBlock(t *testing.T) {
	reg := NewRegistry()
	second := false
	reg.Register(HookEventStop, func(ctx context.Context, in HookInput) (HookOutput, error) {
		return HookOutput{Decision: "block", Reason: "not done"}, nil
	})
	reg.Register(HookEventStop, func(ctx context.Context, in HookInput) (HookOutput, error) {
		second = true
		return HookOutput{Continue: true}, nil
	})

	outputs, err := reg.Execute(context.Background(), HookInput{EventName: HookEventStop})
	if err != nil {
		t.Fatalf("Execute err: %v", err)
	}
	if second {
		t.Fatal("second handler should not run after a block")
	}
	if len(outputs) != 1 || outputs[0].Decision != "block" {
		t.Fatalf("outputs = %+v, want single block", outputs)
	}
}

func TestRegistryExecutePropagatesHandlerError(t *testing.T) {
	reg := NewRegistry()
	reg.Register(HookEventStop, func(ctx context.Context, in HookInput) (HookOutput, error) {
		return HookOutput{}, errors.New("boom")
	})
	if _, err := reg.Execute(context.Background(), HookInput{EventName: HookEventStop}); err == nil {
		t.Fatal("expected error to propagate")
	}
}

func TestRegistryDisableSkipsExecution(t *testing.T) {
	reg := NewRegistry()
	called := false
	reg.Register(HookEventStop, func(ctx context.Context, in HookInput) (HookOutput, error) {
		called = true
		return HookOutput{}, nil
	})
	reg.Disable()
	outputs, err := reg.Execute(context.Background(), HookInput{EventName: HookEventStop})
	if err != nil || outputs != nil || called {
		t.Fatalf("disabled registry ran handler: called=%v outputs=%v err=%v", called, outputs, err)
	}
	reg.Enable()
	if _, err := reg.Execute(context.Background(), HookInput{EventName: HookEventStop}); err != nil {
		t.Fatalf("re-enabled Execute err: %v", err)
	}
	if !called {
		t.Fatal("handler should run once re-enabled")
	}
}

func TestUnregisterRemovesHandlers(t *testing.T) {
	reg := NewRegistry()
	reg.Register(HookEventStop, func(ctx context.Context, in HookInput) (HookOutput, error) {
		return HookOutput{Decision: "block"}, nil
	})
	reg.Unregister(HookEventStop)
	outputs, err := reg.Execute(context.Background(), HookInput{EventName: HookEventStop})
	if err != nil || len(outputs) != 0 {
		t.Fatalf("after unregister: outputs=%v err=%v", outputs, err)
	}
}

func TestIsHookEvent(t *testing.T) {
	if !IsHookEvent(string(HookEventStop)) {
		t.Error("Stop should be a valid hook event")
	}
	if IsHookEvent("NotAnEvent") {
		t.Error("unknown event should be invalid")
	}
}

func TestPermissionCheckHookBlocksDangerousBash(t *testing.T) {
	out, err := PermissionCheckHook(context.Background(), HookInput{
		EventName: HookEventPreToolUse,
		ToolName:  "Bash",
		ToolInput: map[string]any{"command": "rm -rf /tmp/x"},
	})
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if out.Decision != "block" {
		t.Fatalf("dangerous bash decision = %q, want block", out.Decision)
	}
}

func TestPermissionCheckHookAllowsBenignBash(t *testing.T) {
	out, err := PermissionCheckHook(context.Background(), HookInput{
		EventName: HookEventPreToolUse,
		ToolName:  "Bash",
		ToolInput: map[string]any{"command": "ls -la"},
	})
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if !out.Continue {
		t.Fatalf("benign bash Continue = false, want true")
	}
}
