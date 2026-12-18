package tools

import (
	"context"
	"encoding/json"
	"testing"
)

func TestAgentToolAttributesResolvedCanonicalRuntimeID(t *testing.T) {
	for _, nodeRef := range []string{"@recon-vps", "rt_recon"} {
		t.Run(nodeRef, func(t *testing.T) {
			fakeFleet := newStubFleetExecutor()
			var got AgentRunRequest
			tool := NewAgentTool(nil, func(_ context.Context, run AgentRunRequest, _ string) (string, error) {
				got = run
				return "collected evidence from the remote target at /tmp/report.txt", nil
			})
			tool.SetFleet(fakeFleet, func() string { return "" })

			args, err := json.Marshal(map[string]any{
				"description": "probe remote host",
				"prompt":      "run the scoped probe",
				"node":        nodeRef,
			})
			if err != nil {
				t.Fatal(err)
			}
			result, err := tool.Call(context.Background(), args, nil, nil, nil, nil)
			if err != nil {
				t.Fatalf("Agent Call: %v", err)
			}
			if result.Error != nil {
				t.Fatalf("Agent result error: %v", result.Error)
			}
			if got.RuntimeID != "rt_recon" {
				t.Fatalf("AgentRunRequest.RuntimeID = %q, want canonical rt_recon", got.RuntimeID)
			}
			if got.Node != "rt_recon" {
				t.Fatalf("AgentRunRequest.Node = %q, want canonical rt_recon", got.Node)
			}
		})
	}
}
