package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
)

const (
	toolOASTAllocate = "oast_allocate"
	toolOASTPoll     = "oast_poll"
)

// NewOASTTools builds the task-scoped HMAC-signed out-of-band callback tools
// (oast_allocate and oast_poll).
func NewOASTTools(set *platformToolset) []types.Tool {
	if set == nil {
		return nil
	}
	return []types.Tool{
		newOASTAllocateTool(set),
		newOASTPollTool(set),
	}
}

type oastAllocateTool struct {
	*BaseTool
	set *platformToolset
}

func newOASTAllocateTool(set *platformToolset) *oastAllocateTool {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"task_id":     map[string]any{"type": "string", "description": "optional task id (defaults to bound task)"},
			"finding_id":  map[string]any{"type": "string", "description": "optional candidate finding id in this task to bind the callback interaction to"},
			"label":       map[string]any{"type": "string", "description": "short label describing where this callback URL is injected"},
			"ttl_seconds": map[string]any{"type": "integer", "description": "callback validity window in seconds (default 300, max 3600; callbacks after expiry are flagged late=true)"},
			"bind_addr":   map[string]any{"type": "string", "description": "optional local bind host:port (default 127.0.0.1:0, reusing the task's active loopback receiver)"},
		},
		"additionalProperties": false,
	}
	return &oastAllocateTool{
		BaseTool: newPlatformBase(toolOASTAllocate,
			"Allocate a task-scoped HMAC-SHA256 signed out-of-band HTTP callback URL (/cb/<token>/<sig16>) on a local raw-wire TCP listener. "+
				"Use this to verify blind/async callbacks (webhooks, blind SSRF in lab environments) deterministically via oast_poll and run_oracle(oracle=\"oast-callback\").",
			schema),
		set: set,
	}
}

func (t *oastAllocateTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	if t == nil || t.set == nil || t.set.service == nil {
		return nil, fmt.Errorf("workspace is not available")
	}
	var in struct {
		TaskID     string `json:"task_id"`
		FindingID  string `json:"finding_id"`
		Label      string `json:"label"`
		TTLSeconds int    `json:"ttl_seconds"`
		BindAddr   string `json:"bind_addr"`
	}
	if len(bytes.TrimSpace(args)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(args))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&in); err != nil {
			return nil, fmt.Errorf("invalid oast_allocate input: %w", err)
		}
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			return nil, fmt.Errorf("invalid oast_allocate input: unexpected trailing content")
		}
	}
	if in.TTLSeconds < 0 || in.TTLSeconds > 3600 {
		return nil, fmt.Errorf("ttl_seconds must be between 1 and 3600")
	}
	taskID, err := t.set.resolveTask(in.TaskID)
	if err != nil {
		return nil, err
	}
	store := t.set.service.Store()
	item, err := store.AllocateOASTInteraction(ctx, platform.AllocateOASTInput{
		TaskID:     taskID,
		FindingID:  in.FindingID,
		Label:      in.Label,
		TTLSeconds: in.TTLSeconds,
		BindAddr:   in.BindAddr,
	})
	if err != nil {
		return nil, err
	}

	_, _ = t.set.service.RecordActivity(ctx, platform.Activity{
		TaskID: item.TaskID,
		Kind:   platform.ActivityTool,
		Title:  "OAST callback allocated: " + item.ID,
		Detail: item.CallbackPath,
		Payload: map[string]any{
			"interactionId": item.ID,
			"findingId":     item.FindingID,
			"listenAddr":    item.ListenAddr,
			"expiresAt":     item.ExpiresAt.Format(time.RFC3339),
		},
	})

	out := map[string]any{
		"interaction_id": item.ID,
		"task_id":        item.TaskID,
		"finding_id":     item.FindingID,
		"callback_url":   item.CallbackURL,
		"callback_path":  item.CallbackPath,
		"listen_addr":    item.ListenAddr,
		"token":          item.Token,
		"label":          item.Label,
		"status":         item.Status,
		"expires_at":     item.ExpiresAt.Format(time.RFC3339),
		"created_at":     item.CreatedAt.Format(time.RFC3339),
	}
	pretty, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, err
	}
	return &types.ToolResult{Output: string(pretty), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
}

type oastPollTool struct {
	*BaseTool
	set *platformToolset
}

func newOASTPollTool(set *platformToolset) *oastPollTool {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"task_id":        map[string]any{"type": "string", "description": "optional task id (defaults to bound task)"},
			"interaction_id": map[string]any{"type": "string", "description": "interaction id from oast_allocate (omit to list all task interactions and recent events)"},
			"wait_seconds":   map[string]any{"type": "integer", "description": "seconds to wait for a callback if none has arrived yet (0..30, default 0)"},
		},
		"additionalProperties": false,
	}
	return &oastPollTool{
		BaseTool: newReadOnlyPlatformBase(toolOASTPoll,
			"Poll recorded HMAC-verified out-of-band HTTP callback events for an oast_allocate interaction (or list all interactions for the current task). "+
				"Authorization and Cookie headers are redacted in summaries; full raw wire bytes are stored in CAS blobs.",
			schema),
		set: set,
	}
}

func (t *oastPollTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	if t == nil || t.set == nil || t.set.service == nil {
		return nil, fmt.Errorf("workspace is not available")
	}
	var in struct {
		TaskID        string `json:"task_id"`
		InteractionID string `json:"interaction_id"`
		WaitSeconds   int    `json:"wait_seconds"`
	}
	if len(bytes.TrimSpace(args)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(args))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&in); err != nil {
			return nil, fmt.Errorf("invalid oast_poll input: %w", err)
		}
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			return nil, fmt.Errorf("invalid oast_poll input: unexpected trailing content")
		}
	}
	if in.WaitSeconds < 0 || in.WaitSeconds > 30 {
		return nil, fmt.Errorf("wait_seconds must be between 0 and 30")
	}
	taskID, err := t.set.resolveTask(in.TaskID)
	if err != nil {
		return nil, err
	}
	store := t.set.service.Store()
	task, err := store.GetTask(ctx, taskID)
	if err != nil {
		return nil, err
	}
	taskID = task.ID

	if strings.TrimSpace(in.InteractionID) == "" {
		interactions, ierr := store.ListOASTInteractions(ctx, taskID, 50)
		if ierr != nil {
			return nil, ierr
		}
		events, eerr := store.ListOASTEvents(ctx, taskID, "")
		if eerr != nil {
			return nil, eerr
		}
		out := map[string]any{
			"task_id":      taskID,
			"interactions": interactions,
			"events":       events,
			"event_count":  len(events),
		}
		pretty, merr := json.MarshalIndent(out, "", "  ")
		if merr != nil {
			return nil, merr
		}
		return &types.ToolResult{Output: string(pretty), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
	}

	interaction, events, err := store.PollOASTEvents(ctx, taskID, in.InteractionID, time.Duration(in.WaitSeconds)*time.Second)
	if err != nil {
		return nil, err
	}
	lateCount := 0
	verifiedCount := 0
	for _, ev := range events {
		if ev.HMACValid {
			verifiedCount++
		}
		if ev.Late {
			lateCount++
		}
	}
	out := map[string]any{
		"task_id":             taskID,
		"interaction":         interaction,
		"events":              events,
		"event_count":         len(events),
		"hmac_verified_count": verifiedCount,
		"late_count":          lateCount,
	}
	pretty, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, err
	}
	return &types.ToolResult{Output: string(pretty), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
}
