package services

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/expiol/pwnterm/internal/types"
)

// ToolResultImage is a base64 image extracted from a tool's output, ready to be
// rendered as an Anthropic image content block in a tool_result.
type ToolResultImage struct {
	MediaType string
	Data      string
}

// dataImageURIPattern matches a full-string base64 image data URI.
var dataImageURIPattern = regexp.MustCompile(`^data:(image/[a-zA-Z0-9.+_-]+);base64,([A-Za-z0-9+/=\s]+)$`)

// extractToolResultImage returns an image when output is exactly a base64 image
// data URI (for example, a screenshot tool emitting `data:image/png;base64,...`).
// The second return reports whether an image was found.
func extractToolResultImage(output string) (ToolResultImage, bool) {
	trimmed := strings.TrimSpace(output)
	matches := dataImageURIPattern.FindStringSubmatch(trimmed)
	if len(matches) != 3 {
		return ToolResultImage{}, false
	}
	data := strings.Join(strings.Fields(matches[2]), "")
	if data == "" {
		return ToolResultImage{}, false
	}
	return ToolResultImage{MediaType: matches[1], Data: data}, true
}

// ToolUseBlock is the provider-neutral tool call shape consumed by the shared
// execution service.
type ToolUseBlock struct {
	ID         string
	Name       string
	Input      json.RawMessage
	InputError string
}

// ToolBeforeOutcome is returned by BeforeToolExecute (CORE-04 / ROE-05 / TRUST-03).
// It allows write-ahead intent logging, idempotent replay short-circuiting, or
// policy denial at the single shared execution chokepoint.
type ToolBeforeOutcome struct {
	RunID          string
	DenyMessage    string
	CachedResult   *ToolExecutionResult
	IntentEventSeq int64
	AttemptID      string
	Technique      string
	IdempotencyKey string
	InputHash      string
}

// ToolExecutionOptions carries the host-specific pieces needed to execute
// canonical internal/types tools.
type ToolExecutionOptions struct {
	Cwd             string
	Tools           []types.Tool
	CanUseTool      types.CanUseToolFunc
	CheckPermission func(ctx context.Context, toolUseID, toolName string, input json.RawMessage) (*types.PermissionDecision, error)
	// BeforeToolExecute runs after permission approval and immediately before
	// tool.Call, providing the single write-ahead intent & idempotency chokepoint.
	BeforeToolExecute func(ctx context.Context, block ToolUseBlock, tool types.Tool) (*ToolBeforeOutcome, error)
	// AfterToolExecute runs after tool.Call completes (or fails), recording
	// tool_result events, auto-capturing CAS artifacts/attempts, and injecting
	// [ref: attempt=... artifact=...] headers or untrusted data fences.
	AfterToolExecute func(ctx context.Context, block ToolUseBlock, tool types.Tool, before *ToolBeforeOutcome, rawOutput string, result ToolExecutionResult) ToolExecutionResult
	// FenceTargetOutput, when non-nil, wraps model-facing target output. It is
	// applied only to the ToolResultMessage returned to the model; OnResult and
	// durable event content keep the unwrapped value.
	FenceTargetOutput func(toolName, content string) string
	GetAppState       func() any
	SetAppState       types.SetAppStateFunc
	ReadFileState     types.FileStateCache
	Messages          []types.Message
	ParentMessage     *types.Message
	OnProgress        func(progress any)
	OnResult          func(ToolExecutionResult)
	// Background carries the operator's background-request control channel to
	// tools that can detach a running foreground operation (Bash).
	Background *types.BackgroundControl
}

// ToolExecutionResult is emitted once per tool_use block.
type ToolExecutionResult struct {
	ToolUseID  string
	ToolName   string
	ToolInput  json.RawMessage
	Content    string
	Images     []ToolResultImage
	IsError    bool
	Decision   string
	Error      string
	DurationMs int64
}

// DisplayContent is the human-readable projection of a tool result. It keeps
// structured payloads representable in UI, logs, and SDK events without
// requiring callers to inspect image/content-block internals.
func (r ToolExecutionResult) DisplayContent() string {
	return toolResultDisplayContent(r.Content, r.Images)
}

// EvidenceContent is the text projection used by memory and evidence paths.
func (r ToolExecutionResult) EvidenceContent() string {
	return r.DisplayContent()
}

// ToolResultMessage is the package-neutral tool_result message returned by the
// shared executor.
type ToolResultMessage struct {
	Role      string
	ToolUseID string
	Content   string
	Images    []ToolResultImage
	IsError   bool
}

// APIContent returns the provider-facing projection of the tool_result content.
func (m ToolResultMessage) APIContent() any {
	if len(m.Images) == 0 {
		return m.Content
	}
	return toolResultContentBlocks(m)
}

// DisplayContent is the human-readable projection of the tool_result content.
func (m ToolResultMessage) DisplayContent() string {
	return toolResultDisplayContent(m.Content, m.Images)
}

// EvidenceContent is the text projection used by memory and evidence paths.
func (m ToolResultMessage) EvidenceContent() string {
	return m.DisplayContent()
}

// ToolExecutionService is the single execution path for provider tool_use
// blocks across query and future shared callers.
type ToolExecutionService struct{}

// NewToolExecutionService creates a shared tool execution service.
func NewToolExecutionService() *ToolExecutionService {
	return &ToolExecutionService{}
}

// maxParallelTools bounds the fan-out for concurrency-safe tool calls in one
// model turn so a burst of read-only calls does not spawn unbounded goroutines
// or hammer a target with HTTP requests.
const maxParallelTools = 4

// preparedToolUse is a tool call after validation and permission checks.
type preparedToolUse struct {
	block   ToolUseBlock
	tool    types.Tool
	failure *ToolExecutionResult
}

// RunToolUseBatch validates/permission-checks all calls in input order, then
// executes adjacent concurrency-safe calls in parallel. Results and audit
// callbacks are always emitted in the original model tool_use order.
func (s *ToolExecutionService) RunToolUseBatch(ctx context.Context, blocks []ToolUseBlock, options ToolExecutionOptions) []ToolResultMessage {
	results := s.executeToolUseBatch(ctx, blocks, options)
	if options.OnResult != nil {
		for _, result := range results {
			options.OnResult(result)
		}
	}
	messages := make([]ToolResultMessage, 0, len(blocks))
	for i, block := range blocks {
		if i >= len(results) {
			break
		}
		result := results[i]
		content := result.Content
		if options.FenceTargetOutput != nil && content != "" && result.Decision != "skipped" {
			content = options.FenceTargetOutput(block.Name, content)
		}
		messages = append(messages, ToolResultMessage{
			Role:      "user",
			ToolUseID: block.ID,
			Content:   content,
			Images:    result.Images,
			IsError:   result.IsError,
		})
	}
	return messages
}

func (s *ToolExecutionService) executeToolUseBatch(ctx context.Context, blocks []ToolUseBlock, options ToolExecutionOptions) []ToolExecutionResult {
	prepared := make([]preparedToolUse, len(blocks))
	for i, block := range blocks {
		prepared[i] = s.prepareToolUse(ctx, block, options)
	}
	results := make([]ToolExecutionResult, len(blocks))
	for i := 0; i < len(prepared); {
		if prepared[i].failure != nil {
			results[i] = s.executePreparedToolUse(ctx, prepared[i], options)
			i++
			continue
		}
		if !prepared[i].tool.IsConcurrencySafe(prepared[i].block.Input) {
			results[i] = s.executePreparedToolUse(ctx, prepared[i], options)
			i++
			continue
		}
		j := i + 1
		for j < len(prepared) && prepared[j].failure == nil &&
			prepared[j].tool.IsConcurrencySafe(prepared[j].block.Input) {
			j++
		}
		if j-i == 1 {
			results[i] = s.executePreparedToolUse(ctx, prepared[i], options)
			i = j
			continue
		}
		var wg sync.WaitGroup
		sem := make(chan struct{}, maxParallelTools)
		for k := i; k < j; k++ {
			k := k
			wg.Add(1)
			sem <- struct{}{}
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				results[k] = s.executePreparedToolUse(ctx, prepared[k], options)
			}()
		}
		wg.Wait()
		i = j
	}
	return results
}

// RunToolUseBatchForTypes executes tool calls and returns internal/types
// messages for the SDK/query path.
func (s *ToolExecutionService) RunToolUseBatchForTypes(ctx context.Context, blocks []ToolUseBlock, options ToolExecutionOptions) []types.Message {
	resultMessages := s.RunToolUseBatch(ctx, blocks, options)
	out := make([]types.Message, 0, len(resultMessages))
	for _, message := range resultMessages {
		out = append(out, types.Message{
			Role:    message.Role,
			Content: mustMarshalJSONForToolExecution([]map[string]any{toolResultMap(message)}),
		})
	}
	return out
}

func toolResultMap(message ToolResultMessage) map[string]any {
	block := map[string]any{
		"type":        "tool_result",
		"tool_use_id": message.ToolUseID,
	}
	if len(message.Images) > 0 {
		block["content"] = toolResultContentBlocks(message)
	} else {
		block["content"] = message.Content
	}
	if message.IsError {
		block["is_error"] = true
	}
	return block
}

// ToolResultAPIContent returns the value to place in a tool_result content
// field: a plain string when there are no images, or an Anthropic content-block
// array (text + image blocks) when the tool emitted one or more images.
func ToolResultAPIContent(message ToolResultMessage) any {
	return message.APIContent()
}

// toolResultContentBlocks builds an Anthropic content-block array combining the
// text content (when present) with one image block per extracted image.
func toolResultContentBlocks(message ToolResultMessage) []map[string]any {
	blocks := make([]map[string]any, 0, len(message.Images)+1)
	if text := strings.TrimSpace(message.Content); text != "" {
		blocks = append(blocks, map[string]any{"type": "text", "text": message.Content})
	}
	for _, image := range message.Images {
		blocks = append(blocks, map[string]any{
			"type": "image",
			"source": map[string]any{
				"type":       "base64",
				"media_type": image.MediaType,
				"data":       image.Data,
			},
		})
	}
	return blocks
}

func toolResultDisplayContent(content string, images []ToolResultImage) string {
	if len(images) == 0 {
		return content
	}
	types := make([]string, 0, len(images))
	for _, image := range images {
		mediaType := strings.TrimSpace(image.MediaType)
		if mediaType == "" {
			mediaType = "image"
		}
		types = append(types, mediaType)
	}
	if text := strings.TrimSpace(content); text != "" && text != "[image output]" {
		return text + "\n[image output: " + strings.Join(types, ", ") + "]"
	}
	return "[image output: " + strings.Join(types, ", ") + "]"
}

func (s *ToolExecutionService) prepareToolUse(ctx context.Context, block ToolUseBlock, options ToolExecutionOptions) (out preparedToolUse) {
	defer func() {
		if r := recover(); r != nil {
			errText := fmt.Sprintf("internal tool preparation error (%s): %v", block.Name, r)
			out = preparedToolUse{
				block: block,
				failure: &ToolExecutionResult{
					ToolUseID: block.ID,
					ToolName:  block.Name,
					ToolInput: block.Input,
					Content:   TruncateToolResultContent(errText, 0),
					IsError:   true,
					Decision:  "skipped",
					Error:     errText,
				},
			}
		}
	}()
	tool := findCanonicalTool(options.Tools, block.Name)
	if tool == nil {
		errText := fmt.Sprintf("Unknown tool: %s. If this is a specialized/deferred tool, call ToolSearch with its name to load it, then call it on the next turn.", block.Name)
		failure := &ToolExecutionResult{
			ToolUseID: block.ID,
			ToolName:  block.Name,
			ToolInput: block.Input,
			Content:   TruncateToolResultContent(errText, 0),
			IsError:   true,
			Decision:  "skipped",
			Error:     errText,
		}
		return preparedToolUse{block: block, failure: failure}
	}
	if block.InputError != "" {
		failure := &ToolExecutionResult{
			ToolUseID: block.ID,
			ToolName:  block.Name,
			ToolInput: block.Input,
			Content:   TruncateToolResultContent(block.InputError, tool.MaxResultSizeChars()),
			IsError:   true,
			Decision:  "skipped",
			Error:     block.InputError,
		}
		return preparedToolUse{block: block, tool: tool, failure: failure}
	}
	if options.CheckPermission == nil && options.CanUseTool == nil {
		return preparedToolUse{block: block, tool: tool}
	}
	var decision *types.PermissionDecision
	var err error
	if options.CheckPermission != nil {
		decision, err = options.CheckPermission(ctx, block.ID, block.Name, block.Input)
	} else {
		decision, err = options.CanUseTool(ctx, block.Name, block.Input)
	}
	if err != nil {
		failure := &ToolExecutionResult{
			ToolUseID: block.ID,
			ToolName:  block.Name,
			ToolInput: block.Input,
			Content:   TruncateToolResultContent(err.Error(), tool.MaxResultSizeChars()),
			IsError:   true,
			Decision:  "skipped",
			Error:     err.Error(),
		}
		return preparedToolUse{block: block, tool: tool, failure: failure}
	}
	if decision != nil && decision.Behavior == types.PermissionBehaviorDeny {
		message := decision.Message
		if message == "" {
			message = fmt.Sprintf("Permission denied for %s", block.Name)
		}
		failure := &ToolExecutionResult{
			ToolUseID: block.ID,
			ToolName:  block.Name,
			ToolInput: block.Input,
			Content:   TruncateToolResultContent(message, tool.MaxResultSizeChars()),
			IsError:   true,
			Decision:  "skipped",
			Error:     message,
		}
		return preparedToolUse{block: block, tool: tool, failure: failure}
	}
	if decision != nil && decision.UpdatedInput != nil {
		if updatedBytes, merr := json.Marshal(decision.UpdatedInput); merr == nil {
			block.Input = updatedBytes
		}
	}
	return preparedToolUse{block: block, tool: tool}
}

func (s *ToolExecutionService) executePreparedToolUse(ctx context.Context, prepared preparedToolUse, options ToolExecutionOptions) (result ToolExecutionResult) {
	start := time.Now()
	block := prepared.block
	result = ToolExecutionResult{
		ToolUseID: block.ID,
		ToolName:  block.Name,
		ToolInput: block.Input,
		Decision:  "executed",
	}
	defer func() {
		if r := recover(); r != nil {
			errText := fmt.Sprintf("internal tool execution error (%s): %v", block.Name, r)
			result.Content = TruncateToolResultContent(errText, 0)
			result.IsError = true
			result.Error = errText
			result.DurationMs = time.Since(start).Milliseconds()
		}
	}()
	if prepared.failure != nil {
		result = *prepared.failure
		result.DurationMs = time.Since(start).Milliseconds()
		if options.AfterToolExecute != nil {
			result = options.AfterToolExecute(ctx, block, prepared.tool, nil, result.Error, result)
		}
		return result
	}
	tool := prepared.tool

	var beforeOutcome *ToolBeforeOutcome
	if options.BeforeToolExecute != nil {
		bo, berr := options.BeforeToolExecute(ctx, block, tool)
		if berr != nil {
			result.Content = TruncateToolResultContent(berr.Error(), tool.MaxResultSizeChars())
			result.IsError = true
			result.Decision = "skipped"
			result.Error = berr.Error()
			result.DurationMs = time.Since(start).Milliseconds()
			if options.AfterToolExecute != nil {
				result = options.AfterToolExecute(ctx, block, tool, bo, result.Error, result)
			}
			return result
		}
		beforeOutcome = bo
		if bo != nil {
			if bo.DenyMessage != "" {
				result.Content = TruncateToolResultContent(bo.DenyMessage, tool.MaxResultSizeChars())
				result.IsError = true
				result.Decision = "skipped"
				result.Error = bo.DenyMessage
				result.DurationMs = time.Since(start).Milliseconds()
				if options.AfterToolExecute != nil {
					result = options.AfterToolExecute(ctx, block, tool, bo, result.Error, result)
				}
				return result
			}
			if bo.CachedResult != nil {
				cached := *bo.CachedResult
				cached.ToolUseID = block.ID
				cached.ToolName = block.Name
				cached.ToolInput = block.Input
				if cached.Decision == "" {
					cached.Decision = "cached_idempotent"
				}
				if options.AfterToolExecute != nil {
					cached = options.AfterToolExecute(ctx, block, tool, bo, cached.Content, cached)
				}
				return cached
			}
		}
	}

	toolCtx := &types.ToolContext{
		ToolUseId: block.ID,
		Options: types.ToolOptions{
			Cwd:          options.Cwd,
			Tools:        options.Tools,
			QuerySource:  "tool_execution",
			RefreshTools: func() []types.Tool { return options.Tools },
		},
		ReadFileState:  options.ReadFileState,
		GetAppState:    options.GetAppState,
		SetAppState:    options.SetAppState,
		Messages:       options.Messages,
		Background:     options.Background,
		ToolIsReadOnly: tool.IsReadOnly(block.Input),
	}

	onProgress := options.OnProgress
	if onProgress == nil {
		onProgress = func(any) {}
	}

	var rawOutputText string
	toolResult, err := tool.Call(ctx, block.Input, toolCtx, options.CanUseTool, options.ParentMessage, onProgress)
	if err != nil {
		rawOutputText = err.Error()
		result.Content = TruncateToolResultContent(err.Error(), tool.MaxResultSizeChars())
		result.IsError = true
		result.Error = err.Error()
		result.DurationMs = time.Since(start).Milliseconds()
		if options.AfterToolExecute != nil {
			result = options.AfterToolExecute(ctx, block, tool, beforeOutcome, rawOutputText, result)
		}
		return result
	}
	if toolResult != nil && toolResult.Error != nil {
		if toolResult.Output != nil {
			rawOutputText = fmt.Sprintf("%v", toolResult.Output)
		}
		result.Content = FormatFailedToolResultContent(toolResult.Output, toolResult.Error, tool.MaxResultSizeChars())
		result.IsError = true
		result.Error = toolResult.Error.Error()
		result.DurationMs = time.Since(start).Milliseconds()
		if options.AfterToolExecute != nil {
			result = options.AfterToolExecute(ctx, block, tool, beforeOutcome, rawOutputText, result)
		}
		return result
	}
	if toolResult != nil && toolResult.Output != nil {
		outputText := fmt.Sprintf("%v", toolResult.Output)
		rawOutputText = outputText
		if image, ok := extractToolResultImage(outputText); ok {
			result.Images = []ToolResultImage{image}
			result.Content = "[image output]"
		} else {
			result.Content = TruncateToolResultContent(outputText, tool.MaxResultSizeChars())
		}
	}
	result.DurationMs = time.Since(start).Milliseconds()
	if options.AfterToolExecute != nil {
		result = options.AfterToolExecute(ctx, block, tool, beforeOutcome, rawOutputText, result)
	}
	return result
}

func findCanonicalTool(tools []types.Tool, name string) types.Tool {
	for _, tool := range tools {
		if tool.Name() == name {
			return tool
		}
		for _, alias := range tool.Aliases() {
			if alias == name {
				return tool
			}
		}
	}
	return nil
}

func mustMarshalJSONForToolExecution(value any) json.RawMessage {
	data, err := json.Marshal(value)
	if err != nil {
		return json.RawMessage(`null`)
	}
	return data
}
