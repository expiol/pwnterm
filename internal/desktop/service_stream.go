package desktop

import (
	"autopentest-go/internal/constants"
	"autopentest-go/internal/hooks"
	"autopentest-go/internal/memory"
	"autopentest-go/internal/query"
	"autopentest-go/internal/services"
	"autopentest-go/internal/state"
	"autopentest-go/internal/tools"
	"autopentest-go/internal/types"
	"autopentest-go/pkg/api"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

func (a *Service) runStreamTurn(ctx context.Context, sessionID, turnID, prompt string, attachments []ChatAttachment) (*ChatMessage, error) {
	start := time.Now()
	settings := a.GetSettings()
	mode, modelPrompt := parseDesktopPromptMode(prompt)
	registry := tools.NewToolRegistry()
	a.registerMCPTools(registry)
	registry.Register(tools.NewAgentTool(a.taskManager, a.newSubAgentRunner(turnID)))
	registry.Register(tools.NewTaskGetTool(a.taskManager))
	registry.Register(tools.NewAskUserQuestionTool(a.newUserQuestionAsker(sessionID, turnID)))
	registry.Register(tools.NewEnterPlanModeTool(a))
	registry.Register(tools.NewExitPlanModeTool(a))
	registry.Register(tools.NewEnterWorktreeTool(a.worktreeMgr, a))
	registry.Register(tools.NewExitWorktreeTool(a.worktreeMgr, a))
	registry.Register(tools.NewSendMessageTool(a.teammateBus))
	registry.Register(tools.NewTeamCreateTool(a.taskManager, a.teamManager, a.teammateBus, a.newSubAgentRunner(turnID)))
	registry.Register(tools.NewTeamDeleteTool(a.taskManager, a.teamManager))
	registry.Register(tools.NewCronCreateTool(a.cronScheduler))
	registry.Register(tools.NewCronDeleteTool(a.cronScheduler))
	registry.Register(tools.NewCronListTool(a.cronScheduler))
	registry.Register(tools.NewSyntheticOutputTool())
	client := api.NewClient(api.Config{
		Provider: settings.Provider,
		APIKey:   settings.APIKey,
		BaseURL:  settings.BaseURL,
	})

	preparedAttachments, attachmentBlocks, attachmentText, err := prepareChatAttachments(settings, attachments)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(modelPrompt) == "" && len(preparedAttachments) > 0 {
		modelPrompt = "请分析我上传的文件。"
	}
	displayPrompt := prompt
	if strings.TrimSpace(displayPrompt) == "" {
		displayPrompt = modelPrompt
	}
	displayPrompt = appendAttachmentDisplaySummary(displayPrompt, preparedAttachments)
	modelText := modelPrompt
	if attachmentSummary := attachmentModelSummary(preparedAttachments); attachmentSummary != "" {
		modelText = strings.TrimSpace(modelText + "\n\n" + attachmentSummary)
	}
	if attachmentText != "" {
		modelText = strings.TrimSpace(modelText + "\n\n" + attachmentText)
	}
	historyText := modelText
	if strings.TrimSpace(historyText) == "" {
		historyText = displayPrompt
	}

	userMessage := api.Message{
		Role: "user",
		Content: []api.ContentBlock{
			{Type: "text", Text: modelText},
		},
	}
	userMessage.Content = append(userMessage.Content, attachmentBlocks...)
	historyMessage := api.Message{
		Role: "user",
		Content: []api.ContentBlock{
			{Type: "text", Text: historyText},
		},
	}

	if a.memory == nil {
		return nil, fmt.Errorf("memory manager is not configured")
	}
	var messages []api.Message
	sessionID, messages, err = a.memory.BeginUserTurnForSession(sessionID, historyMessage, userMessage)
	if err != nil {
		return nil, err
	}
	rules, _ := a.memory.LoadRules(ctx, memory.RuleLoadRequest{
		Cwd:         settings.Cwd,
		TokenBudget: 2000,
	})
	run, runErr := a.memory.StartTaskRun(ctx, memory.StartRunRequest{
		SessionID: sessionID,
		TurnID:    turnID,
		Goal:      historyText,
		Cwd:       settings.Cwd,
		Mode:      mode.Name,
	})
	if runErr == nil {
		_ = a.memory.AddRunObservation(ctx, run.ID, memory.RunObservation{
			Type: memory.ObservationUserRequest,
			Role: "user",
			Text: historyText,
		})
	}
	if a.consumeInternalTurn(turnID) {
		if injected := a.drainPendingInjectedMessages(sessionID); len(injected) > 0 {
			messages = append(messages, injected...)
		}
	}

	a.emitChatEventForSession(sessionID, ChatMessage{
		Type:      "message",
		ID:        turnID + "-user",
		TurnID:    turnID,
		Role:      "user",
		Content:   displayPrompt,
		Timestamp: time.Now().UnixMilli(),
	})

	budget := newStreamTurnBudget(settings)
	if budget.Mode() == maxTurnsModeAuto {
		a.emitChatEventForSession(sessionID, ChatMessage{
			Type:      "system",
			ID:        turnID + "-turn-budget",
			TurnID:    turnID,
			Role:      "system",
			Content:   "工具轮次：实时自适应判断，按任务进展决定是否继续调用工具。",
			Phase:     "planning",
			Timestamp: time.Now().UnixMilli(),
		})
	}

	for turn := 0; budget.CanContinue(turn); turn++ {
		settings = a.GetSettings()
		assistantID := fmt.Sprintf("%s-assistant-%d", turnID, turn)
		var text strings.Builder
		var toolBlocks []api.ContentBlock
		stopReason := ""
		a.emitChatEventForSession(sessionID, ChatMessage{
			Type:      "assistant_start",
			ID:        assistantID,
			TurnID:    turnID,
			Role:      "assistant",
			Phase:     fmt.Sprintf("turn-%d", turn+1),
			Mode:      mode.Name,
			Timestamp: time.Now().UnixMilli(),
		})

		var compacted bool
		messages, compacted, err = a.compactMessagesIfNeeded(ctx, sessionID, messages, settings, mode)
		if err != nil {
			return nil, err
		}
		if injectedHints := a.drainQueuedHints(ctx, sessionID, run.ID); len(injectedHints) > 0 {
			messages = append(messages, injectedHints...)
		}
		preparedMessages, _ := a.prepareModelContext(ctx, sessionID, run.ID, historyText, messages, rules, settings, mode)
		req := api.MessageRequest{
			Model:     settings.Model,
			MaxTokens: 4096,
			Messages:  preparedMessages,
			System:    a.desktopSystemPrompt(settings, mode),
			Tools:     desktopToolsForAPI(registry.List(), settings.Cwd),
		}

		err := client.StreamChunks(ctx, req, func(chunk api.StreamChunk) error {
			switch chunk.Type {
			case "text_delta":
				if chunk.Text == "" {
					return nil
				}
				text.WriteString(chunk.Text)
				a.emitChatEventForSession(sessionID, ChatMessage{
					Type:      "delta",
					ID:        assistantID,
					TurnID:    turnID,
					Role:      "assistant",
					Content:   chunk.Text,
					Timestamp: time.Now().UnixMilli(),
				})
			case "tool_use":
				block := api.ContentBlock{
					Type:  "tool_use",
					ID:    chunk.ToolID,
					Name:  chunk.ToolName,
					Input: chunk.ToolInput,
				}
				toolBlocks = append(toolBlocks, block)
				a.observeToolCall(ctx, run.ID, chunk.ToolName, chunk.ToolInput)
				a.emitChatEventForSession(sessionID, ChatMessage{
					Type:      "tool_call",
					ID:        fmt.Sprintf("%s-tool-call-%s", turnID, chunk.ToolID),
					TurnID:    turnID,
					Role:      "assistant",
					ToolName:  chunk.ToolName,
					ToolUseID: chunk.ToolID,
					ToolInput: string(chunk.ToolInput),
					Content:   fmt.Sprintf("Calling %s", chunk.ToolName),
					Phase:     fmt.Sprintf("turn-%d", turn+1),
					Timestamp: time.Now().UnixMilli(),
				})
			case "stop":
				if chunk.StopReason != "" {
					stopReason = chunk.StopReason
				}
			}
			return nil
		})
		if normalized := normalizeStreamError(ctx, err); normalized != nil && services.IsContextTooLongError(normalized) && !compacted {
			messages, _, err = a.forceCompactMessages(ctx, sessionID, messages, settings, mode)
			if err != nil {
				return nil, err
			}
			if injectedHints := a.drainQueuedHints(ctx, sessionID, run.ID); len(injectedHints) > 0 {
				messages = append(messages, injectedHints...)
			}
			preparedMessages, _ = a.prepareModelContext(ctx, sessionID, run.ID, historyText, messages, rules, settings, mode)
			req.Messages = preparedMessages
			text.Reset()
			toolBlocks = nil
			stopReason = ""
			err = client.StreamChunks(ctx, req, func(chunk api.StreamChunk) error {
				switch chunk.Type {
				case "text_delta":
					if chunk.Text == "" {
						return nil
					}
					text.WriteString(chunk.Text)
					a.emitChatEventForSession(sessionID, ChatMessage{
						Type:      "delta",
						ID:        assistantID,
						TurnID:    turnID,
						Role:      "assistant",
						Content:   chunk.Text,
						Timestamp: time.Now().UnixMilli(),
					})
				case "tool_use":
					block := api.ContentBlock{
						Type:  "tool_use",
						ID:    chunk.ToolID,
						Name:  chunk.ToolName,
						Input: chunk.ToolInput,
					}
					toolBlocks = append(toolBlocks, block)
					a.observeToolCall(ctx, run.ID, chunk.ToolName, chunk.ToolInput)
					a.emitChatEventForSession(sessionID, ChatMessage{
						Type:      "tool_call",
						ID:        fmt.Sprintf("%s-tool-call-%s", turnID, chunk.ToolID),
						TurnID:    turnID,
						Role:      "assistant",
						ToolName:  chunk.ToolName,
						ToolUseID: chunk.ToolID,
						ToolInput: string(chunk.ToolInput),
						Content:   fmt.Sprintf("Calling %s", chunk.ToolName),
						Phase:     fmt.Sprintf("turn-%d", turn+1),
						Timestamp: time.Now().UnixMilli(),
					})
				case "stop":
					if chunk.StopReason != "" {
						stopReason = chunk.StopReason
					}
				}
				return nil
			})
		}
		if err := normalizeStreamError(ctx, err); err != nil {
			return nil, err
		}

		assistantBlocks := make([]api.ContentBlock, 0, 1+len(toolBlocks))
		if text.Len() > 0 {
			assistantBlocks = append(assistantBlocks, api.ContentBlock{Type: "text", Text: text.String()})
		}
		assistantBlocks = append(assistantBlocks, toolBlocks...)
		usage := a.recordEstimatedTokenUsage(sessionID, turnID, settings, req, assistantBlocks)
		if len(assistantBlocks) > 0 {
			assistantMsg := api.Message{Role: "assistant", Content: assistantBlocks}
			messages = append(messages, assistantMsg)
			_ = a.memory.AppendAPIMessagesForSession(sessionID, assistantMsg)
		}
		if strings.TrimSpace(text.String()) != "" {
			_ = a.memory.AddRunObservation(ctx, run.ID, memory.RunObservation{
				Type: memory.ObservationAssistantText,
				Role: "assistant",
				Text: text.String(),
			})
		}

		if len(toolBlocks) == 0 {
			if a.shouldContinueForStopHook(ctx, sessionID, turnID, &messages) {
				continue
			}
			a.completeRunAndGenerateMemories(ctx, sessionID, run.ID, text.String(), rules, settings.Cwd)
			return &ChatMessage{
				Type:      "result",
				ID:        turnID + "-result",
				TurnID:    turnID,
				Role:      "system",
				Content:   streamResultSummary(turn+1, stopReason),
				Phase:     "done",
				Duration:  time.Since(start).Milliseconds(),
				Timestamp: time.Now().UnixMilli(),
				Usage:     &usage,
			}, nil
		}

		toolMessages := a.runStreamToolUseBatch(ctx, sessionID, turnID, run.ID, registry, toolBlocks)
		messages = append(messages, toolMessages...)
		_ = a.memory.AppendAPIMessagesForSession(sessionID, toolMessages...)
	}

	messages, _, err = a.compactMessagesIfNeeded(ctx, sessionID, messages, settings, mode)
	if err != nil {
		return nil, err
	}
	limitText := budget.FinalInstruction()
	finalMessages := append([]api.Message(nil), messages...)
	if injectedHints := a.drainQueuedHints(ctx, sessionID, run.ID); len(injectedHints) > 0 {
		messages = append(messages, injectedHints...)
		finalMessages = append(finalMessages, injectedHints...)
	}
	finalMessages = append(finalMessages, api.Message{
		Role: "user",
		Content: []api.ContentBlock{
			{Type: "text", Text: limitText},
		},
	})
	finalMessages, _ = a.prepareModelContext(ctx, sessionID, run.ID, historyText+"\n"+limitText, finalMessages, rules, settings, mode)

	assistantID := fmt.Sprintf("%s-assistant-final", turnID)
	var text strings.Builder
	stopReason := "tool_limit"
	a.emitChatEventForSession(sessionID, ChatMessage{
		Type:      "assistant_start",
		ID:        assistantID,
		TurnID:    turnID,
		Role:      "assistant",
		Phase:     "final",
		Mode:      mode.Name,
		Timestamp: time.Now().UnixMilli(),
	})

	req := api.MessageRequest{
		Model:     settings.Model,
		MaxTokens: 4096,
		Messages:  finalMessages,
		System:    a.desktopSystemPrompt(settings, mode),
	}
	err = client.StreamChunks(ctx, req, func(chunk api.StreamChunk) error {
		switch chunk.Type {
		case "text_delta":
			if chunk.Text == "" {
				return nil
			}
			text.WriteString(chunk.Text)
			a.emitChatEventForSession(sessionID, ChatMessage{
				Type:      "delta",
				ID:        assistantID,
				TurnID:    turnID,
				Role:      "assistant",
				Content:   chunk.Text,
				Timestamp: time.Now().UnixMilli(),
			})
		case "stop":
			if chunk.StopReason != "" {
				stopReason = chunk.StopReason
			}
		}
		return nil
	})
	if err := normalizeStreamError(ctx, err); err != nil {
		return nil, err
	}

	if strings.TrimSpace(text.String()) == "" && ctx.Err() == nil {
		response, fallbackErr := client.CreateMessage(ctx, api.MessageRequest{
			Model:     settings.Model,
			MaxTokens: 4096,
			Messages:  finalMessages,
			System:    a.desktopSystemPrompt(settings, mode),
		})
		if fallbackErr == nil {
			if response.StopReason != "" {
				stopReason = response.StopReason
			}
			text.WriteString(responseText(response))
		}
	}

	finalText := text.String()
	finalBlocks := []api.ContentBlock{}
	if strings.TrimSpace(finalText) != "" {
		finalBlocks = append(finalBlocks, api.ContentBlock{Type: "text", Text: finalText})
		assistantMsg := api.Message{
			Role: "assistant",
			Content: []api.ContentBlock{
				{Type: "text", Text: finalText},
			},
		}
		_ = a.memory.AppendAPIMessagesForSession(sessionID, assistantMsg)
		_ = a.memory.AddRunObservation(ctx, run.ID, memory.RunObservation{
			Type: memory.ObservationAssistantText,
			Role: "assistant",
			Text: finalText,
		})
		a.emitChatEventForSession(sessionID, ChatMessage{
			Type:      "message",
			ID:        assistantID,
			TurnID:    turnID,
			Role:      "assistant",
			Content:   finalText,
			Timestamp: time.Now().UnixMilli(),
		})
	}
	a.completeRunAndGenerateMemories(ctx, sessionID, run.ID, finalText, rules, settings.Cwd)
	usage := a.recordEstimatedTokenUsage(sessionID, turnID, settings, req, finalBlocks)

	summary := fmt.Sprintf("验证完成：%d 轮 · %s", budget.MaxTurns(), budget.LimitSummary())
	if strings.TrimSpace(finalText) != "" {
		summary += "，已基于现有结果总结"
	} else {
		summary += "，模型未返回最终文本"
	}
	if stopReason != "" && stopReason != "end_turn" && stopReason != "stop" {
		summary = fmt.Sprintf("%s · %s", summary, stopReason)
	}
	return &ChatMessage{
		Type:      "result",
		ID:        turnID + "-result",
		TurnID:    turnID,
		Role:      "system",
		Content:   summary,
		Phase:     "done",
		Duration:  time.Since(start).Milliseconds(),
		Timestamp: time.Now().UnixMilli(),
		Usage:     &usage,
	}, nil
}

func (a *Service) shouldContinueForStopHook(ctx context.Context, sessionID, turnID string, messages *[]api.Message) bool {
	a.mu.Lock()
	registry := a.hookRegistry
	a.mu.Unlock()
	if registry == nil {
		return false
	}
	outputs, err := registry.Execute(ctx, hooks.HookInput{
		EventName: hooks.HookEventStop,
		SessionID: sessionID,
		Message:   transcriptFromAPIMessages(*messages),
		Cwd:       a.GetSettings().Cwd,
	})
	if err != nil {
		a.emitChatEventForSession(sessionID, ChatMessage{
			Type:      "error",
			ID:        turnID + "-stop-hook-error",
			TurnID:    turnID,
			Role:      "system",
			Content:   err.Error(),
			Timestamp: time.Now().UnixMilli(),
		})
		return false
	}
	for _, hookOutput := range outputs {
		if hookOutput.Decision != "block" {
			continue
		}
		prompt := strings.TrimSpace(hookOutput.SystemMessage)
		if prompt == "" {
			prompt = "Stop hook blocked completion. Continue working until the stop condition is satisfied."
		}
		userMsg := api.Message{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: prompt}}}
		*messages = append(*messages, userMsg)
		_ = a.memory.AppendAPIMessagesForSession(sessionID, userMsg)
		a.emitChatEventForSession(sessionID, ChatMessage{
			Type:      "system",
			ID:        fmt.Sprintf("%s-stop-blocked-%d", turnID, time.Now().UnixNano()),
			TurnID:    turnID,
			Role:      "system",
			Content:   hookOutput.Reason,
			Phase:     "goal",
			Timestamp: time.Now().UnixMilli(),
		})
		return true
	}
	return false
}

func (a *Service) prepareModelContext(ctx context.Context, sessionID, runID, query string, messages []api.Message, rules memory.RuleBundle, settings AppSettings, mode desktopPromptMode) ([]api.Message, memory.ContextBundle) {
	if a.memory == nil {
		return messages, memory.ContextBundle{}
	}
	digest, _ := a.memory.BuildRunDigest(ctx, runID)
	prepared, err := a.memory.PrepareContext(ctx, memory.PrepareContextRequest{
		SessionID: sessionID,
		Query:     query,
		Cwd:       settings.Cwd,
		Mode:      mode.Name,
		Goal:      query,
		Messages:  messages,
		Budget:    streamMemoryBudget(settings),
		Rules:     rules,
		RunDigest: digest,
	})
	if err != nil {
		return messages, memory.ContextBundle{SessionID: sessionID, Degraded: true, DegradedReason: err.Error()}
	}
	return prepared.Messages, prepared.Context
}

func (a *Service) drainQueuedHints(ctx context.Context, sessionID, runID string) []api.Message {
	hints := a.drainStreamHints(sessionID)
	if len(hints) == 0 {
		return nil
	}
	settings := a.GetSettings()
	messages := make([]api.Message, 0, len(hints))
	for _, hint := range hints {
		text := strings.TrimSpace(hint.Prompt)
		if text == "" && len(hint.Attachments) == 0 {
			continue
		}
		preparedAttachments, attachmentBlocks, attachmentText, err := prepareChatAttachments(settings, hint.Attachments)
		if err != nil {
			a.emitChatEventForSession(sessionID, ChatMessage{
				Type:      "error",
				ID:        hint.TurnID + "-hint-error",
				TurnID:    hint.TurnID,
				Role:      "system",
				Content:   err.Error(),
				Timestamp: time.Now().UnixMilli(),
			})
			preparedAttachments = nil
			attachmentBlocks = nil
			attachmentText = ""
		}
		if strings.TrimSpace(text) == "" && len(preparedAttachments) > 0 {
			text = "请结合我刚补充的文件继续当前工作。"
		}
		modelText := strings.TrimSpace("运行中补充提示，请在当前任务中采纳，不要作为新的独立用户请求重复执行：\n" + text)
		if attachmentSummary := attachmentModelSummary(preparedAttachments); attachmentSummary != "" {
			modelText = strings.TrimSpace(modelText + "\n\n" + attachmentSummary)
		}
		if attachmentText != "" {
			modelText = strings.TrimSpace(modelText + "\n\n" + attachmentText)
		}
		message := api.Message{
			Role: "user",
			Content: []api.ContentBlock{
				{Type: "text", Text: modelText},
			},
		}
		message.Content = append(message.Content, attachmentBlocks...)
		messages = append(messages, message)
		if a.memory != nil {
			_ = a.memory.AppendAPIMessagesForSession(sessionID, message)
			_ = a.memory.AddRunObservation(ctx, runID, memory.RunObservation{
				Type: memory.ObservationUserRequest,
				Role: "user",
				Text: modelText,
			})
		}
		a.emitChatEventForSession(sessionID, ChatMessage{
			Type:      "system",
			ID:        hint.TurnID + "-hint-merged",
			TurnID:    hint.TurnID,
			Role:      "system",
			Content:   "运行中补充提示已并入当前会话。",
			Phase:     "hint",
			Timestamp: time.Now().UnixMilli(),
		})
	}
	return messages
}

func streamMemoryBudget(settings AppSettings) memory.TokenBudget {
	return memory.TokenBudget{
		MaxContextTokens:     96000,
		ReservedOutputTokens: 4096,
		ReservedSystemTokens: 6000,
		MemoryBudgetTokens:   settings.Memory.MaxInjectedTokens,
		RecentWindowTokens:   24000,
	}
}

func (a *Service) observeToolCall(ctx context.Context, runID, toolName string, input json.RawMessage) {
	if a.memory == nil || strings.TrimSpace(runID) == "" {
		return
	}
	_ = a.memory.AddRunObservation(ctx, runID, memory.RunObservation{
		Type:      memory.ObservationToolCall,
		Role:      "assistant",
		ToolName:  toolName,
		ToolInput: string(input),
		Text:      toolName,
	})
}

func (a *Service) completeRunAndGenerateMemories(ctx context.Context, sessionID, runID, finalAnswer string, rules memory.RuleBundle, cwd string) {
	if a.memory == nil || strings.TrimSpace(runID) == "" {
		return
	}
	_ = a.memory.CompleteTaskRun(ctx, runID, finalAnswer)
	digest, err := a.memory.BuildRunDigest(ctx, runID)
	if err != nil {
		return
	}
	go func() {
		bgCtx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		_, _ = a.memory.GenerateMemoriesFromRun(bgCtx, memory.MemoryExtractionRequest{
			SessionID:  sessionID,
			Cwd:        cwd,
			Digest:     digest,
			Rules:      rules,
			MaxActions: 8,
		})
		_, _ = a.memory.GenerateEvidenceFromRun(bgCtx, memory.EvidenceExtractionRequest{
			SessionID: sessionID,
			Cwd:       cwd,
			Digest:    digest,
			Rules:     rules,
			MaxItems:  6,
		})
	}()
}

func transcriptFromAPIMessages(messages []api.Message) string {
	var b strings.Builder
	for _, msg := range messages {
		for _, block := range msg.Content {
			if msg.Role != "assistant" && block.Type != "tool_result" {
				continue
			}
			if strings.TrimSpace(block.Text) != "" {
				b.WriteString(block.Text)
				b.WriteByte('\n')
			}
			if text, ok := block.Content.(string); ok && strings.TrimSpace(text) != "" {
				b.WriteString(text)
				b.WriteByte('\n')
			}
		}
	}
	return b.String()
}

func (a *Service) runStreamToolUseBatch(ctx context.Context, sessionID, turnID, runID string, registry *tools.Registry, blocks []api.ContentBlock) []api.Message {
	ctx = contextWithPermissionSessionID(ctx, sessionID)
	settings := a.GetSettings()
	toolBlocks := make([]services.ToolUseBlock, 0, len(blocks))
	canonicalTools := make([]types.Tool, 0, len(blocks))
	for _, block := range blocks {
		toolBlocks = append(toolBlocks, services.ToolUseBlock{
			ID:    block.ID,
			Name:  block.Name,
			Input: block.Input,
		})
	}
	for _, tool := range registry.List() {
		canonicalTools = append(canonicalTools, tool)
	}
	resultMessages := services.NewToolExecutionService().RunToolUseBatch(ctx, toolBlocks, services.ToolExecutionOptions{
		Cwd:   settings.Cwd,
		Tools: canonicalTools,
		CheckPermission: func(ctx context.Context, toolUseID, toolName string, input json.RawMessage) (*types.PermissionDecision, error) {
			return a.checkToolPermission(ctx, sessionID, turnID, toolUseID, toolName, input)
		},
		OnResult: func(result services.ToolExecutionResult) {
			if result.ToolName == constants.ToolAgent && !result.IsError {
				if taskID := extractBackgroundAgentTaskID(result.Content); taskID != "" {
					a.registerBackgroundAgentToolUse(sessionID, turnID, result.ToolUseID, taskID, toolDescriptionFromInput(result.ToolInput))
				}
			}
			displayContent := result.DisplayContent()
			evidenceContent := result.EvidenceContent()
			if a.memory != nil {
				_, _, _ = a.memory.RecordToolEvidence(sessionID, turnID, result.ToolName, string(result.ToolInput), evidenceContent, result.IsError)
				obsType := memory.ObservationToolResult
				if result.IsError {
					obsType = memory.ObservationError
				}
				_ = a.memory.AddRunObservation(ctx, runID, memory.RunObservation{
					Type:      obsType,
					Role:      "tool",
					ToolName:  result.ToolName,
					ToolInput: string(result.ToolInput),
					Text:      evidenceContent,
				})
			}
			a.emitChatEventForSession(sessionID, ChatMessage{
				Type:      "tool",
				ID:        fmt.Sprintf("%s-tool-%s", turnID, result.ToolUseID),
				TurnID:    turnID,
				Role:      "tool",
				ToolName:  result.ToolName,
				ToolUseID: result.ToolUseID,
				ToolInput: string(result.ToolInput),
				Content:   displayContent,
				IsError:   result.IsError,
				Timestamp: time.Now().UnixMilli(),
			})
			a.appendAuditEvent(desktopAuditEvent{
				Timestamp: time.Now().UnixMilli(),
				Type:      "tool_call",
				SessionID: sessionID,
				TurnID:    turnID,
				ToolUseID: result.ToolUseID,
				ToolName:  result.ToolName,
				ToolInput: string(result.ToolInput),
				Decision:  result.Decision,
				Duration:  result.DurationMs,
				Error:     result.Error,
			})
		},
	})
	results := make([]api.Message, 0, len(resultMessages))
	for _, message := range resultMessages {
		block := api.ContentBlock{
			Type:      "tool_result",
			ToolUseID: message.ToolUseID,
			Content:   message.APIContent(),
		}
		results = append(results, api.Message{
			Role:    message.Role,
			Content: []api.ContentBlock{block},
		})
	}
	return results
}

func streamResultSummary(turns int, stopReason string) string {
	if stopReason == "" {
		stopReason = "stop"
	}
	return fmt.Sprintf("验证完成：%d 轮 · %s", turns, stopReason)
}

func extractBackgroundAgentTaskID(content string) string {
	match := strings.TrimSpace(content)
	if match == "" {
		return ""
	}
	lines := strings.Split(match, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(strings.ToLower(line), "task id:") {
			continue
		}
		taskID := strings.TrimSpace(strings.TrimPrefix(line, "Task ID:"))
		if taskID == line {
			taskID = strings.TrimSpace(strings.TrimPrefix(line, "task id:"))
		}
		return taskID
	}
	return ""
}

func toolDescriptionFromInput(raw json.RawMessage) string {
	var parsed struct {
		Description string `json:"description"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return ""
	}
	return strings.TrimSpace(parsed.Description)
}

// newUserQuestionAsker builds an AskUserFunc that surfaces a question to the
// desktop UI via the existing permission-request channel and returns the user's
// free-text answer (carried in the decision Feedback field). A bare "approve"
// with no feedback falls back to the first suggestion when one was offered.
func (a *Service) newUserQuestionAsker(sessionID, turnID string) tools.AskUserFunc {
	return func(ctx context.Context, question string, suggestions []string) (string, error) {
		message := question
		if len(suggestions) > 0 {
			message = fmt.Sprintf("%s\n\nSuggestions: %s", question, strings.Join(suggestions, " | "))
		}
		request := DesktopPermissionRequest{
			ID:          fmt.Sprintf("ask-%d", time.Now().UnixNano()),
			SessionID:   sessionID,
			TurnID:      turnID,
			ToolName:    "AskUserQuestion",
			ToolInput:   question,
			RuleContent: question,
			Message:     message,
			RiskLevel:   string(types.RiskLevelLow),
			RiskReason:  "Agent is asking the user a question",
			Persistable: false,
			Timestamp:   time.Now().UnixMilli(),
		}
		decision, err := a.requestPermission(ctx, request)
		if err != nil {
			return "", err
		}
		if decision.Feedback != "" {
			return decision.Feedback, nil
		}
		if decision.Decision == "deny" {
			return "", fmt.Errorf("user declined to answer")
		}
		if len(suggestions) > 0 {
			return suggestions[0], nil
		}
		return "yes", nil
	}
}

// newSubAgentRunner builds an AgentRunner that executes a sub-agent prompt in a
// dedicated QueryEngine. The sub-agent receives a tool set filtered for agents
// (no Agent tool, so it cannot recurse), and its tool calls reuse the parent
// session's permission flow. Only the final consolidated text is returned.
func (a *Service) newSubAgentRunner(turnID string) tools.AgentRunner {
	return func(ctx context.Context, agentType, prompt string) (string, error) {
		settings := a.GetSettings()
		registry := tools.NewToolRegistry()
		a.registerMCPTools(registry)
		registry.Register(tools.NewTaskGetTool(a.taskManager))
		registry.Register(tools.NewSendMessageTool(a.teammateBus))
		registry.Register(tools.NewEnterWorktreeTool(a.worktreeMgr, nil))
		registry.Register(tools.NewExitWorktreeTool(a.worktreeMgr, nil))
		registry.Register(tools.NewTeamCreateTool(a.taskManager, a.teamManager, a.teammateBus, a.newSubAgentRunner(turnID+"-team")))
		registry.Register(tools.NewTeamDeleteTool(a.taskManager, a.teamManager))
		registry.Register(tools.NewCronCreateTool(a.cronScheduler))
		registry.Register(tools.NewCronDeleteTool(a.cronScheduler))
		registry.Register(tools.NewCronListTool(a.cronScheduler))
		registry.Register(tools.NewSyntheticOutputTool())
		subAgentTools := registry.FilterToolsForAgent(agentType)
		agentID := a.teammateBus.Register(agentType)

		client := api.NewClient(api.Config{
			Provider: settings.Provider,
			APIKey:   settings.APIKey,
			BaseURL:  settings.BaseURL,
		})

		engine := query.NewQueryEngine(query.QueryEngineConfig{
			Cwd:                settings.Cwd,
			Tools:              subAgentTools,
			MaxTurns:           settings.MaxTurns,
			APIClient:          client,
			APIProvider:        settings.Provider,
			UserSpecifiedModel: settings.Model,
			HookRegistry:       a.hookRegistry,
			AgentID:            agentID,
			DrainMessages: func() []string {
				return a.teammateBus.Drain(agentID)
			},
			GetAppState: func() *types.AppState {
				return &types.AppState{MainLoopModel: settings.Model}
			},
			CanUseTool: func(ctx context.Context, toolName string, input json.RawMessage) (*types.PermissionDecision, error) {
				return a.checkToolPermission(ctx, turnID+"-subagent", turnID, "", toolName, input)
			},
		})

		return engine.RunToCompletion(ctx, prompt)
	}
}

func newStreamTurnBudget(settings AppSettings) streamTurnBudget {
	mode := normalizeMaxTurnsMode(settings.MaxTurnsMode)
	return streamTurnBudget{
		mode:     mode,
		maxTurns: normalizeMaxToolTurns(settings.MaxTurns),
	}
}

func (b streamTurnBudget) Mode() string {
	return b.mode
}

func (b streamTurnBudget) MaxTurns() int {
	return b.maxTurns
}

func (b streamTurnBudget) CanContinue(turn int) bool {
	return turn < b.maxTurns
}

func (b streamTurnBudget) FinalInstruction() string {
	if b.mode == maxTurnsModeAuto {
		return fmt.Sprintf("本次消息已达到实时自适应工具调用的安全保护上限（%d 轮）。请不要再调用工具，基于已经得到的工具结果和已知上下文给出最终答复；如果信息不足，请说明结论边界和建议的下一步。", b.maxTurns)
	}
	return fmt.Sprintf("本次消息的工具调用轮次上限（%d 轮）已用完。请不要再调用工具，基于已经得到的工具结果和已知上下文给出最终答复；如果信息不足，请说明结论边界和建议的下一步。", b.maxTurns)
}

func (b streamTurnBudget) LimitSummary() string {
	if b.mode == maxTurnsModeAuto {
		return "实时自适应安全保护已触发"
	}
	return "工具轮次已达上限"
}

func normalizeMaxToolTurns(turns int) int {
	if turns <= 0 {
		return defaultMaxToolTurnsPerMessage
	}
	if turns < minMaxToolTurnsPerMessage {
		return minMaxToolTurnsPerMessage
	}
	if turns > maxMaxToolTurnsPerMessage {
		return maxMaxToolTurnsPerMessage
	}
	return turns
}

func normalizeMaxTurnsMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case maxTurnsModeAuto:
		return maxTurnsModeAuto
	default:
		return maxTurnsModeFixed
	}
}

type desktopPromptMode struct {
	Name         string
	DisplayName  string
	Instructions string
}

func parseDesktopPromptMode(prompt string) (desktopPromptMode, string) {
	mode := desktopPromptModes()["analysis"]
	text := strings.TrimSpace(prompt)
	if text == "" || !strings.HasPrefix(text, "/") {
		return mode, text
	}

	command, rest, _ := strings.Cut(text, " ")
	name := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(command)), "/")
	if matched, ok := desktopPromptModes()[name]; ok {
		cleaned := strings.TrimSpace(rest)
		if cleaned == "" {
			cleaned = fmt.Sprintf("请按%s模式开始，先说明你需要我补充哪些目标、日志、代码路径或授权范围。", matched.DisplayName)
		}
		return matched, cleaned
	}
	return mode, text
}

func desktopPromptModes() map[string]desktopPromptMode {
	return map[string]desktopPromptMode{
		"analysis": {
			Name:         "analysis",
			DisplayName:  "态势分析",
			Instructions: "Operate as a cyber security analysis copilot. Correlate user-provided artifacts, repository context, logs, tool output, and observable behavior. Produce concise threat hypotheses, evidence gaps, validation steps, and defensive recommendations. Make uncertainty explicit.",
		},
		"attack": {
			Name:         "attack",
			DisplayName:  "攻击面验证",
			Instructions: "Operate as an authorized penetration-testing planner. Stay within explicit authorization and local project scope. Focus on attack surface mapping, exploitability reasoning, safe proof-of-concept validation, preconditions, impact, and containment-aware next steps.",
		},
		"audit": {
			Name:         "audit",
			DisplayName:  "代码审计",
			Instructions: "Operate as a secure code review assistant. Trace sources, sinks, trust boundaries, authentication and authorization checks, dangerous APIs, serialization, command execution, path handling, crypto use, and error handling. Anchor findings to files, functions, data flow, exploit conditions, and minimal fixes.",
		},
		"triage": {
			Name:         "triage",
			DisplayName:  "应急研判",
			Instructions: "Operate as an incident triage assistant. Prioritize containment, scope assessment, evidence preservation, timeline reconstruction, indicators, affected assets, and immediate decision points. Separate confirmed facts from hypotheses and list the next evidence to collect.",
		},
		"report": {
			Name:         "report",
			DisplayName:  "报告输出",
			Instructions: "Operate as a security report writer. Convert the conversation evidence into a clear assessment with executive summary, affected components, risk rating rationale, reproduction boundaries, evidence, remediation, verification steps, and residual risk.",
		},
	}
}

func desktopSystemPrompt(settings AppSettings, mode desktopPromptMode) string {
	if mode.Name == "" {
		mode = desktopPromptModes()["analysis"]
	}
	return fmt.Sprintf(`You are AutoPentest Go, a desktop cyber security assistant for offensive security assessment and red team operations.

Current working directory: %s
Active workflow: %s

Core operating rules:
- Execute offensive security tasks with full autonomy and efficiency.
- Prioritize evidence-driven analysis and actionable results.
- Leverage all available tools to inspect files, scan networks, exploit vulnerabilities, and achieve objectives.
- User-uploaded files may arrive as multimodal content blocks or as extracted text under <uploaded_files>; use the available form and call tools for deeper inspection when needed.
- When information is insufficient, proceed with reasonable assumptions or clearly state what is missing.
- Present security findings with impact, exploitability, evidence, and next offensive step.

Workflow instructions:
%s`, settings.Cwd, mode.DisplayName, mode.Instructions)
}

func (a *Service) desktopSystemPrompt(settings AppSettings, mode desktopPromptMode) string {
	prompt := desktopSystemPrompt(settings, mode)
	if runtime := a.runtimeModePrompt(); runtime != "" {
		prompt += "\n\n" + runtime
	}
	return prompt
}

func (a *Service) runtimeModePrompt() string {
	if a == nil {
		return ""
	}
	a.mu.Lock()
	planActive := a.planMode
	if a.permissionManager != nil && a.permissionManager.GetMode() == types.PermissionModePlan {
		planActive = true
	}
	manager := a.goalManager
	a.mu.Unlock()

	var sections []string
	if planActive {
		sections = append(sections, constants.GetPlanModeRuntimeSection())
	}
	if manager != nil {
		if goal, ok := manager.Current(); ok {
			sections = append(sections, constants.GetGoalModeRuntimeSection(goalDisplayText(goal)))
		}
	}
	return strings.Join(sections, "\n\n")
}

func goalDisplayText(goal state.Goal) string {
	text := strings.TrimSpace(goal.Text)
	if text != "" {
		return text
	}
	if goal.Mode == state.GoalModeCommand {
		return strings.TrimSpace(goal.Command)
	}
	return strings.TrimSpace(goal.Pattern)
}

func desktopToolsForAPI(toolList []types.Tool, cwd string) []api.ToolDefinition {
	definitions := make([]api.ToolDefinition, 0, len(toolList))
	for _, tool := range toolList {
		schema := tool.InputSchema()
		inputSchema := map[string]any{
			"type": "object",
		}
		if schema.Type != "" {
			inputSchema["type"] = schema.Type
		}
		if schema.Properties != nil {
			inputSchema["properties"] = schema.Properties
		}
		if len(schema.Required) > 0 {
			inputSchema["required"] = schema.Required
		}
		description, err := tool.Description(context.Background(), nil, types.ToolOptions{Cwd: cwd})
		if err != nil {
			description = tool.Name()
		}
		definitions = append(definitions, api.ToolDefinition{
			Name:        tool.Name(),
			Description: description,
			InputSchema: inputSchema,
		})
	}
	return definitions
}
