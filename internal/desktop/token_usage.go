package desktop

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"autopentest-go/internal/api"
	"autopentest-go/internal/memory"
	"autopentest-go/internal/services"
)

func (a *Service) GetTokenUsageSummary() (memory.TokenUsageSummary, error) {
	if a.memory == nil {
		return memory.TokenUsageSummary{}, nil
	}
	return a.memory.UsageSummary(time.Now())
}

func (a *Service) recordEstimatedTokenUsage(sessionID, turnID string, settings AppSettings, req api.MessageRequest, outputBlocks []api.ContentBlock) memory.TokenUsage {
	if a.memory == nil {
		return memory.TokenUsage{}
	}
	inputTokens := estimateRequestTokens(req)
	outputTokens := estimateContentBlocks(outputBlocks)
	usage, err := a.memory.AddTokenUsage(sessionID, memory.TokenUsageEvent{
		Timestamp:    time.Now().UnixMilli(),
		TurnID:       turnID,
		Provider:     settings.Provider,
		Model:        settings.Model,
		InputTokens:  inputTokens,
		OutputTokens: outputTokens,
		Estimated:    true,
	})
	if err != nil {
		return memory.TokenUsage{}
	}
	return usage
}

func estimateRequestTokens(req api.MessageRequest) int {
	total := estimateSystemTokens(req.System)
	total += estimateToolDefinitionTokens(req.Tools)
	for _, message := range req.Messages {
		total += estimateMessageTokens(message)
	}
	return total
}

func estimateMessageTokens(message api.Message) int {
	total := services.RoughTokenCountEstimation(message.Role)
	total += estimateContentBlocks(message.Content)
	return total
}

func estimateContentBlocks(blocks []api.ContentBlock) int {
	if len(blocks) == 0 {
		return 0
	}
	data, err := json.Marshal(blocks)
	if err != nil {
		return services.RoughTokenCountEstimation(fmt.Sprint(blocks))
	}
	return services.EstimateContentBlocks(data)
}

func estimateSystemTokens(system any) int {
	switch value := system.(type) {
	case nil:
		return 0
	case string:
		return services.RoughTokenCountEstimation(value)
	case []api.ContentBlock:
		return estimateContentBlocks(value)
	default:
		data, err := json.Marshal(value)
		if err != nil {
			return services.RoughTokenCountEstimation(fmt.Sprint(value))
		}
		return services.RoughTokenCountEstimation(string(data), services.JSONBytesPerToken)
	}
}

func estimateToolDefinitionTokens(tools []api.ToolDefinition) int {
	if len(tools) == 0 {
		return 0
	}
	data, err := json.Marshal(tools)
	if err != nil {
		names := make([]string, 0, len(tools))
		for _, tool := range tools {
			names = append(names, tool.Name)
		}
		return services.RoughTokenCountEstimation(strings.Join(names, "\n"))
	}
	return services.RoughTokenCountEstimation(string(data), services.JSONBytesPerToken)
}
