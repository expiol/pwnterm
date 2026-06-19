package api

import "autopentest-go/internal/services"

func sanitizeToolResultsForProvider(messages []Message) []Message {
	out := make([]Message, len(messages))
	for i, message := range messages {
		out[i] = message
		if len(message.Content) == 0 {
			continue
		}
		out[i].Content = append([]ContentBlock(nil), message.Content...)
		toolResultCount := 0
		for _, block := range out[i].Content {
			if block.Type == "tool_result" {
				toolResultCount++
			}
		}
		perBlockLimit := services.ToolResultPerBlockLimit(toolResultCount)
		for j := range out[i].Content {
			if out[i].Content[j].Type == "tool_result" {
				out[i].Content[j].Content = services.TruncateToolResultContentPreservingStructure(out[i].Content[j].Content, perBlockLimit)
			}
		}
	}
	return out
}
