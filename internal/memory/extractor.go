package memory

import (
	"context"
	"strings"
	"time"
)

func (s *Service) ExtractMemoriesAsync(sessionID, cwd string) {
	if s == nil || !s.settings.Enabled || !s.settings.AutoGenerate {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_ = s.ExtractMemories(ctx, sessionID, cwd)
	}()
}

func (s *Service) ExtractMemories(ctx context.Context, sessionID, cwd string) error {
	messages, err := s.loadChatMessages(sessionID)
	if err != nil {
		return err
	}
	if len(messages) < 2 {
		return nil
	}
	digest := digestFromChatMessages(sessionID, messages)
	rules, _ := s.LoadRules(ctx, RuleLoadRequest{Cwd: cwd})
	_, _ = s.GenerateMemoriesFromRun(ctx, MemoryExtractionRequest{
		SessionID:  sessionID,
		Cwd:        cwd,
		Digest:     digest,
		Rules:      rules,
		MaxActions: defaultMaxMemoryActions,
	})
	return nil
}

func digestFromChatMessages(sessionID string, messages []ChatMessage) TaskRunDigest {
	digest := TaskRunDigest{
		RunID:     "legacy-" + time.Now().Format("20060102150405.000000000"),
		SessionID: sessionID,
		UpdatedAt: time.Now().UnixMilli(),
	}
	for _, message := range messages {
		// Redact rather than skip: dropping the whole message on a regex hit
		// loses useful context, so scrub known secrets and keep the rest.
		text := RedactSensitiveText(strings.TrimSpace(message.Content))
		if text == "" {
			continue
		}
		switch message.Role {
		case "user":
			digest.Goal = compactObservationText(text)
			if digest.TurnID == "" {
				digest.TurnID = message.TurnID
			}
		case "assistant":
			if message.TurnID != "" {
				digest.TurnID = message.TurnID
			}
			digest.FinalAnswer = compactMemoryText(text)
			addDigestItem(&digest.Plan, text, 6)
		case "tool":
			summary := compactToolSummary(RunObservation{ToolName: message.ToolName, ToolInput: message.ToolInput, Text: text})
			if message.IsError {
				addDigestItem(&digest.Blockers, summary, 6)
			} else {
				addDigestItem(&digest.Checked, summary, 8)
			}
		}
	}
	if len(digest.NextSteps) == 0 && len(digest.Plan) > 0 {
		addDigestItem(&digest.NextSteps, digest.Plan[len(digest.Plan)-1], 3)
	}
	redactDigestFields(&digest)
	digest.Text = formatRunDigest(digest)
	digest.TokenEstimate = roughTokenCounter{}.CountText(digest.Text)
	digest.ObservationN = len(messages)
	return digest
}

func looksLikeRawToolDump(text string) bool {
	lower := strings.ToLower(text)
	lines := strings.Split(text, "\n")
	lineNumbered := 0
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if len(line) > 2 && line[0] >= '0' && line[0] <= '9' && isNumberedToolLine(line) {
			lineNumbered++
		}
	}
	if lineNumbered >= 3 {
		return true
	}
	if strings.Contains(lower, "package ") && strings.Contains(lower, "func ") {
		return true
	}
	if strings.Count(text, "\n./") >= 3 || strings.Count(text, "\n/") >= 3 {
		return true
	}
	return false
}

func isNumberedToolLine(line string) bool {
	i := 0
	for i < len(line) && line[i] >= '0' && line[i] <= '9' {
		i++
	}
	if i == 0 || i >= len(line) {
		return false
	}
	rest := line[i:]
	return strings.HasPrefix(rest, "|") || strings.HasPrefix(rest, "\t") || strings.HasPrefix(rest, " ")
}

func compactMemoryText(text string) string {
	text = strings.Join(strings.Fields(text), " ")
	runes := []rune(text)
	if len(runes) > 420 {
		return string(runes[:420]) + "..."
	}
	return text
}
