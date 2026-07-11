package memory

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

func NewSessionID() string {
	return fmt.Sprintf("session-%d", time.Now().UnixNano())
}

func ValidSessionID(id string) bool {
	if id == "" {
		return false
	}
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			continue
		}
		return false
	}
	return true
}

func SessionTitle(messages []ChatMessage) string {
	for _, message := range messages {
		if message.Role == "user" && strings.TrimSpace(message.Content) != "" {
			text := strings.TrimSpace(message.Content)
			if len([]rune(text)) > 24 {
				return string([]rune(text)[:24]) + "..."
			}
			return text
		}
	}
	return "未命名安全会话"
}

func cleanPersistedChatMessages(messages []ChatMessage) []ChatMessage {
	cleaned := make([]ChatMessage, 0, len(messages))
	for _, message := range messages {
		if message.Type == "assistant_start" {
			continue
		}
		cleaned = append(cleaned, message)
	}
	return cleaned
}

func mergeTokenUsage(total TokenUsage, next TokenUsage) TokenUsage {
	total.InputTokens += maxInt(next.InputTokens, 0)
	total.OutputTokens += maxInt(next.OutputTokens, 0)
	total.TotalTokens = total.InputTokens + total.OutputTokens
	total.Estimated = total.TotalTokens > 0 || total.Estimated || next.Estimated
	if next.UpdatedAt > total.UpdatedAt {
		total.UpdatedAt = next.UpdatedAt
	}
	return total
}

func normalizedTokenUsage(usage TokenUsage, events []TokenUsageEvent) TokenUsage {
	if len(events) > 0 {
		var total TokenUsage
		for _, event := range events {
			if event.TotalTokens <= 0 {
				event.TotalTokens = event.InputTokens + event.OutputTokens
			}
			total.InputTokens += maxInt(event.InputTokens, 0)
			total.OutputTokens += maxInt(event.OutputTokens, 0)
			total.TotalTokens = total.InputTokens + total.OutputTokens
			total.Estimated = total.TotalTokens > 0 || total.Estimated || event.Estimated
			if event.Timestamp > total.UpdatedAt {
				total.UpdatedAt = event.Timestamp
			}
		}
		return total
	}
	usage.InputTokens = maxInt(usage.InputTokens, 0)
	usage.OutputTokens = maxInt(usage.OutputTokens, 0)
	if usage.TotalTokens <= 0 {
		usage.TotalTokens = usage.InputTokens + usage.OutputTokens
	}
	usage.Estimated = usage.TotalTokens > 0 || usage.Estimated
	return usage
}

func sortUsageDays(days []TokenUsageDay) {
	for i := 1; i < len(days); i++ {
		item := days[i]
		j := i - 1
		for j >= 0 && days[j].Date > item.Date {
			days[j+1] = days[j]
			j--
		}
		days[j+1] = item
	}
}

func localDateString(t time.Time) string {
	if t.IsZero() {
		t = time.Now()
	}
	return t.Local().Format("2006-01-02")
}

func maxInt(value, min int) int {
	if value < min {
		return min
	}
	return value
}

func minInt(value, max int) int {
	if value > max {
		return max
	}
	return value
}

func maxFloat(left, right float64) float64 {
	if left > right {
		return left
	}
	return right
}

func nonEmpty(value, fallback string) string {
	if strings.TrimSpace(value) != "" {
		return value
	}
	return fallback
}

var keyedSecretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)((?:api[_-]?key|token|secret|password|passwd|private[_-]?key|authorization)\s*[:=]\s*['"]?)[^'"\s,}]{8,}`),
	regexp.MustCompile(`(?i)((?:"|')(?:api[_-]?key|token|secret|password|passwd|private[_-]?key|authorization)(?:"|')\s*:\s*(?:"|'))[^"']{8,}`),
}

var standaloneSecretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)bearer\s+[a-z0-9._\-]{12,}`),
	regexp.MustCompile(`(?i)basic\s+[a-z0-9+/]{16,}={0,2}`),
	regexp.MustCompile(`(?i)\b(?:sk|tp)-[a-z0-9._\-]{16,}\b`),
	regexp.MustCompile(`(?i)\bgh[pousr]_[a-z0-9_]{20,}\b`),
	// AWS long-term / temporary access key IDs.
	regexp.MustCompile(`\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA)[0-9A-Z]{16}\b`),
	// Slack bot/user/app/refresh tokens.
	regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z\-]{10,}\b`),
	// Google API keys.
	regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`),
	// JSON Web Tokens (header.payload.signature).
	regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+`),
	regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`),
}

func RedactSensitiveText(text string) string {
	redacted := text
	for _, pattern := range keyedSecretPatterns {
		redacted = pattern.ReplaceAllString(redacted, "${1}[REDACTED_SECRET]")
	}
	for _, pattern := range standaloneSecretPatterns {
		redacted = pattern.ReplaceAllString(redacted, "[REDACTED_SECRET]")
	}
	return redacted
}

func redactSensitive(text string) (string, bool) {
	redacted := RedactSensitiveText(text)
	return redacted, redacted != text
}

func containsSensitive(text string) bool {
	return RedactSensitiveText(text) != text
}

func clampFloat(value, min, max float64) float64 {
	if value < min {
		return min
	}
	if value > max {
		return max
	}
	return value
}
