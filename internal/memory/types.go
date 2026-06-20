package memory

import "autopentest-go/pkg/api"

// ChatMessage is a frontend-friendly conversation event.
type ChatMessage struct {
	Type      string      `json:"type"`
	ID        string      `json:"id,omitempty"`
	SessionID string      `json:"sessionId,omitempty"`
	TurnID    string      `json:"turnId,omitempty"`
	Role      string      `json:"role,omitempty"`
	Content   string      `json:"content"`
	ToolName  string      `json:"toolName,omitempty"`
	ToolUseID string      `json:"toolUseId,omitempty"`
	ToolInput string      `json:"toolInput,omitempty"`
	IsError   bool        `json:"isError,omitempty"`
	Phase     string      `json:"phase,omitempty"`
	Mode      string      `json:"mode,omitempty"`
	Duration  int64       `json:"duration,omitempty"`
	Timestamp int64       `json:"timestamp"`
	Usage     *TokenUsage `json:"usage,omitempty"`
}

// ChatSessionSummary is shown in the desktop history list.
type ChatSessionSummary struct {
	ID        string     `json:"id"`
	Title     string     `json:"title"`
	UpdatedAt int64      `json:"updatedAt"`
	Count     int        `json:"count"`
	Usage     TokenUsage `json:"usage,omitempty"`
}

// ChatSession is the persisted frontend/backend conversation state.
type ChatSession struct {
	ID          string            `json:"id"`
	Title       string            `json:"title"`
	CreatedAt   int64             `json:"createdAt"`
	UpdatedAt   int64             `json:"updatedAt"`
	Messages    []ChatMessage     `json:"messages"`
	APIMessages []api.Message     `json:"apiMessages"`
	Usage       TokenUsage        `json:"usage,omitempty"`
	TokenEvents []TokenUsageEvent `json:"tokenEvents,omitempty"`
}

// TokenUsage stores estimated token usage split by request and response side.
type TokenUsage struct {
	InputTokens  int   `json:"inputTokens"`
	OutputTokens int   `json:"outputTokens"`
	TotalTokens  int   `json:"totalTokens"`
	Estimated    bool  `json:"estimated"`
	UpdatedAt    int64 `json:"updatedAt,omitempty"`
}

// TokenUsageEvent records one model request's token estimate.
type TokenUsageEvent struct {
	Timestamp    int64  `json:"timestamp"`
	SessionID    string `json:"sessionId,omitempty"`
	TurnID       string `json:"turnId,omitempty"`
	Provider     string `json:"provider,omitempty"`
	Model        string `json:"model,omitempty"`
	InputTokens  int    `json:"inputTokens"`
	OutputTokens int    `json:"outputTokens"`
	TotalTokens  int    `json:"totalTokens"`
	Estimated    bool   `json:"estimated"`
}

// TokenUsageDay aggregates token usage for one local calendar day.
type TokenUsageDay struct {
	Date         string `json:"date"`
	InputTokens  int    `json:"inputTokens"`
	OutputTokens int    `json:"outputTokens"`
	TotalTokens  int    `json:"totalTokens"`
	Sessions     int    `json:"sessions"`
	Turns        int    `json:"turns"`
	Requests     int    `json:"requests"`
}

// TokenUsageSummary is displayed by the desktop usage settings page.
type TokenUsageSummary struct {
	Total     TokenUsage      `json:"total"`
	Today     TokenUsage      `json:"today"`
	Days      []TokenUsageDay `json:"days"`
	Sessions  int             `json:"sessions"`
	Turns     int             `json:"turns"`
	Requests  int             `json:"requests"`
	UpdatedAt int64           `json:"updatedAt,omitempty"`
}
