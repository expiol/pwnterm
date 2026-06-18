package memory

import "claude-code-go/pkg/api"

// ChatMessage is a frontend-friendly conversation event.
type ChatMessage struct {
	Type      string `json:"type"`
	ID        string `json:"id,omitempty"`
	SessionID string `json:"sessionId,omitempty"`
	TurnID    string `json:"turnId,omitempty"`
	Role      string `json:"role,omitempty"`
	Content   string `json:"content"`
	ToolName  string `json:"toolName,omitempty"`
	ToolInput string `json:"toolInput,omitempty"`
	Phase     string `json:"phase,omitempty"`
	Mode      string `json:"mode,omitempty"`
	Duration  int64  `json:"duration,omitempty"`
	Timestamp int64  `json:"timestamp"`
}

// ChatSessionSummary is shown in the desktop history list.
type ChatSessionSummary struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	UpdatedAt int64  `json:"updatedAt"`
	Count     int    `json:"count"`
}

// ChatSession is the persisted frontend/backend conversation state.
type ChatSession struct {
	ID          string        `json:"id"`
	Title       string        `json:"title"`
	CreatedAt   int64         `json:"createdAt"`
	UpdatedAt   int64         `json:"updatedAt"`
	Messages    []ChatMessage `json:"messages"`
	APIMessages []api.Message `json:"apiMessages"`
}

// CompactEvent is emitted while model context memory is being compacted.
type CompactEvent struct {
	SessionID    string `json:"sessionId,omitempty"`
	Phase        string `json:"phase"`
	Running      bool   `json:"running"`
	BeforeTokens int    `json:"beforeTokens,omitempty"`
	AfterTokens  int    `json:"afterTokens,omitempty"`
	Error        string `json:"error,omitempty"`
	Timestamp    int64  `json:"timestamp"`
}
