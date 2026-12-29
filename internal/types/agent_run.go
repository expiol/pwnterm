package types

import "time"

// AgentRunStatus is the lifecycle state of one delegated sub-agent run.
type AgentRunStatus string

const (
	AgentRunQueued          AgentRunStatus = "queued"
	AgentRunRunning         AgentRunStatus = "running"
	AgentRunWaitingApproval AgentRunStatus = "waiting_approval"
	AgentRunCompleted       AgentRunStatus = "completed"
	AgentRunFailed          AgentRunStatus = "failed"
	AgentRunCancelled       AgentRunStatus = "cancelled"
)

// IsTerminalAgentRunStatus reports whether a run is finished.
func IsTerminalAgentRunStatus(status AgentRunStatus) bool {
	return status == AgentRunCompleted || status == AgentRunFailed || status == AgentRunCancelled
}

// AgentRun is the live, observable view of one delegated sub-agent execution.
// A run may be foreground or background; both use the same general-purpose
// sub-agent. Runs are associated with the parent engagement issue so CLI,
// terminal spinner and /remote views can attribute progress consistently.
// RuntimeID names the runtime the run is attributed to: a node-pinned Fleet
// sub-agent uses its canonical target runtime ID, while local runs inherit
// their owning snapshot's runtime when that snapshot is assembled.
type AgentRun struct {
	ID           string `json:"id"`
	DurableRunID string `json:"durableRunId,omitempty"`
	ParentRunID  string `json:"parentRunId,omitempty"`
	RuntimeID    string `json:"runtimeId,omitempty"`
	ParentTaskID string `json:"parentTaskId,omitempty"`
	IssueKey     string `json:"issueKey,omitempty"`
	TaskID       string `json:"taskId,omitempty"`
	// ProxyProfile is the run-level egress proxy profile pinned by
	// Agent/browser_agent and inherited by every child network tool call.
	ProxyProfile    string         `json:"proxyProfile,omitempty"`
	Title           string         `json:"title"`
	Status          AgentRunStatus `json:"status"`
	Background      bool           `json:"background,omitempty"`
	CurrentTool     string         `json:"currentTool,omitempty"`
	CurrentInput    string         `json:"currentInput,omitempty"`
	ToolUseCount    int            `json:"toolUseCount,omitempty"`
	TokenCount      int            `json:"tokenCount,omitempty"`
	CacheReadTokens int            `json:"cacheReadTokens,omitempty"`
	CostUSD         float64        `json:"costUsd,omitempty"`
	Error           string         `json:"error,omitempty"`
	ResultSummary   string         `json:"resultSummary,omitempty"`
	StartedAt       time.Time      `json:"startedAt"`
	UpdatedAt       time.Time      `json:"updatedAt"`
	EndedAt         *time.Time     `json:"endedAt,omitempty"`
}
