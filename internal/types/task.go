package types

import (
	"os"
	"path/filepath"
	"sync"
	"time"
)

// TaskType represents the different types of tasks that can be executed.
type TaskType string

const (
	TaskTypeLocalBash         TaskType = "local_bash"
	TaskTypeLocalAgent        TaskType = "local_agent"
	TaskTypeRemoteAgent       TaskType = "remote_agent"
	TaskTypeInProcessTeammate TaskType = "in_process_teammate"
	TaskTypeLocalWorkflow     TaskType = "local_workflow"
	TaskTypeMonitorMcp        TaskType = "monitor_mcp"
	TaskTypeDream             TaskType = "dream"
)

// TaskStatus represents the current state of a task.
type TaskStatus string

const (
	TaskStatusPending   TaskStatus = "pending"
	TaskStatusRunning   TaskStatus = "running"
	TaskStatusCompleted TaskStatus = "completed"
	TaskStatusFailed    TaskStatus = "failed"
	TaskStatusKilled    TaskStatus = "killed"
)

// IsTerminalTaskStatus returns true when a task is in a terminal state
// and will not transition further.
func IsTerminalTaskStatus(status TaskStatus) bool {
	return status == TaskStatusCompleted || status == TaskStatusFailed || status == TaskStatusKilled
}

// TaskStateBase contains the base fields shared by all task states.
type TaskStateBase struct {
	ID            string     `json:"id"`
	Type          TaskType   `json:"type"`
	Status        TaskStatus `json:"status"`
	Description   string     `json:"description"`
	ToolUseId     string     `json:"toolUseId,omitempty"`
	StartTime     time.Time  `json:"startTime"`
	EndTime       *time.Time `json:"endTime,omitempty"`
	TotalPausedMs int64      `json:"totalPausedMs,omitempty"`
	OutputFile    string     `json:"outputFile"`
	OutputOffset  int64      `json:"outputOffset"`
	Notified      bool       `json:"notified"`
}

// ToolActivity represents activity from a tool use.
type ToolActivity struct {
	ToolName            string         `json:"toolName"`
	Input               map[string]any `json:"input"`
	ActivityDescription string         `json:"activityDescription,omitempty"`
	IsSearch            bool           `json:"isSearch,omitempty"`
	IsRead              bool           `json:"isRead,omitempty"`
}

// AgentProgress tracks agent execution progress.
type AgentProgress struct {
	ToolUseCount     int            `json:"toolUseCount"`
	TokenCount       int            `json:"tokenCount"`
	LastActivity     *ToolActivity  `json:"lastActivity,omitempty"`
	RecentActivities []ToolActivity `json:"recentActivities,omitempty"`
	Summary          string         `json:"summary,omitempty"`
}

// ProgressTracker tracks token usage and tool use.
type ProgressTracker struct {
	ToolUseCount           int            `json:"toolUseCount"`
	LatestInputTokens      int            `json:"latestInputTokens"`
	CumulativeOutputTokens int            `json:"cumulativeOutputTokens"`
	RecentActivities       []ToolActivity `json:"recentActivities"`
}

// NewProgressTracker creates a new progress tracker.
func NewProgressTracker() *ProgressTracker {
	return &ProgressTracker{
		RecentActivities: []ToolActivity{},
	}
}

// GetTokenCount returns the total token count.
func (t *ProgressTracker) GetTokenCount() int {
	return t.LatestInputTokens + t.CumulativeOutputTokens
}

// GetProgressUpdate returns the current progress.
func (t *ProgressTracker) GetProgressUpdate() AgentProgress {
	var lastActivity *ToolActivity
	if len(t.RecentActivities) > 0 {
		lastActivity = &t.RecentActivities[len(t.RecentActivities)-1]
	}
	return AgentProgress{
		ToolUseCount:     t.ToolUseCount,
		TokenCount:       t.GetTokenCount(),
		LastActivity:     lastActivity,
		RecentActivities: append([]ToolActivity{}, t.RecentActivities...),
	}
}

// LocalAgentTaskState represents a local agent task.
type LocalAgentTaskState struct {
	TaskStateBase
	AgentID                string         `json:"agentId"`
	Prompt                 string         `json:"prompt"`
	AgentType              string         `json:"agentType"`
	Model                  string         `json:"model,omitempty"`
	Error                  string         `json:"error,omitempty"`
	Result                 any            `json:"result,omitempty"`
	Progress               *AgentProgress `json:"progress,omitempty"`
	Retrieved              bool           `json:"retrieved"`
	Messages               []any          `json:"messages,omitempty"`
	LastReportedToolCount  int            `json:"lastReportedToolCount"`
	LastReportedTokenCount int            `json:"lastReportedTokenCount"`
	IsBackgrounded         bool           `json:"isBackgrounded"`
	PendingMessages        []string       `json:"pendingMessages"`
	WorktreePath           string         `json:"worktreePath,omitempty"`
	Retain                 bool           `json:"retain"`
	DiskLoaded             bool           `json:"diskLoaded"`
	EvictAfter             *time.Time     `json:"evictAfter,omitempty"`
}

// LocalShellTaskState represents a background shell command task.
type LocalShellTaskState struct {
	TaskStateBase
	Command        string `json:"command"`
	Directory      string `json:"directory"`
	Error          string `json:"error,omitempty"`
	ExitCode       *int   `json:"exitCode,omitempty"`
	IsBackgrounded bool   `json:"isBackgrounded"`
}

// RemoteAgentTaskState represents a remote agent task.
type RemoteAgentTaskState struct {
	TaskStateBase
	Command        string `json:"command"`
	SessionID      string `json:"sessionId"`
	URL            string `json:"url"`
	Error          string `json:"error,omitempty"`
	IsBackgrounded bool   `json:"isBackgrounded"`
}

// TaskState is a union of concrete task state types.
//
// Clone returns an independent copy so the task registry can hand callers a
// stable snapshot while background execution mutates the canonical record. It
// is the mechanism that keeps concurrent reads (status polling, PeekTask) free
// of data races with the executor's writes.
type TaskState interface {
	GetBase() *TaskStateBase
	Clone() TaskState
}

func (t *LocalAgentTaskState) GetBase() *TaskStateBase {
	return &t.TaskStateBase
}

func (t *LocalShellTaskState) GetBase() *TaskStateBase {
	return &t.TaskStateBase
}

func (t *RemoteAgentTaskState) GetBase() *TaskStateBase {
	return &t.TaskStateBase
}

// Clone returns a shallow copy of the task state. Scalar lifecycle fields
// (status, result, error, timestamps) are copied by value, which is what the
// registry needs to isolate readers from concurrent writes.
func (t *LocalAgentTaskState) Clone() TaskState {
	if t == nil {
		return nil
	}
	cp := *t
	return &cp
}

func (t *LocalShellTaskState) Clone() TaskState {
	if t == nil {
		return nil
	}
	cp := *t
	return &cp
}

func (t *RemoteAgentTaskState) Clone() TaskState {
	if t == nil {
		return nil
	}
	cp := *t
	return &cp
}

func IsLocalAgentTask(task any) bool {
	t, ok := task.(*LocalAgentTaskState)
	return ok && t.Type == TaskTypeLocalAgent
}

func IsPanelAgentTask(task any) bool {
	t, ok := task.(*LocalAgentTaskState)
	return ok && t.Type == TaskTypeLocalAgent && t.AgentType != "main-session"
}

func IsLocalShellTask(task any) bool {
	t, ok := task.(*LocalShellTaskState)
	return ok && t.Type == TaskTypeLocalBash
}

func IsRemoteAgentTask(task any) bool {
	t, ok := task.(*RemoteAgentTaskState)
	return ok && t.Type == TaskTypeRemoteAgent
}

func IsBackgroundTask(task TaskState) bool {
	base := task.GetBase()
	if base.Status != TaskStatusRunning && base.Status != TaskStatusPending {
		return false
	}
	switch t := task.(type) {
	case *LocalAgentTaskState:
		return t.IsBackgrounded
	case *LocalShellTaskState:
		return t.IsBackgrounded
	case *RemoteAgentTaskState:
		return t.IsBackgrounded
	default:
		return true
	}
}

// TaskHandle represents a handle to a running task.
type TaskHandle struct {
	TaskId  string
	Cleanup func()
}

// LocalShellSpawnInput represents the input for spawning a local shell command.
type LocalShellSpawnInput struct {
	Command     string `json:"command"`
	Description string `json:"description"`
	Timeout     int    `json:"timeout,omitempty"`
	ToolUseId   string `json:"toolUseId,omitempty"`
	AgentId     string `json:"agentId,omitempty"`
	// UI display variant: description-as-label, dialog title, status bar pill.
	Kind string `json:"kind,omitempty"` // 'bash' | 'monitor'
}

// Task interface defines the common methods for all task types.
type Task interface {
	Name() string
	Type() TaskType
	Kill(taskId string, setAppState SetAppStateFunc) error
}

// SetAppStateFunc is a function type for updating application state.
// The function takes a updater function that receives the current state and returns a new state.
type SetAppStateFunc func(updater any)

// TaskContext provides context for task execution.
type TaskContext struct {
	AbortController AbortController
	GetAppState     func() any
	SetAppState     SetAppStateFunc
}

// AbortController provides cancellation functionality.
type AbortController struct {
	cancel  func()
	aborted bool
	mu      sync.RWMutex
}

// NewAbortController creates a new AbortController.
func NewAbortController() *AbortController {
	return &AbortController{}
}

// Abort cancels the operation.
func (a *AbortController) Abort() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.aborted = true
	if a.cancel != nil {
		a.cancel()
	}
}

// IsAborted returns true if the operation has been aborted.
func (a *AbortController) IsAborted() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.aborted
}

// SetCancel sets the cancel function for the controller.
func (a *AbortController) SetCancel(cancel func()) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cancel = cancel
}

// Reset prepares the controller for a new operation and installs its cancel
// function atomically.
func (a *AbortController) Reset(cancel func()) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.aborted = false
	a.cancel = cancel
}

// CreateTaskStateBase creates a new TaskStateBase with default values.
func CreateTaskStateBase(id string, taskType TaskType, description string, toolUseId string) TaskStateBase {
	return TaskStateBase{
		ID:          id,
		Type:        taskType,
		Status:      TaskStatusPending,
		Description: description,
		ToolUseId:   toolUseId,
		StartTime:   time.Now(),
		OutputFile:  GetTaskOutputPath(id),
		Notified:    false,
	}
}

// GetTaskOutputPath returns the path for task output files.
func GetTaskOutputPath(taskId string) string {
	return filepath.Join(getAutoPentestCacheHome(), "tasks", taskId+".log")
}

func getAutoPentestCacheHome() string {
	if dir := os.Getenv("AUTOPENTEST_CACHE_HOME"); dir != "" {
		return dir
	}
	if xdgCache := os.Getenv("XDG_CACHE_HOME"); xdgCache != "" {
		return filepath.Join(xdgCache, "autopentest")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(".cache", "autopentest")
	}
	return filepath.Join(home, ".cache", "autopentest")
}
