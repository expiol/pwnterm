package tasks

import "github.com/expiol/pwnterm/internal/types"

type TaskType = types.TaskType

const (
	TaskTypeLocalShell    = types.TaskTypeLocalBash
	TaskTypeLocalAgent    = types.TaskTypeLocalAgent
	TaskTypeRemoteAgent   = types.TaskTypeRemoteAgent
	TaskTypeLocalWorkflow = types.TaskTypeLocalWorkflow
	TaskTypeMonitorMcp    = types.TaskTypeMonitorMcp
	TaskTypeDream         = types.TaskTypeDream
)

type TaskStatus = types.TaskStatus

const (
	TaskStatusPending   = types.TaskStatusPending
	TaskStatusRunning   = types.TaskStatusRunning
	TaskStatusCompleted = types.TaskStatusCompleted
	TaskStatusFailed    = types.TaskStatusFailed
	TaskStatusKilled    = types.TaskStatusKilled
)

type TaskStateBase = types.TaskStateBase
type ToolActivity = types.ToolActivity
type AgentProgress = types.AgentProgress
type ProgressTracker = types.ProgressTracker
type LocalAgentTaskState = types.LocalAgentTaskState
type LocalShellTaskState = types.LocalShellTaskState
type RemoteAgentTaskState = types.RemoteAgentTaskState
type TaskState = types.TaskState

var NewProgressTracker = types.NewProgressTracker
var IsLocalAgentTask = types.IsLocalAgentTask
var IsPanelAgentTask = types.IsPanelAgentTask
var IsLocalShellTask = types.IsLocalShellTask
var IsRemoteAgentTask = types.IsRemoteAgentTask
var IsBackgroundTask = types.IsBackgroundTask
