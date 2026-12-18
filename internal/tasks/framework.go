package tasks

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/expiol/pwnterm/internal/types"
)

// =============================================================================
// Task Registry
// =============================================================================

// Registry manages all active tasks.
type Registry struct {
	mu     sync.RWMutex
	tasks  map[string]TaskState
	output map[string]string // task ID -> output file path
}

// NewRegistry creates a new task registry.
func NewRegistry() *Registry {
	return &Registry{
		tasks:  make(map[string]TaskState),
		output: make(map[string]string),
	}
}

// Register adds a task to the registry.
func (r *Registry) Register(task TaskState) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	id := task.GetBase().ID
	if _, exists := r.tasks[id]; exists {
		return fmt.Errorf("task %s already exists", id)
	}

	r.tasks[id] = task
	return nil
}

// Unregister removes a task from the registry.
func (r *Registry) Unregister(taskID string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	delete(r.tasks, taskID)
	delete(r.output, taskID)
}

// Get retrieves a snapshot of a task by ID. The returned value is a clone, so
// callers can read it safely while the executor mutates the canonical record.
func (r *Registry) Get(taskID string) TaskState {
	r.mu.RLock()
	defer r.mu.RUnlock()

	task := r.tasks[taskID]
	if task == nil {
		return nil
	}
	return task.Clone()
}

// GetAll returns cloned snapshots of all tasks.
func (r *Registry) GetAll() map[string]TaskState {
	r.mu.RLock()
	defer r.mu.RUnlock()

	result := make(map[string]TaskState, len(r.tasks))
	for k, v := range r.tasks {
		result[k] = v.Clone()
	}
	return result
}

// Update updates a task's state.
func (r *Registry) Update(taskID string, updateFn func(TaskState) TaskState) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	task, exists := r.tasks[taskID]
	if !exists {
		return fmt.Errorf("task %s not found", taskID)
	}

	r.tasks[taskID] = updateFn(task)
	return nil
}

// =============================================================================
// Task Creation Helpers
// =============================================================================

// CreateLocalAgentTask creates a new local agent task.
func CreateLocalAgentTask(id, prompt, agentType, description string) *LocalAgentTaskState {
	return &LocalAgentTaskState{
		TaskStateBase: TaskStateBase{
			ID:          id,
			Type:        TaskTypeLocalAgent,
			Status:      TaskStatusPending,
			Description: description,
			StartTime:   time.Now(),
			OutputFile:  GetTaskOutputPath(id),
			Notified:    false,
		},
		AgentID:         id,
		Prompt:          prompt,
		AgentType:       agentType,
		Retrieved:       false,
		IsBackgrounded:  false,
		PendingMessages: []string{},
		Retain:          false,
		DiskLoaded:      false,
	}
}

// CreateLocalShellTask creates a new local shell task.
func CreateLocalShellTask(id, command, directory, description string) *LocalShellTaskState {
	return &LocalShellTaskState{
		TaskStateBase: TaskStateBase{
			ID:          id,
			Type:        TaskTypeLocalShell,
			Status:      TaskStatusPending,
			Description: description,
			StartTime:   time.Now(),
			OutputFile:  GetTaskOutputPath(id),
			Notified:    false,
		},
		Command:        command,
		Directory:      directory,
		IsBackgrounded: false,
	}
}

// CreateRemoteAgentTask creates a new remote agent task.
func CreateRemoteAgentTask(id, command, sessionID, description string) *RemoteAgentTaskState {
	return &RemoteAgentTaskState{
		TaskStateBase: TaskStateBase{
			ID:          id,
			Type:        TaskTypeRemoteAgent,
			Status:      TaskStatusPending,
			Description: description,
			StartTime:   time.Now(),
			Notified:    false,
		},
		Command:        command,
		SessionID:      sessionID,
		IsBackgrounded: true, // Remote tasks are always backgrounded
	}
}

// =============================================================================
// Task Output Management
// =============================================================================

// GetTaskOutputPath returns the path to a task's output file.
func GetTaskOutputPath(taskID string) string {
	return types.GetTaskOutputPath(taskID)
}

// InitTaskOutput initializes the task output file.
func InitTaskOutput(taskID string) error {
	outputPath := GetTaskOutputPath(taskID)
	dir := filepath.Dir(outputPath)

	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("failed to create task output directory: %w", err)
	}

	// Create empty file
	if err := os.WriteFile(outputPath, []byte{}, 0644); err != nil {
		return fmt.Errorf("failed to create task output file: %w", err)
	}

	return nil
}

// AppendTaskOutput appends data to the task output file.
func AppendTaskOutput(taskID string, data []byte) error {
	outputPath := GetTaskOutputPath(taskID)

	f, err := os.OpenFile(outputPath, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return fmt.Errorf("failed to open task output file: %w", err)
	}
	defer f.Close()

	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("failed to write task output: %w", err)
	}

	return nil
}

// ReadTaskOutput reads the task output file.
func ReadTaskOutput(taskID string) (string, error) {
	outputPath := GetTaskOutputPath(taskID)

	data, err := os.ReadFile(outputPath)
	if err != nil {
		return "", fmt.Errorf("failed to read task output: %w", err)
	}

	return string(data), nil
}

// OpenTaskOutputFile creates/truncates a task output log with private
// permissions (0700 dir, 0600 file). Bash background tasks stream into it and
// TaskGet reads it back.
func OpenTaskOutputFile(taskID string) (*os.File, error) {
	path := GetTaskOutputPath(taskID)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("failed to create task output directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("failed to create task output file: %w", err)
	}
	_ = os.Chmod(path, 0o600)
	return f, nil
}

// ReadTaskOutputBounded reads at most maxBytes from a task log. When the log
// is larger it returns a head+tail excerpt and truncated=true so callers can
// point at the full file.
func ReadTaskOutputBounded(taskID string, maxBytes int) (string, bool, error) {
	path := GetTaskOutputPath(taskID)
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", false, nil
		}
		return "", false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", false, err
	}
	if info.Size() <= int64(maxBytes) {
		data, err := io.ReadAll(io.LimitReader(f, int64(maxBytes)))
		return string(data), false, err
	}
	headSize := maxBytes * 2 / 3
	tailSize := maxBytes - headSize
	head := make([]byte, headSize)
	if _, err := io.ReadFull(f, head); err != nil {
		return "", false, err
	}
	if _, err := f.Seek(-int64(tailSize), io.SeekEnd); err != nil {
		return "", false, err
	}
	tail := make([]byte, tailSize)
	if _, err := io.ReadFull(f, tail); err != nil {
		return "", false, err
	}
	return string(head) + "\n… [middle omitted] …\n" + string(tail), true, nil
}

// EvictTaskOutput removes the task output file.
func EvictTaskOutput(taskID string) error {
	outputPath := GetTaskOutputPath(taskID)

	if err := os.Remove(outputPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to evict task output: %w", err)
	}

	return nil
}

// =============================================================================
// Task Notification
// =============================================================================

// TaskNotification represents a notification about a task.
type TaskNotification struct {
	TaskID      string    `json:"taskId"`
	Description string    `json:"description"`
	Status      string    `json:"status"`
	Error       string    `json:"error,omitempty"`
	ToolUseID   string    `json:"toolUseId,omitempty"`
	Result      string    `json:"result,omitempty"`
	ExitCode    *int      `json:"exitCode,omitempty"`
	Retrieved   bool      `json:"retrieved,omitempty"`
	Notified    bool      `json:"notified,omitempty"`
	OutputPath  string    `json:"outputPath"`
	Timestamp   time.Time `json:"timestamp"`
}

// CreateNotification creates a task notification.
func CreateNotification(task TaskState, errMsg string) TaskNotification {
	base := task.GetBase()
	notification := TaskNotification{
		TaskID:      base.ID,
		Description: base.Description,
		Status:      string(base.Status),
		Error:       errMsg,
		ToolUseID:   base.ToolUseId,
		Notified:    base.Notified,
		OutputPath:  GetTaskOutputPath(base.ID),
		Timestamp:   time.Now(),
	}
	if agentTask, ok := task.(*LocalAgentTaskState); ok {
		if notification.Error == "" {
			notification.Error = agentTask.Error
		}
		notification.Result = taskResultString(agentTask.Result)
		notification.Retrieved = agentTask.Retrieved
	}
	if shellTask, ok := task.(*LocalShellTaskState); ok {
		if notification.Error == "" {
			notification.Error = shellTask.Error
		}
		notification.ExitCode = shellTask.ExitCode
	}
	return notification
}

func taskResultString(result any) string {
	switch value := result.(type) {
	case nil:
		return ""
	case string:
		return value
	case fmt.Stringer:
		return value.String()
	default:
		data, err := json.Marshal(value)
		if err == nil {
			return string(data)
		}
		return fmt.Sprint(value)
	}
}

// ToJSON converts the notification to JSON.
func (n TaskNotification) ToJSON() (string, error) {
	data, err := json.Marshal(n)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// =============================================================================
// Task State Transitions
// =============================================================================

// StartTask marks a task as running.
func StartTask(task TaskState) TaskState {
	base := task.GetBase()
	base.Status = TaskStatusRunning
	return task
}

// CompleteTask marks a task as completed.
func CompleteTask(task TaskState) TaskState {
	base := task.GetBase()
	base.Status = TaskStatusCompleted
	now := time.Now()
	base.EndTime = &now
	return task
}

// FailTask marks a task as failed.
func FailTask(task TaskState, errMsg string) TaskState {
	base := task.GetBase()
	base.Status = TaskStatusFailed
	now := time.Now()
	base.EndTime = &now

	// Set error message on specific task type
	switch t := task.(type) {
	case *LocalAgentTaskState:
		t.Error = errMsg
	case *LocalShellTaskState:
		t.Error = errMsg
	case *RemoteAgentTaskState:
		t.Error = errMsg
	}

	return task
}

// KillTask marks a task as killed.
func KillTask(task TaskState) TaskState {
	base := task.GetBase()
	base.Status = TaskStatusKilled
	now := time.Now()
	base.EndTime = &now
	return task
}
