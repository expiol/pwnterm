package tasks

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/expiol/pwnterm/internal/types"
)

// =============================================================================
// Task Executor
// =============================================================================

// Executor manages task execution lifecycle.
type Executor struct {
	registry    *Registry
	cancelFuncs map[string]context.CancelFunc
	mu          sync.RWMutex
}

// NewExecutor creates a new task executor.
func NewExecutor(registry *Registry) *Executor {
	return &Executor{
		registry:    registry,
		cancelFuncs: make(map[string]context.CancelFunc),
	}
}

func (e *Executor) saveTask(task TaskState) error {
	id := task.GetBase().ID
	if err := e.registry.Update(id, func(TaskState) TaskState {
		return task
	}); err == nil {
		return nil
	}
	return e.registry.Register(task)
}

// ExecuteLocalAgent starts a local agent task.
func (e *Executor) ExecuteLocalAgent(ctx context.Context, task *LocalAgentTaskState, handler AgentHandler) error {
	e.mu.Lock()
	execCtx, cancel := context.WithCancel(ctx)
	e.cancelFuncs[task.ID] = cancel
	e.mu.Unlock()

	task.Status = TaskStatusRunning
	if err := e.saveTask(task); err != nil {
		return err
	}

	go func() {
		defer func() {
			e.mu.Lock()
			delete(e.cancelFuncs, task.ID)
			e.mu.Unlock()
		}()

		result, err := handler(execCtx, task)
		// Publish the terminal state through the registry so the write is
		// serialized against readers holding cloned snapshots.
		e.finishTask(task.ID, func(base *TaskStateBase, ts TaskState) {
			if agent, ok := ts.(*LocalAgentTaskState); ok {
				if err != nil {
					agent.Error = err.Error()
				} else {
					agent.Result = result
				}
			}
			if err != nil {
				base.Status = TaskStatusFailed
			} else {
				base.Status = TaskStatusCompleted
			}
		})
	}()

	return nil
}

// ExecuteLocalShell starts a local shell task.
func (e *Executor) ExecuteLocalShell(ctx context.Context, task *LocalShellTaskState, handler ShellHandler) error {
	e.mu.Lock()
	execCtx, cancel := context.WithCancel(ctx)
	e.cancelFuncs[task.ID] = cancel
	e.mu.Unlock()

	task.Status = TaskStatusRunning
	if err := e.saveTask(task); err != nil {
		return err
	}

	go func() {
		defer func() {
			e.mu.Lock()
			delete(e.cancelFuncs, task.ID)
			e.mu.Unlock()
		}()

		exitCode, err := handler(execCtx, task)
		e.finishTask(task.ID, func(base *TaskStateBase, ts TaskState) {
			if shell, ok := ts.(*LocalShellTaskState); ok {
				if err != nil {
					shell.Error = err.Error()
				} else {
					shell.ExitCode = exitCode
				}
			}
			if err != nil {
				base.Status = TaskStatusFailed
			} else {
				base.Status = TaskStatusCompleted
			}
		})
	}()

	return nil
}

// ExecuteRemoteAgent starts a remote agent task.
func (e *Executor) ExecuteRemoteAgent(ctx context.Context, task *RemoteAgentTaskState, handler RemoteAgentHandler) error {
	e.mu.Lock()
	execCtx, cancel := context.WithCancel(ctx)
	e.cancelFuncs[task.ID] = cancel
	e.mu.Unlock()

	task.Status = TaskStatusRunning
	task.IsBackgrounded = true
	if err := e.saveTask(task); err != nil {
		return err
	}

	go func() {
		defer func() {
			e.mu.Lock()
			delete(e.cancelFuncs, task.ID)
			e.mu.Unlock()
		}()

		_, err := handler(execCtx, task)
		e.finishTask(task.ID, func(base *TaskStateBase, ts TaskState) {
			if remote, ok := ts.(*RemoteAgentTaskState); ok && err != nil {
				remote.Error = err.Error()
			}
			if err != nil {
				base.Status = TaskStatusFailed
			} else {
				base.Status = TaskStatusCompleted
			}
		})
	}()

	return nil
}

// finishTask applies a terminal-state mutation to the canonical task record
// under the registry write lock and stamps the end time, keeping the write
// ordered with respect to snapshot reads.
func (e *Executor) finishTask(taskID string, mutate func(base *TaskStateBase, ts TaskState)) {
	now := time.Now()
	_ = e.registry.Update(taskID, func(ts TaskState) TaskState {
		base := ts.GetBase()
		// KillTask owns the killed terminal state. A cancelled handler commonly
		// returns context.Canceled after the kill update; do not let that late
		// completion overwrite "killed" with "failed" or "completed".
		if base.Status == TaskStatusKilled {
			if base.EndTime == nil {
				base.EndTime = &now
			}
			return ts
		}
		mutate(base, ts)
		base.EndTime = &now
		return ts
	})
}

// KillTask kills a running task.
func (e *Executor) KillTask(taskID string) error {
	e.mu.RLock()
	cancel, exists := e.cancelFuncs[taskID]
	e.mu.RUnlock()

	if !exists {
		return fmt.Errorf("task %s not found or not running", taskID)
	}

	// Record the kill terminal state before cancellation wakes the handler.
	// Otherwise the handler can finish in the cancel->Update window and publish
	// Failed/Completed first.
	killed := false
	if err := e.registry.Update(taskID, func(ts TaskState) TaskState {
		base := ts.GetBase()
		if base.Status == TaskStatusCompleted || base.Status == TaskStatusFailed || base.Status == TaskStatusKilled {
			return ts
		}
		base.Status = TaskStatusKilled
		now := time.Now()
		base.EndTime = &now
		killed = true
		return ts
	}); err != nil {
		return err
	}
	if !killed {
		return fmt.Errorf("task %s not found or not running", taskID)
	}
	cancel()
	return nil
}

// AgentHandler is a function that handles agent execution.
type AgentHandler func(ctx context.Context, task *LocalAgentTaskState) (any, error)

// ShellHandler is a function that handles shell execution.
type ShellHandler func(ctx context.Context, task *LocalShellTaskState) (*int, error)

// RemoteAgentHandler is a function that handles remote agent execution.
type RemoteAgentHandler func(ctx context.Context, task *RemoteAgentTaskState) (any, error)

// =============================================================================
// Task Manager
// =============================================================================

// Manager provides high-level task management.
type Manager struct {
	registry *Registry
	executor *Executor
	store    *types.AppStateStore
	taskChan chan TaskNotification
	mu       sync.RWMutex
}

const terminalNotificationDeliveryTimeout = 250 * time.Millisecond

// NewManager creates a new task manager.
func NewManager(store *types.AppStateStore) *Manager {
	registry := NewRegistry()
	return &Manager{
		registry: registry,
		executor: NewExecutor(registry),
		store:    store,
		taskChan: make(chan TaskNotification, 100),
	}
}

// SpawnLocalAgent spawns a new local agent task.
func (m *Manager) SpawnLocalAgent(ctx context.Context, prompt, agentType, description string, background bool) (*LocalAgentTaskState, error) {
	id := generateTaskID()
	task := CreateLocalAgentTask(id, prompt, agentType, description)
	task.IsBackgrounded = background

	if err := m.registry.Register(task); err != nil {
		return nil, err
	}

	m.store.Update(func(state *types.AppState) *types.AppState {
		state.Tasks[id] = types.TaskStateBase{
			ID:          id,
			Type:        types.TaskTypeLocalAgent,
			Status:      types.TaskStatusPending,
			Description: description,
			StartTime:   task.StartTime,
		}
		return state
	})

	m.notifyTaskCreated(task)
	return task, nil
}

// SpawnLocalShell spawns a new local shell task.
func (m *Manager) SpawnLocalShell(ctx context.Context, command, directory, description string, background bool) (*LocalShellTaskState, error) {
	id := generateTaskID()
	task := CreateLocalShellTask(id, command, directory, description)
	task.IsBackgrounded = background

	if err := m.registry.Register(task); err != nil {
		return nil, err
	}

	m.store.Update(func(state *types.AppState) *types.AppState {
		state.Tasks[id] = types.TaskStateBase{
			ID:          id,
			Type:        types.TaskTypeLocalBash,
			Status:      types.TaskStatusPending,
			Description: description,
			StartTime:   task.StartTime,
		}
		return state
	})

	m.notifyTaskCreated(task)
	return task, nil
}

// SpawnRemoteAgent spawns a new remote agent task.
func (m *Manager) SpawnRemoteAgent(ctx context.Context, command, sessionID, description string) (*RemoteAgentTaskState, error) {
	id := generateTaskID()
	task := CreateRemoteAgentTask(id, command, sessionID, description)

	if err := m.registry.Register(task); err != nil {
		return nil, err
	}

	m.store.Update(func(state *types.AppState) *types.AppState {
		state.Tasks[id] = types.TaskStateBase{
			ID:          id,
			Type:        types.TaskTypeRemoteAgent,
			Status:      types.TaskStatusPending,
			Description: description,
			StartTime:   task.StartTime,
		}
		return state
	})

	m.notifyTaskCreated(task)
	return task, nil
}

// GetTask retrieves a task by ID.
func (m *Manager) GetTask(id string) TaskState {
	return m.registry.Get(id)
}

// SetTaskToolUseID stamps the originating tool_use id onto a task so terminal
// notifications can be correlated with the tool call that started it.
func (m *Manager) SetTaskToolUseID(taskID, toolUseID string) {
	if taskID == "" || toolUseID == "" {
		return
	}
	_ = m.registry.Update(taskID, func(ts TaskState) TaskState {
		base := ts.GetBase()
		base.ToolUseId = toolUseID
		return ts
	})
}

// GetAllTasks returns all tasks.
func (m *Manager) GetAllTasks() map[string]TaskState {
	return m.registry.GetAll()
}

// GetBackgroundTasks returns all background tasks.
func (m *Manager) GetBackgroundTasks() []TaskState {
	tasks := m.registry.GetAll()
	result := make([]TaskState, 0)
	for _, task := range tasks {
		if IsBackgroundTask(task) {
			result = append(result, task)
		}
	}
	return result
}

// CountRunningBackgroundAgents returns the number of non-terminal background
// sub-agent tasks. AgentTool uses it to enforce a concurrency limit so delegated
// runs cannot grow without bound.
func (m *Manager) CountRunningBackgroundAgents() int {
	tasks := m.registry.GetAll()
	count := 0
	for _, task := range tasks {
		agentTask, ok := task.(*LocalAgentTaskState)
		if !ok || agentTask == nil || !agentTask.IsBackgrounded {
			continue
		}
		if !types.IsTerminalTaskStatus(agentTask.Status) {
			count++
		}
	}
	return count
}

// DefaultTaskRetention is how long completed/failed/killed background tasks are
// kept before automatic cleanup.
const DefaultTaskRetention = 24 * time.Hour

// KillTask kills a task by ID.
func (m *Manager) KillTask(id string) error {
	if m.registry.Get(id) == nil {
		return fmt.Errorf("task %s not found", id)
	}

	if err := m.executor.KillTask(id); err != nil {
		return err
	}

	m.store.Update(func(state *types.AppState) *types.AppState {
		if t, ok := state.Tasks[id]; ok {
			t.Status = types.TaskStatusKilled
			now := time.Now()
			t.EndTime = &now
			state.Tasks[id] = t
		}
		return state
	})

	// Fetch the canonical post-kill snapshot. The pre-kill snapshot still says
	// "running", which previously produced an incorrect terminal notification.
	task := m.registry.Get(id)
	if task != nil {
		m.notifyTaskKilled(task)
	}
	return nil
}

// RetrieveTask retrieves a task result.
func (m *Manager) RetrieveTask(id string) (any, error) {
	task := m.registry.Get(id)
	if task == nil {
		return nil, fmt.Errorf("task %s not found", id)
	}

	agentTask, ok := task.(*LocalAgentTaskState)
	if !ok {
		return nil, fmt.Errorf("task %s is not a local agent task", id)
	}

	if !types.IsTerminalTaskStatus(agentTask.Status) {
		return nil, fmt.Errorf("task %s is still running", id)
	}

	// Persist the retrieval flags on the canonical record (agentTask is a
	// read-only snapshot), then notify with the snapshot that carries the result.
	_ = m.registry.Update(id, func(ts TaskState) TaskState {
		if a, ok := ts.(*LocalAgentTaskState); ok {
			a.Retrieved = true
			a.Notified = true
		}
		return ts
	})
	agentTask.Retrieved = true
	agentTask.Notified = true
	m.notifyTaskRetrieved(agentTask)

	return agentTask.Result, nil
}

// PeekTask retrieves the current task state without mutating retrieval flags.
func (m *Manager) PeekTask(id string) TaskState {
	return m.registry.Get(id)
}

// Notifications returns the notification channel.
func (m *Manager) Notifications() <-chan TaskNotification {
	return m.taskChan
}

// StartExecution starts executing a local agent task.
func (m *Manager) StartExecution(ctx context.Context, taskID string, handler AgentHandler) error {
	task := m.registry.Get(taskID)
	if task == nil {
		return fmt.Errorf("task %s not found", taskID)
	}

	agentTask, ok := task.(*LocalAgentTaskState)
	if !ok {
		return fmt.Errorf("task %s is not a local agent task", taskID)
	}

	return m.executor.ExecuteLocalAgent(ctx, agentTask, handler)
}

// StartExecutionWithNotification starts a local agent task and notifies when it reaches a terminal state.
func (m *Manager) StartExecutionWithNotification(ctx context.Context, taskID string, handler AgentHandler) error {
	task := m.registry.Get(taskID)
	if task == nil {
		return fmt.Errorf("task %s not found", taskID)
	}

	agentTask, ok := task.(*LocalAgentTaskState)
	if !ok {
		return fmt.Errorf("task %s is not a local agent task", taskID)
	}

	return m.executor.ExecuteLocalAgent(ctx, agentTask, func(execCtx context.Context, task *LocalAgentTaskState) (any, error) {
		result, err := handler(execCtx, task)
		defer func() {
			go func() {
				for i := 0; i < 20; i++ {
					latest, ok := m.registry.Get(taskID).(*LocalAgentTaskState)
					if ok && types.IsTerminalTaskStatus(latest.Status) {
						// KillTask already emitted the single terminal notification
						// for a killed task; do not emit a duplicate completion.
						if latest.Status != TaskStatusKilled {
							m.notifyTaskCompleted(latest)
						}
						return
					}
					time.Sleep(10 * time.Millisecond)
				}
			}()
		}()
		return result, err
	})
}

// StartShellExecution starts executing a shell task and emits a terminal
// notification when it completes, fails or is killed.
func (m *Manager) StartShellExecution(ctx context.Context, taskID string, handler ShellHandler) error {
	task := m.registry.Get(taskID)
	if task == nil {
		return fmt.Errorf("task %s not found", taskID)
	}

	shellTask, ok := task.(*LocalShellTaskState)
	if !ok {
		return fmt.Errorf("task %s is not a shell task", taskID)
	}

	return m.executor.ExecuteLocalShell(ctx, shellTask, func(execCtx context.Context, task *LocalShellTaskState) (*int, error) {
		exitCode, err := handler(execCtx, task)
		// The executor's finishTask runs immediately after the handler returns;
		// poll briefly for the canonical terminal state before notifying, the
		// same ordering used by background agent notifications.
		go func() {
			for i := 0; i < 20; i++ {
				latest := m.registry.Get(taskID)
				if latest != nil && types.IsTerminalTaskStatus(types.TaskStatus(latest.GetBase().Status)) {
					if types.TaskStatus(latest.GetBase().Status) != TaskStatusKilled {
						m.deliverNotification(CreateNotification(latest, ""))
					}
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
		}()
		return exitCode, err
	})
}

// StartRemoteExecution starts executing a remote agent task.
func (m *Manager) StartRemoteExecution(ctx context.Context, taskID string, handler RemoteAgentHandler) error {
	task := m.registry.Get(taskID)
	if task == nil {
		return fmt.Errorf("task %s not found", taskID)
	}

	remoteTask, ok := task.(*RemoteAgentTaskState)
	if !ok {
		return fmt.Errorf("task %s is not a remote agent task", taskID)
	}

	return m.executor.ExecuteRemoteAgent(ctx, remoteTask, handler)
}

// Cleanup removes completed/failed tasks older than the given duration.
func (m *Manager) Cleanup(olderThan time.Duration) int {
	m.mu.Lock()
	defer m.mu.Unlock()

	tasks := m.registry.GetAll()
	cleaned := 0
	now := time.Now()

	removed := make([]string, 0)
	for id, task := range tasks {
		base := task.GetBase()
		if types.IsTerminalTaskStatus(base.Status) {
			if base.EndTime != nil && now.Sub(*base.EndTime) > olderThan {
				m.registry.Unregister(id)
				removed = append(removed, id)
				cleaned++
			}
		}
	}
	if len(removed) > 0 {
		removedSet := make(map[string]bool, len(removed))
		for _, id := range removed {
			removedSet[id] = true
			// Shell output logs are per-task files; drop them with the task.
			if path := GetTaskOutputPath(id); path != "" {
				_ = os.Remove(path)
			}
		}
		m.store.Update(func(state *types.AppState) *types.AppState {
			for id := range removedSet {
				delete(state.Tasks, id)
			}
			return state
		})
	}

	return cleaned
}

// notifyTaskCreated sends a task creation notification.
func (m *Manager) notifyTaskCreated(task TaskState) {
	notification := CreateNotification(task, "")
	select {
	case m.taskChan <- notification:
	default:
	}
}

// deliverNotification gives an active consumer a bounded chance to drain a
// full channel. It deliberately does not spawn an unbounded goroutine per
// notification: CLI managers may have no notification consumer at all.
func (m *Manager) deliverNotification(notification TaskNotification) {
	timer := time.NewTimer(terminalNotificationDeliveryTimeout)
	defer timer.Stop()
	select {
	case m.taskChan <- notification:
	case <-timer.C:
	}
}

// notifyTaskKilled sends a task killed notification.
func (m *Manager) notifyTaskKilled(task TaskState) {
	m.deliverNotification(CreateNotification(task, "Task killed"))
}

// notifyTaskRetrieved sends a task retrieved notification.
func (m *Manager) notifyTaskRetrieved(task *LocalAgentTaskState) {
	notification := TaskNotification{
		TaskID:      task.ID,
		Description: task.Description,
		Status:      string(task.Status),
		ToolUseID:   task.ToolUseId,
		Result:      taskResultString(task.Result),
		Error:       task.Error,
		Timestamp:   time.Now(),
	}
	select {
	case m.taskChan <- notification:
	default:
	}
}

func (m *Manager) notifyTaskCompleted(task *LocalAgentTaskState) {
	task.Notified = true
	m.deliverNotification(CreateNotification(task, ""))
}

// =============================================================================
// Progress Tracking
// =============================================================================

// UpdateProgress updates the progress of a local agent task. The mutation runs
// through registry.Update so it lands on the canonical record; the previous
// Get()-then-mutate touched a throwaway clone and the progress was lost.
func (m *Manager) UpdateProgress(taskID string, progress AgentProgress) error {
	var typeErr error
	err := m.registry.Update(taskID, func(ts TaskState) TaskState {
		agentTask, ok := ts.(*LocalAgentTaskState)
		if !ok {
			typeErr = fmt.Errorf("task %s is not a local agent task", taskID)
			return ts
		}
		p := progress
		agentTask.Progress = &p
		return ts
	})
	if err != nil {
		return err
	}
	return typeErr
}

// AddToolActivity adds a tool activity to progress tracking.
func (m *Manager) AddToolActivity(taskID string, activity ToolActivity) error {
	var typeErr error
	err := m.registry.Update(taskID, func(ts TaskState) TaskState {
		agentTask, ok := ts.(*LocalAgentTaskState)
		if !ok {
			typeErr = fmt.Errorf("task %s is not a local agent task", taskID)
			return ts
		}
		if agentTask.Progress == nil {
			agentTask.Progress = &AgentProgress{}
		}
		agentTask.Progress.ToolUseCount++
		agentTask.Progress.RecentActivities = append(agentTask.Progress.RecentActivities, activity)
		if len(agentTask.Progress.RecentActivities) > 10 {
			agentTask.Progress.RecentActivities = agentTask.Progress.RecentActivities[len(agentTask.Progress.RecentActivities)-10:]
		}
		return ts
	})
	if err != nil {
		return err
	}
	return typeErr
}

// =============================================================================
// Task ID Generation
// =============================================================================

var taskIDCounter uint64
var taskIDMu sync.Mutex

func generateTaskID() string {
	taskIDMu.Lock()
	defer taskIDMu.Unlock()
	taskIDCounter++
	return fmt.Sprintf("task-%d-%d", time.Now().UnixNano(), taskIDCounter)
}

// =============================================================================
// JSON Serialization Helpers
// =============================================================================

// SerializeTask serializes a task to JSON.
func SerializeTask(task TaskState) ([]byte, error) {
	return json.Marshal(task)
}

// DeserializeTask deserializes a task from JSON.
func DeserializeTask(data []byte) (TaskState, error) {
	var base TaskStateBase
	if err := json.Unmarshal(data, &base); err != nil {
		return nil, err
	}

	switch base.Type {
	case TaskTypeLocalAgent:
		var task LocalAgentTaskState
		if err := json.Unmarshal(data, &task); err != nil {
			return nil, err
		}
		return &task, nil
	case TaskTypeLocalShell:
		var task LocalShellTaskState
		if err := json.Unmarshal(data, &task); err != nil {
			return nil, err
		}
		return &task, nil
	case TaskTypeRemoteAgent:
		var task RemoteAgentTaskState
		if err := json.Unmarshal(data, &task); err != nil {
			return nil, err
		}
		return &task, nil
	default:
		return nil, fmt.Errorf("unknown task type: %s", base.Type)
	}
}
