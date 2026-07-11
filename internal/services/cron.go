package services

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/robfig/cron/v3"

	"autopentest-go/internal/utils"
)

// cronCommandTimeout bounds how long a single scheduled shell command may run so
// a hung task cannot occupy a worker indefinitely.
const cronCommandTimeout = 30 * time.Minute

// CronTask is a persisted scheduled job.
type CronTask struct {
	ID          string `json:"id"`
	Name        string `json:"name,omitempty"`
	Schedule    string `json:"schedule"`
	Command     string `json:"command,omitempty"`
	AgentPrompt string `json:"agentPrompt,omitempty"`
	Cwd         string `json:"cwd,omitempty"`
	Enabled     bool   `json:"enabled"`
	LastRunUnix int64  `json:"lastRunUnix,omitempty"`
	LastError   string `json:"lastError,omitempty"`
}

// CronRunner executes an agent prompt when a scheduled task fires.
type CronRunner func(ctx context.Context, task CronTask) error

// CronScheduler persists and runs cron tasks.
type CronScheduler struct {
	mu      sync.Mutex
	path    string
	cron    *cron.Cron
	entries map[string]cron.EntryID
	tasks   map[string]CronTask
	runner  CronRunner
	started bool
	// ctx bounds the lifetime of in-flight task runs. Stop cancels it so a
	// long-running scheduled agent/command is aborted at shutdown rather than
	// outliving the scheduler.
	ctx    context.Context
	cancel context.CancelFunc
}

// NewCronScheduler creates a scheduler with standard five-field cron syntax.
func NewCronScheduler(path string, runner CronRunner) *CronScheduler {
	ctx, cancel := context.WithCancel(context.Background())
	return &CronScheduler{
		path: strings.TrimSpace(path),
		// SkipIfStillRunning prevents a slow task from stacking overlapping runs.
		cron:    cron.New(cron.WithChain(cron.SkipIfStillRunning(cron.DiscardLogger))),
		entries: make(map[string]cron.EntryID),
		tasks:   make(map[string]CronTask),
		runner:  runner,
		ctx:     ctx,
		cancel:  cancel,
	}
}

// Start loads persisted tasks and starts the scheduler.
func (s *CronScheduler) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return nil
	}
	// A prior Stop cancelled s.ctx permanently. Recreate it on (re)start so
	// scheduled tasks do not immediately fail on an already-cancelled context.
	if s.ctx == nil || s.ctx.Err() != nil {
		s.ctx, s.cancel = context.WithCancel(context.Background())
	}
	if err := s.loadLocked(); err != nil {
		return err
	}
	for _, task := range s.tasks {
		if task.Enabled {
			if err := s.scheduleLocked(task); err != nil {
				task.LastError = err.Error()
				s.tasks[task.ID] = task
			}
		}
	}
	s.cron.Start()
	s.started = true
	return nil
}

// Stop stops the scheduler and cancels any in-flight task runs.
func (s *CronScheduler) Stop() context.Context {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.started = false
	if s.cancel != nil {
		s.cancel()
	}
	return s.cron.Stop()
}

// Create registers and persists a cron task.
func (s *CronScheduler) Create(task CronTask) (CronTask, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	task.ID = strings.TrimSpace(task.ID)
	if task.ID == "" {
		task.ID = fmt.Sprintf("cron-%d", time.Now().UnixNano())
	}
	task.Schedule = strings.TrimSpace(task.Schedule)
	task.Command = strings.TrimSpace(task.Command)
	task.AgentPrompt = strings.TrimSpace(task.AgentPrompt)
	if task.Schedule == "" {
		return CronTask{}, fmt.Errorf("schedule is required")
	}
	if task.Command == "" && task.AgentPrompt == "" {
		return CronTask{}, fmt.Errorf("command or agentPrompt is required")
	}
	task.Enabled = true
	if _, ok := s.tasks[task.ID]; ok {
		return CronTask{}, fmt.Errorf("cron task %s already exists", task.ID)
	}
	if _, err := cron.ParseStandard(task.Schedule); err != nil {
		return CronTask{}, err
	}
	s.tasks[task.ID] = task
	if s.started {
		if err := s.scheduleLocked(task); err != nil {
			delete(s.tasks, task.ID)
			return CronTask{}, err
		}
	} else if _, err := cron.ParseStandard(task.Schedule); err != nil {
		delete(s.tasks, task.ID)
		return CronTask{}, err
	}
	if err := s.saveLocked(); err != nil {
		return CronTask{}, err
	}
	return task, nil
}

// Delete removes a cron task.
func (s *CronScheduler) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("id is required")
	}
	if entryID, ok := s.entries[id]; ok {
		s.cron.Remove(entryID)
		delete(s.entries, id)
	}
	if _, ok := s.tasks[id]; !ok {
		return fmt.Errorf("cron task %s not found", id)
	}
	delete(s.tasks, id)
	return s.saveLocked()
}

// List returns persisted cron tasks.
func (s *CronScheduler) List() []CronTask {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]CronTask, 0, len(s.tasks))
	for _, task := range s.tasks {
		out = append(out, task)
	}
	return out
}

func (s *CronScheduler) scheduleLocked(task CronTask) error {
	entryID, err := s.cron.AddFunc(task.Schedule, func() {
		s.runTask(task.ID)
	})
	if err != nil {
		return err
	}
	s.entries[task.ID] = entryID
	return nil
}

func (s *CronScheduler) runTask(id string) {
	s.mu.Lock()
	task, ok := s.tasks[id]
	s.mu.Unlock()
	if !ok {
		return
	}

	s.mu.Lock()
	baseCtx := s.ctx
	s.mu.Unlock()
	if baseCtx == nil {
		baseCtx = context.Background()
	}

	var err error
	func() {
		// Recover so a panicking task cannot poison the shared cron worker chain.
		// The runner receives the scheduler-lifetime context directly (cancelled
		// on Stop); shell commands are additionally bounded by runCronCommand's
		// own per-run timeout.
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("cron task %q panicked: %v", id, r)
			}
		}()
		if task.AgentPrompt != "" && s.runner != nil {
			err = s.runner(baseCtx, task)
		} else if task.Command != "" {
			err = runCronCommand(baseCtx, task)
		}
	}()

	s.mu.Lock()
	task = s.tasks[id]
	task.LastRunUnix = time.Now().Unix()
	if err != nil {
		task.LastError = err.Error()
	} else {
		task.LastError = ""
	}
	s.tasks[id] = task
	_ = s.saveLocked()
	s.mu.Unlock()
}

func runCronCommand(ctx context.Context, task CronTask) error {
	// Scheduled commands run unattended, so they must clear the same static
	// shell-safety checks the interactive Bash tool uses. Anything that would
	// require human approval ("ask") or is outright dangerous ("deny") is
	// refused here rather than executed silently.
	if safety := utils.BashCommandIsSafe(task.Command); safety.Behavior == "deny" || safety.Behavior == "ask" {
		return fmt.Errorf("cron command blocked by shell safety policy (%s): %s", safety.Behavior, safety.Message)
	}
	runCtx, cancel := context.WithTimeout(ctx, cronCommandTimeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, "sh", "-c", task.Command)
	if task.Cwd != "" {
		cmd.Dir = task.Cwd
	}
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}

func (s *CronScheduler) loadLocked() error {
	if s.path == "" {
		return nil
	}
	data, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var tasks []CronTask
	if err := json.Unmarshal(data, &tasks); err != nil {
		return err
	}
	for _, task := range tasks {
		if task.ID != "" {
			s.tasks[task.ID] = task
		}
	}
	return nil
}

func (s *CronScheduler) saveLocked() error {
	if s.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0755); err != nil {
		return err
	}
	tasks := make([]CronTask, 0, len(s.tasks))
	for _, task := range s.tasks {
		tasks = append(tasks, task)
	}
	data, err := json.MarshalIndent(tasks, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.path, data, 0600)
}
