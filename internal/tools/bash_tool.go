package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/fleet"
	"github.com/expiol/pwnterm/internal/sandbox"
	"github.com/expiol/pwnterm/internal/storage"
	"github.com/expiol/pwnterm/internal/tasks"
	"github.com/expiol/pwnterm/internal/types"
)

// BashTool executes shell commands locally or on a designated fleet node.
type BashTool struct {
	*BaseTool
	manager      *tasks.Manager
	bgCtx        context.Context
	fleet        fleet.FleetExecutor
	activeTaskID func() string
	pinnedNode   string
	pinnedVia    string
	sandboxMode  string
}

var stderrDevNullRedirectRE = regexp.MustCompile(`(?:^|[\s;|&()])(?:2|&)\s*>>?\s*["']?/dev/null["']?(?:[\s;|&()]|$)`)

// NewBashTool creates a new Bash tool (foreground only in unit tests; host
// wiring replaces it with NewBashToolWithManager).
func NewBashTool() *BashTool {
	return NewBashToolWithManager(nil)
}

// NewBashToolWithManager creates a Bash tool that can move foreground commands
// to the background and start run_in_background commands as managed tasks.
func NewBashToolWithManager(manager *tasks.Manager) *BashTool {
	return &BashTool{
		BaseTool: &BaseTool{
			name:          constants.ToolBash,
			description:   constants.DescBash,
			inputSchema:   convertSchema(constants.GetBashToolSchema()),
			isEnabled:     true,
			isReadOnly:    false,
			isDestructive: true,
		},
		manager: manager,
	}
}

// SetBackgroundContext injects an app-lifetime context used as the parent for
// background shells, so app shutdown/proxy kill-switch can terminate them.
func (t *BashTool) SetBackgroundContext(ctx context.Context) {
	t.bgCtx = ctx
}

// SetFleet wires multi-node execution and optional session-pinned node/relay defaults.
func (t *BashTool) SetFleet(exec fleet.FleetExecutor, activeTaskID func() string, pinnedNode, pinnedVia string) {
	t.fleet = exec
	t.activeTaskID = activeTaskID
	t.pinnedNode = pinnedNode
	t.pinnedVia = pinnedVia
}

// SetBashSandboxMode sets off|auto|required for this Bash tool. An empty value
// falls back to PWNTERM_BASH_SANDBOX, then to auto (sandbox when the host
// backend is available). Operators can force off or required explicitly.
func (t *BashTool) SetBashSandboxMode(mode string) {
	t.sandboxMode = strings.TrimSpace(mode)
}

func (t *BashTool) bashSandboxMode() (string, error) {
	mode := strings.ToLower(strings.TrimSpace(t.sandboxMode))
	if mode == "" {
		mode = strings.ToLower(strings.TrimSpace(os.Getenv("PWNTERM_BASH_SANDBOX")))
	}
	switch mode {
	case "off", "0", "false", "no":
		return "off", nil
	case "":
		return "auto", nil
	case "required", "strict", "on", "1", "true", "yes":
		return "required", nil
	case "auto":
		if err := sandbox.Available(); err != nil {
			return "off", nil
		}
		return "required", nil
	default:
		return "", fmt.Errorf("unsupported PWNTERM_BASH_SANDBOX mode %q (use off, auto, or required)", mode)
	}
}

func buildBashSandboxSpec(shell, shellFlag, command, dir, scratchpad string) sandbox.Spec {
	if strings.TrimSpace(dir) == "" {
		dir, _ = os.Getwd()
	}
	ro := make([]string, 0, 12)
	for _, p := range []string{"/usr", "/bin", "/sbin", "/lib", "/lib64", "/opt/homebrew", "/usr/local", "/etc", "/private/etc", "/private/var/select", "/System", "/Library", "/dev"} {
		if _, err := os.Stat(p); err == nil {
			ro = append(ro, p)
		}
	}
	if hostHome := strings.TrimSpace(os.Getenv("HOME")); hostHome != "" {
		for _, rel := range []string{"go/bin", ".local/bin", ".cargo/bin"} {
			if p := filepath.Join(hostHome, rel); p != "" {
				if _, err := os.Stat(p); err == nil {
					ro = append(ro, p)
				}
			}
		}
	}
	rw := make([]string, 0, 3)
	for _, p := range []string{dir, scratchpad} {
		if strings.TrimSpace(p) != "" {
			rw = append(rw, p)
		}
	}
	return sandbox.Spec{
		Argv:              []string{shell, shellFlag, command},
		ReadOnlyPaths:     ro,
		ReadWritePaths:    rw,
		Network:           true,
		AllowSubprocesses: true,
	}
}

func sandboxBashEnv(env []string, scratchpad string) []string {
	scratchpad = strings.TrimSpace(scratchpad)
	if scratchpad == "" {
		return env
	}
	out := make([]string, 0, len(env)+2)
	seenHome, seenTmp := false, false
	for _, item := range env {
		switch {
		case strings.HasPrefix(item, "HOME="):
			out = append(out, "HOME="+scratchpad)
			seenHome = true
		case strings.HasPrefix(item, "TMPDIR="):
			out = append(out, "TMPDIR="+scratchpad)
			seenTmp = true
		default:
			out = append(out, item)
		}
	}
	if !seenHome {
		out = append(out, "HOME="+scratchpad)
	}
	if !seenTmp {
		out = append(out, "TMPDIR="+scratchpad)
	}
	return out
}

func (t *BashTool) backgroundContext() context.Context {
	if t.bgCtx != nil {
		return t.bgCtx
	}
	return context.Background()
}

type bashCommandWait struct {
	err error
}

type bashProcess struct {
	cmd     *exec.Cmd
	capture *commandOutputCapture
	waitCh  chan bashCommandWait
}

// Call executes the bash command.
func (t *BashTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		Command         string       `json:"command"`
		Timeout         *toolInteger `json:"timeout,omitempty"`
		RunInBackground bool         `json:"run_in_background,omitempty"`
		Description     string       `json:"description,omitempty"`
		Node            string       `json:"node,omitempty"`
		Via             string       `json:"via,omitempty"`
		ProxyProfile    string       `json:"proxy_profile,omitempty"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}
	toolUseID := toolUseIDFromContext(toolCtx)
	if strings.TrimSpace(input.Command) == "" {
		return &types.ToolResult{
			Error:     fmt.Errorf("command is required"),
			ToolUseID: toolUseID,
		}, nil
	}
	if input.RunInBackground && t.manager == nil {
		return &types.ToolResult{
			Error:     fmt.Errorf("background task manager is not configured in this environment"),
			ToolUseID: toolUseID,
		}, nil
	}
	defaultTimeout, maxTimeout := constants.DefaultCommandTimeoutMs, constants.MaxCommandTimeoutMs
	if input.RunInBackground {
		defaultTimeout, maxTimeout = constants.DefaultBackgroundTimeoutMs, constants.MaxBackgroundTimeoutMs
	}
	timeout, err := commandTimeoutMillisecondsFor(input.Timeout, defaultTimeout, maxTimeout, input.RunInBackground)
	if err != nil {
		if input.RunInBackground {
			return &types.ToolResult{
				Error:     fmt.Errorf("timeout must be 0 (no limit) or between 1 and %d milliseconds", maxTimeout),
				ToolUseID: toolUseID,
			}, nil
		}
		return &types.ToolResult{
			Error:     err,
			ToolUseID: toolUseID,
		}, nil
	}

	// Check permissions (background commands still require the same approval).
	permResult, err := t.CheckPermissions(ctx, args, toolCtx)
	if err != nil {
		return nil, err
	}
	if permResult.Behavior == types.PermissionBehaviorDeny {
		return &types.ToolResult{
			Error:     fmt.Errorf("permission denied: %s", permResult.Message),
			ToolUseID: toolUseID,
		}, nil
	}

	targetNode, targetVia := effectiveNodeAndVia(input.Node, input.Via, t.pinnedNode, t.pinnedVia)
	taskID := ""
	if t.activeTaskID != nil {
		taskID = strings.TrimSpace(t.activeTaskID())
	}
	if taskID != "" {
		ctx = WithProxyTaskScope(ctx, taskID)
	}
	proxyRoute, haveProxyRoute, proxyErr := resolveProxyRouteForTool(ctx, constants.ToolBash, input.ProxyProfile, taskID, targetNode != "" || targetVia != "")
	if proxyErr != nil {
		return &types.ToolResult{Error: proxyErr, ToolUseID: toolUseID}, nil
	}
	if !proxyRoute.IsDefault() && (targetNode != "" || targetVia != "") {
		return &types.ToolResult{
			Error:     fmt.Errorf("proxy_profile %q cannot be combined with node/via (node=%q via=%q); remote Fleet/drone proxy profiles are not supported in this slice", proxyRoute.ProfileID, targetNode, targetVia),
			ToolUseID: toolUseID,
		}, nil
	}

	// Remote node execution path via FleetExecutor.
	if targetNode != "" {
		if t.fleet == nil {
			return &types.ToolResult{
				Error:     fmt.Errorf("fleet node %q requested, but no fleet coordinator is active (start /remote or pwnterm hub first)", targetNode),
				ToolUseID: toolUseID,
			}, nil
		}
		desc := strings.TrimSpace(input.Description)
		if desc == "" {
			desc = fmt.Sprintf("@%s: %s", targetNode, defaultCommandDescription(input.Command))
		}
		dur := time.Duration(timeout) * time.Millisecond
		if input.RunInBackground && t.manager != nil {
			bgTask, err := t.manager.SpawnLocalAgent(ctx, input.Command, "remote-bash", desc, true)
			if err != nil {
				return &types.ToolResult{Error: fmt.Errorf("spawn background remote command: %w", err), ToolUseID: toolUseID}, nil
			}
			t.manager.SetTaskToolUseID(bgTask.ID, toolUseID)
			fleetExec := t.fleet
			cmdStr := input.Command
			startErr := t.manager.StartExecutionWithNotification(t.backgroundContext(), bgTask.ID, func(execCtx context.Context, _ *tasks.LocalAgentTaskState) (any, error) {
				runCtx := execCtx
				var cancel context.CancelFunc
				if dur > 0 {
					runCtx, cancel = context.WithTimeout(execCtx, dur)
					defer cancel()
				}
				res, rerr := fleetExec.ExecOnNode(runCtx, targetNode, targetVia, taskID, cmdStr, dur, nil)
				prefix := formatFleetRouteTag(firstNonEmptyString(res.RuntimeID, targetNode), firstNonEmptyString(res.ViaRuntimeID, targetVia))
				if rerr != nil {
					return prefix + res.Output, rerr
				}
				if res.ExitCode != 0 {
					return prefix + res.Output, fmt.Errorf("remote command exited with code %d", res.ExitCode)
				}
				return prefix + distillCommandOutput(runCtx, cmdStr, []byte(res.Output)), nil
			})
			if startErr != nil {
				return &types.ToolResult{Error: startErr, ToolUseID: toolUseID}, nil
			}
			return &types.ToolResult{
				Output:    fmt.Sprintf("%sRemote command started in background.\nTask ID: %s", formatFleetRouteTag(targetNode, targetVia), bgTask.ID),
				ToolUseID: toolUseID,
			}, nil
		}

		res, rerr := t.fleet.ExecOnNode(ctx, targetNode, targetVia, taskID, input.Command, dur, func(_ string, chunk string) {
			if onProgress != nil && chunk != "" {
				onProgress(chunk)
			}
		})
		prefix := formatFleetRouteTag(firstNonEmptyString(res.RuntimeID, targetNode), firstNonEmptyString(res.ViaRuntimeID, targetVia))
		if rerr != nil {
			return &types.ToolResult{
				Output:    prefix + res.Output,
				Error:     fmt.Errorf("remote command failed: %w", rerr),
				ToolUseID: toolUseID,
			}, nil
		}
		if res.ExitCode != 0 {
			return &types.ToolResult{
				Output:    prefix + res.Output,
				Error:     fmt.Errorf("remote command exited with code %d", res.ExitCode),
				ToolUseID: toolUseID,
			}, nil
		}
		return &types.ToolResult{
			Output:    prefix + distillCommandOutput(ctx, input.Command, []byte(res.Output)),
			ToolUseID: toolUseID,
		}, nil
	}

	var viaCleanup func()
	var socksViaURL, httpViaURL string
	if targetVia != "" {
		if t.fleet == nil {
			return &types.ToolResult{
				Error:     fmt.Errorf("relay node %q requested, but no fleet coordinator is active", targetVia),
				ToolUseID: toolUseID,
			}, nil
		}
		proxyParentCtx := ctx
		if input.RunInBackground {
			proxyParentCtx = t.backgroundContext()
		}
		sURL, hURL, cleanup, perr := startLocalViaProxy(proxyParentCtx, t.fleet, targetVia, taskID)
		if perr != nil {
			return &types.ToolResult{Error: perr, ToolUseID: toolUseID}, nil
		}
		socksViaURL, httpViaURL, viaCleanup = sURL, hURL, cleanup
		if !input.RunInBackground {
			defer viaCleanup()
		}
	}

	shell := "/bin/sh"
	shellFlag := "-c"
	if shellPath := os.Getenv("SHELL"); shellPath != "" {
		shell = shellPath
	}
	cmd := exec.Command(shell, shellFlag, input.Command)
	dir := ""
	if toolCtx != nil && toolCtx.Options.Cwd != "" {
		dir = toolCtx.Options.Cwd
	} else if cwd, err := os.Getwd(); err == nil {
		dir = cwd
	}
	cmd.Dir = dir
	scratchpad := storage.Current().ScratchpadDirFor(taskID)
	cmd.Env = commandEnvironmentWithScratchpad(os.Environ(), scratchpad)
	if haveProxyRoute && !proxyRoute.IsDefault() {
		env, perr := currentProxyRouteResolver().ProxyRouteEnv(ctx, proxyRoute, cmd.Env)
		if perr != nil {
			return &types.ToolResult{Error: perr, ToolUseID: toolUseID}, nil
		}
		cmd.Env = env
	}
	if dir != "" {
		cmd.Env = append(cmd.Env, "PWNTERM_WORKSPACE="+dir)
	}
	if socksViaURL != "" {
		cmd.Env = append(cmd.Env,
			"ALL_PROXY="+socksViaURL,
			"all_proxy="+socksViaURL,
			"HTTP_PROXY="+httpViaURL,
			"http_proxy="+httpViaURL,
			"HTTPS_PROXY="+httpViaURL,
			"https_proxy="+httpViaURL,
		)
	}
	if mode, merr := t.bashSandboxMode(); merr != nil {
		return &types.ToolResult{Error: merr, ToolUseID: toolUseID}, nil
	} else if mode == "required" {
		sandboxEnv := cmd.Env
		spec := buildBashSandboxSpec(shell, shellFlag, input.Command, dir, scratchpad)
		argv, werr := sandbox.Wrap(spec)
		if werr != nil {
			return &types.ToolResult{Error: fmt.Errorf("bash OS sandbox unavailable: %w", werr), ToolUseID: toolUseID}, nil
		}
		cmd = exec.Command(argv[0], argv[1:]...)
		cmd.Dir = dir
		cmd.Env = sandboxBashEnv(sandboxEnv, scratchpad)
	}
	configureCommandProcessGroup(cmd)

	desc := strings.TrimSpace(input.Description)
	if desc == "" {
		desc = defaultCommandDescription(input.Command)
	}
	capture := newCommandOutputCapture(maxCommandOutputBytes)
	proc, err := startBashProcess(cmd, capture)
	if err != nil {
		capture.Close()
		return &types.ToolResult{
			Error:     fmt.Errorf("command failed to start: %w", err),
			ToolUseID: toolUseID,
		}, nil
	}

	if input.RunInBackground {
		res := t.launchBackgroundProcess(proc, desc, input.Command, dir, toolUseID, time.Duration(timeout)*time.Millisecond, false)
		return res, nil
	}

	epochCtx, cancelEpoch := withSubprocessEpoch(ctx)
	defer cancelEpoch()
	runCtx, cancelRun := context.WithTimeout(epochCtx, time.Duration(timeout)*time.Millisecond)
	defer cancelRun()

	var backgroundCh <-chan struct{}
	if toolCtx != nil && toolCtx.Background != nil && t.manager != nil {
		ch, release := toolCtx.Background.Arm()
		backgroundCh = ch
		defer release()
	}

	select {
	case res := <-proc.waitCh:
		output := capture.Bytes()
		capture.Close()
		if res.err != nil {
			commandErr := fmt.Errorf("command failed: %w", res.err)
			if stderrDevNullRedirectRE.MatchString(input.Command) {
				commandErr = fmt.Errorf("%w; stderr was redirected to /dev/null, retry without stderr suppression to inspect diagnostics", commandErr)
			}
			return &types.ToolResult{
				Output:    string(output),
				Error:     commandErr,
				ToolUseID: toolUseID,
			}, nil
		}
		return &types.ToolResult{
			Output:    distillCommandOutput(ctx, input.Command, output),
			ToolUseID: toolUseID,
		}, nil
	case <-backgroundCh:
		// The operator pressed Ctrl+B: keep the running process alive and hand
		// it to the task manager. The original foreground context is detached.
		return t.detachToBackground(proc, capture, desc, input.Command, dir, toolUseID), nil
	case <-runCtx.Done():
		killCommandProcessTree(cmd)
		// Wait briefly for Wait() to reap the process. The wait goroutine owns
		// the only receive from waitCh, so a bounded wait cannot leak it.
		select {
		case <-proc.waitCh:
		case <-time.After(2 * time.Second):
		}
		output := capture.Bytes()
		capture.Close()
		if ctx.Err() != nil {
			return &types.ToolResult{
				Output:    string(output),
				Error:     fmt.Errorf("command interrupted: %w", ctx.Err()),
				ToolUseID: toolUseID,
			}, nil
		}
		if epochCtx.Err() != nil {
			return &types.ToolResult{
				Output:    string(output),
				Error:     fmt.Errorf("command interrupted by egress kill-switch: %w", epochCtx.Err()),
				ToolUseID: toolUseID,
			}, nil
		}
		return &types.ToolResult{
			Output:    string(output),
			Error:     fmt.Errorf("command timed out after %dms", timeout),
			ToolUseID: toolUseID,
		}, nil
	}
}

func startBashProcess(cmd *exec.Cmd, capture *commandOutputCapture) (*bashProcess, error) {
	cmd.Stdout = capture
	cmd.Stderr = capture
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	proc := &bashProcess{cmd: cmd, capture: capture, waitCh: make(chan bashCommandWait, 1)}
	go func() {
		proc.waitCh <- bashCommandWait{err: cmd.Wait()}
	}()
	return proc, nil
}

// launchBackgroundProcess registers an already-started process as a managed
// LocalShell task and returns immediately with its task ID.
func (t *BashTool) launchBackgroundProcess(proc *bashProcess, desc, command, dir, toolUseID string, timeout time.Duration, operatorDetached bool) *types.ToolResult {
	task, err := t.manager.SpawnLocalShell(t.backgroundContext(), command, dir, desc, true)
	if err != nil {
		killCommandProcessTree(proc.cmd)
		proc.capture.Close()
		return &types.ToolResult{Error: fmt.Errorf("failed to create background task: %w", err), ToolUseID: toolUseID}
	}
	t.manager.SetTaskToolUseID(task.ID, toolUseID)
	outputFile, err := tasks.OpenTaskOutputFile(task.ID)
	if err != nil {
		killCommandProcessTree(proc.cmd)
		proc.capture.Close()
		_ = t.manager.KillTask(task.ID)
		return &types.ToolResult{Error: fmt.Errorf("failed to prepare task output log: %w", err), ToolUseID: toolUseID}
	}
	if err := proc.capture.Detach(outputFile); err != nil {
		_ = outputFile.Close()
		killCommandProcessTree(proc.cmd)
		proc.capture.Close()
		_ = t.manager.KillTask(task.ID)
		return &types.ToolResult{Error: fmt.Errorf("failed to attach task output log: %w", err), ToolUseID: toolUseID}
	}
	return t.startManagedShell(proc, task, timeout, toolUseID, operatorDetached)
}

func (t *BashTool) detachToBackground(proc *bashProcess, capture *commandOutputCapture, desc, command, dir, toolUseID string) *types.ToolResult {
	return t.launchBackgroundProcess(proc, desc, command, dir, toolUseID, time.Duration(constants.DefaultBackgroundTimeoutMs)*time.Millisecond, true)
}

// startManagedShell starts the task-manager watcher for an already-running
// process. When the process finishes, the executor records its exit code; a
// terminal notification is emitted by Manager.StartShellExecution.
func (t *BashTool) startManagedShell(proc *bashProcess, task *tasks.LocalShellTaskState, timeout time.Duration, toolUseID string, operatorDetached bool) *types.ToolResult {
	baseCtx, cancelEpoch := withSubprocessEpoch(t.backgroundContext())
	runCtx := baseCtx
	cancelTimeout := func() {}
	if timeout > 0 {
		runCtx, cancelTimeout = context.WithTimeout(baseCtx, timeout)
	}
	handler := func(execCtx context.Context, _ *tasks.LocalShellTaskState) (*int, error) {
		defer proc.capture.Close()
		defer cancelTimeout()
		defer cancelEpoch()
		select {
		case res := <-proc.waitCh:
			if res.err == nil {
				code := 0
				return &code, nil
			}
			var exitErr *exec.ExitError
			if errors.As(res.err, &exitErr) {
				code := exitErr.ExitCode()
				return &code, nil
			}
			return nil, res.err
		case <-execCtx.Done():
			killCommandProcessTree(proc.cmd)
			select {
			case <-proc.waitCh:
			case <-time.After(2 * time.Second):
			}
			if errors.Is(execCtx.Err(), context.DeadlineExceeded) {
				return nil, fmt.Errorf("background command exceeded its time limit (%s)", timeout)
			}
			return nil, fmt.Errorf("background task canceled: %w", execCtx.Err())
		}
	}
	if err := t.manager.StartShellExecution(runCtx, task.ID, handler); err != nil {
		cancelTimeout()
		cancelEpoch()
		killCommandProcessTree(proc.cmd)
		proc.capture.Close()
		_ = t.manager.KillTask(task.ID)
		return &types.ToolResult{Error: fmt.Errorf("failed to start background task: %w", err), ToolUseID: toolUseID}
	}
	lead := "Command running in background."
	if operatorDetached {
		lead = "The operator moved this running command to the background with Ctrl+B (it kept running; it was not restarted)."
	}
	timeoutNote := "no task time limit (timeout=0); kill it with TaskKill when done"
	if timeout > 0 {
		timeoutNote = fmt.Sprintf("task time limit %s", timeout)
	}
	return &types.ToolResult{
		Output: fmt.Sprintf("%s\nTask ID: %s\nDescription: %s\nOutput log: %s\nTime limit: %s\nContinue useful work; do not busy-poll or sleep-wait. Check status/output with TaskGet (load via ToolSearch if not resident); set wait_ms only if you need the result before proceeding, up to 600000ms. Use TaskList to enumerate tasks and TaskKill to stop it. The operator can run /jobs; Ctrl+B backgrounds a foreground command and Esc interrupts it.",
			lead, task.ID, task.Description, tasks.GetTaskOutputPath(task.ID), timeoutNote),
		ToolUseID: toolUseID,
	}
}

func defaultCommandDescription(command string) string {
	text := strings.Join(strings.Fields(strings.ReplaceAll(strings.ReplaceAll(command, "\n", " "), "\t", " ")), " ")
	runes := []rune(text)
	if len(runes) > 80 {
		return string(runes[:79]) + "…"
	}
	return text
}

func (t *BashTool) IsConcurrencySafe(input json.RawMessage) bool { return false }

// maxCommandOutputBytes caps how much combined stdout+stderr a foreground
// command buffers in memory.
const maxCommandOutputBytes = 4 << 20 // 4 MiB

// maxBackgroundOutputBytes bounds the on-disk log for a background command so
// a runaway process cannot fill the disk. TaskGet reports truncation.
const maxBackgroundOutputBytes = 16 << 20 // 16 MiB

// cappedBuffer preserves the beginning and diagnostic tail of a stream while
// bounding memory. Write always reports the full length so the child process is
// never blocked or killed by a short write.
type cappedBuffer struct {
	head  []byte
	tail  []byte
	limit int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	written := len(p)
	if c.limit <= 0 {
		return written, nil
	}
	headLimit := (c.limit + 1) / 2
	if remaining := headLimit - len(c.head); remaining > 0 {
		take := min(remaining, len(p))
		c.head = append(c.head, p[:take]...)
		p = p[take:]
	}
	tailLimit := c.limit - headLimit
	if tailLimit <= 0 || len(p) == 0 {
		return written, nil
	}
	if len(p) >= tailLimit {
		c.tail = append(c.tail[:0], p[len(p)-tailLimit:]...)
		return written, nil
	}
	if overflow := len(c.tail) + len(p) - tailLimit; overflow > 0 {
		copy(c.tail, c.tail[overflow:])
		c.tail = c.tail[:len(c.tail)-overflow]
	}
	c.tail = append(c.tail, p...)
	return written, nil
}

func (c *cappedBuffer) Bytes() []byte {
	output := make([]byte, 0, len(c.head)+len(c.tail))
	output = append(output, c.head...)
	output = append(output, c.tail...)
	return output
}

// commandOutputCapture receives child output. Foreground commands keep a
// bounded in-memory head/tail buffer; if the operator backgrounds the command,
// Detach flushes that buffer to the task log and streams subsequent writes to
// disk so the process never blocks.
type commandOutputCapture struct {
	mu          sync.Mutex
	buf         *cappedBuffer
	file        *os.File
	fileLimit   int
	fileWritten int
	truncated   bool
}

func newCommandOutputCapture(limit int) *commandOutputCapture {
	return &commandOutputCapture{buf: &cappedBuffer{limit: limit}, fileLimit: maxBackgroundOutputBytes}
}

func (w *commandOutputCapture) Write(p []byte) (int, error) {
	written := len(p)
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		if w.buf != nil {
			_, _ = w.buf.Write(p)
		}
		return written, nil
	}
	if w.fileWritten >= w.fileLimit {
		w.truncated = true
		return written, nil
	}
	remaining := w.fileLimit - w.fileWritten
	if len(p) > remaining {
		p = p[:remaining]
		w.truncated = true
	}
	if len(p) > 0 {
		n, _ := w.file.Write(p)
		w.fileWritten += n
	}
	return written, nil
}

func (w *commandOutputCapture) Bytes() []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.buf == nil {
		return nil
	}
	return w.buf.Bytes()
}

// Detach writes buffered foreground output into file and switches the capture
// to file-backed mode.
func (w *commandOutputCapture) Detach(file *os.File) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file != nil {
		return fmt.Errorf("output capture already detached")
	}
	if w.buf != nil {
		existing := w.buf.Bytes()
		if len(existing) > w.fileLimit {
			existing = existing[:w.fileLimit]
			w.truncated = true
		}
		if len(existing) > 0 {
			n, err := file.Write(existing)
			if err != nil {
				return err
			}
			w.fileWritten = n
		}
		w.buf = nil
	}
	w.file = file
	return nil
}

func (w *commandOutputCapture) Close() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file != nil {
		_ = w.file.Close()
		w.file = nil
	}
}

// combinedOutputCapped runs cmd capturing stdout+stderr into a single bounded
// buffer. Using one buffer for both streams is safe per os/exec: when Stdout and
// Stderr are the same writer, only one goroutine writes at a time.
func combinedOutputCapped(cmd *exec.Cmd, limit int) ([]byte, error) {
	buf := &cappedBuffer{limit: limit}
	cmd.Stdout = buf
	cmd.Stderr = buf
	err := cmd.Run()
	return buf.Bytes(), err
}
