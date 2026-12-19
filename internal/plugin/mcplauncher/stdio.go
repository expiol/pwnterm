package mcplauncher

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"sync"
	"time"
)

// stdioTransport speaks newline-delimited JSON-RPC 2.0 to a first-party builtin
// adapter subprocess (os.Executable() __plugin-adapter <id>) over its stdin and
// stdout pipes. Stderr is drained and discarded, never echoed into errors or
// logs (it may contain secrets or attacker-controlled text).
type stdioTransport struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout io.ReadCloser
	stderr io.ReadCloser

	frameCap int

	writeMu sync.Mutex

	mu          sync.Mutex
	nextID      int64
	pending     map[int64]chan rpcResponse
	terminalErr error
	closed      bool
	intentional bool

	done        chan struct{}
	killOnce    sync.Once
	failOnce    sync.Once
	closeOnce   sync.Once
	wg          sync.WaitGroup
	closeTimed  bool // test/diagnostic only: Close hit the wait timeout
	readLoopErr error
}

// startStdioTransport spawns argv[0] with argv[1:] (no shell, no manifest
// command) using the exact clean env and private working directory supplied by
// the manager. The child is placed in its own process group.
func startStdioTransport(argv []string, env []string, dir string, frameCap int) (*stdioTransport, error) {
	if len(argv) == 0 || argv[0] == "" {
		return nil, fmt.Errorf("%w: empty argv", ErrLaunchDenied)
	}
	if frameCap <= 0 {
		frameCap = DefaultMaxFrameBytes
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = env
	cmd.Dir = dir
	configureProcessGroup(cmd)

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("%w: stdin pipe: %w", ErrAdapterStart, err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("%w: stdout pipe: %w", ErrAdapterStart, err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		return nil, fmt.Errorf("%w: stderr pipe: %w", ErrAdapterStart, err)
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		_ = stderr.Close()
		return nil, fmt.Errorf("%w: %w", ErrAdapterStart, err)
	}

	t := &stdioTransport{
		cmd:      cmd,
		stdin:    stdin,
		stdout:   stdout,
		stderr:   stderr,
		frameCap: frameCap,
		pending:  make(map[int64]chan rpcResponse),
		done:     make(chan struct{}),
	}
	t.wg.Add(2)
	go t.readLoop()
	go func() {
		defer t.wg.Done()
		// Stderr is untrusted and may contain secrets: drain it without
		// retaining or logging a single byte, so a chatty adapter can never
		// block on a full pipe or inject terminal sequences into the host.
		_, _ = io.Copy(io.Discard, t.stderr)
	}()
	go t.waitLoop()
	return t, nil
}

// waitLoop waits for both pipe readers to hit EOF, reaps the child, and fails
// every still-pending request with a stable redacted error.
func (t *stdioTransport) waitLoop() {
	t.wg.Wait()
	_ = t.cmd.Wait()

	t.mu.Lock()
	term := t.terminalErr
	intentional := t.intentional
	if term == nil {
		if intentional {
			term = fmt.Errorf("%w: adapter closed", ErrAdapterCrashed)
		} else {
			term = fmt.Errorf("%w: adapter process exited", ErrAdapterCrashed)
		}
	}
	if t.readLoopErr != nil && !intentional {
		term = t.readLoopErr
	}
	t.terminalErr = term
	t.closed = true
	pending := t.pending
	t.pending = make(map[int64]chan rpcResponse)
	t.mu.Unlock()

	for _, ch := range pending {
		ch <- rpcResponse{err: term}
	}
	close(t.done)
}

// readLoop parses NDJSON frames from stdout. A malformed frame, a frame larger
// than frameCap, or an I/O error is fatal: the adapter is killed and every
// pending request fails. The adapter can never make the host retry.
func (t *stdioTransport) readLoop() {
	defer t.wg.Done()
	scanner := bufio.NewScanner(t.stdout)
	scanner.Buffer(make([]byte, 0, 64*1024), t.frameCap)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var env rpcEnvelope
		if err := json.Unmarshal(line, &env); err != nil {
			t.readLoopErr = fmt.Errorf("%w: invalid JSON frame", ErrProtocol)
			t.fail(t.readLoopErr)
			return
		}
		if env.JSONRPC != "2.0" {
			t.readLoopErr = fmt.Errorf("%w: frame is not jsonrpc 2.0", ErrProtocol)
			t.fail(t.readLoopErr)
			return
		}
		// Server-initiated notifications and requests are ignored: this client
		// advertises no sampling/roots capabilities and never serves requests.
		if env.Method != "" {
			continue
		}
		id, ok := requestID(env.ID)
		if !ok {
			t.readLoopErr = fmt.Errorf("%w: response frame has no valid id", ErrProtocol)
			t.fail(t.readLoopErr)
			return
		}
		t.mu.Lock()
		ch := t.pending[id]
		delete(t.pending, id)
		t.mu.Unlock()
		if ch == nil {
			continue // unsolicited/duplicate response: ignore
		}
		if env.Error != nil {
			ch <- rpcResponse{err: &RPCError{Code: env.Error.Code, Message: env.Error.Message}}
			continue
		}
		ch <- rpcResponse{result: env.Result}
	}
	if err := scanner.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			t.readLoopErr = fmt.Errorf("%w: frame exceeded %d bytes", ErrFrameTooLarge, t.frameCap)
		} else {
			t.readLoopErr = fmt.Errorf("%w: stdout read failed", ErrAdapterCrashed)
		}
		t.fail(t.readLoopErr)
	}
	// EOF: waitLoop decides whether this was an intentional close or a crash.
}

// fail records the first terminal error and kills the adapter process group.
func (t *stdioTransport) fail(err error) {
	t.failOnce.Do(func() {
		t.mu.Lock()
		if t.terminalErr == nil {
			t.terminalErr = err
		}
		t.mu.Unlock()
		t.kill()
	})
}

func (t *stdioTransport) kill() {
	t.killOnce.Do(func() {
		killProcessTree(t.cmd)
	})
}

func (t *stdioTransport) writeFrame(data []byte) error {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	if _, err := t.stdin.Write(append(append([]byte(nil), data...), '\n')); err != nil {
		return err
	}
	return nil
}

// Call sends exactly one JSON-RPC request and waits for its response, a
// transport failure, or the context deadline. It never resends the request.
func (t *stdioTransport) Call(ctx context.Context, method string, params any, result any) error {
	t.mu.Lock()
	if t.closed || t.terminalErr != nil {
		err := t.terminalErr
		t.mu.Unlock()
		if err == nil {
			err = fmt.Errorf("%w: adapter is not running", ErrAdapterCrashed)
		}
		return err
	}
	id := t.nextID
	t.nextID++
	ch := make(chan rpcResponse, 1)
	t.pending[id] = ch
	t.mu.Unlock()

	body, err := json.Marshal(newRPCRequest(&id, method, params))
	if err != nil {
		t.dropPending(id)
		return fmt.Errorf("%w: encode request", ErrProtocol)
	}
	if err := t.writeFrame(body); err != nil {
		t.dropPending(id)
		t.fail(fmt.Errorf("%w: write failed", ErrAdapterCrashed))
		return fmt.Errorf("%w: write failed", ErrAdapterCrashed)
	}

	select {
	case resp := <-ch:
		if resp.err != nil {
			return resp.err
		}
		if result == nil || len(resp.result) == 0 {
			return nil
		}
		if err := json.Unmarshal(resp.result, result); err != nil {
			return fmt.Errorf("%w: invalid %s result payload", ErrProtocol, method)
		}
		return nil
	case <-ctx.Done():
		t.dropPending(id)
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			// A timed-out adapter is treated as a crash: its protocol state is
			// unknown, so the process is killed and the circuit counts it.
			t.fail(fmt.Errorf("%w: %w", ErrAdapterCrashed, ErrRPCTimeout))
			return fmt.Errorf("%w", ErrRPCTimeout)
		}
		// Host cancellation (task switch / shutdown) kills the process without
		// counting it toward the crash circuit.
		t.fail(fmt.Errorf("%w: request canceled by host", ErrAdapterCrashed))
		return fmt.Errorf("plugin MCP request canceled: %w", context.Canceled)
	}
}

// Notify sends a JSON-RPC notification (no id, no response expected).
func (t *stdioTransport) Notify(ctx context.Context, method string, params any) error {
	t.mu.Lock()
	if t.closed || t.terminalErr != nil {
		err := t.terminalErr
		t.mu.Unlock()
		if err == nil {
			err = fmt.Errorf("%w: adapter is not running", ErrAdapterCrashed)
		}
		return err
	}
	t.mu.Unlock()
	body, err := json.Marshal(newRPCRequest(nil, method, params))
	if err != nil {
		return fmt.Errorf("%w: encode notification", ErrProtocol)
	}
	if err := t.writeFrame(body); err != nil {
		t.fail(fmt.Errorf("%w: write failed", ErrAdapterCrashed))
		return fmt.Errorf("%w: write failed", ErrAdapterCrashed)
	}
	return nil
}

func (t *stdioTransport) dropPending(id int64) {
	t.mu.Lock()
	delete(t.pending, id)
	t.mu.Unlock()
}

// Dead reports whether the adapter process has exited or the transport failed.
func (t *stdioTransport) Dead() bool {
	select {
	case <-t.done:
		return true
	default:
		return false
	}
}

// Close intentionally kills the adapter process group and waits briefly for
// the wait goroutine. It is safe to call multiple times and never counts as a
// crash (closing a disabled/uninstalled plugin is operator intent).
func (t *stdioTransport) Close() {
	t.closeOnce.Do(func() {
		t.mu.Lock()
		t.intentional = true
		t.mu.Unlock()
		t.kill()
		_ = t.stdin.Close()
		select {
		case <-t.done:
		case <-time.After(3 * time.Second):
			t.closeTimed = true
			t.kill()
			select {
			case <-t.done:
			case <-time.After(500 * time.Millisecond):
			}
		}
	})
}
