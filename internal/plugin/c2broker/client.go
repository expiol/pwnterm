package c2broker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/expiol/pwnterm/internal/plugin"
	"github.com/expiol/pwnterm/internal/plugin/c2protocol"
	"github.com/expiol/pwnterm/internal/sandbox"
	"github.com/expiol/pwnterm/internal/storage"
)

// Runner executes exactly one pwnterm-c2/1 operation against a verified
// adapter launch policy. Implementations MUST NOT retry: the broker records an
// ambiguous post-send failure as unknown_crash and never re-sends execute or
// stop.
type Runner interface {
	Call(ctx context.Context, policy plugin.LaunchPolicy, method string, params any) (c2protocol.Envelope, error)
}

// CallError classifies one adapter-call failure. Unknown=true means the
// request frame may have reached the adapter (or the provider) but no
// definitive response was received; the broker records unknown_crash in that
// case and NEVER retries. Unknown=false failures are known-safe rejections
// (spawn/handshake/adapter JSON-RPC error) and map to c2_actions.status=failed.
type CallError struct {
	Stage     string // launch|spawn|handshake|send|response|adapter
	Code      string // stable machine-readable errorCode
	Message   string
	Unknown   bool
	Retryable bool
}

func (e *CallError) Error() string {
	msg := strings.TrimSpace(e.Message)
	if msg == "" {
		msg = "adapter call failed"
	}
	if e.Stage != "" {
		return "c2 adapter " + e.Stage + " error (" + e.ErrorCode() + "): " + msg
	}
	return "c2 adapter error (" + e.ErrorCode() + "): " + msg
}

// ErrorCode returns the stable error token (never empty).
func (e *CallError) ErrorCode() string {
	if strings.TrimSpace(e.Code) != "" {
		return strings.TrimSpace(e.Code)
	}
	return "adapter_error"
}

// ProcessRunner is the production Runner: it spawns the verified adapter with
// a clean environment and a real stdio pipe.
//
//   - LaunchModeBuiltin: the first-party adapter (`os.Executable()
//     __plugin-adapter <plugin-id>`), unchanged from v3.3.
//   - LaunchModeSandboxedBinary: a package-shipped third-party binary, ONLY
//     ever through plugin.LaunchPolicy.SandboxArgv(privateDir) — i.e.
//     macOS Seatbelt or Linux bubblewrap with the package dir read-only and
//     the private dir read-write. A sandbox error fails closed; the raw
//     binary path is never returned by LaunchPolicy.Argv().
//
// It deliberately does NOT use internal/services/mcp (that manager inherits
// os.Environ and retries on disconnect). One Call = one process = one
// handshake + one operation. There is no retry loop anywhere.
type ProcessRunner struct {
	// Version is the running PwnTerm version advertised in c2.handshake.
	Version string
	// Executable optionally overrides os.Executable() for the builtin adapter
	// argv. It exists for the internal/cli E2E (which builds the real pwnterm
	// binary); production leaves it empty so the verified policy.Argv()
	// (os.Executable() + "__plugin-adapter" + id) is launched.
	Executable string
	// Home optionally overrides the PwnTerm home whose plugin-env secret store
	// is consulted for manifest-declared env refs (tests). Empty resolves
	// storage.Current().Home.
	Home string
}

// reservedAdapterEnvNames / reservedAdapterEnvPrefixes are environment
// variables the launcher owns or that can redirect code loading, TLS trust or
// egress routing. A manifest's permissions.secrets must never be able to set
// them: they are skipped when building the clean env AND rejected explicitly
// by validateAdapterSecretRefs at the C2 policy gate.
var reservedAdapterEnvNames = map[string]bool{
	// launcher-owned / process identity
	"PATH": true, "HOME": true, "TMPDIR": true, "TMP": true, "TEMP": true,
	"LANG": true, "LC_ALL": true, "LC_CTYPE": true, "LC_MESSAGES": true,
	"SHELL": true, "USER": true, "LOGNAME": true, "IFS": true, "ENV": true,
	"BASH_ENV": true, "ZDOTDIR": true, "PWD": true, "OLDPWD": true, "SHLVL": true, "TERM": true,
	// egress routing: the C2 adapter transport never honours proxy env vars,
	// and a locked/pinned host egress policy is enforced by the broker guard.
	"HTTP_PROXY": true, "HTTPS_PROXY": true, "ALL_PROXY": true, "NO_PROXY": true, "FTP_PROXY": true,
	// TLS / CA trust overrides could silently disable certificate validation.
	"SSL_CERT_FILE": true, "SSL_CERT_DIR": true, "SSLKEYLOGFILE": true,
	"REQUESTS_CA_BUNDLE": true, "CURL_CA_BUNDLE": true, "NODE_EXTRA_CA_CERTS": true,
	"GIT_SSL_CAINFO": true, "GIT_SSL_NO_VERIFY": true,
	// Go runtime / toolchain redirection.
	"GODEBUG": true, "GOFLAGS": true, "GOENV": true, "GOROOT": true, "GOPATH": true,
	"GOCACHE": true, "GOMODCACHE": true, "GOTOOLCHAIN": true, "GOPRIVATE": true, "GONOSUMDB": true,
}

var reservedAdapterEnvPrefixes = []string{"LD_", "DYLD_", "PWNTERM_", "BASH_FUNC_", "PYTHON", "NODE_", "PERL", "RUBY"}

// reservedAdapterEnvName reports whether name is reserved by the launcher/host
// and must never be overridden by a manifest secret ref. Comparison is
// case-insensitive (Windows environment names are).
func reservedAdapterEnvName(name string) bool {
	up := strings.ToUpper(strings.TrimSpace(name))
	if up == "" || reservedAdapterEnvNames[up] {
		return true
	}
	for _, prefix := range reservedAdapterEnvPrefixes {
		if strings.HasPrefix(up, prefix) {
			return true
		}
	}
	return false
}

// validateAdapterSecretRefs rejects a manifest whose permissions.secrets try
// to override a reserved environment variable. Called from the C2 policy gate
// so the failure is explicit at resolve time (not a silent drop).
func validateAdapterSecretRefs(policy plugin.LaunchPolicy) error {
	for _, name := range policy.SecretEnvNames {
		if reservedAdapterEnvName(name) {
			return fmt.Errorf("plugin %s declares reserved environment variable %q in permissions.secrets; reserved names (PATH/HOME/TMPDIR, PWNTERM_*, LD_*/DYLD_*, proxy/TLS/CA overrides, ...) cannot be passed to a C2 adapter", policy.PluginID, name)
		}
	}
	return nil
}

// AdapterEnv builds the clean environment for one adapter process from the
// process environment only (no operator plugin-env store; kept for callers and
// tests that want a hermetic env). Production uses AdapterEnvWithHome.
//
// It contains a minimal PATH plus a private HOME/TMPDIR, the verified
// manifest's plugin id / provider / network allowlist, and ONLY the env:
// variable names the manifest declares in permissions.secrets. os.Environ() is
// never inherited wholesale and reserved names (see reservedAdapterEnvName)
// are always skipped.
func AdapterEnv(policy plugin.LaunchPolicy, privateDir string) []string {
	env, _ := adapterEnvWithHome(policy, privateDir, "", os.LookupEnv)
	return env
}

// AdapterEnvWithHome is AdapterEnv plus the operator plugin-env secret store
// at home: for each manifest-declared env: ref, a non-empty process env value
// wins, else the stored value is injected. Only the declared names are read.
// A malformed/insecure store fails the launch closed (error, never a silent
// skip); the error never contains secret values.
func AdapterEnvWithHome(policy plugin.LaunchPolicy, privateDir, home string) ([]string, error) {
	if strings.TrimSpace(home) == "" {
		home = storage.Current().Home
	}
	return adapterEnvWithHome(policy, privateDir, home, os.LookupEnv)
}

func adapterEnvWithHome(policy plugin.LaunchPolicy, privateDir, home string, lookup func(string) (string, bool)) ([]string, error) {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	provider := ""
	if policy.C2 != nil {
		provider = policy.C2.Provider
	}
	env := []string{
		"PATH=/usr/bin:/bin",
		"HOME=" + privateDir,
		"TMPDIR=" + privateDir,
		"LANG=C",
		"LC_ALL=C",
		"PWNTERM_C2_PLUGIN_ID=" + policy.PluginID,
		"PWNTERM_C2_PROVIDER=" + provider,
		"PWNTERM_C2_NETWORK=" + strings.Join(policy.Network, ","),
	}
	seen := map[string]bool{}
	var names []string
	for _, name := range policy.SecretEnvNames {
		if !validEnvName(name) || reservedAdapterEnvName(name) || seen[name] {
			continue
		}
		seen[name] = true
		if v, ok := lookup(name); ok && v != "" {
			env = append(env, name+"="+v)
			continue
		}
		names = append(names, name)
	}
	// Process env was handled above; ResolveAdapterSecretEnv returns stored
	// values for the remaining declared names only (env wins if set there too).
	if len(names) > 0 && strings.TrimSpace(home) != "" {
		extra, err := plugin.ResolveAdapterSecretEnv(home, policy.PluginID, names, lookup)
		if err != nil {
			return nil, fmt.Errorf("operator plugin-env store for %s: %w", policy.PluginID, err)
		}
		env = append(env, extra...)
	}
	return env, nil
}

var envNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func validEnvName(name string) bool { return envNameRE.MatchString(name) }

// cappedBuffer keeps at most max bytes of adapter stderr for error hints. It
// never blocks the child (extra bytes are discarded) and its content is
// sanitized before being embedded in an error message.
type cappedBuffer struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	max   int
	total int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.max <= 0 {
		b.max = 512
	}
	b.total += len(p)
	if b.buf.Len() < b.max {
		remain := b.max - b.buf.Len()
		if len(p) > remain {
			b.buf.Write(p[:remain])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *cappedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// Total returns the total number of stderr bytes the child wrote (even though
// only a bounded prefix is retained). Raw stderr is never embedded in errors.
func (b *cappedBuffer) Total() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.total
}

// Call runs one handshake + one operation against the builtin adapter process.
func (r *ProcessRunner) Call(ctx context.Context, policy plugin.LaunchPolicy, method string, params any) (c2protocol.Envelope, error) {
	if policy.Kind != plugin.KindC2Adapter {
		return c2protocol.Envelope{}, &CallError{Stage: "launch", Code: "not_c2_adapter", Message: "launch policy is not a c2-adapter"}
	}
	switch policy.Mode {
	case plugin.LaunchModeBuiltin, plugin.LaunchModeSandboxedBinary:
	default:
		return c2protocol.Envelope{}, &CallError{Stage: "launch", Code: "c2_requires_builtin_or_sandboxed_binary",
			Message: "v3.4 only launches first-party builtin C2 adapters or OS-sandboxed binary adapters; raw third-party executables are never spawned"}
	}

	privateDir, err := os.MkdirTemp("", "pwnterm-c2-*")
	if err != nil {
		return c2protocol.Envelope{}, &CallError{Stage: "spawn", Code: "private_dir_failed", Message: "could not create a private adapter directory"}
	}
	if cerr := os.Chmod(privateDir, 0o700); cerr != nil {
		_ = os.RemoveAll(privateDir)
		return c2protocol.Envelope{}, &CallError{Stage: "spawn", Code: "private_dir_failed", Message: "could not secure the private adapter directory"}
	}
	// Canonical private path: the OS sandbox mounts real paths (macOS
	// /var -> /private/var) and the adapter's HOME/TMPDIR/cwd must be the
	// same path inside and outside the sandbox.
	if real, rerr := filepath.EvalSymlinks(privateDir); rerr == nil {
		privateDir = real
	}
	defer os.RemoveAll(privateDir)

	var argv []string
	switch policy.Mode {
	case plugin.LaunchModeBuiltin:
		if strings.TrimSpace(r.Executable) != "" {
			argv = append([]string{strings.TrimSpace(r.Executable)}, plugin.BuiltinAdapterArgs(policy.PluginID)...)
		} else {
			var aerr error
			argv, aerr = policy.Argv()
			if aerr != nil {
				return c2protocol.Envelope{}, &CallError{Stage: "launch", Code: "launch_denied", Message: aerr.Error()}
			}
		}
	case plugin.LaunchModeSandboxedBinary:
		var aerr error
		argv, aerr = policy.SandboxArgv(privateDir)
		if aerr != nil {
			code := "launch_denied"
			if errors.Is(aerr, sandbox.ErrUnavailable) {
				code = "sandbox_unavailable"
			}
			return c2protocol.Envelope{}, &CallError{Stage: "launch", Code: code, Message: aerr.Error()}
		}
	}
	if len(argv) == 0 || strings.TrimSpace(argv[0]) == "" {
		return c2protocol.Envelope{}, &CallError{Stage: "launch", Code: "launch_denied", Message: "empty adapter argv"}
	}

	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	home := r.Home
	if strings.TrimSpace(home) == "" {
		home = storage.Current().Home
	}
	adapterEnv, envErr := AdapterEnvWithHome(policy, privateDir, home)
	if envErr != nil {
		return c2protocol.Envelope{}, &CallError{Stage: "launch", Code: "env_resolution_failed", Message: envErr.Error()}
	}
	cmd.Env = adapterEnv
	cmd.Dir = privateDir
	cmd.WaitDelay = 500 * time.Millisecond
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return c2protocol.Envelope{}, &CallError{Stage: "spawn", Code: "pipe_failed", Message: "could not create adapter stdin pipe"}
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return c2protocol.Envelope{}, &CallError{Stage: "spawn", Code: "pipe_failed", Message: "could not create adapter stdout pipe"}
	}
	stderr := &cappedBuffer{max: 1024}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return c2protocol.Envelope{}, &CallError{Stage: "spawn", Code: "spawn_failed", Message: "could not start the C2 adapter process"}
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	exited := false
	stop := func() {
		if exited {
			return
		}
		exited = true
		_ = stdin.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	}
	defer stop()

	// Extract the broker task id for the handshake (params are JSON).
	var ref struct {
		PwntermTaskID string `json:"pwntermTaskId"`
	}
	if raw, merr := json.Marshal(params); merr == nil {
		_ = json.Unmarshal(raw, &ref)
	}

	fr := c2protocol.NewFrameReader(stdout)
	writeReq := func(id, m string, p any) error {
		raw, merr := json.Marshal(p)
		if merr != nil {
			return merr
		}
		return c2protocol.WriteFrame(stdin, c2protocol.Request{
			JSONRPC: "2.0", ID: json.RawMessage(`"` + id + `"`), Method: m, Params: raw,
		})
	}
	readResp := func(wantID string) (c2protocol.Response, error) {
		frame, rerr := fr.ReadFrame()
		if rerr != nil {
			return c2protocol.Response{}, rerr
		}
		var resp c2protocol.Response
		if jerr := json.Unmarshal(frame, &resp); jerr != nil {
			return c2protocol.Response{}, errInvalidFrame
		}
		if resp.JSONRPC != "2.0" {
			return c2protocol.Response{}, errInvalidFrame
		}
		// The response id MUST be present, non-null and exactly equal to the
		// request id we sent. A missing id is not accepted.
		if len(resp.ID) == 0 || string(resp.ID) != `"`+wantID+`"` {
			return c2protocol.Response{}, errInvalidFrame
		}
		return resp, nil
	}
	// Raw adapter stderr is NEVER embedded in errors / c2_actions.error / the
	// audit trail: it can contain stack traces or echoed secrets. Only the
	// byte count and a short digest of the captured prefix are reported.
	stderrHint := func() string {
		// Always emit the byte count + prefix digest (including the 0-byte
		// case). A crashed adapter may exit before its stderr pipe has been
		// drained; making this deterministic avoids both a flaky empty hint
		// and any temptation to include raw stderr text.
		sum := sha256.Sum256([]byte(stderr.String()))
		return fmt.Sprintf(" (adapter stderr suppressed: %d bytes, sha256:%s; raw stderr is never included)", stderr.Total(), hex.EncodeToString(sum[:8]))
	}
	classifyRead := func(stage string, rerr error, unknown bool) *CallError {
		code := "adapter_protocol_error"
		msg := "adapter stdio frame could not be read"
		switch {
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			code, msg = "adapter_timeout", "adapter did not answer within the RPC timeout"
		case errors.Is(ctx.Err(), context.Canceled):
			code, msg = "adapter_cancelled", "adapter call was cancelled"
		case errors.Is(rerr, io.EOF), errors.Is(rerr, os.ErrClosed):
			// os.ErrClosed ("file already closed") is the same event as EOF
			// seen through a scheduling race: the Wait goroutine closed the
			// stdout pipe after the adapter exited without answering. It
			// must still classify as an ambiguous post-send crash (EOF), not
			// as a protocol error.
			code, msg = "adapter_eof", "adapter closed stdout without answering"
		case errors.Is(rerr, c2protocol.ErrFrameTooLarge):
			code, msg = "adapter_frame_too_large", "adapter wrote a frame larger than 1 MiB"
		case errors.Is(rerr, errInvalidFrame):
			code, msg = "adapter_invalid_response", "adapter wrote a malformed JSON-RPC frame"
		}
		return &CallError{Stage: stage, Code: code, Message: msg + stderrHint(), Unknown: unknown, Retryable: false}
	}

	// ---- handshake (must succeed before any operation frame is written) ----
	hs := c2protocol.HandshakeParams{Protocol: c2protocol.ProtocolName, PwnTermVersion: r.Version, PwntermTaskID: ref.PwntermTaskID}
	if err := writeReq("hs", c2protocol.MethodHandshake, hs); err != nil {
		return c2protocol.Envelope{}, &CallError{Stage: "handshake", Code: "handshake_write_failed", Message: "could not write the handshake frame"}
	}
	resp, err := readResp("hs")
	if err != nil {
		return c2protocol.Envelope{}, classifyRead("handshake", err, false)
	}
	if resp.Error != nil {
		return c2protocol.Envelope{}, rpcCallError("handshake", resp.Error)
	}
	var hsEnv c2protocol.Envelope
	if len(resp.Result) == 0 || json.Unmarshal(resp.Result, &hsEnv) != nil {
		return c2protocol.Envelope{}, &CallError{Stage: "handshake", Code: "adapter_invalid_response", Message: "handshake result was not an envelope"}
	}
	var hsData c2protocol.HandshakeData
	if len(hsEnv.Data) == 0 || json.Unmarshal(hsEnv.Data, &hsData) != nil {
		return c2protocol.Envelope{}, &CallError{Stage: "handshake", Code: "adapter_invalid_response", Message: "handshake result data was malformed"}
	}
	expectedProvider := ""
	var allowedOps []string
	if policy.C2 != nil {
		expectedProvider = policy.C2.Provider
		allowedOps = policy.C2.Operations
	}
	if hsData.Protocol != c2protocol.ProtocolName {
		return c2protocol.Envelope{}, &CallError{Stage: "handshake", Code: "protocol_mismatch", Message: "adapter did not speak pwnterm-c2/1"}
	}
	if hsData.Provider != expectedProvider {
		return c2protocol.Envelope{}, &CallError{Stage: "handshake", Code: "provider_mismatch", Message: "adapter provider does not match the verified manifest c2.provider"}
	}
	op, _ := c2protocol.OperationForMethod(method)
	if op == "" {
		return c2protocol.Envelope{}, &CallError{Stage: "launch", Code: "method_not_allowed", Message: "not a fixed pwnterm-c2/1 operation method"}
	}
	if !containsString(allowedOps, op) {
		return c2protocol.Envelope{}, &CallError{Stage: "launch", Code: "operation_not_allowed", Message: "manifest c2.operations does not allow " + op}
	}
	if !containsString(hsData.Operations, op) {
		return c2protocol.Envelope{}, &CallError{Stage: "handshake", Code: "operation_not_advertised", Message: "adapter handshake does not advertise operation " + op}
	}

	// ---- the one and only operation frame ----
	sendAttempted := false
	if err := func() error {
		sendAttempted = true
		return writeReq("op", method, params)
	}(); err != nil {
		return c2protocol.Envelope{}, &CallError{Stage: "send", Code: "adapter_write_failed",
			Message: "the operation frame could not be written to the adapter; its delivery is unknown", Unknown: true}
	}
	resp, err = readResp("op")
	if err != nil {
		return c2protocol.Envelope{}, classifyRead("response", err, sendAttempted)
	}
	if resp.Error != nil {
		return c2protocol.Envelope{}, rpcCallError("adapter", resp.Error)
	}
	if len(resp.Result) == 0 {
		return c2protocol.Envelope{}, &CallError{Stage: "response", Code: "adapter_invalid_response",
			Message: "adapter returned an empty result after the operation frame was sent", Unknown: true}
	}
	var env c2protocol.Envelope
	if uerr := json.Unmarshal(resp.Result, &env); uerr != nil {
		return c2protocol.Envelope{}, &CallError{Stage: "response", Code: "adapter_invalid_response",
			Message: "adapter returned a malformed result envelope", Unknown: true}
	}
	env.Retryable = false
	if strings.TrimSpace(env.Status) == "" {
		return c2protocol.Envelope{}, &CallError{Stage: "response", Code: "adapter_invalid_response",
			Message: "adapter result envelope has no status", Unknown: true}
	}

	// The response is authoritative: close stdin and give the child a short
	// grace period to exit before reaping it.
	_ = stdin.Close()
	select {
	case <-done:
		exited = true
	case <-time.After(300 * time.Millisecond):
	}
	return env, nil
}

var errInvalidFrame = errors.New("invalid pwnterm-c2/1 frame")

func rpcCallError(stage string, rpcErr *c2protocol.RPCError) *CallError {
	code := "adapter_error"
	msg := "adapter returned an error"
	if rpcErr != nil {
		if rpcErr.Data != nil && strings.TrimSpace(rpcErr.Data.ErrorCode) != "" {
			code = rpcErr.Data.ErrorCode
		}
		// Adapter/provider error text may echo credentials: redact it at the
		// source so no CallError (tool error, c2_actions.error, audit) carries
		// raw secret-shaped values.
		msg = redactAdapterText(rpcErr.Message)
	}
	return &CallError{Stage: stage, Code: code, Message: msg, Unknown: false, Retryable: false}
}

func containsString(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}
