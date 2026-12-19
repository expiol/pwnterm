// Package c2ref contains the first-party reference adapters for the narrow
// pwnterm-c2/1 protocol (c2-mock, c2-caldera, c2-sliver) plus the stdio
// JSON-RPC server that runs them behind the hidden `pwnterm __plugin-adapter
// <id>` subcommand.
//
// This package deliberately ships NO C2 server, listener, payload/implant or
// bundled C2 binary:
//
//   - c2-mock is a deterministic, stateless in-memory reference used for E2E
//     tests (normal, slow/timeout, simulated crash → unknown_crash, explicit
//     rejection, call counting).
//   - c2-caldera is a real standard-library REST client for the MITRE Caldera
//     API v2 (/api/v2/agents, /api/v2/abilities, /api/v2/operations, ...).
//   - c2-sliver parses a Sliver operator .cfg (JSON) and talks to a documented
//     HTTP/JSON bridge sidecar. Sliver's native mTLS gRPC operator protocol is
//     NOT bundled (no sliverpb/gRPC dependency in the main go.mod).
//
// Adapter processes are spawned by internal/plugin/c2broker with a clean
// environment: PATH/HOME/TMPDIR plus only the manifest-declared env: secrets,
// PWNTERM_C2_PLUGIN_ID, PWNTERM_C2_PROVIDER and PWNTERM_C2_NETWORK (the
// verified manifest's permissions.network allowlist). They never inherit
// os.Environ().
//
// Network egress hardening (see egress.go): adapter HTTP clients refuse ALL
// redirects (a 3xx could move the request to another host/scheme), require
// https for non-loopback endpoints (http only for explicit loopback), pin
// every dial to the manifest permissions.network allowlist (resolving DNS
// once and rejecting metadata/link-local/private-rebinding/loopback-rebinding
// addresses), never inherit proxy environment variables, and ignore proxy
// configuration — host-level /proxy lock, pinned upstream or a task-pinned
// proxy profile are enforced by the broker egress guard before the adapter is
// spawned.
package c2ref

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/plugin/c2protocol"
)

// AdapterVersion is the builtin reference adapter implementation version.
const AdapterVersion = "1.0.0"

// Exit codes returned by Serve.
const (
	ExitOK             = 0
	ExitProtocolError  = 1
	ExitSimulatedCrash = 3
)

// Adapter is one compiled-in pwnterm-c2/1 reference adapter. Handle is called
// only for the fixed six operations and only after a successful handshake.
type Adapter interface {
	ID() string
	Provider() string
	Version() string
	Operations() []string
	Handle(ctx context.Context, method string, params json.RawMessage) (c2protocol.Envelope, *c2protocol.RPCError)
}

// New builds the builtin adapter for one provider ("mock", "caldera",
// "sliver") bound to pluginID. Configuration comes from the clean adapter
// environment (CALDERA_*, SLIVER_* and PWNTERM_C2_*), never from argv.
func New(provider, pluginID string) (Adapter, error) {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "mock":
		return newMockAdapter(pluginID), nil
	case "caldera":
		return newCalderaAdapter(pluginID)
	case "sliver":
		return newSliverAdapter(pluginID)
	default:
		return nil, fmt.Errorf("c2ref: unknown provider %q (mock|caldera|sliver)", provider)
	}
}

// ProviderForPluginID maps a builtin first-party C2 adapter plugin id to its
// provider. Only the three compiled-in reference adapter ids are recognized;
// any other plugin id fails closed in the adapter dispatcher.
func ProviderForPluginID(pluginID string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(pluginID)) {
	case "c2-mock":
		return "mock", true
	case "c2-caldera":
		return "caldera", true
	case "c2-sliver":
		return "sliver", true
	}
	return "", false
}

// Serve runs the pwnterm-c2/1 stdio JSON-RPC 2.0 loop for one adapter until
// stdin reaches EOF (exit 0), the byte stream becomes unusable (exit 1), or a
// reference adapter simulates a mid-request crash (exit 3, no response
// written — this is how the broker's unknown_crash path is exercised).
//
// The first request must be c2.handshake; any other method before a
// successful handshake is rejected with rpc code CodeHandshakeRequired.
// Retryable is forced to false on every response and there is no retry logic.
func Serve(ctx context.Context, a Adapter, in io.Reader, out io.Writer, stderr io.Writer) int {
	if a == nil {
		return ExitProtocolError
	}
	fr := c2protocol.NewFrameReader(in)
	logf := func(format string, args ...any) {
		if stderr != nil {
			fmt.Fprintf(stderr, "c2ref[%s]: "+format+"\n", append([]any{a.ID()}, args...)...)
		}
	}
	write := func(resp c2protocol.Response) bool {
		if err := c2protocol.WriteFrame(out, resp); err != nil {
			logf("write response failed: %v", err)
			return false
		}
		return true
	}
	handshook := false
	for {
		frame, err := fr.ReadFrame()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return ExitOK
			}
			// A frame-level error makes the byte stream unusable; report it
			// and stop rather than guessing where the next frame starts.
			write(c2protocol.Response{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   c2protocol.NewRPCError(c2protocol.CodeInvalidRequest, "frame_error", err.Error()),
			})
			logf("read frame failed: %v", err)
			return ExitProtocolError
		}
		var req c2protocol.Request
		if uerr := json.Unmarshal(frame, &req); uerr != nil {
			if !write(c2protocol.Response{JSONRPC: "2.0", ID: json.RawMessage("null"),
				Error: c2protocol.NewRPCError(c2protocol.CodeParseError, "parse_error", "request is not valid JSON")}) {
				return ExitProtocolError
			}
			continue
		}
		id := req.ID
		if len(id) == 0 {
			id = json.RawMessage("null")
		}
		if req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" {
			if !write(c2protocol.Response{JSONRPC: "2.0", ID: id,
				Error: c2protocol.NewRPCError(c2protocol.CodeInvalidRequest, "invalid_request", "jsonrpc must be 2.0 and method is required")}) {
				return ExitProtocolError
			}
			continue
		}
		if len(req.ID) == 0 || strings.TrimSpace(string(req.ID)) == "null" {
			// pwnterm-c2/1 has no notifications: every request must carry a
			// non-null JSON-RPC id so the response can be matched exactly.
			if !write(c2protocol.Response{JSONRPC: "2.0", ID: json.RawMessage("null"),
				Error: c2protocol.NewRPCError(c2protocol.CodeInvalidRequest, "id_required", "every pwnterm-c2/1 request must carry a non-null JSON-RPC id")}) {
				return ExitProtocolError
			}
			continue
		}
		if !c2protocol.IsKnownMethod(req.Method) {
			if !write(c2protocol.Response{JSONRPC: "2.0", ID: id,
				Error: c2protocol.NewRPCError(c2protocol.CodeMethodNotFound, "method_not_found", "unknown pwnterm-c2/1 method")}) {
				return ExitProtocolError
			}
			continue
		}

		if req.Method == c2protocol.MethodHandshake {
			env, rpcErr := handleHandshake(a, req.Params)
			if rpcErr == nil {
				handshook = true
			}
			if !writeEnvelope(env, rpcErr, id, write) {
				return ExitProtocolError
			}
			continue
		}

		if !handshook {
			if !write(c2protocol.Response{JSONRPC: "2.0", ID: id,
				Error: c2protocol.NewRPCError(c2protocol.CodeHandshakeRequired, "handshake_required", "c2.handshake must be the first request")}) {
				return ExitProtocolError
			}
			continue
		}
		op, _ := c2protocol.OperationForMethod(req.Method)
		if !adapterAllowsOperation(a, op) {
			if !write(c2protocol.Response{JSONRPC: "2.0", ID: id,
				Error: c2protocol.NewRPCError(c2protocol.CodeOperationNotAllowed, "operation_not_allowed", "operation "+op+" is not advertised by this adapter")}) {
				return ExitProtocolError
			}
			continue
		}

		env, rpcErr, crashed := callAdapterSafe(ctx, a, req.Method, req.Params)
		if crashed {
			// Simulated mid-request crash: die without a response so the
			// broker observes EOF after it wrote the task_execute frame.
			logf("simulated adapter crash on %s", req.Method)
			return ExitSimulatedCrash
		}
		// The broker injects taskId/actionId; echo them when the adapter
		// omitted them so every response is correlatable.
		var ref struct {
			PwntermTaskID string `json:"pwntermTaskId"`
			ActionID      string `json:"actionId"`
		}
		_ = json.Unmarshal(req.Params, &ref)
		if env.TaskID == "" {
			env.TaskID = ref.PwntermTaskID
		}
		if env.ActionID == "" {
			env.ActionID = ref.ActionID
		}
		env.Retryable = false
		if !writeEnvelope(env, rpcErr, id, write) {
			return ExitProtocolError
		}
	}
}

// ErrorCodeSimulatedCrash is a c2ref-only sentinel: when a reference adapter
// returns it from Handle, Serve exits without writing a response so tests can
// exercise the broker's unknown_crash path. It is never emitted on the wire.
const ErrorCodeSimulatedCrash = "simulated_adapter_crash"

func handleHandshake(a Adapter, params json.RawMessage) (c2protocol.Envelope, *c2protocol.RPCError) {
	var p c2protocol.HandshakeParams
	if len(params) > 0 {
		if err := json.Unmarshal(params, &p); err != nil {
			return c2protocol.Envelope{}, c2protocol.NewRPCError(c2protocol.CodeInvalidParams, "invalid_params", "handshake params are not valid JSON")
		}
	}
	if p.Protocol != c2protocol.ProtocolName {
		return c2protocol.Envelope{}, c2protocol.NewRPCError(c2protocol.CodeProtocolMismatch, "protocol_mismatch",
			fmt.Sprintf("expected protocol %q, got %q", c2protocol.ProtocolName, p.Protocol))
	}
	ops := append([]string(nil), a.Operations()...)
	data, _ := json.Marshal(c2protocol.HandshakeData{
		Protocol:       c2protocol.ProtocolName,
		Provider:       a.Provider(),
		Adapter:        a.ID(),
		AdapterVersion: a.Version(),
		Operations:     ops,
		PwnTermVersion: p.PwnTermVersion,
		HandshakeAt:    time.Now().UTC().Format(time.RFC3339),
	})
	return c2protocol.Envelope{
		TaskID:    p.PwntermTaskID,
		Status:    c2protocol.StatusOK,
		Data:      data,
		Retryable: false,
	}, nil
}

func adapterAllowsOperation(a Adapter, op string) bool {
	for _, candidate := range a.Operations() {
		if candidate == op {
			return true
		}
	}
	return false
}

// callAdapterSafe runs Handle with panic recovery. A panic becomes an
// internal-error response instead of killing the adapter loop mid-stream.
func callAdapterSafe(ctx context.Context, a Adapter, method string, params json.RawMessage) (env c2protocol.Envelope, rpcErr *c2protocol.RPCError, crashed bool) {
	defer func() {
		if r := recover(); r != nil {
			env = c2protocol.Envelope{Status: c2protocol.StatusFailed}
			rpcErr = c2protocol.NewRPCError(c2protocol.CodeInternalError, "adapter_panic", "adapter handler panicked")
			crashed = false
		}
	}()
	env, rpcErr = a.Handle(ctx, method, params)
	env.Retryable = false
	if rpcErr != nil && rpcErr.Data != nil && rpcErr.Data.ErrorCode == ErrorCodeSimulatedCrash {
		return c2protocol.Envelope{}, nil, true
	}
	return env, rpcErr, false
}

func writeEnvelope(env c2protocol.Envelope, rpcErr *c2protocol.RPCError, id json.RawMessage, write func(c2protocol.Response) bool) bool {
	if rpcErr != nil {
		if rpcErr.Data == nil {
			rpcErr.Data = &c2protocol.ErrorData{Retryable: false}
		}
		rpcErr.Data.Retryable = false
		return write(c2protocol.Response{JSONRPC: "2.0", ID: id, Error: rpcErr})
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return write(c2protocol.Response{JSONRPC: "2.0", ID: id,
			Error: c2protocol.NewRPCError(c2protocol.CodeInternalError, "marshal_failed", "could not encode result envelope")})
	}
	return write(c2protocol.Response{JSONRPC: "2.0", ID: id, Result: raw})
}

// envLookup is a tiny indirection so adapters read configuration from the
// process environment (the broker's clean env) in one place.
func envLookup(name string) string { return strings.TrimSpace(os.Getenv(name)) }
