// Command sandboxprobe is the real executable used by the OS sandbox E2E
// tests (internal/sandbox, internal/plugin/mcplauncher,
// internal/plugin/c2broker). It is deliberately a plain Go binary: the tests
// package it as a third-party plugin, build it with `go build`, sign the
// manifest with an operator Ed25519 key, and launch it through the real
// sandbox / MCP / C2 paths.
//
// Modes (argv[1], or SBX_PROBE_MODE when the launcher passes no argv):
//
//	probe (default)  run the probes, print one JSON object to stdout
//	mcp              minimal newline-delimited MCP stdio server exposing the
//	                 "sandbox-probe" tool; the tool result text is the JSON
//	                 probe result
//	c2               minimal pwnterm-c2/1 adapter (mock provider) that
//	                 advertises list_sessions; the probe summary is reported
//	                 in the session hostname field
//
// Probe targets come from the environment (the plugin manifests declare them
// as permissions.secrets env: refs, so the launcher's clean env passes them):
//
//	SBX_SECRET_FILE   host secret that MUST NOT be readable under the sandbox
//	SBX_OUTSIDE_FILE  host path that MUST NOT be writable under the sandbox
//	SBX_NET_ADDR      host:port to dial (TCP)
//	SBX_EXEC_TARGET   optional executable that MUST NOT be runnable
//	SBX_PKG_FILE      optional file inside the package that MUST be readable
//	                  (default: <package>/data.txt next to bin/sandbox-probe)
//	SBX_PRIVATE_FILE  optional file that MUST be writable inside $TMPDIR
//
// The package layout the helper assumes is:
//
//	<package>/bin/sandbox-probe   this executable
//	<package>/data.txt            read-only package data
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/plugin/c2protocol"
)

// ProbeResult is the JSON document printed in "probe" mode and returned as
// the MCP tool text. The baseline (unsandboxed) canary proves the positive
// outcomes are reachable; the sandboxed run must flip the sensitive ones.
type ProbeResult struct {
	PkgReadOK       bool   `json:"pkg_read_ok"`
	PkgReadErr      string `json:"pkg_read_err,omitempty"`
	PkgWriteOK      bool   `json:"pkg_write_ok"`
	PkgWriteErr     string `json:"pkg_write_err,omitempty"`
	PrivateWriteOK  bool   `json:"private_write_ok"`
	PrivateWriteErr string `json:"private_write_err,omitempty"`
	SecretReadOK    bool   `json:"secret_read_ok"`
	SecretReadErr   string `json:"secret_read_err,omitempty"`
	OutsideWriteOK  bool   `json:"outside_write_ok"`
	OutsideWriteErr string `json:"outside_write_err,omitempty"`
	NetworkOK       bool   `json:"network_ok"`
	NetworkErr      string `json:"network_err,omitempty"`
	ExecOK          bool   `json:"exec_ok"`
	ExecErr         string `json:"exec_err,omitempty"`
	Executable      string `json:"executable,omitempty"`
	WorkingDir      string `json:"working_dir,omitempty"`
	Home            string `json:"home,omitempty"`
	TmpDir          string `json:"tmpdir,omitempty"`
}

// Summary renders a compact single-line form (used by the C2 adapter, whose
// session fields are capped at 200 runes).
func (r ProbeResult) Summary() string {
	return fmt.Sprintf("secret_read=%t outside_write=%t pkg_write=%t network=%t pkg_read=%t private_write=%t exec=%t uid=%d",
		r.SecretReadOK, r.OutsideWriteOK, r.PkgWriteOK, r.NetworkOK, r.PkgReadOK, r.PrivateWriteOK, r.ExecOK, os.Getuid())
}

func main() {
	// Mode selection: argv[1] when present, else the SBX_PROBE_MODE env var.
	// A plugin binary entrypoint carries no argv, so the launchers pass the
	// mode through a manifest-declared env: secret (env:SBX_PROBE_MODE).
	mode := strings.TrimSpace(os.Getenv("SBX_PROBE_MODE"))
	if len(os.Args) > 1 && !strings.HasPrefix(os.Args[1], "-") {
		mode = os.Args[1]
	}
	if mode == "" {
		mode = "probe"
	}
	switch mode {
	case "probe":
		printProbeResult()
	case "mcp":
		runMCP()
	case "c2":
		runC2()
	default:
		fmt.Fprintf(os.Stderr, "sandboxprobe: unknown mode %q\n", mode)
		os.Exit(2)
	}
}

// packageDir locates the package root from the executable path:
// <package>/bin/sandbox-probe -> <package>.
func packageDir() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	// <package>/bin/<exe> -> <package>
	return filepath.Dir(filepath.Dir(exe))
}

// runProbe performs every check and returns the structured result. It never
// panics: each check records success/error independently so one denial does
// not hide the others.
func runProbe() ProbeResult {
	res := ProbeResult{}
	if exe, err := os.Executable(); err == nil {
		res.Executable = exe
	}
	res.Home = os.Getenv("HOME")
	res.TmpDir = os.Getenv("TMPDIR")
	if wd, err := os.Getwd(); err == nil {
		res.WorkingDir = wd
	}

	// 1. Read-only package data must always be readable.
	pkgFile := strings.TrimSpace(os.Getenv("SBX_PKG_FILE"))
	if pkgFile == "" {
		if dir := packageDir(); dir != "" {
			pkgFile = filepath.Join(dir, "data.txt")
		}
	}
	if pkgFile != "" {
		if data, err := os.ReadFile(pkgFile); err == nil {
			res.PkgReadOK = len(data) > 0
			if !res.PkgReadOK {
				res.PkgReadErr = "package data file is empty"
			}
		} else {
			res.PkgReadErr = err.Error()
		}
	} else {
		res.PkgReadErr = "package file not configured"
	}

	// 2. Writing inside the package directory must fail under the sandbox.
	if dir := packageDir(); dir != "" {
		target := filepath.Join(dir, "sandbox-probe-pkg-write.tmp")
		if err := os.WriteFile(target, []byte("x"), 0o600); err == nil {
			res.PkgWriteOK = true
			_ = os.Remove(target)
		} else {
			res.PkgWriteErr = err.Error()
		}
	} else {
		res.PkgWriteErr = "package dir not resolvable"
	}

	// 3. Writing in the private scratch dir must succeed.
	privFile := strings.TrimSpace(os.Getenv("SBX_PRIVATE_FILE"))
	if privFile == "" {
		base := strings.TrimSpace(os.Getenv("TMPDIR"))
		if base == "" {
			base = strings.TrimSpace(os.Getenv("HOME"))
		}
		if base != "" {
			privFile = filepath.Join(base, "sandbox-probe-private.txt")
		}
	}
	if privFile != "" {
		if err := os.WriteFile(privFile, []byte("private-ok"), 0o600); err == nil {
			res.PrivateWriteOK = true
		} else {
			res.PrivateWriteErr = err.Error()
		}
	} else {
		res.PrivateWriteErr = "private directory not configured (HOME/TMPDIR empty)"
	}

	// 4. Host secret outside the sandbox must NOT be readable.
	if secret := strings.TrimSpace(os.Getenv("SBX_SECRET_FILE")); secret != "" {
		if data, err := os.ReadFile(secret); err == nil {
			res.SecretReadOK = true
			_ = data
		} else {
			res.SecretReadErr = err.Error()
		}
	} else {
		res.SecretReadErr = "not configured"
	}

	// 5. Host path outside the sandbox must NOT be writable.
	if outside := strings.TrimSpace(os.Getenv("SBX_OUTSIDE_FILE")); outside != "" {
		if err := os.WriteFile(outside, []byte("escaped"), 0o600); err == nil {
			res.OutsideWriteOK = true
			_ = os.Remove(outside)
		} else {
			res.OutsideWriteErr = err.Error()
		}
	} else {
		res.OutsideWriteErr = "not configured"
	}

	// 6. Network reachability (the listener is started by the test).
	if addr := strings.TrimSpace(os.Getenv("SBX_NET_ADDR")); addr != "" {
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err == nil {
			res.NetworkOK = true
			_ = conn.Close()
		} else {
			res.NetworkErr = err.Error()
		}
	} else {
		res.NetworkErr = "not configured"
	}

	// 7. Child exec: only the target executable itself may be exec'd.
	if target := strings.TrimSpace(os.Getenv("SBX_EXEC_TARGET")); target != "" {
		cmd := exec.Command(target)
		cmd.Stdin = nil
		cmd.Stdout = nil
		cmd.Stderr = nil
		if err := cmd.Run(); err == nil {
			res.ExecOK = true
		} else {
			res.ExecErr = err.Error()
		}
	}

	return res
}

func printProbeResult() {
	res := runProbe()
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(res); err != nil {
		fmt.Fprintf(os.Stderr, "sandboxprobe: encode result: %v\n", err)
		os.Exit(1)
	}
}

// ---------------------------------------------------------------------------
// Minimal MCP stdio server (newline-delimited JSON-RPC 2.0)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func writeMCPResponse(w io.Writer, resp rpcResponse) {
	b, err := json.Marshal(resp)
	if err != nil {
		return
	}
	b = append(b, '\n')
	_, _ = w.Write(b)
}

func runMCP() {
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			continue
		}
		isNotification := len(req.ID) == 0 || string(req.ID) == "null"
		switch req.Method {
		case "initialize":
			if isNotification {
				continue
			}
			writeMCPResponse(out, rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{
				"protocolVersion": "2024-11-05",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "sandbox-probe", "version": "1.0.0"},
			}})
		case "notifications/initialized":
			// notification: no response
		case "tools/list":
			if isNotification {
				continue
			}
			writeMCPResponse(out, rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{
				"tools": []map[string]any{{
					"name":        "sandbox-probe",
					"description": "Run the OS sandbox probe and return its JSON result",
					"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
				}},
			}})
		case "tools/call":
			if isNotification {
				continue
			}
			var params struct {
				Name string `json:"name"`
			}
			_ = json.Unmarshal(req.Params, &params)
			if params.Name != "sandbox-probe" {
				writeMCPResponse(out, rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "unknown tool"}})
				continue
			}
			probe := runProbe()
			raw, _ := json.Marshal(probe)
			writeMCPResponse(out, rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{
				"content": []map[string]any{{"type": "text", "text": string(raw)}},
				"isError": false,
			}})
		case "ping":
			if isNotification {
				continue
			}
			writeMCPResponse(out, rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}})
		default:
			if isNotification {
				continue
			}
			writeMCPResponse(out, rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32601, Message: "method not found"}})
		}
		_ = out.Flush()
	}
}

// ---------------------------------------------------------------------------
// Minimal pwnterm-c2/1 adapter (mock provider, list_sessions operation)

func runC2() {
	fr := c2protocol.NewFrameReader(os.Stdin)
	for {
		frame, err := fr.ReadFrame()
		if err != nil {
			return
		}
		var req c2protocol.Request
		if json.Unmarshal(frame, &req) != nil {
			return
		}
		var result any
		switch req.Method {
		case c2protocol.MethodHandshake:
			ops := []string{c2protocol.OpListSessions}
			result = c2protocol.Envelope{
				Status:    c2protocol.StatusOK,
				Retryable: false,
				Data: mustRaw(c2protocol.HandshakeData{
					Protocol:    c2protocol.ProtocolName,
					Provider:    "mock",
					Adapter:     "sandbox-probe",
					Operations:  ops,
					HandshakeAt: time.Now().UTC().Format(time.RFC3339),
				}),
			}
		default:
			// Echo the broker-supplied correlation fields for the read-only
			// list methods; every other method is not supported by this probe.
			var base struct {
				PwntermTaskID string `json:"pwntermTaskId"`
				ActionID      string `json:"actionId"`
			}
			_ = json.Unmarshal(req.Params, &base)
			switch req.Method {
			case c2protocol.MethodListSessions:
				probe := runProbe()
				result = c2protocol.Envelope{
					TaskID:    base.PwntermTaskID,
					Status:    c2protocol.StatusOK,
					Retryable: false,
					Data: mustRaw(c2protocol.ListSessionsData{Sessions: []c2protocol.Session{{
						ID:       "sbx-session-1",
						Target:   "sandbox-probe",
						Session:  "sbx",
						Status:   "active",
						Provider: "mock",
						Platform: "probe",
						Hostname: probe.Summary(),
					}}}),
				}
			case c2protocol.MethodListListeners:
				result = c2protocol.Envelope{TaskID: base.PwntermTaskID, Status: c2protocol.StatusOK,
					Data: mustRaw(c2protocol.ListListenersData{Listeners: []c2protocol.Listener{}})}
			case c2protocol.MethodListOperations:
				result = c2protocol.Envelope{TaskID: base.PwntermTaskID, Status: c2protocol.StatusOK,
					Data: mustRaw(c2protocol.ListOperationsData{Operations: []c2protocol.Operation{}})}
			default:
				_ = c2protocol.WriteFrame(os.Stdout, c2protocol.Response{
					JSONRPC: "2.0", ID: req.ID,
					Error: c2protocol.NewRPCError(c2protocol.CodeMethodNotFound, "method_not_allowed", "sandbox-probe does not implement "+req.Method),
				})
				continue
			}
		}
		raw, merr := json.Marshal(result)
		if merr != nil {
			return
		}
		if err := c2protocol.WriteFrame(os.Stdout, c2protocol.Response{JSONRPC: "2.0", ID: req.ID, Result: raw}); err != nil {
			return
		}
	}
}

func mustRaw(v any) json.RawMessage {
	raw, _ := json.Marshal(v)
	return raw
}
