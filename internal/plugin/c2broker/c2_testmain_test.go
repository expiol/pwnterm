package c2broker

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/expiol/pwnterm/internal/plugin/c2protocol"
	"github.com/expiol/pwnterm/internal/plugin/c2ref"
)

// TestMain lets the c2broker test binary double as a builtin c2-mock adapter
// for ProcessRunner tests (real pipes, real handshake, real clean env).
//
// C2_BROKER_TEST_ADAPTER_MODE selects a deliberately faulty wire behaviour used
// by the strict-JSON-RPC / stderr-suppression tests:
//
//	no-id         handshake response omits the JSON-RPC id
//	wrong-id      handshake response carries a different id
//	no-op-id      valid handshake, then the operation response omits the id
//	stderr-secret writes a secret-looking line to stderr and closes stdout (EOF)
func TestMain(m *testing.M) {
	if os.Getenv("C2_BROKER_TEST_ADAPTER") != "" {
		os.Exit(c2BrokerTestAdapter(os.Args))
	}
	os.Exit(m.Run())
}

func c2BrokerTestAdapter(args []string) int {
	if mode := os.Getenv("C2_BROKER_TEST_ADAPTER_MODE"); mode != "" {
		return c2BrokerFaultyTestAdapter(mode)
	}
	id := ""
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "__plugin-adapter" {
			id = args[i+1]
			break
		}
	}
	provider, ok := c2ref.ProviderForPluginID(id)
	if !ok {
		return 2
	}
	a, err := c2ref.New(provider, id)
	if err != nil {
		return 2
	}
	return c2ref.Serve(context.Background(), a, os.Stdin, os.Stdout, os.Stderr)
}

// c2BrokerFaultyTestAdapter impersonates a misbehaving adapter process for the
// strict-response-ID and stderr-redaction tests.
func c2BrokerFaultyTestAdapter(mode string) int {
	switch mode {
	case "stderr-secret":
		// A secret-looking line on stderr must NEVER reach errors, c2_actions or
		// the audit trail raw; then die before the handshake answer (EOF).
		fmt.Fprintln(os.Stderr, "adapter-boom secret=SUPER_SECRET_STDERR_VALUE token=abc123 api_key=ZZZ")
		return 0
	case "no-id", "wrong-id", "no-op-id":
	default:
		return 2
	}
	fr := c2protocol.NewFrameReader(os.Stdin)
	frame, err := fr.ReadFrame()
	if err != nil {
		return 2
	}
	var req c2protocol.Request
	if json.Unmarshal(frame, &req) != nil {
		return 2
	}
	handshakeData, _ := json.Marshal(c2protocol.HandshakeData{
		Protocol: c2protocol.ProtocolName, Provider: "mock", Adapter: "c2-mock", Operations: c2protocol.Operations(),
	})
	envRaw, _ := json.Marshal(c2protocol.Envelope{TaskID: "task-1", Status: c2protocol.StatusOK, Data: handshakeData})
	switch mode {
	case "no-id":
		// Missing id: must be rejected by the client even though the payload is
		// otherwise a valid handshake envelope.
		raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "result": json.RawMessage(envRaw)})
		_, _ = os.Stdout.Write(append(raw, '\n'))
		return 0
	case "wrong-id":
		raw, _ := json.Marshal(c2protocol.Response{JSONRPC: "2.0", ID: json.RawMessage(`"not-the-request-id"`), Result: envRaw})
		_, _ = os.Stdout.Write(append(raw, '\n'))
		return 0
	case "no-op-id":
		_ = c2protocol.WriteFrame(os.Stdout, c2protocol.Response{JSONRPC: "2.0", ID: req.ID, Result: envRaw})
		if _, rerr := fr.ReadFrame(); rerr != nil {
			return 0
		}
		// The operation frame was received: now answer WITHOUT an id. The
		// client must classify this as an ambiguous post-send outcome.
		raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "result": map[string]any{"status": "ok"}})
		_, _ = os.Stdout.Write(append(raw, '\n'))
		return 0
	}
	return 2
}
