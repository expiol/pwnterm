package daemon

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/expiol/pwnterm/internal/fleet"
	"github.com/expiol/pwnterm/internal/platform"
)

// FleetManager coordinates multi-node execution, stream multiplexing, cross-node
// TCP/HTTP relay splicing, RoE hash synchronization, and SSH node enrollment.
type FleetManager struct {
	server         *Server
	taskDispatcher func(ctx context.Context, nodeRef, viaRef, taskID, instruction string, background bool) (string, error)
}

func (s *Server) initFleet(mux *http.ServeMux) {
	s.fleetMgr = &FleetManager{server: s}
	_ = mux
}

func (s *Server) closeFleet() {}

func (m *FleetManager) SetTaskDispatcher(fn func(ctx context.Context, nodeRef, viaRef, taskID, instruction string, background bool) (string, error)) {
	m.taskDispatcher = fn
}

func (m *FleetManager) ListNodes(ctx context.Context) ([]platform.RuntimeNode, error) {
	if m == nil || m.server == nil || m.server.cfg.Platform == nil {
		return nil, nil
	}
	return m.server.cfg.Platform.Store().ListRuntimes(ctx)
}

func (m *FleetManager) ResolveNode(ctx context.Context, ref string) (platform.RuntimeNode, bool) {
	nodes, err := m.ListNodes(ctx)
	if err != nil {
		return platform.RuntimeNode{}, false
	}
	return fleet.ResolveNode(nodes, ref)
}

func (m *FleetManager) AddSSHNode(_ context.Context, _ fleet.SSHNodeAddRequest) (platform.RuntimeNode, error) {
	return platform.RuntimeNode{}, fmt.Errorf("SSH node manager not initialized")
}

func (m *FleetManager) RemoveNode(_ context.Context, _ string) error {
	return fmt.Errorf("fleet manager not initialized")
}

func (m *FleetManager) SetDefaultRelay(_ context.Context, _, _ string) error {
	return fmt.Errorf("fleet manager not initialized")
}

func (m *FleetManager) MintNodeToken(_ context.Context, _, _ string) (string, string, string, error) {
	return "", "", "", fmt.Errorf("fleet manager not initialized")
}

func (m *FleetManager) ExecOnNode(_ context.Context, _, _, _, _ string, _ time.Duration, _ func(string, string)) (fleet.RemoteExecResult, error) {
	return fleet.RemoteExecResult{}, fmt.Errorf("fleet manager not initialized")
}

func (m *FleetManager) HTTPRequestOnNode(_ context.Context, _, _ string, _ fleet.RemoteHTTPRequest) (fleet.RemoteHTTPResponse, error) {
	return fleet.RemoteHTTPResponse{}, fmt.Errorf("fleet manager not initialized")
}

func (m *FleetManager) DialViaNode(_ context.Context, _, _, _, _ string) (net.Conn, error) {
	return nil, fmt.Errorf("fleet manager not initialized")
}

func (m *FleetManager) OpenRemoteSession(_ context.Context, _, _ string, _ fleet.RemoteSessionOpenRequest) (fleet.RemoteSessionResult, error) {
	return fleet.RemoteSessionResult{}, fmt.Errorf("fleet manager not initialized")
}

func (m *FleetManager) SendRemoteSession(_ context.Context, _ string, _ fleet.RemoteSessionSendRequest) (fleet.RemoteSessionResult, error) {
	return fleet.RemoteSessionResult{}, fmt.Errorf("fleet manager not initialized")
}

func (m *FleetManager) ReadRemoteSession(_ context.Context, _ string, _ fleet.RemoteSessionReadRequest) (fleet.RemoteSessionResult, error) {
	return fleet.RemoteSessionResult{}, fmt.Errorf("fleet manager not initialized")
}

func (m *FleetManager) ResizeRemoteSession(_ context.Context, _ string, _ fleet.RemoteSessionResizeRequest) error {
	return fmt.Errorf("fleet manager not initialized")
}

func (m *FleetManager) CloseRemoteSession(_ context.Context, _, _ string) (fleet.RemoteSessionResult, error) {
	return fleet.RemoteSessionResult{}, fmt.Errorf("fleet manager not initialized")
}

func (m *FleetManager) OpenRemoteListener(_ context.Context, _ string, _ fleet.RemoteListenerOpenRequest) (fleet.RemoteListenerResult, error) {
	return fleet.RemoteListenerResult{}, fmt.Errorf("fleet manager not initialized")
}

func (m *FleetManager) ListRemoteListeners(_ context.Context, _, _ string) (fleet.RemoteListenerResult, error) {
	return fleet.RemoteListenerResult{}, fmt.Errorf("fleet manager not initialized")
}

func (m *FleetManager) CloseRemoteListener(_ context.Context, _, _ string) error {
	return fmt.Errorf("fleet manager not initialized")
}

func (m *FleetManager) DispatchNodeTask(ctx context.Context, nodeRef, viaRef, taskID, instruction string, background bool) (string, error) {
	if m != nil && m.taskDispatcher != nil {
		return m.taskDispatcher(ctx, nodeRef, viaRef, taskID, instruction, background)
	}
	return "", fmt.Errorf("node task dispatcher is not configured")
}
