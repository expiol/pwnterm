package cli

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/fleet"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/tasks"
	"github.com/expiol/pwnterm/internal/tools"
)

type appFleetBridge struct {
	app *App
}

var (
	_ fleet.FleetExecutor   = (*appFleetBridge)(nil)
	_ fleet.BrowserExecutor = (*appFleetBridge)(nil)
)

func (a *App) fleetBridge() fleet.FleetExecutor {
	if a == nil {
		return nil
	}
	return &appFleetBridge{app: a}
}

func (b *appFleetBridge) serverFleet(autoStart bool) (fleet.FleetExecutor, error) {
	if b == nil || b.app == nil {
		return nil, fmt.Errorf("CLI app is not initialized")
	}
	b.app.webMu.Lock()
	srv := b.app.webServer
	b.app.webMu.Unlock()
	if srv == nil && autoStart {
		if _, err := b.app.ensureWebCompanionStarted("127.0.0.1:8787", false, nil, nil, true); err != nil {
			return nil, err
		}
		b.app.webMu.Lock()
		srv = b.app.webServer
		b.app.webMu.Unlock()
	}
	if srv == nil || srv.Fleet() == nil {
		return nil, fmt.Errorf("no active fleet coordinator; run `/remote local` or enroll a node first")
	}
	return srv.Fleet(), nil
}

func (b *appFleetBridge) ListNodes(ctx context.Context) ([]platform.RuntimeNode, error) {
	if f, err := b.serverFleet(false); err == nil {
		return f.ListNodes(ctx)
	}
	if b.app != nil && b.app.platform != nil {
		return b.app.platform.Store().ListRuntimes(ctx)
	}
	return nil, nil
}

func (b *appFleetBridge) ResolveNode(ctx context.Context, ref string) (platform.RuntimeNode, bool) {
	nodes, err := b.ListNodes(ctx)
	if err != nil {
		return platform.RuntimeNode{}, false
	}
	return fleet.ResolveNode(nodes, ref)
}

func (b *appFleetBridge) AddSSHNode(ctx context.Context, req fleet.SSHNodeAddRequest) (platform.RuntimeNode, error) {
	f, err := b.serverFleet(true)
	if err != nil {
		return platform.RuntimeNode{}, err
	}
	return f.AddSSHNode(ctx, req)
}

func (b *appFleetBridge) RemoveNode(ctx context.Context, ref string) error {
	if f, err := b.serverFleet(false); err == nil {
		return f.RemoveNode(ctx, ref)
	}
	if b.app != nil && b.app.platform != nil {
		if n, ok := b.ResolveNode(ctx, ref); ok {
			return b.app.platform.Store().DeleteRuntime(ctx, n.ID)
		}
		return b.app.platform.Store().DeleteRuntime(ctx, ref)
	}
	return fmt.Errorf("fleet store is unavailable")
}

func (b *appFleetBridge) SetDefaultRelay(ctx context.Context, nodeRef, viaRef string) error {
	if f, err := b.serverFleet(false); err == nil {
		return f.SetDefaultRelay(ctx, nodeRef, viaRef)
	}
	if b.app == nil || b.app.platform == nil {
		return fmt.Errorf("fleet store is unavailable")
	}
	target, ok := b.ResolveNode(ctx, nodeRef)
	if !ok {
		return fmt.Errorf("node %q not found", nodeRef)
	}
	viaID := ""
	cleanVia := fleet.CleanNodeRef(viaRef)
	if cleanVia != "" && !strings.EqualFold(cleanVia, "none") && !strings.EqualFold(cleanVia, "clear") {
		viaNode, vok := b.ResolveNode(ctx, cleanVia)
		if !vok {
			return fmt.Errorf("relay node %q not found", viaRef)
		}
		viaID = viaNode.ID
	}
	return b.app.platform.Store().SetRuntimeDefaultVia(ctx, target.ID, viaID)
}

func (b *appFleetBridge) MintNodeToken(ctx context.Context, name, role string) (string, string, string, error) {
	f, err := b.serverFleet(true)
	if err != nil {
		return "", "", "", err
	}
	return f.MintNodeToken(ctx, name, role)
}

func (b *appFleetBridge) ExecOnNode(ctx context.Context, nodeRef, viaRef, taskID, command string, timeout time.Duration, onChunk func(string, string)) (fleet.RemoteExecResult, error) {
	f, err := b.serverFleet(false)
	if err != nil {
		return fleet.RemoteExecResult{}, err
	}
	return f.ExecOnNode(ctx, nodeRef, viaRef, taskID, command, timeout, onChunk)
}

func (b *appFleetBridge) HTTPRequestOnNode(ctx context.Context, nodeRef, viaRef string, req fleet.RemoteHTTPRequest) (fleet.RemoteHTTPResponse, error) {
	f, err := b.serverFleet(false)
	if err != nil {
		return fleet.RemoteHTTPResponse{}, err
	}
	return f.HTTPRequestOnNode(ctx, nodeRef, viaRef, req)
}

func (b *appFleetBridge) DialViaNode(ctx context.Context, viaRef, taskID, scopeTarget, hostPort string) (net.Conn, error) {
	f, err := b.serverFleet(false)
	if err != nil {
		return nil, err
	}
	return f.DialViaNode(ctx, viaRef, taskID, scopeTarget, hostPort)
}

// browserExecutor returns the browser-capable fleet backend. Remote browser
// sessions require the coordinator daemon, so this fails closed with a clear
// error instead of silently falling back to a local browser.
func (b *appFleetBridge) browserExecutor(autoStart bool) (fleet.BrowserExecutor, error) {
	f, err := b.serverFleet(autoStart)
	if err != nil {
		return nil, err
	}
	be, ok := f.(fleet.BrowserExecutor)
	if !ok {
		return nil, fmt.Errorf("this fleet backend does not support remote browser sessions")
	}
	return be, nil
}

func (b *appFleetBridge) BrowserOpenOnNode(ctx context.Context, nodeRef, viaRef string, req fleet.RemoteBrowserOpenRequest) (fleet.RemoteBrowserResult, error) {
	be, err := b.browserExecutor(true)
	if err != nil {
		return fleet.RemoteBrowserResult{}, err
	}
	return be.BrowserOpenOnNode(ctx, nodeRef, viaRef, req)
}

func (b *appFleetBridge) BrowserActionOnNode(ctx context.Context, nodeRef string, req fleet.RemoteBrowserActionRequest) (fleet.RemoteBrowserResult, error) {
	be, err := b.browserExecutor(false)
	if err != nil {
		return fleet.RemoteBrowserResult{}, err
	}
	return be.BrowserActionOnNode(ctx, nodeRef, req)
}

func (b *appFleetBridge) BrowserCloseOnNode(ctx context.Context, nodeRef string, req fleet.RemoteBrowserCloseRequest) (fleet.RemoteBrowserResult, error) {
	be, err := b.browserExecutor(false)
	if err != nil {
		return fleet.RemoteBrowserResult{}, err
	}
	return be.BrowserCloseOnNode(ctx, nodeRef, req)
}

func (b *appFleetBridge) OpenRemoteSession(ctx context.Context, nodeRef, viaRef string, req fleet.RemoteSessionOpenRequest) (fleet.RemoteSessionResult, error) {
	f, err := b.serverFleet(false)
	if err != nil {
		return fleet.RemoteSessionResult{}, err
	}
	return f.OpenRemoteSession(ctx, nodeRef, viaRef, req)
}

func (b *appFleetBridge) SendRemoteSession(ctx context.Context, nodeRef string, req fleet.RemoteSessionSendRequest) (fleet.RemoteSessionResult, error) {
	f, err := b.serverFleet(false)
	if err != nil {
		return fleet.RemoteSessionResult{}, err
	}
	return f.SendRemoteSession(ctx, nodeRef, req)
}

func (b *appFleetBridge) ReadRemoteSession(ctx context.Context, nodeRef string, req fleet.RemoteSessionReadRequest) (fleet.RemoteSessionResult, error) {
	f, err := b.serverFleet(false)
	if err != nil {
		return fleet.RemoteSessionResult{}, err
	}
	return f.ReadRemoteSession(ctx, nodeRef, req)
}

func (b *appFleetBridge) ResizeRemoteSession(ctx context.Context, nodeRef string, req fleet.RemoteSessionResizeRequest) error {
	f, err := b.serverFleet(false)
	if err != nil {
		return err
	}
	return f.ResizeRemoteSession(ctx, nodeRef, req)
}

func (b *appFleetBridge) CloseRemoteSession(ctx context.Context, nodeRef, sessionID string) (fleet.RemoteSessionResult, error) {
	f, err := b.serverFleet(false)
	if err != nil {
		return fleet.RemoteSessionResult{}, err
	}
	return f.CloseRemoteSession(ctx, nodeRef, sessionID)
}

func (b *appFleetBridge) OpenRemoteListener(ctx context.Context, nodeRef string, req fleet.RemoteListenerOpenRequest) (fleet.RemoteListenerResult, error) {
	f, err := b.serverFleet(false)
	if err != nil {
		return fleet.RemoteListenerResult{}, err
	}
	return f.OpenRemoteListener(ctx, nodeRef, req)
}

func (b *appFleetBridge) ListRemoteListeners(ctx context.Context, nodeRef, taskID string) (fleet.RemoteListenerResult, error) {
	f, err := b.serverFleet(false)
	if err != nil {
		return fleet.RemoteListenerResult{}, err
	}
	return f.ListRemoteListeners(ctx, nodeRef, taskID)
}

func (b *appFleetBridge) CloseRemoteListener(ctx context.Context, nodeRef, taskID, listenerID string) error {
	f, err := b.serverFleet(false)
	if err != nil {
		return err
	}
	return f.CloseRemoteListener(ctx, nodeRef, taskID, listenerID)
}

func (b *appFleetBridge) DispatchNodeTask(ctx context.Context, nodeRef, viaRef, taskID, instruction string, background bool) (string, error) {
	if b.app == nil {
		return "", fmt.Errorf("CLI app is not initialized")
	}
	return b.app.dispatchNodeSubAgent(ctx, nodeRef, viaRef, taskID, instruction, background)
}

func (a *App) dispatchNodeSubAgent(ctx context.Context, nodeRef, viaRef, taskID, instruction string, background bool) (string, error) {
	req := tools.AgentRunRequest{
		ID:               platform.NewID("nrun"),
		Description:      fmt.Sprintf("@%s: %s", fleet.CleanNodeRef(nodeRef), truncateAgentText(instruction, 40)),
		Background:       background,
		Node:             fleet.CleanNodeRef(nodeRef),
		Via:              fleet.CleanNodeRef(viaRef),
		EngagementTaskID: strings.TrimSpace(taskID),
	}
	if background && a.taskManager != nil {
		bgTask, err := a.taskManager.SpawnLocalAgent(ctx, instruction, "fleet-worker", req.Description, true)
		if err != nil {
			return "", err
		}
		req.TaskID = bgTask.ID
		err = a.taskManager.StartExecutionWithNotification(a.ctx, bgTask.ID, func(execCtx context.Context, _ *tasks.LocalAgentTaskState) (any, error) {
			return a.runSubAgent(execCtx, req, instruction)
		})
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("Dispatched background worker on @%s (task_id=%s)", req.Node, bgTask.ID), nil
	}
	return a.runSubAgent(ctx, req, instruction)
}

// configureFleetFromAgent handles configure_runtime(action="fleet", node_action=...).
func (a *App) configureFleetFromAgent(ctx context.Context, req tools.RuntimeConfigRequest) (string, error) {
	fb := a.fleetBridge()
	if fb == nil {
		return "", fmt.Errorf("fleet bridge is unavailable")
	}
	act := strings.ToLower(strings.TrimSpace(req.NodeAction))
	if act == "" {
		if strings.TrimSpace(req.NodeTarget) != "" && strings.TrimSpace(req.NodeVia) != "" {
			act = "set_relay"
		} else if strings.Contains(req.NodeTarget, "@") || req.NodeSSHPort > 0 || strings.TrimSpace(req.NodeSSHKey) != "" {
			act = "add_ssh"
		} else {
			act = "list"
		}
	}

	switch act {
	case "list", "status":
		nodes, err := fb.ListNodes(ctx)
		if err != nil {
			return "", err
		}
		if len(nodes) == 0 {
			return "No remote fleet nodes enrolled yet. Use configure_runtime(action='fleet', node_action='add_ssh', node_target='user@host', node_role='recon|verify|relay|oob') or open `/remote local` -> Fleet.", nil
		}
		var b strings.Builder
		fmt.Fprintf(&b, "Fleet Nodes (%d):\n", len(nodes))
		for _, n := range nodes {
			role := fleet.NormalizeRole(n.Role)
			line := fmt.Sprintf("- @%s (id=%s · role=%s · status=%s · transport=%s)",
				n.Name, n.ID, role, n.Status, firstNonEmptyString(n.Transport, "ws"))
			if n.EgressIP != "" {
				line += " egress=" + n.EgressIP
			}
			if len(n.InternalCIDRs) > 0 {
				line += " cidrs=[" + strings.Join(n.InternalCIDRs, ",") + "]"
			}
			if n.DefaultVia != "" {
				line += " default_via=@" + n.DefaultVia
			}
			if len(n.Tools) > 0 {
				limit := len(n.Tools)
				if limit > 8 {
					limit = 8
				}
				line += " tools=[" + strings.Join(n.Tools[:limit], ",") + "]"
			}
			b.WriteString(line + "\n")
		}
		return strings.TrimRight(b.String(), "\n"), nil

	case "add_ssh":
		target := strings.TrimSpace(req.NodeTarget)
		if target == "" {
			return "", fmt.Errorf("node_target (e.g. 'root@198.51.100.12') is required for node_action='add_ssh'")
		}
		node, err := fb.AddSSHNode(ctx, fleet.SSHNodeAddRequest{
			Name:         strings.TrimSpace(req.NodeName),
			Target:       target,
			Port:         req.NodeSSHPort,
			IdentityFile: strings.TrimSpace(req.NodeSSHKey),
			Role:         fleet.NormalizeRole(req.NodeRole),
			DefaultVia:   strings.TrimSpace(req.NodeVia),
			Ephemeral:    req.NodeEphemeral,
			AutoUpload:   true,
		})
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("Enrolled SSH fleet node @%s (id=%s, role=%s, status=%s, egress=%s, cidrs=%v, tools=%v)",
			node.Name, node.ID, node.Role, node.Status, node.EgressIP, node.InternalCIDRs, node.Tools), nil

	case "set_relay":
		target := strings.TrimSpace(req.NodeTarget)
		if target == "" {
			return "", fmt.Errorf("node_target is required for node_action='set_relay'")
		}
		if err := fb.SetDefaultRelay(ctx, target, strings.TrimSpace(req.NodeVia)); err != nil {
			return "", err
		}
		if strings.TrimSpace(req.NodeVia) == "" || strings.EqualFold(strings.TrimSpace(req.NodeVia), "none") {
			return fmt.Sprintf("Cleared default relay for node %q.", target), nil
		}
		return fmt.Sprintf("Set default relay for node %q -> via @%s.", target, fleet.CleanNodeRef(req.NodeVia)), nil

	case "mint_token":
		tokID, plain, rtID, err := fb.MintNodeToken(ctx, strings.TrimSpace(req.NodeName), fleet.NormalizeRole(req.NodeRole))
		if err != nil {
			return "", err
		}
		wsURL := "ws://127.0.0.1:8787"
		a.webMu.Lock()
		if a.webServer != nil {
			wsURL = strings.Replace(a.webServer.URL(), "http://", "ws://", 1)
			wsURL = strings.Replace(wsURL, "https://", "wss://", 1)
		}
		a.webMu.Unlock()
		roleFlag := ""
		if r := fleet.NormalizeRole(req.NodeRole); r != "" && r != fleet.RoleWorker {
			roleFlag = " --role " + r
		}
		return fmt.Sprintf("Minted revocable drone token (token_id=%s, runtime_id=%s):\n\n  printf '%%s\\n' '%s' | pwnterm drone --connect %s --token-stdin --id %s%s\n",
			tokID, rtID, plain, wsURL, rtID, roleFlag), nil

	case "remove":
		target := strings.TrimSpace(req.NodeTarget)
		if target == "" {
			return "", fmt.Errorf("node_target is required for node_action='remove'")
		}
		if err := fb.RemoveNode(ctx, target); err != nil {
			return "", err
		}
		return fmt.Sprintf("Disconnected and revoked fleet node %q.", target), nil

	default:
		return "", fmt.Errorf("unknown node_action %q; expected list, add_ssh, set_relay, mint_token, or remove", req.NodeAction)
	}
}

// renderOnlineFleetPromptSection returns a compact dynamic tail context block
// ONLY when at least one remote fleet node is online/busy. Single-machine
// sessions pay zero prompt tokens.
func (a *App) renderOnlineFleetPromptSection(ctx context.Context) string {
	if a == nil || a.platform == nil {
		return ""
	}
	nodes, err := a.platform.Store().ListRuntimes(ctx)
	if err != nil || len(nodes) == 0 {
		return ""
	}
	localID := ""
	a.webMu.Lock()
	if a.liveBuffer != nil {
		localID = a.liveBuffer.RuntimeID()
	}
	a.webMu.Unlock()

	var onlineRemote []platform.RuntimeNode
	for _, n := range nodes {
		if n.Status != "online" && n.Status != "busy" {
			continue
		}
		if localID != "" && strings.EqualFold(n.ID, localID) {
			continue
		}
		if n.Transport == fleet.TransportLocal {
			continue
		}
		onlineRemote = append(onlineRemote, n)
	}
	if len(onlineRemote) == 0 {
		return ""
	}

	var b strings.Builder
	b.WriteString("# Online Fleet Nodes (Multi-Machine Control Plane)\n")
	b.WriteString("Route execution with `node=\"<name|id|role>\"` and optional `via=\"<relay-node>\"` on `Bash`, `http_request`, `session_open`, `listener_open`, or parallelize across nodes with `Agent` (`node=\"...\"`, `via=\"...\"`, `task_id=\"...\"`, `run_in_background=true`):\n")
	for _, n := range onlineRemote {
		fmt.Fprintf(&b, "- `@%s` (id=`%s`, role=`%s`, status=`%s`", n.Name, n.ID, fleet.NormalizeRole(n.Role), n.Status)
		if n.EgressIP != "" {
			fmt.Fprintf(&b, ", egress=`%s`", n.EgressIP)
		}
		if len(n.InternalCIDRs) > 0 {
			fmt.Fprintf(&b, ", internal_cidrs=[%s]", strings.Join(n.InternalCIDRs, ","))
		}
		if n.DefaultVia != "" {
			fmt.Fprintf(&b, ", default_via=`@%s`", n.DefaultVia)
		}
		if len(n.Tools) > 0 {
			limit := len(n.Tools)
			if limit > 8 {
				limit = 8
			}
			fmt.Fprintf(&b, ", tools=[%s]", strings.Join(n.Tools[:limit], ","))
		}
		b.WriteString(")\n")
	}
	return strings.TrimRight(b.String(), "\n")
}
