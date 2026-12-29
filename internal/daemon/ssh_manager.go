package daemon

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/expiol/pwnterm/internal/fleet"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/storage"
)

// sshBin is the ssh client binary. Tests override it with a fake wrapper.
var sshBin = "ssh"

// SSHNodeManager supervises remote `pwnterm drone --stdio` processes over the
// system ssh binary so ~/.ssh/config, JumpHosts, and ssh-agent work natively.
type SSHNodeManager struct {
	server *Server
	mu     sync.Mutex
	nodes  map[string]*sshNode
}

type sshNode struct {
	id     string
	cancel context.CancelFunc
	cmd    *exec.Cmd
	done   chan struct{}
}

func NewSSHNodeManager(s *Server) *SSHNodeManager {
	return &SSHNodeManager{server: s, nodes: make(map[string]*sshNode)}
}

// AddNode enrolls a remote host as a supervised Drone over ssh stdio.
func (m *SSHNodeManager) AddNode(ctx context.Context, req fleet.SSHNodeAddRequest) (platform.RuntimeNode, error) {
	target := strings.TrimSpace(req.Target)
	if target == "" {
		return platform.RuntimeNode{}, fmt.Errorf("ssh target is required")
	}
	if strings.HasPrefix(target, "-") || strings.ContainsAny(target, " \t\n;&|`$()") {
		return platform.RuntimeNode{}, fmt.Errorf("invalid SSH target %q", target)
	}
	port := req.Port
	if port <= 0 {
		port = 22
	}
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = "rt_" + sanitizeRuntime(target)
	}
	if err := platform.ValidateRuntimeID(id); err != nil {
		return platform.RuntimeNode{}, err
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = id
	}
	role := fleet.NormalizeRole(req.Role)

	sshArgs := m.sshArgs(req, port)
	probe := "uname -s -m; command -v pwnterm || true"
	probeOut, err := runSSH(ctx, sshArgs, target, probe)
	if err != nil {
		return platform.RuntimeNode{}, fmt.Errorf("ssh probe %s: %w", target, err)
	}
	osName, arch := parseUname(probeOut)

	remoteBin := strings.TrimSpace(req.RemoteBin)
	needUpload := remoteBin == "" || req.Ephemeral
	if remoteBin == "" && !req.Ephemeral {
		// The probe reports pwnterm presence only when it is already installed.
		if strings.Contains(probeOut, "pwnterm") {
			remoteBin = "pwnterm"
			needUpload = false
		} else {
			remoteBin = filepath.Join("~", ".local", "bin", "pwnterm")
		}
	}
	if req.Ephemeral {
		remoteBin = "/tmp/.pwnterm-drone-" + id
	}
	if needUpload && req.AutoUpload {
		if err := m.uploadBinary(ctx, sshArgs, target, remoteBin, osName, arch); err != nil {
			return platform.RuntimeNode{}, fmt.Errorf("upload binary to %s: %w", target, err)
		}
	}

	// The supervisor outlives the enrollment RPC/tool call.  Tying it to ctx
	// cancels the ssh child immediately after AddNode returns and marks the
	// node offline.  Close() still owns shutdown for the server lifetime.
	supCtx, cancel := context.WithCancel(context.Background())
	node := &sshNode{id: id, cancel: cancel, done: make(chan struct{})}

	runArgs := append([]string{}, sshArgs...)
	runArgs = append(runArgs, target, remoteBin, "drone", "--stdio", "--id", id, "--name", name, "--role", role)
	if len(req.Tags) > 0 {
		runArgs = append(runArgs, "--tags", strings.Join(req.Tags, ","))
	}
	if req.Ephemeral {
		runArgs = append(runArgs, "--ephemeral")
	}

	cmd := exec.CommandContext(supCtx, sshBin, runArgs...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return platform.RuntimeNode{}, err
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		return platform.RuntimeNode{}, err
	}
	if err := cmd.Start(); err != nil {
		cancel()
		return platform.RuntimeNode{}, fmt.Errorf("start ssh drone: %w", err)
	}
	node.cmd = cmd

	conn := fleet.NewStdioFrameConn(stdout, stdin, nil)
	go m.server.ServeRuntimeTransport(supCtx, "ssh:"+id, id, true, conn)

	m.mu.Lock()
	m.nodes[id] = node
	m.mu.Unlock()

	go func() {
		_ = cmd.Wait()
		close(node.done)
		m.mu.Lock()
		delete(m.nodes, id)
		m.mu.Unlock()
	}()

	// Wait up to 10s for the drone hello handshake.
	deadline := time.Now().Add(10 * time.Second)
	store := m.server.cfg.Platform.Store()
	for time.Now().Before(deadline) {
		if m.server.runtimeHub.IsOnline(id) {
			if n, err := store.GetRuntime(ctx, id); err == nil {
				n.Transport = fleet.TransportSSHStdio
				n.SSHTarget = target
				if saved, uerr := store.UpsertRuntime(ctx, n); uerr == nil {
					n = saved
				}
				return n, nil
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	return platform.RuntimeNode{ID: id, Name: name, Role: role, Transport: fleet.TransportSSHStdio, SSHTarget: target, Status: "offline"}, fmt.Errorf("ssh drone %s did not complete hello handshake", id)
}

func (m *SSHNodeManager) sshArgs(req fleet.SSHNodeAddRequest, port int) []string {
	args := []string{"-p", fmt.Sprintf("%d", port), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3"}
	if key := strings.TrimSpace(req.IdentityFile); key != "" {
		args = append(args, "-i", key)
	}
	return args
}

func runSSH(ctx context.Context, sshArgs []string, target, remoteCmd string) (string, error) {
	args := append(append([]string{}, sshArgs...), target, remoteCmd)
	cmd := exec.CommandContext(ctx, sshBin, args...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func parseUname(out string) (osName, arch string) {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	for _, line := range lines {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) >= 2 {
			os := strings.ToLower(fields[0])
			m := strings.ToLower(fields[1])
			switch m {
			case "x86_64", "amd64":
				arch = "amd64"
			case "aarch64", "arm64":
				arch = "arm64"
			}
			switch {
			case strings.Contains(os, "linux"):
				osName = "linux"
			case strings.Contains(os, "darwin"):
				osName = "darwin"
			}
			if osName != "" && arch != "" {
				return osName, arch
			}
		}
	}
	return osName, arch
}

func (m *SSHNodeManager) uploadBinary(ctx context.Context, sshArgs []string, target, remotePath, osName, arch string) error {
	if osName == "" || arch == "" {
		return fmt.Errorf("could not determine remote os/arch")
	}
	bin, err := m.localBinaryFor(osName, arch)
	if err != nil {
		return err
	}
	dest := strings.TrimSpace(remotePath)
	if dest == "" {
		dest = "/tmp/pwnterm"
	}
	// Expand a leading ~ for the remote home directory.
	dest = strings.Replace(dest, "~", "$HOME", 1)
	script := "mkdir -p \"$(dirname " + dest + ")\" && cat > " + dest + " && chmod 0700 " + dest
	args := append(append([]string{}, sshArgs...), target, script)
	cmd := exec.CommandContext(ctx, sshBin, args...)
	cmd.Stdin = bytes.NewReader(bin)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("ssh upload: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// localBinaryFor returns the local pwnterm binary for a matching remote os/arch,
// preferring the current executable and falling back to ~/.pwnterm/bin.
func (m *SSHNodeManager) localBinaryFor(osName, arch string) ([]byte, error) {
	host := runtime.GOOS + "/" + runtime.GOARCH
	if host == osName+"/"+arch {
		if exe, err := os.Executable(); err == nil {
			return os.ReadFile(exe)
		}
	}
	home := storage.UserHomeDir()
	candidate := filepath.Join(home, ".pwnterm", "bin", "pwnterm-"+osName+"-"+arch)
	if data, err := os.ReadFile(candidate); err == nil {
		return data, nil
	}
	return nil, fmt.Errorf("no local binary for %s/%s (cache %s missing)", osName, arch, candidate)
}

// RemoveNode tears down a supervised SSH drone.
func (m *SSHNodeManager) RemoveNode(id string) {
	m.mu.Lock()
	n, ok := m.nodes[id]
	delete(m.nodes, id)
	m.mu.Unlock()
	if ok && n != nil {
		n.cancel()
		if n.cmd != nil && n.cmd.Process != nil {
			_ = n.cmd.Process.Kill()
		}
	}
}

// Close cancels every supervised SSH drone.
func (m *SSHNodeManager) Close() {
	m.mu.Lock()
	nodes := m.nodes
	m.nodes = make(map[string]*sshNode)
	m.mu.Unlock()
	for _, n := range nodes {
		n.cancel()
		if n.cmd != nil && n.cmd.Process != nil {
			_ = n.cmd.Process.Kill()
		}
	}
}

func sanitizeRuntime(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	raw = strings.TrimPrefix(raw, "ssh://")
	if i := strings.Index(raw, "@"); i >= 0 {
		raw = raw[i+1:]
	}
	var b strings.Builder
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		}
	}
	s := strings.Trim(b.String(), "-_.")
	if s == "" {
		s = "node"
	}
	if len(s) > 28 {
		s = s[:28]
	}
	return s
}
