package daemon_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/daemon"
	"github.com/expiol/pwnterm/internal/fleet"
	"github.com/expiol/pwnterm/internal/orchestrator"
	"github.com/expiol/pwnterm/internal/platform"
)

type pipeCloser struct {
	stdin  io.Closer
	stdout io.Closer
	cmd    *exec.Cmd
}

func (p *pipeCloser) Close() error {
	if p.stdin != nil {
		_ = p.stdin.Close()
	}
	if p.stdout != nil {
		_ = p.stdout.Close()
	}
	if p.cmd != nil && p.cmd.Process != nil {
		_ = p.cmd.Process.Kill()
	}
	return nil
}

func TestMultiProcessFleetDroneStdioAndCrossNodeRelayE2E(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping multi-process binary E2E in short mode")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	tmpDir := t.TempDir()
	binPath := filepath.Join(tmpDir, "pwnterm")
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	buildCmd := exec.CommandContext(ctx, "go", "build", "-o", binPath, "./cmd/pwnterm")
	buildCmd.Dir = repoRoot
	if out, berr := buildCmd.CombinedOutput(); berr != nil {
		t.Fatalf("go build pwnterm failed: %v\n%s", berr, string(out))
	}

	// Internal target HTTP service reachable through gateway-node.
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"service":"internal-inventory","path":%q,"ok":true}`, r.URL.Path)
	}))
	defer targetSrv.Close()
	parsedTarget, _ := url.Parse(targetSrv.URL)

	// Coordinator store, task, active RoE, and daemon server.
	store, err := platform.Open(filepath.Join(tmpDir, "coordinator.db"))
	if err != nil {
		t.Fatalf("platform.Open: %v", err)
	}
	defer store.Close()
	svc := platform.NewService(store)

	scopePolicy := platform.ScopePolicy{
		Include:         []string{parsedTarget.Host},
		Exclude:         []string{"blocked.internal.test"},
		AllowPrivateIPs: true,
	}
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Name:        "multi-node-e2e",
		Goal:        "Validate multi-node execution and relay scope controls",
		Scope:       []string{parsedTarget.Host, "!blocked.internal.test"},
		ScopePolicy: &scopePolicy,
	})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	if _, err := store.SaveActiveRoE(ctx, task.ID, platform.RoE{
		Targets: platform.RoETargets{
			Include:         scopePolicy.Include,
			Exclude:         scopePolicy.Exclude,
			AllowPrivateIPs: true,
		},
	}, "operator", "operator"); err != nil {
		t.Fatalf("SaveActiveRoE: %v", err)
	}

	sched := orchestrator.New(orchestrator.Config{
		Cwd:      tmpDir,
		Platform: svc,
	})
	coordSrv, err := daemon.New(daemon.Config{
		ListenAddr: "127.0.0.1:0",
		AuthToken:  "ap_test_coord_secret_token_123456",
		Platform:   svc,
		Scheduler:  sched,
	})
	if err != nil {
		t.Fatalf("daemon.New: %v", err)
	}
	go func() { _ = coordSrv.Serve(ctx) }()
	defer func() { _ = coordSrv.Shutdown(context.Background()) }()

	cleanDroneEnv := func(home string) []string {
		return []string{
			"HOME=" + home,
			"PATH=" + os.Getenv("PATH"),
			"TMPDIR=" + home,
		}
	}

	// 1. Spawn Drone 1 (`worker-alpha`) over zero-port `--stdio`!
	alphaHome := filepath.Join(tmpDir, "alpha-home")
	_ = os.MkdirAll(alphaHome, 0o700)
	alphaCmd := exec.CommandContext(ctx, binPath, "drone", "--stdio", "--id", "rt_alpha", "--name", "worker-alpha", "--role", "recon", "--ephemeral")
	alphaCmd.Env = cleanDroneEnv(alphaHome)
	alphaIn, err := alphaCmd.StdinPipe()
	if err != nil {
		t.Fatalf("alpha StdinPipe: %v", err)
	}
	alphaOut, err := alphaCmd.StdoutPipe()
	if err != nil {
		t.Fatalf("alpha StdoutPipe: %v", err)
	}
	var alphaStderr bytes.Buffer
	alphaCmd.Stderr = &alphaStderr
	if err := alphaCmd.Start(); err != nil {
		t.Fatalf("start worker-alpha: %v", err)
	}
	defer func() { _ = alphaCmd.Process.Kill() }()

	stdioConn := fleet.NewStdioFrameConn(alphaOut, alphaIn, &pipeCloser{stdin: alphaIn, stdout: alphaOut, cmd: alphaCmd})
	go coordSrv.ServeRuntimeTransport(ctx, "ssh:rt_alpha", "rt_alpha", true, stdioConn)

	// 2. Spawn Drone 2 (`worker-beta`) and Drone 3 (`gateway-node`) over WS with `--token-stdin`!
	spawnWSDrone := func(name, role string) string {
		droneHome := filepath.Join(tmpDir, name+"-home")
		_ = os.MkdirAll(droneHome, 0o700)
		_, plainTok, rtID, merr := coordSrv.Fleet().MintNodeToken(ctx, name, role)
		if merr != nil {
			t.Fatalf("MintNodeToken(%s): %v", name, merr)
		}
		cmd := exec.CommandContext(ctx, binPath, "drone",
			"--connect", coordSrv.URL(),
			"--token-stdin",
			"--id", rtID,
			"--name", name,
			"--role", role,
			"--ephemeral",
		)
		cmd.Env = cleanDroneEnv(droneHome)
		cmd.Stdin = strings.NewReader(plainTok + "\n")
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if serr := cmd.Start(); serr != nil {
			t.Fatalf("start %s: %v", name, serr)
		}
		t.Cleanup(func() {
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
		})
		return rtID
	}

	betaID := spawnWSDrone("worker-beta", "verify")
	gatewayID := spawnWSDrone("gateway-node", "relay")

	// Wait for all 3 drones to come online in FleetManager.
	deadline := time.Now().Add(12 * time.Second)
	for {
		nodes, _ := coordSrv.Fleet().ListNodes(ctx)
		online := 0
		for _, n := range nodes {
			if (n.ID == "rt_alpha" || n.ID == betaID || n.ID == gatewayID) && n.Status == "online" {
				online++
			}
		}
		if online == 3 {
			break
		}
		if time.Now().After(deadline) {
			nodes, _ := coordSrv.Fleet().ListNodes(ctx)
			t.Fatalf("timed out waiting for 3 drones online; got=%+v alphaStderr=%s", nodes, alphaStderr.String())
		}
		time.Sleep(100 * time.Millisecond)
	}

	// Verify 1: Zero-credential environment & streaming stdout on `worker-alpha` (--stdio).
	var chunksMu sync.Mutex
	var chunks strings.Builder
	execRes, err := coordSrv.Fleet().ExecOnNode(ctx, "worker-alpha", "", task.ID,
		`printf "keys=%s%s%s\n" "$DEEPSEEK_API_KEY" "$OPENAI_API_KEY" "$ANTHROPIC_API_KEY"; echo "alpha-ready"`,
		10*time.Second,
		func(_ string, text string) {
			chunksMu.Lock()
			chunks.WriteString(text)
			chunksMu.Unlock()
		},
	)
	if err != nil {
		t.Fatalf("ExecOnNode(worker-alpha): %v", err)
	}
	if !strings.Contains(execRes.Output, "keys=\n") || !strings.Contains(execRes.Output, "alpha-ready") {
		t.Fatalf("unexpected worker-alpha output: %q", execRes.Output)
	}

	// Verify 2: Cross-node HTTP request (`worker-beta` -> Coordinator -> `gateway-node` -> targetSrv).
	httpRes, err := coordSrv.Fleet().HTTPRequestOnNode(ctx, "worker-beta", "gateway-node", fleet.RemoteHTTPRequest{
		TaskID:     task.ID,
		Method:     http.MethodGet,
		URL:        targetSrv.URL + "/api/inventory",
		TimeoutSec: 10,
	})
	if err != nil {
		t.Fatalf("HTTPRequestOnNode(worker-beta via gateway-node): %v", err)
	}
	if httpRes.StatusCode != 200 || !strings.Contains(httpRes.Body, `"internal-inventory"`) {
		t.Fatalf("unexpected cross-node HTTP response: %+v", httpRes)
	}

	// Verify 3: Dual-end RoE fail-closed block when dialing excluded target via `gateway-node`.
	if conn, derr := coordSrv.Fleet().DialViaNode(ctx, "gateway-node", task.ID, "http://blocked.internal.test/", "blocked.internal.test:80"); derr == nil {
		_ = conn.Close()
		t.Fatal("expected out-of-scope target blocked.internal.test to be denied by relay RoE check")
	}

	audits, err := store.ListRelayAudit(ctx, task.ID, gatewayID, 20)
	if err != nil {
		t.Fatalf("ListRelayAudit: %v", err)
	}
	var sawAllowed, sawDenied bool
	for _, a := range audits {
		if a.Outcome == "allowed" || a.Outcome == "closed" {
			sawAllowed = true
		}
		if a.Outcome == "denied" {
			sawDenied = true
		}
	}
	if !sawAllowed || !sawDenied {
		t.Fatalf("expected both allowed and denied relay_audit entries, got: %+v", audits)
	}

	// Verify 4: Multi-node provenance records merge into PWN-1 and pass ExportBundle + VerifyBundleBytes!
	_, err = store.UpsertAsset(ctx, platform.Asset{
		TaskID:     task.ID,
		Type:       platform.AssetURL,
		Value:      targetSrv.URL + "/api/inventory",
		StatusCode: 200,
		RuntimeID:  "rt_alpha",
		Source:     "drone",
	})
	if err != nil {
		t.Fatalf("UpsertAsset: %v", err)
	}
	ev, err := store.AddEvidence(ctx, platform.Evidence{
		TaskID:       task.ID,
		Kind:         platform.EvidenceHTTP,
		Title:        "Inventory endpoint verification via gateway-node",
		Content:      httpRes.Body,
		Host:         parsedTarget.Host,
		RuntimeID:    betaID,
		ViaRuntimeID: gatewayID,
	})
	if err != nil {
		t.Fatalf("AddEvidence: %v", err)
	}
	_, err = store.CreateFinding(ctx, platform.Finding{
		TaskID:       task.ID,
		Title:        "Internal inventory endpoint exposed without authentication",
		Severity:     platform.SeverityMedium,
		Target:       parsedTarget.Host,
		URL:          targetSrv.URL + "/api/inventory",
		EvidenceIDs:  []string{ev.ID},
		RuntimeID:    betaID,
		ViaRuntimeID: gatewayID,
	})
	if err != nil {
		t.Fatalf("CreateFinding: %v", err)
	}

	_, zipBytes, err := svc.ExportBundle(ctx, task.ID)
	if err != nil {
		t.Fatalf("ExportBundle: %v", err)
	}
	bundlePath := filepath.Join(tmpDir, "multi-node-bundle.zip")
	if err := os.WriteFile(bundlePath, zipBytes, 0o600); err != nil {
		t.Fatalf("WriteFile bundle: %v", err)
	}
	rep, err := platform.VerifyBundle(bundlePath)
	if err != nil || !rep.Valid {
		t.Fatalf("VerifyBundle failed: err=%v report=%+v", err, rep)
	}
}
