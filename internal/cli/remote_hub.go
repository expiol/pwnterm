package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/api"
	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/daemon"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/query"
	"github.com/expiol/pwnterm/internal/types"
)

type remoteInputMsg struct {
	taskRef   string
	prompt    string
	interrupt bool
}

func (a *App) ensureLiveBuffer() *daemon.LiveTranscriptBuffer {
	a.webMu.Lock()
	defer a.webMu.Unlock()
	if a.liveBuffer == nil {
		host, _ := os.Hostname()
		rtID := "rt_" + sanitizeIdentifier(host)
		if rtID == "rt_" {
			rtID = "rt_local"
		}
		a.liveBuffer = daemon.NewLiveTranscriptBuffer(rtID, 180)
	}
	return a.liveBuffer
}

func sanitizeIdentifier(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else if r == '.' {
			b.WriteRune('-')
		}
	}
	s := strings.Trim(b.String(), "-_")
	if len(s) > 28 {
		s = s[:28]
	}
	return s
}

// Snapshot implements daemon.LiveCLIController.
func (a *App) Snapshot() daemon.CLISnapshot {
	buf := a.ensureLiveBuffer()
	entries, pending, busy, queued := buf.State()
	host, _ := os.Hostname()
	_, model, _, _ := a.activeDisplay()

	var taskID, issueKey string
	a.taskMu.RLock()
	if a.task != nil {
		taskID = a.task.ID
		issueKey = a.task.IssueKey
	}
	a.taskMu.RUnlock()

	rtName := host
	if rtName == "" {
		rtName = "local-cli"
	}
	var agentRuns []types.AgentRun
	if a.agentRuns != nil {
		agentRuns = a.agentRuns.List()
		for i := range agentRuns {
			agentRuns[i].RuntimeID = buf.RuntimeID()
		}
	}
	return daemon.CLISnapshot{
		RuntimeID:      buf.RuntimeID(),
		RuntimeName:    rtName,
		Hostname:       host,
		OSArch:         runtime.GOOS + "/" + runtime.GOARCH,
		Version:        a.version,
		Cwd:            a.config.Cwd,
		Model:          model,
		Workflow:       a.activeWorkflow(),
		Busy:           busy,
		QueuedCount:    queued,
		ActiveTaskID:   taskID,
		ActiveIssueKey: issueKey,
		ProxyStatus:    a.proxyActiveLabel(),
		PendingPrompt:  pending,
		AgentRuns:      agentRuns,
		Transcript:     entries,
		UpdatedAt:      time.Now(),
	}
}

// SubscribeLive implements daemon.LiveCLIController.
func (a *App) SubscribeLive(fn func(daemon.LiveCLIEvent)) func() {
	return a.ensureLiveBuffer().Subscribe(fn)
}

// SubmitPrompt implements daemon.LiveCLIController so a local `/remote` browser
// tab or a remote `pwnterm hub` Kanban card can drive this CLI interactively.
func (a *App) SubmitPrompt(ctx context.Context, taskRef, promptText string) (bool, error) {
	promptText = strings.TrimSpace(promptText)
	if promptText == "" {
		return false, fmt.Errorf("prompt cannot be empty")
	}
	if strings.TrimSpace(taskRef) != "" {
		if err := a.bindTask(taskRef); err != nil {
			return false, err
		}
	}

	a.webMu.Lock()
	inCh := a.remoteInputCh
	a.webMu.Unlock()

	if inCh != nil {
		select {
		case inCh <- remoteInputMsg{taskRef: strings.TrimSpace(taskRef), prompt: promptText}:
			return true, nil
		case <-ctx.Done():
			return false, ctx.Err()
		case <-time.After(3 * time.Second):
			return false, fmt.Errorf("CLI input queue busy")
		}
	}

	// Headless / non-TUI fallback: execute directly on QueryEngine and mirror events!
	if a.queryEngine == nil {
		return false, fmt.Errorf("query engine is not initialized")
	}
	go a.runHeadlessRemoteTurn(promptText)
	return false, nil
}

func (a *App) runHeadlessRemoteTurn(promptText string) {
	buf := a.ensureLiveBuffer()
	var tid, ikey string
	a.taskMu.RLock()
	if a.task != nil {
		tid, ikey = a.task.ID, a.task.IssueKey
	}
	a.taskMu.RUnlock()

	buf.SetBusy(true, 0)
	defer buf.SetBusy(false, 0)

	buf.UpsertEntry(daemon.LiveTurnEntry{
		ID:       platform.NewID("usr"),
		Kind:     "user",
		Text:     promptText,
		TaskID:   tid,
		IssueKey: ikey,
	})
	output, err := a.queryEngine.SubmitMessage(a.ctx, promptText)
	if err != nil {
		buf.UpsertEntry(daemon.LiveTurnEntry{
			ID:      platform.NewID("err"),
			Kind:    "system",
			Text:    "Error: " + err.Error(),
			IsError: true,
		})
		return
	}
	streamID := platform.NewID("ast")
	thinkID := platform.NewID("thk")
	streamed := false
	for ev := range output {
		a.mirrorEngineEventToLive(ev, &streamID, &thinkID, &streamed)
	}
}

func (a *App) mirrorEngineEventToLive(event any, streamID, thinkID *string, streamed *bool) {
	buf := a.ensureLiveBuffer()
	var tid, ikey string
	a.taskMu.RLock()
	if a.task != nil {
		tid, ikey = a.task.ID, a.task.IssueKey
	}
	a.taskMu.RUnlock()

	switch msg := event.(type) {
	case query.SDKMessage:
		switch msg.Type {
		case "stream":
			ev, ok := msg.Message.(map[string]string)
			if !ok {
				return
			}
			switch ev["subtype"] {
			case "turn_start", "stream_reset":
				buf.FinishStreaming(*thinkID)
				buf.FinishStreaming(*streamID)
				*thinkID = platform.NewID("thk")
				*streamID = platform.NewID("ast")
				*streamed = false
			case "thinking_delta":
				buf.AppendDelta(*thinkID, "thinking", "thinking", ev["text"], tid, ikey)
			case "text_delta":
				buf.FinishStreaming(*thinkID)
				*streamed = true
				buf.AppendDelta(*streamID, "assistant", "text", ev["text"], tid, ikey)
			case "tool_start":
				buf.FinishStreaming(*thinkID)
				buf.FinishStreaming(*streamID)
			}
		case "assistant":
			buf.FinishStreaming(*thinkID)
			buf.FinishStreaming(*streamID)
			if !*streamed {
				if resp, ok := msg.Message.(*api.MessageResponse); ok && resp != nil {
					var parts []string
					for _, b := range resp.Content {
						if b.Type == "text" && strings.TrimSpace(b.Text) != "" {
							parts = append(parts, b.Text)
						}
					}
					if len(parts) > 0 {
						buf.UpsertEntry(daemon.LiveTurnEntry{
							ID:       platform.NewID("ast"),
							Kind:     "assistant",
							Text:     strings.Join(parts, "\n"),
							TaskID:   tid,
							IssueKey: ikey,
						})
					}
				}
			}
			*streamed = false
		case "tool_result":
			if m, ok := msg.Message.(map[string]any); ok {
				tName, _ := m["tool_name"].(string)
				tID, _ := m["tool_use_id"].(string)
				tIn, _ := m["tool_input"].(string)
				tOut, _ := m["content"].(string)
				dur, _ := m["duration_ms"].(int64)
				isErr, _ := m["is_error"].(bool)
				if len(tOut) > 4000 {
					tOut = tOut[:4000] + "\n…[truncated in live preview]"
				}
				if tID == "" {
					tID = platform.NewID("tu")
				}
				buf.UpsertEntry(daemon.LiveTurnEntry{
					ID:         "tool_" + tID,
					Kind:       "tool",
					ToolName:   tName,
					ToolInput:  tIn,
					ToolOutput: tOut,
					DurationMs: dur,
					IsError:    isErr,
					TaskID:     tid,
					IssueKey:   ikey,
				})
			}
		}
	}
}

// Interrupt implements daemon.LiveCLIController.
func (a *App) Interrupt() bool {
	a.webMu.Lock()
	inCh := a.remoteInputCh
	a.webMu.Unlock()
	if inCh != nil {
		select {
		case inCh <- remoteInputMsg{interrupt: true}:
			return true
		default:
		}
	}
	if a.queryEngine != nil {
		a.queryEngine.Interrupt()
		return true
	}
	return false
}

// ResolveApprovalPrompt implements daemon.LiveCLIController.
func (a *App) ResolveApprovalPrompt(promptID, choice string) bool {
	choice = strings.ToLower(strings.TrimSpace(choice))
	switch choice {
	case "y", "yes", "approve", "approved":
		choice = "y"
	case "a", "always":
		choice = "a"
	default:
		choice = "n"
	}
	promptID = strings.TrimSpace(promptID)
	if promptID == "" {
		return false
	}
	buf := a.ensureLiveBuffer()
	_, pending, _, _ := buf.State()
	if pending == nil || pending.ID != promptID {
		return false
	}
	a.webMu.Lock()
	apvCh := a.remoteApprovalCh
	a.webMu.Unlock()
	if apvCh == nil {
		return false
	}
	select {
	case apvCh <- choice:
		return true
	default:
		return false
	}
}

// connectRemoteHub attaches this CLI session outbound to a self-hosted / cloud `pwnterm hub`.
// runtimeID is optional for legacy/unbound tokens; Hub-issued tokens are
// pre-bound and their connect command includes --runtime-id.
func (a *App) connectRemoteHub(hubURL, token, pinnedSHA256, runtimeID string) (string, error) {
	hubURL = strings.TrimRight(strings.TrimSpace(hubURL), "/")
	token = strings.TrimSpace(token)
	if hubURL == "" || token == "" {
		return "", fmt.Errorf("both hub URL and runtime token are required")
	}
	a.disconnectRemoteHub()

	buf := a.ensureLiveBuffer()
	runtimeID = strings.TrimSpace(runtimeID)
	if runtimeID != "" {
		if err := platform.ValidateRuntimeID(runtimeID); err != nil {
			return "", fmt.Errorf("invalid runtime id: %w", err)
		}
		buf.SetRuntimeID(runtimeID)
	}
	if err := platform.ValidateRuntimeID(buf.RuntimeID()); err != nil {
		return "", fmt.Errorf("invalid local runtime id: %w", err)
	}
	host, _ := os.Hostname()
	client, err := daemon.StartRuntimeClient(a.ctx, daemon.RuntimeClientConfig{
		HubURL:           hubURL,
		RuntimeToken:     token,
		RuntimeID:        buf.RuntimeID(),
		RuntimeName:      firstNonEmptyString(host, "local-cli"),
		Hostname:         host,
		OSArch:           runtime.GOOS + "/" + runtime.GOARCH,
		Version:          a.version,
		PinnedCertSHA256: strings.TrimSpace(pinnedSHA256),
		Platform:         a.platform,
		Controller:       a,
	})
	if err != nil {
		return "", err
	}
	a.webMu.Lock()
	a.hubClient = client
	a.webMu.Unlock()

	// Wait briefly (up to 2.5s) to report immediate handshake confirmation when reachable.
	deadline := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(deadline) {
		ok, lastErr := client.Status()
		if ok {
			a.recordLink(hubURL, "PwnTerm Cloud Hub")
			return fmt.Sprintf("✓ Connected local CLI runtime (%s) to Cloud Hub: %s\n  Live Kanban issues (PWN-N), assets, findings, evidence, and bidirectional CLI control are now synced.", buf.RuntimeID(), hubURL), nil
		}
		if lastErr != "" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	ok, lastErr := client.Status()
	if ok {
		a.recordLink(hubURL, "PwnTerm Cloud Hub")
		return fmt.Sprintf("✓ Connected local CLI runtime (%s) to Cloud Hub: %s", buf.RuntimeID(), hubURL), nil
	}
	if lastErr != "" {
		return fmt.Sprintf("⟳ Runtime bridge configured for %s (reconnecting in background; initial attempt: %s)", hubURL, lastErr), nil
	}
	return fmt.Sprintf("✓ Runtime bridge started for %s", hubURL), nil
}

func (a *App) disconnectRemoteHub() bool {
	a.webMu.Lock()
	cl := a.hubClient
	a.hubClient = nil
	a.webMu.Unlock()
	if cl == nil {
		return false
	}
	cl.Close()
	return true
}

// CloudDeploySpec describes a remote Linux VPS where PwnTerm auto-provisions `pwnterm hub`.
type CloudDeploySpec struct {
	SSHTarget  string // user@host or host
	SSHPort    int
	SSHKeyPath string
	Domain     string // optional domain; when empty uses IP + TLS 1.3 self-signed cert pinning
	ListenPort int    // default 8787 (or 443 when domain/specified)
	AdminUser  string // default "admin"
	AdminPass  string // optional; generated randomly if empty
}

func generateStrongSecret(numBytes int) string {
	buf := make([]byte, numBytes)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

var (
	cloudAdminPassPattern      = regexp.MustCompile(`^[-A-Za-z0-9_.@+=:,/]{8,128}$`)
	cloudReleaseVersionPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
)

func cloudDeployVersion(localVersion string) (string, error) {
	version := strings.TrimPrefix(strings.TrimSpace(localVersion), "v")
	if !cloudReleaseVersionPattern.MatchString(version) {
		version = strings.TrimPrefix(strings.TrimSpace(constants.Version), "v")
	}
	if !cloudReleaseVersionPattern.MatchString(version) {
		return "", fmt.Errorf("invalid release version %q", version)
	}
	return version, nil
}

func validateCloudAdminPassword(pass string) error {
	if len(pass) < 8 {
		return fmt.Errorf("admin password must be at least 8 characters")
	}
	if !cloudAdminPassPattern.MatchString(pass) {
		return fmt.Errorf("admin password may only contain [A-Za-z0-9_.@+=:,/-]")
	}
	return nil
}

func validateCloudPublicHost(host string) error {
	host = strings.TrimSpace(host)
	if host == "" {
		return fmt.Errorf("public host is required")
	}
	if net.ParseIP(host) != nil {
		return nil
	}
	if strings.Contains(host, ":") {
		return fmt.Errorf("invalid public host %q", host)
	}
	if len(host) > 253 || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return fmt.Errorf("invalid public host %q", host)
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("invalid public host %q", host)
		}
		for _, r := range label {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' {
				continue
			}
			return fmt.Errorf("invalid public host %q", host)
		}
	}
	return nil
}

func buildCloudHubDeployScript(version, masterToken, adminUser, adminPass, publicURL string, listenPort int) string {
	return fmt.Sprintf(`set -euo pipefail
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) GOARCH="amd64" ;;
  aarch64|arm64) GOARCH="arm64" ;;
  *) echo "Unsupported remote arch: $ARCH" >&2; exit 1 ;;
esac
SUDO=""
if [ "$(id -u)" -ne 0 ]; then SUDO="sudo"; fi

RELEASE="https://github.com/expiol/pwnterm/releases/download/v%s"
WORKDIR="$(mktemp -d)"
CHECKSUMS="$WORKDIR/checksums.txt"
trap 'rm -rf "$WORKDIR"' EXIT
curl -fsSL --proto '=https' --tlsv1.2 "$RELEASE/checksums.txt" -o "$CHECKSUMS"

fetch_verified() {
  asset="$1"
  dest="$2"
  curl -fsSL --proto '=https' --tlsv1.2 "$RELEASE/$asset" -o "$dest"
  expected="$(awk -v a="$asset" '$2==a {print $1}' "$CHECKSUMS")"
  actual="$(sha256sum "$dest" | awk '{print $1}')"
  if [ -z "$expected" ] || [ "$actual" != "$expected" ]; then
    echo "checksum mismatch for $asset" >&2
    exit 1
  fi
}

fetch_verified "pwnterm-linux-${GOARCH}" "$WORKDIR/pwnterm.new"
fetch_verified "pwnterm-web-ui.tar.gz" "$WORKDIR/pwnterm-web-ui.tar.gz"
WEBSHA="$(awk -v a="pwnterm-web-ui.tar.gz" '$2==a {print $1}' "$CHECKSUMS")"

$SUDO install -d -m 755 /usr/local/bin
$SUDO install -m 755 "$WORKDIR/pwnterm.new" /usr/local/bin/pwnterm
$SUDO install -d -m 700 /var/lib/pwnterm /etc/pwnterm
$SUDO rm -rf /var/lib/pwnterm/web.new
$SUDO install -d -m 700 /var/lib/pwnterm/web.new
$SUDO tar -xzf "$WORKDIR/pwnterm-web-ui.tar.gz" -C /var/lib/pwnterm/web.new
$SUDO rm -rf /var/lib/pwnterm/web/current
$SUDO mv /var/lib/pwnterm/web.new /var/lib/pwnterm/web/current
$SUDO tee /var/lib/pwnterm/web/current/bundle-meta.json >/dev/null <<EOF
{"version":"%s","asset":"pwnterm-web-ui.tar.gz","sha256":"${WEBSHA}","installedAt":"$(date -u +%%Y-%%m-%%dT%%H:%%M:%%SZ)"}
EOF
$SUDO chmod 600 /var/lib/pwnterm/web/current/bundle-meta.json

cat <<'EOF' | $SUDO tee /etc/pwnterm/hub.env >/dev/null
PWNTERM_HOME=/var/lib/pwnterm
PWNTERM_WEB_DIR=/var/lib/pwnterm/web/current
PWNTERM_DAEMON_TOKEN=%s
PWNTERM_HUB_ADMIN_USER=%s
PWNTERM_HUB_ADMIN_PASS=%s
EOF
$SUDO chmod 600 /etc/pwnterm/hub.env

cat <<'EOF' | $SUDO tee /etc/systemd/system/pwnterm-hub.service >/dev/null
[Unit]
Description=PwnTerm Remote Kanban & Security Control Hub
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
UMask=0077
EnvironmentFile=/etc/pwnterm/hub.env
ExecStart=/usr/local/bin/pwnterm hub --listen 0.0.0.0:%d --tls-auto --public-url %s
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

$SUDO systemctl daemon-reload
$SUDO systemctl enable --now pwnterm-hub.service
$SUDO systemctl restart pwnterm-hub.service

for i in 1 2 3 4 5 6 7 8 9 10; do
  if HEALTH="$(curl -sk "https://127.0.0.1:%d/api/v1/health" 2>/dev/null)" && [ -n "$HEALTH" ]; then
    echo "PWNTERM_HUB_HEALTH=$HEALTH"
    break
  fi
  sleep 1
done
`, version, version, masterToken, adminUser, adminPass, listenPort, publicURL, listenPort)
}

// deployCloudHub provisions `pwnterm hub` onto an operator-provided Linux server over SSH,
// downloads the release binary + React Web Workspace bundle there, starts systemd with TLS 1.3
// and PBKDF2 admin authentication, mints a runtime token, and connects this local CLI to it.
func (a *App) deployCloudHub(ctx context.Context, spec CloudDeploySpec) (string, error) {
	target := strings.TrimSpace(spec.SSHTarget)
	if target == "" {
		return "", fmt.Errorf("cloud_ssh_host (e.g. root@203.0.113.10) is required")
	}
	// Strict input validation so SSH target cannot smuggle shell options.
	if strings.HasPrefix(target, "-") || strings.ContainsAny(target, " \t\n;&|`$()") {
		return "", fmt.Errorf("invalid SSH target %q", target)
	}
	sshPort := spec.SSHPort
	if sshPort <= 0 {
		sshPort = 22
	}
	if sshPort > 65535 {
		return "", fmt.Errorf("SSH port must be between 1 and 65535")
	}
	listenPort := spec.ListenPort
	if listenPort <= 0 {
		listenPort = 8787
	}
	if listenPort > 65535 {
		return "", fmt.Errorf("cloud listen port must be between 1 and 65535")
	}
	adminUser := strings.ToLower(strings.TrimSpace(spec.AdminUser))
	if adminUser == "" {
		adminUser = "admin"
	}
	for _, r := range adminUser {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-') {
			return "", fmt.Errorf("admin username may only contain [a-z0-9_-]")
		}
	}
	adminPass := strings.TrimSpace(spec.AdminPass)
	if adminPass == "" {
		adminPass = "Pwn_" + generateStrongSecret(10)
	}
	if err := validateCloudAdminPassword(adminPass); err != nil {
		return "", err
	}

	hostOnly := target
	if _, after, ok := strings.Cut(target, "@"); ok {
		hostOnly = after
	}
	publicHost := strings.TrimSpace(spec.Domain)
	if publicHost == "" {
		publicHost = hostOnly
	}
	if err := validateCloudPublicHost(publicHost); err != nil {
		return "", err
	}
	publicURL := fmt.Sprintf("https://%s", net.JoinHostPort(publicHost, strconv.Itoa(listenPort)))

	version, err := cloudDeployVersion(a.version)
	if err != nil {
		return "", err
	}
	confirmDetail := fmt.Sprintf("SSH into %s (port %d), install/start pwnterm hub v%s on :%d (%s, checksum-verified), and link this CLI as an online Runtime", target, sshPort, version, listenPort, publicURL)
	if !a.confirmSingleAction(ctx, "configure_runtime", confirmDetail, "Provision remote Cloud Hub over SSH") {
		return "", fmt.Errorf("cloud hub deployment declined by operator")
	}

	masterTok, err := daemon.GenerateRandomToken()
	if err != nil {
		return "", err
	}

	script := buildCloudHubDeployScript(version, masterTok, adminUser, adminPass, publicURL, listenPort)

	sshArgs := []string{
		"-p", strconv.Itoa(sshPort),
		"-o", "ConnectTimeout=15",
		"-o", "StrictHostKeyChecking=accept-new",
	}
	if key := strings.TrimSpace(spec.SSHKeyPath); key != "" {
		if strings.HasPrefix(key, "~/") {
			if home, herr := os.UserHomeDir(); herr == nil {
				key = filepath.Join(home, strings.TrimPrefix(key, "~/"))
			}
		}
		sshArgs = append(sshArgs, "-i", key)
	}
	sshArgs = append(sshArgs, target, "bash -s")

	deployCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(deployCtx, "ssh", sshArgs...)
	cmd.Stdin = strings.NewReader(script)
	outBytes, err := cmd.CombinedOutput()
	outStr := string(outBytes)
	if err != nil {
		return "", fmt.Errorf("SSH provisioning failed: %w\nOutput:\n%s", err, strings.TrimSpace(outStr))
	}

	fingerprint := extractJSONFieldSimple(outStr, "fingerprint")
	connectMsg, cerr := a.connectRemoteHub(publicURL, masterTok, fingerprint, "")
	if cerr != nil {
		connectMsg = "Auto-connect note: " + cerr.Error()
	}

	oneClickURL := publicURL + "/#t=" + masterTok
	a.recordLink(oneClickURL, "PwnTerm Cloud Hub")

	var b strings.Builder
	fmt.Fprintf(&b, "✓ Cloud PwnTerm Hub deployed & running on %s\n", publicURL)
	fmt.Fprintf(&b, "  Admin Login     : %s / %s\n", adminUser, adminPass)
	fmt.Fprintf(&b, "  One-Click URL   : %s\n", oneClickURL)
	if fingerprint != "" {
		fmt.Fprintf(&b, "  TLS 1.3 SHA-256 : %s\n", fingerprint)
	}
	fmt.Fprintf(&b, "  Runtime Bridge  : %s", connectMsg)
	return b.String(), nil
}

func extractJSONFieldSimple(text, key string) string {
	needle := `"` + key + `":"`
	idx := strings.LastIndex(text, needle)
	if idx < 0 {
		return ""
	}
	rest := text[idx+len(needle):]
	end := strings.IndexByte(rest, '"')
	if end < 0 {
		return ""
	}
	return rest[:end]
}

func firstNonEmptyString(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
