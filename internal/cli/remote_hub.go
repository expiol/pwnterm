package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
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

	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/daemon"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/query"
	"github.com/expiol/pwnterm/internal/storage"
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
	if !a.liveHydrated && a.platform != nil {
		a.liveHydrated = true
		a.liveBuffer.Restore(a.loadPersistedLiveTranscript())
	}
	return a.liveBuffer
}

// loadPersistedLiveTranscript rebuilds the live CLI view from durable RunEvent
// logs. The memory buffer is only a live tail; the RunEvent stream remains the
// source of truth across daemon restarts.
func (a *App) loadPersistedLiveTranscript() []daemon.LiveTurnEntry {
	if a == nil || a.platform == nil || a.platform.Store() == nil {
		return nil
	}
	ctx := context.Background()
	store := a.platform.Store()
	if convID := a.currentConversationID(); convID != "" {
		runs, rerr := store.ListRunsForConversation(ctx, convID, 20)
		if rerr == nil {
			// An existing-but-empty conversation must render empty, not fall
			// through to unrelated runs from the task/global fallback.
			return a.projectTranscriptRuns(ctx, store, runs)
		}
		return nil
	}
	taskID := a.activeTaskID()
	if taskID == "" {
		// No task is bound yet (daemon just restarted). Anchor the live
		// transcript to the task of the most recent main run instead of mixing
		// unrelated tasks into one runtime view.
		if latest, lerr := store.ListRuns(ctx, "", 1); lerr == nil && len(latest) > 0 {
			taskID = latest[0].TaskID
		}
	}
	runs, err := store.ListRuns(ctx, taskID, 20)
	if err != nil || len(runs) == 0 {
		return nil
	}
	return a.projectTranscriptRuns(ctx, store, runs)
}

// projectTranscriptRuns projects a list of main runs (newest-first from the
// store) into a chronological live transcript. It is used for both the active
// conversation and the legacy task/global fallback.
func (a *App) projectTranscriptRuns(ctx context.Context, store *platform.Store, runs []platform.Run) []daemon.LiveTurnEntry {
	var entries []daemon.LiveTurnEntry
	// ListRuns is newest-first; replay oldest-to-newest so the transcript keeps
	// its natural timeline.
	for i := len(runs) - 1; i >= 0; i-- {
		run := runs[i]
		if run.Kind != platform.RunKindMain {
			continue
		}
		events, eerr := store.ListRunEvents(ctx, run.ID, 1, 0)
		if eerr != nil || len(events) == 0 {
			continue
		}
		issueKey := ""
		if task, terr := store.GetTask(ctx, run.TaskID); terr == nil {
			issueKey = task.IssueKey
		}
		entries = append(entries, daemon.ProjectRunTranscript(events, daemon.TranscriptOptions{
			TaskID: run.TaskID, IssueKey: issueKey,
		})...)
	}
	return entries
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
			// Preserve explicit attribution (for example a Fleet sub-agent
			// pinned to @recon-box); only local runs without a target inherit
			// the runtime that owns this live snapshot.
			if strings.TrimSpace(agentRuns[i].RuntimeID) == "" {
				agentRuns[i].RuntimeID = buf.RuntimeID()
			}
		}
	}
	return daemon.CLISnapshot{
		RuntimeID:         buf.RuntimeID(),
		RunID:             a.currentRunID(),
		RuntimeName:       rtName,
		Hostname:          host,
		OSArch:            runtime.GOOS + "/" + runtime.GOARCH,
		Version:           a.version,
		Cwd:               a.config.Cwd,
		Model:             model,
		Workflow:          a.activeWorkflow(),
		Busy:              busy,
		QueuedCount:       queued,
		ActiveTaskID:      taskID,
		ActiveIssueKey:    issueKey,
		ConversationID:    a.currentConversationID(),
		ConversationTitle: a.activeConversationTitle(),
		ProxyStatus:       a.proxyActiveLabel(),
		PendingPrompt:     pending,
		AgentRuns:         agentRuns,
		Transcript:        entries,
		UpdatedAt:         time.Now(),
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

	// Headless Live CLI turns must also have a durable Run row; otherwise the
	// Web transcript has no RunEvent history to rebuild from and the run can be
	// left `running` forever.
	if _, err := a.ensureActiveRun(a.ctx); err != nil {
		buf.UpsertEntry(daemon.LiveTurnEntry{
			ID: platform.NewID("err"), Kind: "system",
			Text: "Error: " + err.Error(), IsError: true,
			TaskID: tid, IssueKey: ikey,
		})
		return
	}
	a.recordConversationUserPrompt(promptText)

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
		a.finishTurnRun(&query.ResultMessage{Type: "result", Subtype: "error", IsError: true, Result: err.Error()})
		return
	}
	streamID := platform.NewID("ast")
	thinkID := platform.NewID("thk")
	streamed := false
	var result *query.ResultMessage
	for ev := range output {
		if rm, ok := ev.(query.ResultMessage); ok {
			copy := rm
			result = &copy
		}
		a.mirrorEngineEventToLive(ev, &streamID, &thinkID, &streamed)
	}
	if result == nil {
		result = &query.ResultMessage{Type: "result", Subtype: "error", IsError: true, Result: "agent run ended without a structured result"}
	}
	a.finishTurnRun(result)
}

// finishTurnRun finalizes the active run with the turn's result and then clears
// it so the next prompt allocates a fresh durable run inside the same
// conversation. REPL, TUI and headless turns share this lifecycle.
func (a *App) finishTurnRun(res *query.ResultMessage) {
	if a == nil || a.platform == nil {
		return
	}
	runID := a.currentRunID()
	if runID == "" {
		return
	}
	if res == nil {
		res = &query.ResultMessage{Type: "result", Subtype: "error", IsError: true, Result: "agent run ended without a structured result"}
	}
	a.finalizeRunResult(res)
	a.clearHeadlessRun(runID)
	// Replace the streaming memory tail with the durable RunEvent projection so
	// the Web console gets stable runId/seq grouping and a finalized run view.
	a.refreshLiveTranscriptForConversation(context.Background(), a.currentConversationID())
}

// clearHeadlessRun releases the active run after a headless Live CLI turn so
// the next prompt gets a fresh durable Run and the finished run is not reused.
func (a *App) clearHeadlessRun(runID string) {
	a.runMu.Lock()
	if a.activeRunID == runID {
		a.activeRunID = ""
	}
	owner := a.leaseOwner
	if a.leaseCancel != nil {
		a.leaseCancel()
		a.leaseCancel = nil
	}
	a.leaseOwner = ""
	a.runMu.Unlock()
	a.setQueryEngineRunID("")
	if runID != "" && owner != "" && a.platform != nil && a.platform.Store() != nil {
		_ = a.platform.Store().ReleaseLease(context.Background(), "run:"+runID, owner)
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
		case "stream", "stream_event":
			ev := sdkSystemMap(msg.Message)
			if len(ev) == 0 {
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
			case "tool_running":
				buf.FinishStreaming(*thinkID)
				buf.FinishStreaming(*streamID)
				tName := strings.TrimSpace(ev["name"])
				tID := strings.TrimSpace(ev["id"])
				if tID == "" {
					tID = strings.TrimSpace(ev["tool_use_id"])
				}
				if tName != "" && tID != "" {
					buf.UpsertEntry(daemon.LiveTurnEntry{
						ID:        "tool_" + tID,
						Kind:      "tool",
						ToolName:  tName,
						ToolInput: ev["input"],
						Streaming: true,
						TaskID:    tid,
						IssueKey:  ikey,
					})
				}
			}
		case "assistant":
			buf.FinishStreaming(*thinkID)
			buf.FinishStreaming(*streamID)
			if !*streamed {
				if text := strings.TrimSpace(assistantTextFromAny(msg.Message)); text != "" {
					buf.UpsertEntry(daemon.LiveTurnEntry{
						ID:       platform.NewID("ast"),
						Kind:     "assistant",
						Text:     text,
						TaskID:   tid,
						IssueKey: ikey,
					})
				}
			}
			*streamed = false
		case "tool_result":
			if m, ok := msg.Message.(map[string]any); ok {
				tName, _ := m["tool_name"].(string)
				tID, _ := m["tool_use_id"].(string)
				tIn, _ := m["tool_input"].(string)
				tOut, _ := m["content"].(string)
				var dur int64
				switch v := m["duration_ms"].(type) {
				case int64:
					dur = v
				case int:
					dur = int64(v)
				case float64:
					dur = int64(v)
				}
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
					Streaming:  false,
					TaskID:     tid,
					IssueKey:   ikey,
				})
			}
		case "system":
			ev := sdkSystemMap(msg.Message)
			switch ev["subtype"] {
			case "error":
				if errMsg := strings.TrimSpace(ev["error"]); errMsg != "" {
					buf.UpsertEntry(daemon.LiveTurnEntry{
						ID:       platform.NewID("sys"),
						Kind:     "system",
						Text:     "Error: " + errMsg,
						IsError:  true,
						TaskID:   tid,
						IssueKey: ikey,
					})
				}
			case "compacted":
				buf.UpsertEntry(daemon.LiveTurnEntry{
					ID:       platform.NewID("sys"),
					Kind:     "system",
					Text:     fmt.Sprintf("Context compacted: %s → %s tokens (%s)", ev["before_tokens"], ev["after_tokens"], ev["reason"]),
					TaskID:   tid,
					IssueKey: ikey,
				})
			}
		}
	case query.ResultMessage:
		buf.FinishStreaming(*thinkID)
		buf.FinishStreaming(*streamID)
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
	return a.ResolveApprovalPromptWithInput(promptID, choice, "") == nil
}

// ResolveApprovalPromptWithInput implements daemon.ApprovalInputModifier for
// operator Edit & Allow from /remote and Cloud Hub. When modifiedInput is
// non-empty, it strictly validates JSON object syntax and security prechecks
// (ProxyPermissionPrecheck, ~/.pwnterm & host credential path blocks, RoE, and
// shell safety) before waking the waiting approval prompt.
func (a *App) ResolveApprovalPromptWithInput(promptID, choice, modifiedInput string) error {
	choice = strings.ToLower(strings.TrimSpace(choice))
	switch choice {
	case "y", "yes", "approve", "approved":
		choice = "y"
	case "a", "always":
		choice = "a"
	case "n", "no", "deny", "denied":
		choice = "n"
	default:
		choice = "n"
	}
	promptID = strings.TrimSpace(promptID)
	if promptID == "" {
		return daemon.ErrApprovalPromptNotPending
	}
	buf := a.ensureLiveBuffer()
	_, pending, _, _ := buf.State()
	if pending == nil || pending.ID != promptID {
		return daemon.ErrApprovalPromptNotPending
	}

	var normalizedModified string
	if strings.TrimSpace(modifiedInput) != "" {
		if choice == "n" {
			return fmt.Errorf("modifiedInput cannot be combined with deny")
		}
		// Never grant session-wide blanket allow on modified single-call input.
		choice = "y"
		_, norm, jerr := daemon.ParseStrictJSONObject(modifiedInput)
		if jerr != nil {
			return jerr
		}
		if verr := a.ValidateModifiedToolInput(a.ctx, pending.ToolName, json.RawMessage(norm)); verr != nil {
			return verr
		}
		normalizedModified = norm
	}

	a.webMu.Lock()
	apvCh := a.remoteApprovalCh
	a.webMu.Unlock()
	if apvCh == nil {
		return daemon.ErrApprovalPromptNotPending
	}
	if normalizedModified != "" {
		a.setModifiedApproval(promptID, normalizedModified)
	}
	select {
	case apvCh <- choice:
		return nil
	default:
		if normalizedModified != "" {
			_, _ = a.takeModifiedApproval(promptID)
		}
		return daemon.ErrApprovalPromptNotPending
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

const hubRuntimeTokenPrefix = "pwn_rt_"

var (
	hubRuntimeTokenPattern   = regexp.MustCompile(`^pwn_rt_[0-9a-f]{32,128}$`)
	cloudFingerprintPattern  = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	cloudDeploySecretPattern = regexp.MustCompile(`(pwn_rt_[0-9a-f]{16,}|ap_[0-9a-f]{32,})`)
)

// validateHubRuntimeToken enforces that automatic CLI -> Hub connections use a
// revocable, Hub-minted runtime credential ("pwn_rt_<hex>"). Master/admin
// tokens ("ap_...") must stay on the server and are never accepted here.
func validateHubRuntimeToken(token string) error {
	token = strings.TrimSpace(token)
	if token == "" {
		return fmt.Errorf("runtime token is required")
	}
	if !hubRuntimeTokenPattern.MatchString(token) {
		return fmt.Errorf("expected a revocable hub-minted %s... runtime token", hubRuntimeTokenPrefix)
	}
	return nil
}

// connectRemoteHubWithRuntimeToken is the strict auto-connect path used by
// one-click cloud deployment. It never falls back to the master admin token.
func (a *App) connectRemoteHubWithRuntimeToken(hubURL, token, pinnedSHA256, runtimeID string) (string, error) {
	token = strings.TrimSpace(token)
	runtimeID = strings.TrimSpace(runtimeID)
	if err := validateHubRuntimeToken(token); err != nil {
		return "", fmt.Errorf("auto-connect requires a hub-minted runtime token: %w", err)
	}
	if runtimeID == "" {
		return "", fmt.Errorf("auto-connect requires the runtime id bound to the minted runtime token")
	}
	return a.connectRemoteHub(hubURL, token, pinnedSHA256, runtimeID)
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

// runCloudDeploySSH executes the provisioning script over SSH with the script
// on stdin (never in argv or a temporary file). It is a variable so tests can
// simulate a remote host without opening a real SSH connection.
var runCloudDeploySSH = func(ctx context.Context, sshArgs []string, script string) (string, error) {
	cmd := exec.CommandContext(ctx, "ssh", sshArgs...)
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

const (
	cloudDeployMarkerHealth       = "PWNTERM_HUB_HEALTH"
	cloudDeployMarkerRuntimeID    = "PWNTERM_RUNTIME_ID"
	cloudDeployMarkerRuntimeToken = "PWNTERM_RUNTIME_TOKEN"
)

// buildCloudHubDeployScript renders the remote provisioning script.
//
// Master-token handling: the master token is generated on the remote host and
// persisted only in /etc/pwnterm/hub.env (0600). It is never supplied by the
// local CLI, never echoed, and never placed in argv. After the Hub is healthy
// the script uses that server-side master auth to mint a revocable, pre-bound
// runtime token via POST /api/v1/runtimes/tokens and prints only the resulting
// PWNTERM_RUNTIME_ID / PWNTERM_RUNTIME_TOKEN lines for the CLI to auto-connect.
func buildCloudHubDeployScript(version, adminUser, adminPass, publicURL, runtimeName string, listenPort int) string {
	runtimeName = sanitizeIdentifier(runtimeName)
	if runtimeName == "" {
		runtimeName = "pwnterm-cli"
	}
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
$SUDO chmod 700 /var/lib/pwnterm /etc/pwnterm
$SUDO rm -rf /var/lib/pwnterm/web.new
$SUDO install -d -m 700 /var/lib/pwnterm/web
$SUDO install -d -m 700 /var/lib/pwnterm/web.new
$SUDO tar -xzf "$WORKDIR/pwnterm-web-ui.tar.gz" -C /var/lib/pwnterm/web.new
$SUDO rm -rf /var/lib/pwnterm/web/current
$SUDO mv /var/lib/pwnterm/web.new /var/lib/pwnterm/web/current
$SUDO tee /var/lib/pwnterm/web/current/bundle-meta.json >/dev/null <<EOF
{"version":"%s","asset":"pwnterm-web-ui.tar.gz","sha256":"${WEBSHA}","installedAt":"$(date -u +%%Y-%%m-%%dT%%H:%%M:%%SZ)"}
EOF
$SUDO chmod 600 /var/lib/pwnterm/web/current/bundle-meta.json

$SUDO install -m 600 /dev/null /etc/pwnterm/hub.env
cat <<'EOF' | $SUDO tee /etc/pwnterm/hub.env >/dev/null
PWNTERM_HOME=/var/lib/pwnterm
PWNTERM_WEB_DIR=/var/lib/pwnterm/web/current
PWNTERM_HUB_ADMIN_USER=%s
PWNTERM_HUB_ADMIN_PASS=%s
EOF
# The master admin token is generated on the VPS and stays server-side only.
MASTER_TOKEN="ap_$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"
if [ "${#MASTER_TOKEN}" -ne 67 ]; then
  echo "ERROR: failed to generate a server-side master token" >&2
  exit 1
fi
printf 'PWNTERM_DAEMON_TOKEN=%%s\n' "$MASTER_TOKEN" | $SUDO tee -a /etc/pwnterm/hub.env >/dev/null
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

lock_down_hub_state() {
  $SUDO chmod 700 /var/lib/pwnterm /etc/pwnterm
  $SUDO find /var/lib/pwnterm -maxdepth 1 -type f \
    \( -name 'platform.db' -o -name 'platform.db-wal' -o -name 'platform.db-shm' \
       -o -name 'usage.db' -o -name 'usage.db-wal' -o -name 'usage.db-shm' \) \
    -exec chmod 600 {} +
  $SUDO chmod 600 /etc/pwnterm/hub.env
}
lock_down_hub_state

$SUDO systemctl daemon-reload
$SUDO systemctl enable --now pwnterm-hub.service
$SUDO systemctl restart pwnterm-hub.service

HEALTH=""
attempt=0
while [ "$attempt" -lt 30 ]; do
  attempt=$((attempt + 1))
  if HEALTH="$(curl -q -sk --max-time 2 "https://127.0.0.1:%d/api/v1/health" 2>/dev/null)" && [ -n "$HEALTH" ]; then
    echo "PWNTERM_HUB_HEALTH=$HEALTH"
    break
  fi
  sleep 1
done
if [ -z "$HEALTH" ]; then
  echo "ERROR: pwnterm-hub failed to become healthy on 127.0.0.1:%d after 30 attempts" >&2
  $SUDO systemctl status pwnterm-hub.service --no-pager -l >&2 || true
  $SUDO journalctl -u pwnterm-hub.service -n 50 --no-pager >&2 || true
  exit 1
fi
lock_down_hub_state

# Mint a revocable, pre-bound runtime token using the server-side master token.
MASTER_TOKEN="$($SUDO sed -n 's/^PWNTERM_DAEMON_TOKEN=//p' /etc/pwnterm/hub.env | head -n 1)"
if [ -z "$MASTER_TOKEN" ]; then
  echo "ERROR: PWNTERM_DAEMON_TOKEN is missing from /etc/pwnterm/hub.env" >&2
  exit 1
fi
MINT_CURLRC="$WORKDIR/mint.curlrc"
( umask 077; printf 'header = "Authorization: Bearer %%s"\n' "$MASTER_TOKEN" > "$MINT_CURLRC" )
MINT_BODY="$WORKDIR/mint.json"
MINT_ERR="$WORKDIR/mint.err"
MINT_CODE="$(curl -q -sk --max-time 15 --config "$MINT_CURLRC" -X POST \
  -H 'Content-Type: application/json' \
  -d '{"name":"%s"}' \
  -o "$MINT_BODY" -w '%%{http_code}' \
  "https://127.0.0.1:%d/api/v1/runtimes/tokens" 2>"$MINT_ERR" || true)"
if [ "$MINT_CODE" != "201" ]; then
  echo "ERROR: failed to mint a revocable pwn_rt_ runtime token via the hub admin API (HTTP ${MINT_CODE:-000}); refusing to fall back to the master token" >&2
  if [ -s "$MINT_BODY" ]; then head -c 500 "$MINT_BODY" >&2; echo >&2; fi
  if [ -s "$MINT_ERR" ]; then head -c 500 "$MINT_ERR" >&2; fi
  exit 1
fi
RUNTIME_TOKEN="$(sed -n 's/.*"token":"\(pwn_rt_[0-9a-f]*\)".*/\1/p' "$MINT_BODY" | head -n 1)"
RUNTIME_ID="$(sed -n 's/.*"runtimeId":"\([A-Za-z0-9_.-]*\)".*/\1/p' "$MINT_BODY" | head -n 1)"
if [ -z "$RUNTIME_TOKEN" ] || [ -z "$RUNTIME_ID" ]; then
  echo "ERROR: hub admin API returned HTTP 201 but no pwn_rt_ runtime token and runtimeId could be parsed" >&2
  exit 1
fi
echo "PWNTERM_RUNTIME_ID=$RUNTIME_ID"
echo "PWNTERM_RUNTIME_TOKEN=$RUNTIME_TOKEN"
`, version, version, adminUser, adminPass, listenPort, publicURL, listenPort, listenPort, runtimeName, listenPort)
}

type cloudDeployOutcome struct {
	Fingerprint  string
	RuntimeID    string
	RuntimeToken string
}

func extractDeployMarker(output, name string) string {
	prefix := name + "="
	value := ""
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, prefix) {
			value = strings.TrimSpace(strings.TrimPrefix(line, prefix))
		}
	}
	return value
}

func redactCloudDeploySecrets(output string) string {
	return cloudDeploySecretPattern.ReplaceAllString(output, "[redacted]")
}

// parseCloudDeployOutput extracts the TLS pin and the remotely minted runtime
// credential from the provisioning script's stdout. It fails closed: there is
// no fallback to the master admin token.
func parseCloudDeployOutput(output string) (cloudDeployOutcome, error) {
	out := cloudDeployOutcome{
		Fingerprint:  extractJSONFieldSimple(output, "fingerprint"),
		RuntimeID:    extractDeployMarker(output, cloudDeployMarkerRuntimeID),
		RuntimeToken: extractDeployMarker(output, cloudDeployMarkerRuntimeToken),
	}
	if extractDeployMarker(output, cloudDeployMarkerHealth) == "" {
		return cloudDeployOutcome{}, fmt.Errorf("hub deployment did not report a healthy hub; refusing to auto-connect")
	}
	if out.RuntimeToken == "" || out.RuntimeID == "" {
		return cloudDeployOutcome{}, fmt.Errorf("hub deployment did not report a minted runtime token; refusing to fall back to the master token")
	}
	if err := validateHubRuntimeToken(out.RuntimeToken); err != nil {
		return cloudDeployOutcome{}, fmt.Errorf("hub deployment emitted an invalid runtime token: %w", err)
	}
	if err := platform.ValidateRuntimeID(out.RuntimeID); err != nil {
		return cloudDeployOutcome{}, fmt.Errorf("hub deployment emitted an invalid runtime id: %w", err)
	}
	if !cloudFingerprintPattern.MatchString(out.Fingerprint) {
		return cloudDeployOutcome{}, fmt.Errorf("hub deployment did not report a valid TLS certificate SHA-256 fingerprint; refusing to auto-connect without pinning")
	}
	return out, nil
}

// deployCloudHub provisions `pwnterm hub` onto an operator-provided Linux server over SSH,
// downloads the release binary + React Web Workspace bundle there, starts systemd with TLS 1.3
// and PBKDF2 admin authentication, remotely mints a revocable pwn_rt_ runtime token, and
// connects this local CLI to it without ever handling the master admin token locally.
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

	host, _ := os.Hostname()
	runtimeName := sanitizeIdentifier(host)
	if runtimeName == "" {
		runtimeName = "pwnterm-cli"
	}
	script := buildCloudHubDeployScript(version, adminUser, adminPass, publicURL, runtimeName, listenPort)

	sshArgs := []string{
		"-p", strconv.Itoa(sshPort),
		"-o", "ConnectTimeout=15",
		"-o", "StrictHostKeyChecking=accept-new",
	}
	if key := strings.TrimSpace(spec.SSHKeyPath); key != "" {
		if strings.HasPrefix(key, "~/") {
			if home := storage.UserHomeDir(); home != "" {
				key = filepath.Join(home, strings.TrimPrefix(key, "~/"))
			}
		}
		sshArgs = append(sshArgs, "-i", key)
	}
	sshArgs = append(sshArgs, target, "bash -s")

	deployCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	outStr, err := runCloudDeploySSH(deployCtx, sshArgs, script)
	if err != nil {
		return "", fmt.Errorf("SSH provisioning failed: %w\nOutput:\n%s", err, strings.TrimSpace(redactCloudDeploySecrets(outStr)))
	}

	outcome, err := parseCloudDeployOutput(outStr)
	if err != nil {
		return "", fmt.Errorf("hub provisioning on %s finished but auto-connect was refused: %w", publicURL, err)
	}
	fingerprint := outcome.Fingerprint
	connectMsg, cerr := a.connectRemoteHubWithRuntimeToken(publicURL, outcome.RuntimeToken, fingerprint, outcome.RuntimeID)
	if cerr != nil {
		connectMsg = "Auto-connect note: " + cerr.Error()
	}

	// Never put the master token in a URL fragment: the operator signs in with
	// the admin credentials on the clean workspace URL instead.
	workspaceURL := publicURL + "/"
	a.recordLink(workspaceURL, "PwnTerm Cloud Hub")

	var b strings.Builder
	fmt.Fprintf(&b, "✓ Cloud PwnTerm Hub deployed & running on %s\n", publicURL)
	fmt.Fprintf(&b, "  Admin Login     : %s / %s\n", adminUser, adminPass)
	fmt.Fprintf(&b, "  Workspace URL   : %s  (sign in with the admin credentials above)\n", workspaceURL)
	fmt.Fprintf(&b, "  TLS 1.3 SHA-256 : %s\n", fingerprint)
	fmt.Fprintf(&b, "  Runtime Token   : pwn_rt_… (revocable, bound to %s; revoke under Live CLI & Runtimes)\n", outcome.RuntimeID)
	fmt.Fprintf(&b, "  Master Token    : generated on the VPS, stored only in /etc/pwnterm/hub.env (0600)\n")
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
