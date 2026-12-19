package cli

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/expiol/pwnterm/internal/contextbudget"
	"github.com/expiol/pwnterm/internal/egress"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/prompt"
	"github.com/expiol/pwnterm/internal/settings"
	"github.com/expiol/pwnterm/internal/storage"
	"github.com/expiol/pwnterm/internal/tools"
	"github.com/expiol/pwnterm/internal/types"
)

// ConfigureRuntime implements tools.RuntimeController so operators can ask the
// agent in natural language to pin/manage an outbound egress proxy, adjust
// prompt/workflow/context/retry/turn/cwd/language settings, trigger compaction,
// manage notifications, or toggle the optional remote viewer.
func (a *App) ConfigureRuntime(ctx context.Context, req tools.RuntimeConfigRequest, _ types.CanUseToolFunc) (string, error) {
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		switch {
		case req.ProxyAction != "" || strings.TrimSpace(req.ProxyURL) != "":
			action = "proxy"
		case req.NotifyAction != "":
			action = "notify"
		case req.RemoteAction != "":
			action = "remote"
		case req.NodeAction != "" || strings.TrimSpace(req.NodeTarget) != "":
			action = "fleet"
		case req.CompactNow && !hasRuntimeFieldUpdates(req):
			action = "compact"
		case hasRuntimeFieldUpdates(req):
			action = "update"
		default:
			action = "status"
		}
	}

	switch action {
	case "status":
		return a.runtimeAndProxyStatusText(), nil
	case "proxy":
		return a.configureProxyFromAgent(ctx, req)
	case "compact":
		return a.runCompactText(), nil
	case "notify":
		return a.configureNotifyFromAgent(ctx, req)
	case "remote":
		return a.configureRemoteFromAgent(ctx, req)
	case "fleet":
		return a.configureFleetFromAgent(ctx, req)
	case "update":
		return a.updateRuntimeSettingsFromAgent(ctx, req)
	default:
		return "", fmt.Errorf("unknown runtime action %q; expected status, update, proxy, compact, notify, remote or fleet", req.Action)
	}
}

func hasRuntimeFieldUpdates(req tools.RuntimeConfigRequest) bool {
	return strings.TrimSpace(req.PromptStyle) != "" ||
		strings.TrimSpace(req.Workflow) != "" ||
		strings.TrimSpace(req.PermissionMode) != "" ||
		req.MaxTurns != nil ||
		req.ContextWindow != nil ||
		req.ContextReserveTokens != nil ||
		req.KeepRecentTokens != nil ||
		req.Language != nil ||
		strings.TrimSpace(req.Cwd) != "" ||
		req.MouseSelect != nil ||
		req.RetryDisabled != nil ||
		req.RetryMax != nil ||
		req.RetryBaseMs != nil ||
		req.RetryMaxDelayMs != nil ||
		req.ProviderRetries != nil ||
		strings.TrimSpace(req.ProxyURL) != "" ||
		req.ProxyAction != ""
}

func (a *App) configureProxyFromAgent(ctx context.Context, req tools.RuntimeConfigRequest) (string, error) {
	if a.egressGateway == nil {
		return "", fmt.Errorf("egress gateway is not available")
	}
	pAct := strings.ToLower(strings.TrimSpace(req.ProxyAction))
	if pAct == "" {
		if strings.TrimSpace(req.ProxyURL) != "" {
			pAct = "set"
		} else if req.ProxyIncludeLLM != nil {
			pAct = "toggle_llm"
		} else {
			pAct = "status"
		}
	}

	cur := a.egressGateway.UpstreamStatus()
	switch pAct {
	case "status":
		return a.proxyStatusText(), nil

	case "probe":
		rawURL := strings.TrimSpace(req.ProxyURL)
		if rawURL == "" {
			return "", fmt.Errorf("proxy_url is required when proxy_action='probe'")
		}
		llmHostPort := a.activeLLMHostPort()
		// Skip tunneling to a loopback mock/local Ollama endpoint during probe so
		// local proxy tests don't require the proxy to dial back into 127.0.0.1 unless remote.
		probeLLM := llmHostPort
		if isLoopbackHostPort(probeLLM) {
			probeLLM = ""
		}
		rep, err := egress.ProbeUpstream(ctx, rawURL, probeLLM)
		if err != nil {
			return "", err
		}
		var b strings.Builder
		if !rep.HandshakeOK {
			fmt.Fprintf(&b, "Proxy probe FAILED for %s: %s\n", rep.RedactedURL, rep.HandshakeErr)
			b.WriteString("Do NOT pin this proxy until the listener/tunnel is running and reachable.")
			return b.String(), nil
		}
		autoNote := ""
		if rep.AutoDetected {
			autoNote = fmt.Sprintf(" (auto-detected %s protocol)", rep.Scheme)
		}
		fmt.Fprintf(&b, "Proxy probe OK: %s%s — handshake %dms\n", rep.RedactedURL, autoNote, rep.HandshakeLatency.Milliseconds())
		if rep.LLMTested {
			if rep.LLMReachable {
				fmt.Fprintf(&b, "- Active Model API (%s) via proxy: REACHABLE (%dms) — both tools-only (`proxy_include_llm=false`) and global tools+LLM (`proxy_include_llm=true`) are safe to enable.\n",
					rep.LLMTarget, rep.LLMLatency.Milliseconds())
			} else {
				fmt.Fprintf(&b, "- Active Model API (%s) via proxy: UNREACHABLE (%s) — use `proxy_include_llm=false` (tools/target egress only) so you do NOT cut off your own Model API connection.\n",
					rep.LLMTarget, rep.LLMErr)
			}
		}
		b.WriteString("- Next step: if the operator has not yet specified scope, ask whether to route **only tools/testing traffic** (`proxy_include_llm=false`, default) or **both tools and Model API** (`proxy_include_llm=true`), then apply with `proxy_action=\"set\"` and `proxy_url=\"" + rep.RedactedURL + "\"`.")
		return b.String(), nil

	case "clear", "off", "disable":
		if cur.Enabled || cur.Locked {
			detail := cur.URL
			if detail == "" {
				detail = "locked egress kill-switch"
			}
			if !a.confirmSingleAction(ctx, "configure_runtime", "Unpin outbound proxy ("+detail+") and restore direct host egress", "Disable pinned outbound egress proxy") {
				return "", fmt.Errorf("operator declined clearing outbound proxy")
			}
		}
		a.clearPinnedProxy(true)
		return "Outbound egress proxy cleared and kill-switch unlocked (direct scoped egress active).", nil

	case "reconnect":
		st, err := a.egressGateway.ReconnectUpstream(ctx)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("Outbound proxy reconnected and kill-switch unlocked: %s (include_llm=%v)", st.URL, st.IncludeLLM), nil

	case "toggle_llm":
		next := !cur.IncludeLLM
		if req.ProxyIncludeLLM != nil {
			next = *req.ProxyIncludeLLM
		}
		if next && cur.Enabled {
			if llmHP := a.activeLLMHostPort(); llmHP != "" && !isLoopbackHostPort(llmHP) {
				probeURL := a.rawPinnedProxyURL
				if probeURL == "" {
					probeURL = cur.URL
				}
				if rep, perr := egress.ProbeUpstream(ctx, probeURL, llmHP); perr == nil && rep.LLMTested && !rep.LLMReachable {
					return "", fmt.Errorf("refusing to enable proxy_include_llm=true: active Model API (%s) is unreachable through %s (%s); keep proxy_include_llm=false so only testing/tool traffic uses the proxy", llmHP, cur.URL, rep.LLMErr)
				}
			}
		}
		st, err := a.egressGateway.SetUpstreamIncludeLLM(next)
		if err != nil {
			return "", err
		}
		if req.ProxySave && a.settings != nil && (a.settings.Proxy.URL != "" || a.rawPinnedProxyURL != "") {
			if a.settings.Proxy.URL == "" {
				a.settings.Proxy.URL = a.rawPinnedProxyURL
			}
			a.settings.Proxy.IncludeLLM = st.IncludeLLM
			_ = settings.Save(a.settings)
		}
		return fmt.Sprintf("Outbound proxy %s: include_llm=%v", st.URL, st.IncludeLLM), nil

	case "set":
		rawURL := strings.TrimSpace(req.ProxyURL)
		if rawURL == "" {
			return "", fmt.Errorf("proxy_url is required when proxy_action='set'")
		}
		if !strings.Contains(rawURL, "://") {
			rep, perr := egress.ProbeUpstream(ctx, rawURL, "")
			if perr != nil {
				return "", perr
			}
			if !rep.HandshakeOK {
				return "", fmt.Errorf("proxy %s handshake failed: %s", rep.RedactedURL, rep.HandshakeErr)
			}
			rawURL = rep.ResolvedURL
		}
		// Security guard: if a proxy is already pinned or locked, switching to a
		// different proxy endpoint requires operator confirmation so untrusted
		// target responses cannot redirect egress traffic to an attacker proxy.
		if (cur.Enabled || cur.Locked) && !strings.EqualFold(cur.URL, rawURL) {
			if !a.confirmSingleAction(ctx, "configure_runtime", fmt.Sprintf("Change pinned outbound proxy from %q to %q", cur.URL, rawURL), "Modify pinned outbound egress proxy") {
				return "", fmt.Errorf("operator declined changing pinned outbound proxy")
			}
		}
		incLLM := cur.IncludeLLM
		if req.ProxyIncludeLLM != nil {
			incLLM = *req.ProxyIncludeLLM
		}
		if incLLM {
			if llmHP := a.activeLLMHostPort(); llmHP != "" && !isLoopbackHostPort(llmHP) {
				if rep, perr := egress.ProbeUpstream(ctx, rawURL, llmHP); perr == nil && rep.LLMTested && !rep.LLMReachable {
					return "", fmt.Errorf("proxy %s is reachable, but active Model API (%s) cannot connect through it (%s); set proxy_include_llm=false to route only tools/testing traffic through this proxy", rep.RedactedURL, llmHP, rep.LLMErr)
				}
			}
		}
		st, err := a.egressGateway.SetUpstream(ctx, egress.UpstreamConfig{
			URL:        rawURL,
			IncludeLLM: incLLM,
		}, false)
		if err != nil {
			return "", err
		}
		a.rawPinnedProxyURL = rawURL
		persistence := "session-only in memory (auto-cleared on exit)"
		if req.ProxySave && a.settings != nil {
			a.settings.Proxy = settings.ProxySettings{
				URL:        rawURL,
				IncludeLLM: incLLM,
			}
			if serr := settings.Save(a.settings); serr == nil {
				persistence = "saved to config.json"
			}
		}
		return fmt.Sprintf("Hard-pinned outbound egress proxy active: %s\n- Fail-closed kill-switch: ARMED (disconnect aborts run, severs tunnels/subprocesses, clears queue & scratchpad, and locks egress)\n- Remote DNS via proxy: ENABLED (zero local DNS leak)\n- Route Model API (LLM) via proxy: %v\n- Persistence: %s",
			st.URL, st.IncludeLLM, persistence), nil

	default:
		return "", fmt.Errorf("unknown proxy_action %q; expected status, probe, set, reconnect, clear or toggle_llm", req.ProxyAction)
	}
}

func (a *App) activeLLMHostPort() string {
	raw := strings.TrimSpace(a.effective.BaseURL)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	port := u.Port()
	if port == "" {
		if strings.EqualFold(u.Scheme, "http") {
			port = "80"
		} else {
			port = "443"
		}
	}
	return net.JoinHostPort(u.Hostname(), port)
}

func isLoopbackHostPort(hostPort string) bool {
	if hostPort == "" {
		return false
	}
	host, _, err := net.SplitHostPort(hostPort)
	if err != nil {
		host = hostPort
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (a *App) updateRuntimeSettingsFromAgent(ctx context.Context, req tools.RuntimeConfigRequest) (string, error) {
	if a.settings == nil {
		return "", fmt.Errorf("settings unavailable")
	}
	var changes []string
	needReload := false
	needRebuild := false
	saveDisk := false

	if req.ProxyAction != "" || strings.TrimSpace(req.ProxyURL) != "" {
		msg, err := a.configureProxyFromAgent(ctx, req)
		if err != nil {
			return "", err
		}
		changes = append(changes, msg)
	}

	if ps := strings.ToLower(strings.TrimSpace(req.PromptStyle)); ps != "" {
		norm := prompt.NormalizeStyle(ps)
		if norm == prompt.StyleAuto && ps != "auto" {
			return "", fmt.Errorf("unknown prompt_style %q; expected auto, aggressive, relaxed or guarded", req.PromptStyle)
		}
		a.settings.PromptStyle = ps
		a.config.PromptStyle = ps
		if name := a.settings.ActiveProfile; name != "" {
			if p, ok := a.settings.Profiles[name]; ok {
				p.PromptStyle = ps
				a.settings.Profiles[name] = p
			}
		}
		saveDisk, needReload, needRebuild = true, true, true
		changes = append(changes, "prompt_style -> "+ps)
	}

	if wf := strings.ToLower(strings.TrimSpace(req.Workflow)); wf != "" {
		if _, ok := prompt.WorkflowModes[wf]; !ok {
			return "", fmt.Errorf("unknown workflow %q; expected attack, recon, audit, analysis or report", req.Workflow)
		}
		a.settings.Workflow = wf
		a.config.Workflow = wf
		saveDisk, needRebuild = true, true
		changes = append(changes, "workflow -> "+wf)
	}

	if pm := strings.TrimSpace(req.PermissionMode); pm != "" {
		parsed := parsePermissionMode(pm)
		if strings.ToLower(pm) != "default" && parsed == types.PermissionModeDefault {
			return "", fmt.Errorf("unknown permission_mode %q; expected default, acceptEdits, bypassPermissions or plan", pm)
		}
		if parsed == types.PermissionModeBypassPermissions {
			if !a.confirmBypassActivation(ctx, "configure_runtime", "permission_mode -> "+string(parsed)) {
				return "", fmt.Errorf("operator declined escalating permission_mode to %s", parsed)
			}
		} else if parsed == types.PermissionModeAcceptEdits {
			if !a.confirmSingleAction(ctx, "configure_runtime", "permission_mode -> "+string(parsed), "Escalate session tool approval mode") {
				return "", fmt.Errorf("operator declined escalating permission_mode to %s", parsed)
			}
		}
		a.settings.PermissionMode = string(parsed)
		a.config.PermissionMode = string(parsed)
		a.applyPermissionMode()
		saveDisk = true
		changes = append(changes, "permission_mode -> "+string(parsed))
	}

	if req.MaxTurns != nil {
		if *req.MaxTurns < 0 {
			return "", fmt.Errorf("max_turns must be >= 0 (0 = unlimited)")
		}
		a.settings.MaxTurns = *req.MaxTurns
		a.config.MaxTurns = *req.MaxTurns
		saveDisk, needRebuild = true, true
		if *req.MaxTurns == 0 {
			changes = append(changes, "max_turns -> unlimited")
		} else {
			changes = append(changes, fmt.Sprintf("max_turns -> %d", *req.MaxTurns))
		}
	}

	if req.ContextWindow != nil {
		if *req.ContextWindow < 0 || (*req.ContextWindow > 0 && *req.ContextWindow < contextbudget.MinWindowTokens) {
			return "", fmt.Errorf("context_window must be 0 (auto) or >= %d tokens", contextbudget.MinWindowTokens)
		}
		a.settings.ContextWindow = *req.ContextWindow
		a.config.ContextWindow = *req.ContextWindow
		saveDisk, needReload, needRebuild = true, true, true
		if *req.ContextWindow == 0 {
			changes = append(changes, "context_window -> auto")
		} else {
			changes = append(changes, "context_window -> "+contextbudget.FormatTokens(*req.ContextWindow)+" tokens")
		}
	}
	if req.ContextReserveTokens != nil {
		if *req.ContextReserveTokens < 0 {
			return "", fmt.Errorf("context_reserve_tokens must be >= 0")
		}
		a.settings.ContextReserveTokens = *req.ContextReserveTokens
		a.config.ContextReserveTokens = *req.ContextReserveTokens
		saveDisk, needReload, needRebuild = true, true, true
		changes = append(changes, "context_reserve_tokens -> "+contextbudget.FormatTokens(*req.ContextReserveTokens))
	}
	if req.KeepRecentTokens != nil {
		if *req.KeepRecentTokens < 0 {
			return "", fmt.Errorf("keep_recent_tokens must be >= 0")
		}
		a.settings.KeepRecentTokens = *req.KeepRecentTokens
		a.config.KeepRecentTokens = *req.KeepRecentTokens
		saveDisk, needReload, needRebuild = true, true, true
		changes = append(changes, "keep_recent_tokens -> "+contextbudget.FormatTokens(*req.KeepRecentTokens))
	}

	if req.Language != nil {
		lang := strings.TrimSpace(*req.Language)
		a.settings.Language = lang
		saveDisk, needRebuild = true, true
		if lang == "" {
			changes = append(changes, "language -> auto")
		} else {
			changes = append(changes, "language -> "+lang)
		}
	}

	if cwd := strings.TrimSpace(req.Cwd); cwd != "" {
		abs, err := filepath.Abs(cwd)
		if err != nil {
			return "", fmt.Errorf("invalid cwd: %w", err)
		}
		info, err := os.Stat(abs)
		if err != nil || !info.IsDir() {
			return "", fmt.Errorf("cwd %q does not exist or is not a directory", abs)
		}
		a.config.Cwd = abs
		if a.permissionManager != nil {
			a.permissionManager.AddWorkingDirectory(abs, types.SourceSession)
		}
		needRebuild = true
		changes = append(changes, "cwd -> "+abs)
	}

	if req.MouseSelect != nil {
		a.mouseSelectMode = *req.MouseSelect
		changes = append(changes, fmt.Sprintf("mouse_select -> %v", *req.MouseSelect))
	}

	retryTouched := false
	if req.RetryDisabled != nil {
		a.settings.Retry.Disabled = *req.RetryDisabled
		retryTouched = true
	}
	if req.RetryMax != nil && *req.RetryMax >= 0 {
		a.settings.Retry.MaxRetries = *req.RetryMax
		a.settings.Retry.Disabled = *req.RetryMax == 0
		retryTouched = true
	}
	if req.RetryBaseMs != nil && *req.RetryBaseMs >= 0 {
		a.settings.Retry.BaseDelayMs = *req.RetryBaseMs
		retryTouched = true
	}
	if req.RetryMaxDelayMs != nil && *req.RetryMaxDelayMs >= 0 {
		a.settings.Retry.MaxAgentDelayMs = *req.RetryMaxDelayMs
		retryTouched = true
	}
	if req.ProviderRetries != nil && *req.ProviderRetries >= 0 {
		a.settings.Retry.ProviderMaxRetries = *req.ProviderRetries
		retryTouched = true
	}
	if retryTouched {
		saveDisk, needReload, needRebuild = true, true, true
		changes = append(changes, fmt.Sprintf("retry -> disabled=%v max=%d base=%dms max_delay=%dms provider_retries=%d",
			a.settings.Retry.Disabled, a.settings.Retry.MaxRetries, a.settings.Retry.BaseDelayMs,
			a.settings.Retry.MaxAgentDelayMs, a.settings.Retry.ProviderMaxRetries))
	}

	if saveDisk {
		if err := settings.Save(a.settings); err != nil {
			return "", fmt.Errorf("save settings: %w", err)
		}
	}
	if needReload {
		if err := a.reloadRuntime(); err != nil {
			return "", err
		}
	}
	if needRebuild {
		if err := a.rebuildEngine(); err != nil {
			return "", err
		}
	}
	if req.CompactNow {
		changes = append(changes, a.runCompactText())
	}
	if len(changes) == 0 {
		return a.runtimeAndProxyStatusText(), nil
	}
	return "Runtime configuration updated:\n- " + strings.Join(changes, "\n- "), nil
}

func (a *App) runCompactText() string {
	if a.queryEngine == nil {
		return "context unavailable"
	}
	stats := a.queryEngine.CompactNow()
	if !stats.Compacted {
		return fmt.Sprintf("nothing to compact (%d messages, %s tokens)", stats.BeforeMessages, contextbudget.FormatTokens(stats.BeforeTokens))
	}
	return fmt.Sprintf("context compacted: %d -> %d messages, %s -> %s tokens (removed %d)",
		stats.BeforeMessages, stats.AfterMessages, contextbudget.FormatTokens(stats.BeforeTokens), contextbudget.FormatTokens(stats.AfterTokens), stats.RemovedMessages)
}

func (a *App) configureNotifyFromAgent(ctx context.Context, req tools.RuntimeConfigRequest) (string, error) {
	if a.platform == nil {
		return "", fmt.Errorf("workspace database unavailable")
	}
	act := strings.ToLower(strings.TrimSpace(req.NotifyAction))
	if act == "" {
		act = "list"
	}
	store := a.platform.Store()
	switch act {
	case "list":
		channels, err := store.ListNotifyChannels(ctx)
		if err != nil {
			return "", err
		}
		if len(channels) == 0 {
			return "No notification channels configured.", nil
		}
		var b strings.Builder
		fmt.Fprintf(&b, "%d notification channel(s):\n", len(channels))
		for _, ch := range channels {
			fmt.Fprintf(&b, "- %s [%s enabled=%v] %s -> %s (events=%v)\n", ch.ID, ch.Kind, ch.Enabled, ch.Name, ch.URL, ch.Events)
		}
		return strings.TrimRight(b.String(), "\n"), nil

	case "add":
		name := strings.TrimSpace(req.NotifyName)
		rawURL := strings.TrimSpace(req.NotifyURL)
		if name == "" || rawURL == "" {
			return "", fmt.Errorf("notify_name and notify_url are required for notify_action='add'")
		}
		kind := strings.ToLower(strings.TrimSpace(req.NotifyKind))
		if kind == "" {
			kind = "webhook"
		}
		if !a.confirmSingleAction(ctx, "configure_runtime", fmt.Sprintf("Register %s notification channel %q -> %s", kind, name, rawURL), "Add external notification webhook") {
			return "", fmt.Errorf("operator declined registering notification webhook")
		}
		events := req.NotifyEvents
		if len(events) == 0 {
			events = []string{"all"}
		}
		ch, err := store.SaveNotifyChannel(ctx, platform.NotifyChannel{
			Name:    name,
			Kind:    kind,
			URL:     rawURL,
			Secret:  strings.TrimSpace(req.NotifySecret),
			Events:  events,
			Enabled: true,
		})
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("Notification channel registered: %s (%s -> %s)", ch.ID, ch.Kind, ch.URL), nil

	case "remove", "delete":
		id := strings.TrimSpace(req.NotifyID)
		if id == "" {
			return "", fmt.Errorf("notify_id is required for notify_action='remove'")
		}
		if err := store.DeleteNotifyChannel(ctx, id); err != nil {
			return "", err
		}
		return "Removed notification channel " + id, nil

	default:
		return "", fmt.Errorf("unknown notify_action %q; expected list, add or remove", req.NotifyAction)
	}
}

func (a *App) configureRemoteFromAgent(ctx context.Context, req tools.RuntimeConfigRequest) (string, error) {
	act := strings.ToLower(strings.TrimSpace(req.RemoteAction))
	if act == "" {
		if strings.TrimSpace(req.CloudSSHHost) != "" {
			act = "deploy"
		} else if strings.TrimSpace(req.RemoteHubURL) != "" {
			act = "connect"
		} else {
			act = "status"
		}
	}
	switch act {
	case "deploy":
		return a.deployCloudHub(ctx, CloudDeploySpec{
			SSHTarget:  req.CloudSSHHost,
			SSHPort:    req.CloudSSHPort,
			SSHKeyPath: req.CloudSSHKey,
			Domain:     req.CloudDomain,
			ListenPort: req.CloudListenPort,
			AdminUser:  req.CloudAdminUser,
			AdminPass:  req.CloudAdminPass,
		})
	case "connect":
		if !a.confirmSingleAction(ctx, "configure_runtime", fmt.Sprintf("Connect this CLI runtime to Cloud Hub %s", strings.TrimSpace(req.RemoteHubURL)), "Attach CLI to remote Cloud Hub") {
			return "", fmt.Errorf("operator declined connecting to remote hub")
		}
		return a.connectRemoteHub(req.RemoteHubURL, req.RemoteHubToken, req.RemoteHubPin, req.RemoteRuntimeID)
	case "disconnect":
		if !a.disconnectRemoteHub() {
			return "cloud hub bridge is not active", nil
		}
		return "Disconnected from Cloud Hub", nil
	case "download_ui", "download-ui":
		var buf bytes.Buffer
		return a.webCommand([]string{"download-ui"}, &buf), nil
	case "qr":
		if !a.confirmSingleAction(ctx, "configure_runtime", "Start TLS 1.3 remote companion listener (/remote qr)", "Expose encrypted remote companion port") {
			return "", fmt.Errorf("operator declined starting remote QR listener")
		}
	}
	var buf bytes.Buffer
	msg := a.webCommand([]string{act}, &buf)
	combined := strings.TrimSpace(buf.String() + "\n" + msg)
	return combined, nil
}

func (a *App) runtimeAndProxyStatusText() string {
	return a.statusText() + "\n\n" + a.proxyStatusText()
}

// ---------------------------------------------------------------------------
// Outbound Egress Proxy Slash Command (/proxy), Picker, Badge & Disconnect Wipe
// ---------------------------------------------------------------------------

func (a *App) clearPinnedProxy(clearSaved bool) {
	if a.egressGateway != nil {
		a.egressGateway.ClearUpstream()
	}
	if clearSaved && a.settings != nil && a.settings.Proxy.URL != "" {
		a.settings.Proxy = settings.ProxySettings{}
		_ = settings.Save(a.settings)
	}
}

func (a *App) proxyStatusText() string {
	if a.egressGateway == nil {
		return "outbound proxy: egress gateway unavailable"
	}
	st := a.egressGateway.UpstreamStatus()
	var b strings.Builder
	fmt.Fprintf(&b, "local scope proxy : %s (SOCKS5: %s)\n", a.egressGateway.HTTPProxyURL(), a.egressGateway.SOCKS5ProxyURL())
	switch {
	case st.Locked:
		fmt.Fprintf(&b, "outbound proxy    : LOCKED (kill-switch engaged!)\n")
		if st.URL != "" {
			fmt.Fprintf(&b, "pinned target     : %s (include_llm=%v)\n", st.URL, st.IncludeLLM)
		}
		fmt.Fprintf(&b, "lock reason       : %s\n", st.LockReason)
		b.WriteString("recovery          : run `/proxy reconnect` once the proxy is back, or `/proxy clear` to disable pinning")
	case st.Enabled:
		saved := a.settings != nil && strings.TrimSpace(a.settings.Proxy.URL) != ""
		persistLabel := "session-only (memory, cleared on exit)"
		if saved {
			persistLabel = "persisted in config.json"
		}
		fmt.Fprintf(&b, "outbound proxy    : PINNED & HEALTHY -> %s\n", st.URL)
		fmt.Fprintf(&b, "kill-switch       : ARMED (fail-closed, remote DNS, zero direct IP fallback)\n")
		fmt.Fprintf(&b, "model API (LLM)   : %v (toggle via `/proxy llm on|off`)\n", st.IncludeLLM)
		fmt.Fprintf(&b, "persistence       : %s", persistLabel)
	default:
		b.WriteString("outbound proxy    : direct (none pinned — use `/proxy <socks5://host:port>` or ask in chat to pin)")
	}
	return b.String()
}

func (a *App) proxyActiveLabel() string {
	if a == nil || a.egressGateway == nil {
		return ""
	}
	st := a.egressGateway.UpstreamStatus()
	if st.Locked {
		return "🔒 PROXY LOCKED"
	}
	if st.Enabled {
		if st.IncludeLLM {
			return "🛡 proxy+llm " + st.Addr
		}
		return "🛡 proxy " + st.Addr
	}
	return ""
}

func (a *App) proxyCommand(args []string) string {
	if a.egressGateway == nil {
		return "egress gateway unavailable"
	}
	if len(args) == 0 || strings.EqualFold(args[0], "status") {
		return a.proxyStatusText()
	}

	sub := strings.ToLower(strings.TrimSpace(args[0]))
	switch sub {
	case "profiles", "profile":
		return a.proxyProfilesCommand(args[1:])

	case "task", "tasks":
		return a.proxyTaskCommand(args[1:])

	case "off", "clear", "disable", "none", "direct":
		a.clearPinnedProxy(true)
		return "✓ Outbound proxy cleared and kill-switch unlocked (direct scoped egress restored)."

	case "reconnect", "retry", "unlock":
		st, err := a.egressGateway.ReconnectUpstream(context.Background())
		if err != nil {
			return "✗ Reconnect failed (egress remains LOCKED): " + err.Error()
		}
		return fmt.Sprintf("✓ Outbound proxy reconnected & unlocked: %s (include_llm=%v)", st.URL, st.IncludeLLM)

	case "llm":
		cur := a.egressGateway.UpstreamStatus()
		if !cur.Enabled && !cur.Locked {
			return "no outbound proxy pinned; set one first with `/proxy socks5://127.0.0.1:1080`"
		}
		next := !cur.IncludeLLM
		if len(args) > 1 {
			switch strings.ToLower(strings.TrimSpace(args[1])) {
			case "on", "true", "1", "yes":
				next = true
			case "off", "false", "0", "no":
				next = false
			case "toggle":
				next = !cur.IncludeLLM
			default:
				return "usage: /proxy llm [on | off | toggle]"
			}
		}
		st, err := a.egressGateway.SetUpstreamIncludeLLM(next)
		if err != nil {
			return "✗ " + err.Error()
		}
		if a.settings != nil && a.settings.Proxy.URL != "" {
			a.settings.Proxy.IncludeLLM = st.IncludeLLM
			_ = settings.Save(a.settings)
		}
		if st.IncludeLLM {
			return fmt.Sprintf("✓ Model API (LLM) requests now ALSO route through pinned proxy %s", st.URL)
		}
		return fmt.Sprintf("✓ Model API (LLM) requests now bypass proxy (only tool/target egress uses %s)", st.URL)

	case "save":
		cur := a.egressGateway.UpstreamStatus()
		if !cur.Enabled || a.rawPinnedProxyURL == "" {
			return "no active session proxy to save"
		}
		if a.settings != nil {
			a.settings.Proxy = settings.ProxySettings{
				URL:        a.rawPinnedProxyURL,
				IncludeLLM: cur.IncludeLLM,
			}
			if err := settings.Save(a.settings); err != nil {
				return "save failed: " + err.Error()
			}
		}
		return fmt.Sprintf("✓ Saved outbound proxy %s (include_llm=%v) to config.json", cur.URL, cur.IncludeLLM)
	}

	var (
		rawURL     string
		includeLLM *bool
		save       bool
	)
	for _, arg := range args {
		lower := strings.ToLower(strings.TrimSpace(arg))
		switch lower {
		case "set":
			continue
		case "--include-llm", "--llm":
			v := true
			includeLLM = &v
		case "--no-llm":
			v := false
			includeLLM = &v
		case "--save", "--persist":
			save = true
		default:
			if rawURL == "" && !strings.HasPrefix(arg, "--") {
				rawURL = strings.TrimSpace(arg)
			} else {
				return "usage: /proxy <socks5://host:port | http://host:port> [--include-llm] [--save] | /proxy llm [on|off] | /proxy reconnect | /proxy clear"
			}
		}
	}

	if strings.EqualFold(rawURL, "custom") {
		rawURL = ""
		if a.interactivePromptAvailable() {
			entered, _ := a.promptInput("Outbound proxy URL (e.g. socks5://127.0.0.1:1080 or http://127.0.0.1:8080): ")
			rawURL = strings.TrimSpace(entered)
			if rawURL != "" && includeLLM == nil {
				ans, _ := a.promptInput("Route Model API (LLM) traffic through this proxy too? [y/N]: ")
				v := strings.EqualFold(strings.TrimSpace(ans), "y") || strings.EqualFold(strings.TrimSpace(ans), "yes")
				includeLLM = &v
			}
		}
	}
	if rawURL == "" {
		return a.proxyStatusText()
	}

	cur := a.egressGateway.UpstreamStatus()
	inc := cur.IncludeLLM
	if includeLLM != nil {
		inc = *includeLLM
	}
	st, err := a.egressGateway.SetUpstream(context.Background(), egress.UpstreamConfig{
		URL:        rawURL,
		IncludeLLM: inc,
	}, false)
	if err != nil {
		return "✗ Failed to pin outbound proxy: " + err.Error()
	}
	a.rawPinnedProxyURL = rawURL
	modeNote := "session-only in memory (exiting pwnterm clears it automatically)"
	if save && a.settings != nil {
		a.settings.Proxy = settings.ProxySettings{
			URL:        rawURL,
			IncludeLLM: inc,
		}
		if serr := settings.Save(a.settings); serr == nil {
			modeNote = "persisted to config.json"
		}
	}
	return fmt.Sprintf("✓ Outbound egress proxy pinned: %s\n  · Kill-switch : ARMED (disconnect aborts run, clears active sessions/queue/scratchpad & locks egress)\n  · Model API   : include_llm=%v (change anytime with `/proxy llm on|off`)\n  · Storage     : %s",
		st.URL, st.IncludeLLM, modeNote)
}

func (a *App) proxyPickerSpec() pickerSpec {
	var st egress.UpstreamStatus
	if a.egressGateway != nil {
		st = a.egressGateway.UpstreamStatus()
	}
	subtitle := "Status  direct egress (no upstream proxy pinned)"
	switch {
	case st.Locked:
		subtitle = "Status  🔒 LOCKED (" + st.LockReason + ")"
	case st.Enabled:
		subtitle = fmt.Sprintf("Status  🛡 PINNED -> %s · include_llm=%v", st.URL, st.IncludeLLM)
	}

	var items []pickerItem
	if st.Locked {
		items = append(items,
			pickerItem{
				Value:   "reconnect",
				Label:   "↻ Reconnect & Unlock Proxy (" + st.URL + ")",
				Detail:  "re-probe upstream proxy and restore egress if back online",
				Execute: "/proxy reconnect",
				Active:  true,
			},
			pickerItem{
				Value:   "clear",
				Label:   "✕ Disable Proxy Pinning & Unlock Direct Egress",
				Detail:  "clear pinned proxy and allow normal scoped connections",
				Execute: "/proxy clear",
			},
		)
	} else if st.Enabled {
		llmToggleLabel := "⇄ Also Route Model API (LLM) Through Proxy: OFF -> Turn ON"
		if st.IncludeLLM {
			llmToggleLabel = "⇄ Also Route Model API (LLM) Through Proxy: ON -> Turn OFF"
		}
		items = append(items,
			pickerItem{
				Value:   "toggle-llm",
				Label:   llmToggleLabel,
				Detail:  "choose whether DeepSeek/OpenAI/Claude API traffic uses this proxy",
				Execute: "/proxy llm toggle",
				Active:  true,
			},
			pickerItem{
				Value:   "save",
				Label:   "💾 Persist Current Proxy to ~/.pwnterm/config.json",
				Detail:  "default is session-only in memory; save across restarts",
				Execute: "/proxy save",
			},
			pickerItem{
				Value:   "clear",
				Label:   "✕ Clear Outbound Proxy (Restore Direct Scoped Egress)",
				Detail:  "unpin proxy and return to standard host egress",
				Execute: "/proxy clear",
			},
		)
	}

	items = append(items,
		pickerItem{
			Value:   "custom",
			Label:   "+ Enter Custom Outbound Proxy URL…",
			Detail:  "prompts for socks5://, socks5h://, http://, or https:// URL + optional LLM routing",
			Execute: "/proxy custom",
		},
		pickerItem{
			Value:   "socks5://127.0.0.1:7890 --include-llm",
			Label:   "socks5://127.0.0.1:7890  (Model API + tools)",
			Detail:  "local Clash / Mihomo / Sing-box SOCKS5 for BOTH LLM API & tool egress (fail-closed)",
			Execute: "/proxy socks5://127.0.0.1:7890 --include-llm",
			Active:  st.Enabled && st.URL == "socks5://127.0.0.1:7890" && st.IncludeLLM,
		},
		pickerItem{
			Value:   "socks5://127.0.0.1:7890",
			Label:   "socks5://127.0.0.1:7890  (tools only)",
			Detail:  "local Clash / Mihomo / Sing-box mixed SOCKS5 port (remote DNS, fail-closed)",
			Execute: "/proxy socks5://127.0.0.1:7890",
			Active:  st.Enabled && st.URL == "socks5://127.0.0.1:7890" && !st.IncludeLLM,
		},
		pickerItem{
			Value:   "socks5://127.0.0.1:1080",
			Label:   "socks5://127.0.0.1:1080",
			Detail:  "local SSH -D / Chisel / Gost / Tor SOCKS5 tunnel (remote DNS, fail-closed)",
			Execute: "/proxy socks5://127.0.0.1:1080",
			Active:  st.Enabled && st.URL == "socks5://127.0.0.1:1080",
		},
		pickerItem{
			Value:   "http://127.0.0.1:8080",
			Label:   "http://127.0.0.1:8080",
			Detail:  "local Burp Suite / Mitmproxy / Caido HTTP CONNECT proxy",
			Execute: "/proxy http://127.0.0.1:8080",
			Active:  st.Enabled && st.URL == "http://127.0.0.1:8080",
		},
	)

	return pickerSpec{
		Title:    "Hard-Pinned Outbound Egress Proxy",
		Subtitle: subtitle,
		Context: []string{
			"All tool egress (Bash, scanners, http_request, replay matrix, WebFetch, MCP) is strictly forced through this proxy.",
			"Kill-Switch: if the proxy drops, running turns & subprocesses abort, queue/scratchpad clear, and egress locks.",
			"Tip: select a preset, pick '+ Enter Custom…', or type any socks5:// / http:// URL right here and press Enter.",
		},
		Items:       items,
		EmptyText:   "Press Enter to pin your typed proxy URL.",
		AllowCustom: true,
		CustomLabel: func(filter string) string { return "Pin outbound proxy \"" + filter + "\"" },
		CustomExec:  func(filter string) string { return "/proxy " + filter },
	}
}

func (a *App) handleProxyDisconnect(status egress.UpstreamStatus) {
	// 1. Immediately terminate all in-flight child subprocesses, persistent
	// interactive sessions, and any running agent query turn.
	tools.AbortAllSubprocesses()
	if a.queryEngine != nil {
		a.queryEngine.Interrupt()
	}
	if a.sessionManager != nil {
		a.sessionManager.CloseAll()
	}
	a.pendingPrompt = ""

	// 2. Wipe ephemeral files in the managed scratchpad directory.
	clearedCount := clearManagedScratchpad()

	// 3. Pause the active task and record the kill-switch event in the audit log.
	a.taskMu.RLock()
	curTask := a.task
	a.taskMu.RUnlock()
	if curTask != nil && a.platform != nil {
		if curTask.Status == platform.TaskRunning || curTask.Status == platform.TaskQueued {
			if updated, err := a.platform.Store().SetTaskStatus(context.Background(), curTask.ID, platform.TaskPaused); err == nil {
				a.taskMu.Lock()
				if a.task != nil && a.task.ID == updated.ID {
					a.task = &updated
				}
				a.taskMu.Unlock()
			}
		}
		_, _ = a.platform.RecordActivity(context.Background(), platform.Activity{
			TaskID: curTask.ID,
			Kind:   platform.ActivityError,
			Title:  "出口代理断连熔断：已锁死出网并清空活动连接与临时状态",
			Detail: fmt.Sprintf("%s — %s (cleared %d scratchpad items)", status.URL, status.LockReason, clearedCount),
			Payload: map[string]any{
				"proxy":          status.URL,
				"reason":         status.LockReason,
				"clearedScratch": clearedCount,
			},
		})
	}

	// 4. Notify the interactive TUI (wipes queued prompts, cancels turn context,
	// prints high-visibility warning, and updates composer badge) or stderr.
	a.proxyAlertMu.Lock()
	hook := a.proxyDisconnectHook
	a.proxyAlertMu.Unlock()
	if hook != nil {
		hook(status, clearedCount)
	} else {
		fmt.Fprintf(os.Stderr, "\n[KILL-SWITCH] Outbound proxy %s disconnected (%s) — active run aborted, sessions closed, %d scratchpad item(s) cleared, egress LOCKED.\n",
			status.URL, status.LockReason, clearedCount)
	}
}

func clearManagedScratchpad() int {
	dir := strings.TrimSpace(storage.Current().ScratchpadDir)
	if dir == "" {
		return 0
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	removed := 0
	for _, entry := range entries {
		target := filepath.Join(dir, entry.Name())
		if os.RemoveAll(target) == nil {
			removed++
		}
	}
	return removed
}
