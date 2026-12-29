package cli

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/daemon"
	"github.com/expiol/pwnterm/internal/notify"
	"github.com/expiol/pwnterm/internal/orchestrator"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/storage"
)

// boardText renders the live attack-graph Situation Board and Egress Scope Proxy
// telemetry directly inside the Claude-Code-style terminal REPL.
func (a *App) boardText() string {
	var b strings.Builder
	if a.egressGateway != nil {
		st := a.egressGateway.Stats()
		fmt.Fprintf(&b, "egress scope gateway: %s (allowed=%d, blocked=%d, waf_trips=%d)\n",
			a.egressGateway.HTTPProxyURL(), st.AllowedRequests, st.BlockedRequests, st.WAFBlocks)
		if st.Upstream.Locked {
			fmt.Fprintf(&b, "outbound proxy      : 🔒 LOCKED (%s — %s)\n", st.Upstream.URL, st.Upstream.LockReason)
		} else if st.Upstream.Enabled {
			fmt.Fprintf(&b, "outbound proxy      : 🛡 PINNED -> %s (include_llm=%v, fail-closed)\n", st.Upstream.URL, st.Upstream.IncludeLLM)
		}
	}
	a.taskMu.RLock()
	current := a.task
	a.taskMu.RUnlock()
	if current == nil || a.platform == nil {
		b.WriteString("task: none bound (use `/task create <goal> scope=a,b` or `/task use <id>` to activate the world graph)")
		return b.String()
	}
	board, err := a.platform.Store().BuildSituationBoard(context.Background(), current.ID)
	if err != nil {
		return "error loading situation board: " + err.Error()
	}
	proxyURL := ""
	if a.egressGateway != nil {
		proxyURL = a.egressGateway.HTTPProxyURL()
	}
	b.WriteString(orchestrator.RenderBoardForPrompt(board, proxyURL))
	return b.String()
}

// remoteActiveLabel returns a short status indicator (e.g. "● local :8787" or "● hub")
// when the optional remote Web companion or Cloud Hub bridge is active, or "" when off.
func (a *App) remoteActiveLabel() string {
	if a == nil {
		return ""
	}
	a.webMu.Lock()
	srv := a.webServer
	hub := a.hubClient
	a.webMu.Unlock()
	if hub != nil {
		if ok, _ := hub.Status(); ok {
			return "● cloud-hub"
		}
		return "⟳ cloud-hub"
	}
	if srv == nil {
		return ""
	}
	if u, err := url.Parse(srv.URL()); err == nil && u.Port() != "" {
		if u.Scheme == "https" {
			return "● remote tls:" + u.Port()
		}
		return "● local :" + u.Port()
	}
	return "● remote"
}

// detectPreferredRemoteIP selects the best reachable non-loopback IPv4 address
// for phone/remote QR pairing, preferring Tailscale/CGNAT (100.64.0.0/10) first
// and private LAN interfaces (192.168/10/172.16) second.
func detectPreferredRemoteIP() string {
	_, tailscaleNet, _ := net.ParseCIDR("100.64.0.0/10")
	ifaces, err := net.Interfaces()
	if err != nil {
		return "127.0.0.1"
	}
	var tailscaleIP, lanIP, otherIP string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			ip4 := ip.To4()
			if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() {
				continue
			}
			s := ip4.String()
			switch {
			case tailscaleNet != nil && tailscaleNet.Contains(ip4) && tailscaleIP == "":
				tailscaleIP = s
			case ip4.IsPrivate() && lanIP == "":
				lanIP = s
			case otherIP == "":
				otherIP = s
			}
		}
	}
	switch {
	case tailscaleIP != "":
		return tailscaleIP
	case lanIP != "":
		return lanIP
	case otherIP != "":
		return otherIP
	default:
		return "127.0.0.1"
	}
}

func (a *App) localLaunchURL() (openURL string, displayURL string, ok bool) {
	pairURL, _, ok := a.remotePairingURL(false)
	if !ok {
		return "", "", false
	}
	a.webMu.Lock()
	srv := a.webServer
	a.webMu.Unlock()
	if srv != nil {
		if nonce, bootURL, err := srv.IssueBootstrapNonce(); err == nil && nonce != "" && bootURL != "" {
			if u, perr := url.Parse(bootURL); perr == nil {
				host := u.Hostname()
				if host == "0.0.0.0" || host == "::" {
					u.Host = net.JoinHostPort("127.0.0.1", u.Port())
					bootURL = u.String()
				}
			}
			return bootURL, srv.URL(), true
		}
	}
	return pairURL, pairURL, true
}

func (a *App) remotePairingURL(preferRemoteIP bool) (string, string, bool) {
	a.webMu.Lock()
	srv := a.webServer
	tok := a.webToken
	a.webMu.Unlock()
	if srv == nil {
		return "", "", false
	}
	rawURL := srv.URL()
	fp := srv.CertFingerprintSHA256()
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL, fp, true
	}
	host := u.Hostname()
	port := u.Port()
	if host == "0.0.0.0" || host == "::" || preferRemoteIP {
		if preferRemoteIP && (host == "0.0.0.0" || host == "::") {
			u.Host = net.JoinHostPort(detectPreferredRemoteIP(), port)
		} else if host == "0.0.0.0" || host == "::" {
			u.Host = net.JoinHostPort("127.0.0.1", port)
		}
	}
	pairing := u.String()
	if tok != "" {
		pairing += "/#t=" + tok
	}
	return pairing, fp, true
}

func (a *App) remotePickerSpec() pickerSpec {
	a.webMu.Lock()
	running := a.webServer != nil
	var srvURL, fp string
	if running {
		srvURL = a.webServer.URL()
		fp = a.webServer.CertFingerprintSHA256()
	}
	a.webMu.Unlock()

	if !running {
		lanIP := detectPreferredRemoteIP()
		return pickerSpec{
			Title:    "Remote Companion (/remote)",
			Subtitle: "Status    off (pure CLI mode — zero open ports)",
			Context: []string{
				"Attach a read/approve companion only when you want a browser dashboard or phone access away from your desk",
			},
			Items: []pickerItem{
				{
					Value:   "local",
					Label:   "Open local dashboard in browser",
					Detail:  "127.0.0.1 · launches browser & logs in automatically (zero token copy-paste)",
					Execute: "/remote local",
					Active:  true,
				},
				{
					Value:   "qr",
					Label:   "Enable mobile / remote access (TLS 1.3 + QR code)",
					Detail:  fmt.Sprintf("https://%s · scan QR from phone to view Kanban, assets, evidence & steer CLI", lanIP),
					Execute: "/remote qr",
				},
				{
					Value:   "connect",
					Label:   "Connect to Cloud / Self-Hosted PwnTerm Hub",
					Detail:  "link this CLI as an online Runtime to a remote `pwnterm hub` board (or ask in chat to auto-deploy one)",
					Execute: "/remote connect-prompt",
				},
			},
			EmptyText: "No matching remote options.",
		}
	}

	ctxLines := []string{"Listening " + srvURL}
	if fp != "" {
		ctxLines = append(ctxLines, "TLS 1.3   "+fp)
	}
	return pickerSpec{
		Title:    "Remote Companion (/remote)",
		Subtitle: "Status    active · session cookies protected (HttpOnly)",
		Context:  ctxLines,
		Items: []pickerItem{
			{
				Value:   "open",
				Label:   "Open dashboard in browser",
				Detail:  "launches local browser with one-click session login",
				Execute: "/remote open",
				Active:  true,
			},
			{
				Value:   "show-qr",
				Label:   "Show mobile pairing QR code & link",
				Detail:  "scan with phone camera to pair away from your desk",
				Execute: "/remote show-qr",
			},
			{
				Value:   "copy",
				Label:   "Copy pairing link to clipboard",
				Detail:  "writes one-click login URL via OSC 52 + system clipboard",
				Execute: "/remote copy",
			},
			{
				Value:   "stop",
				Label:   "Stop remote companion",
				Detail:  "closes port immediately and returns to pure CLI mode",
				Execute: "/remote stop",
			},
		},
		EmptyText: "No matching remote options.",
	}
}

// webCommand implements both the zero-flag `/remote` UX (local auto-open,
// TLS 1.3 mobile QR pairing, clipboard copy) and backward-compatible `/web`
// subcommands (`status`, `start [addr] [--tls]`, `stop`).
func (a *App) webCommand(args []string, oscOut io.Writer) string {
	action := "status"
	if len(args) > 0 {
		action = strings.ToLower(strings.TrimSpace(args[0]))
	}

	switch action {
	case "status":
		a.webMu.Lock()
		srv := a.webServer
		tok := a.webToken
		hub := a.hubClient
		a.webMu.Unlock()
		var b strings.Builder
		if hub != nil {
			ok, lastErr := hub.Status()
			if ok {
				fmt.Fprintf(&b, "cloud hub bridge: connected -> %s\n", hub.HubURL())
			} else {
				fmt.Fprintf(&b, "cloud hub bridge: reconnecting -> %s (%s)\n", hub.HubURL(), lastErr)
			}
		}
		if srv == nil {
			if b.Len() > 0 {
				return strings.TrimRight(b.String(), "\n")
			}
			return "web companion: off (pure CLI mode — run `/remote` for Kanban & evidence board, `/remote qr` for mobile TLS 1.3 QR, or `/remote connect <hub-url> <token>`)"
		}
		pairing, fp, _ := a.remotePairingURL(true)
		fmt.Fprintf(&b, "web companion: running at %s\n", srv.URL())
		if fp != "" {
			fmt.Fprintf(&b, "tls 1.3 cert sha256: %s\n", fp)
		}
		if tok != "" {
			fmt.Fprintf(&b, "one-click login URL: %s", osc8Link(pairing, pairing, colorEnabled(os.Stdout)))
		}
		return b.String()

	case "connect-prompt":
		hubURL, err := a.askOperatorPrompt(a.ctx, "Connect this CLI runtime to a remote `pwnterm hub` Kanban & Security Workspace.", "Hub URL (e.g. https://board.example.com:8787): ", false)
		if err != nil || strings.TrimSpace(hubURL) == "" {
			return "remote hub connection canceled"
		}
		rtTok, err := a.askOperatorPrompt(a.ctx, "", "Runtime Token (pwn_rt_... or ap_...): ", true)
		if err != nil || strings.TrimSpace(rtTok) == "" {
			return "remote hub connection canceled"
		}
		runtimeID, _ := a.askOperatorPrompt(a.ctx, "", "Runtime ID from the Hub connect command (optional for legacy tokens): ", false)
		pin, _ := a.askOperatorPrompt(a.ctx, "", "Optional TLS SHA-256 fingerprint pin (leave empty for public CA): ", false)
		msg, cerr := a.connectRemoteHub(hubURL, rtTok, pin, runtimeID)
		if cerr != nil {
			return "connect failed: " + cerr.Error()
		}
		return msg

	case "connect":
		if len(args) < 3 {
			return "usage: /remote connect <https://hub-host:port> <token> [--runtime-id <rt_...>] [--pin <sha256>]"
		}
		pin := ""
		runtimeID := ""
		for i := 3; i < len(args); i++ {
			if (args[i] == "--pin" || args[i] == "--fingerprint") && i+1 < len(args) {
				pin = args[i+1]
				i++
			} else if strings.HasPrefix(args[i], "--pin=") {
				pin = strings.TrimPrefix(args[i], "--pin=")
			} else if args[i] == "--runtime-id" && i+1 < len(args) {
				runtimeID = args[i+1]
				i++
			} else if strings.HasPrefix(args[i], "--runtime-id=") {
				runtimeID = strings.TrimPrefix(args[i], "--runtime-id=")
			}
		}
		msg, cerr := a.connectRemoteHub(args[1], args[2], pin, runtimeID)
		if cerr != nil {
			return "connect failed: " + cerr.Error()
		}
		return msg

	case "disconnect":
		if !a.disconnectRemoteHub() {
			return "cloud hub bridge is not active"
		}
		return "disconnected from cloud hub"

	case "download-ui":
		dir, derr := daemon.EnsureWebBundle(a.ctx, a.version, func(msg string) {
			fmt.Fprintln(os.Stderr, "  "+msg)
		})
		if derr != nil {
			return "web bundle download failed: " + derr.Error()
		}
		return "✓ Web Workspace bundle ready at " + dir

	case "local":
		msg, err := a.ensureWebCompanionStarted("127.0.0.1:8787", false, nil, nil, true)
		if err != nil {
			return msg
		}
		openURL, _, _ := a.localLaunchURL()
		localPair, _, _ := a.remotePairingURL(false)
		a.recordLink(localPair, "PwnTerm Local Dashboard")
		openErr := openTargetInSystem(openURL)
		linkDisp := osc8Link(localPair, localPair, colorEnabled(os.Stdout))
		if openErr != nil {
			return fmt.Sprintf("✓ Local dashboard ready (browser auto-open warning: %v):\n  %s\n  (Cmd/Ctrl+Click the link above to open · run `/remote stop` anytime to close)", openErr, linkDisp)
		}
		return fmt.Sprintf("✓ Local dashboard ready & opened in browser:\n  %s\n  (auto-authenticated via HttpOnly session cookie · run `/remote stop` anytime to close)", linkDisp)

	case "qr", "mobile", "remote":
		_, err := a.ensureWebCompanionStarted("0.0.0.0:8787", true, nil, nil, true)
		if err != nil {
			return "start remote companion failed: " + err.Error()
		}
		return a.renderQRPairingCard()

	case "show-qr":
		if _, _, ok := a.remotePairingURL(true); !ok {
			return "remote companion is not running — use `/remote qr` to start"
		}
		return a.renderQRPairingCard()

	case "open":
		openURL, _, ok := a.localLaunchURL()
		if !ok {
			return a.webCommand([]string{"local"}, oscOut)
		}
		localPair, _, _ := a.remotePairingURL(false)
		a.recordLink(localPair, "PwnTerm Dashboard")
		if err := openTargetInSystem(openURL); err != nil {
			return "open browser failed: " + err.Error() + "\nURL: " + localPair
		}
		return "↗ opened dashboard in browser"

	case "copy":
		pair, _, ok := a.remotePairingURL(true)
		if !ok {
			return "remote companion is off — start it first with `/remote`"
		}
		if err := copyToClipboard(oscOut, pair); err != nil {
			return "copy failed: " + err.Error()
		}
		return "✓ Copied one-click pairing URL to clipboard"

	case "stop", "off":
		if !a.stopWebCompanion() {
			return "web companion is already off"
		}
		return "web companion stopped (CLI session continues unaffected)"

	case "start", "on":
		listenAddr := "127.0.0.1:8787"
		explicitAddr := false
		tlsAuto := false
		var allowCIDRs, corsOrigins []string

		for _, arg := range args[1:] {
			switch {
			case arg == "--tls" || arg == "--tls-auto":
				tlsAuto = true
			case strings.HasPrefix(arg, "--allow-cidr="):
				for _, c := range strings.Split(strings.TrimPrefix(arg, "--allow-cidr="), ",") {
					if strings.TrimSpace(c) != "" {
						allowCIDRs = append(allowCIDRs, strings.TrimSpace(c))
					}
				}
			case strings.HasPrefix(arg, "--cors-origin="):
				for _, o := range strings.Split(strings.TrimPrefix(arg, "--cors-origin="), ",") {
					if strings.TrimSpace(o) != "" {
						corsOrigins = append(corsOrigins, strings.TrimSpace(o))
					}
				}
			case !strings.HasPrefix(arg, "-"):
				listenAddr = arg
				explicitAddr = true
			}
		}
		if host, _, err := net.SplitHostPort(listenAddr); err == nil {
			h := strings.ToLower(strings.TrimSpace(host))
			ip := net.ParseIP(h)
			if h != "localhost" && (ip == nil || !ip.IsLoopback()) {
				tlsAuto = true
			}
		}
		msg, _ := a.ensureWebCompanionStarted(listenAddr, tlsAuto, allowCIDRs, corsOrigins, !explicitAddr)
		return msg

	default:
		return "usage: /remote [local | qr | open | show-qr | copy | connect <url> <token> | disconnect | download-ui | stop | status]"
	}
}

func (a *App) renderQRPairingCard() string {
	pairURL, fp, ok := a.remotePairingURL(true)
	if !ok {
		return "remote companion is not active"
	}
	a.recordLink(pairURL, "PwnTerm Mobile Pairing")
	var b strings.Builder
	b.WriteString("📱 Encrypted Mobile / Remote Companion Active (TLS 1.3)\n")
	if qr, err := RenderTerminalQR(pairURL); err == nil {
		b.WriteString("\n")
		b.WriteString(qr)
		b.WriteString("\n\n")
	}
	linkDisp := osc8Link(pairURL, pairURL, colorEnabled(os.Stdout))
	fmt.Fprintf(&b, "  Scan QR with phone or open: %s\n", linkDisp)
	if fp != "" {
		fmt.Fprintf(&b, "  TLS 1.3 cert SHA-256      : %s\n", fp)
	}
	b.WriteString("  (Note: accept the self-signed TLS 1.3 cert prompt once on mobile · `/remote stop` closes port)")
	return b.String()
}

func (a *App) ensureWebCompanionStarted(listenAddr string, tlsAuto bool, allowCIDRs, corsOrigins []string, fallbackFreePort bool) (string, error) {
	a.webMu.Lock()
	if a.webServer != nil {
		existingURL := a.webServer.URL()
		a.webMu.Unlock()
		return "web companion is already running at " + existingURL, nil
	}
	a.webMu.Unlock()

	if a.platform == nil {
		err := fmt.Errorf("workspace database is unavailable")
		return "workspace database is unavailable; cannot start web companion", err
	}

	tok := strings.TrimSpace(os.Getenv("PWNTERM_DAEMON_TOKEN"))
	if tok == "" {
		generated, err := daemon.GenerateRandomToken()
		if err != nil {
			return "generate access token: " + err.Error(), err
		}
		tok = generated
	}

	webCtx, webCancel := context.WithCancel(a.ctx)
	sched := orchestrator.New(orchestrator.Config{
		Cwd:                 a.config.Cwd,
		Platform:            a.platform,
		PluginRegistry:      a.pluginRegistry,
		SessionManager:      a.sessionManager,
		Egress:              a.egressGateway,
		ModelTargets:        a.ModelTargets,
		ModelTargetsForRole: a.ModelTargetsForRole,
		PerAgentMaxCostUSD:  a.PerAgentMaxCostUSD,
		RetryPolicy:         a.EffectiveRetry,
		ExtraTools:          a.MCPTools,
		ProxyPrecheck:       a.ProxyPermissionPrecheck,
		OnTrace:             a.recordTrace,
	})
	bridge := notify.NewBridge(notify.Config{
		Platform:       a.platform,
		Controller:     sched,
		TelegramToken:  strings.TrimSpace(os.Getenv("PWNTERM_TELEGRAM_TOKEN")),
		TelegramChatID: strings.TrimSpace(os.Getenv("PWNTERM_TELEGRAM_CHAT_ID")),
	})
	a.platform.SetNotifyHook(func(ev platform.NotifyEvent) {
		go bridge.DispatchNotifyEvent(webCtx, ev)
	})

	bundleDir, hasExactCached := daemon.HasCachedWebBundle(a.version)
	if !hasExactCached {
		if bestDir, ok := daemon.BestAvailableWebBundle(a.version); ok {
			bundleDir = bestDir
		} else {
			bundleDir = ""
		}
	}

	tryNew := func(addr string) (*daemon.Server, error) {
		return daemon.New(daemon.Config{
			ListenAddr:       addr,
			AuthToken:        tok,
			WebBundleDir:     bundleDir,
			Version:          a.version,
			UpdateMode:       "stage-only",
			WebUpdateEnabled: true,
			AllowedCIDRs:     allowCIDRs,
			AllowedOrigins:   corsOrigins,
			TLSAuto:          tlsAuto,
			TLSAutoDir:       storage.Current().Home + "/tls",
			Platform:         a.platform,
			Scheduler:        sched,
			Egress:           a.egressGateway,
			Sessions:         a.sessionManager,
			NotifyBridge:     bridge,
			Browser:          a.BrowserManager(),
			LiveController:   a,
			InputPrechecker:  a,
		})
	}

	srv, err := tryNew(listenAddr)
	if err != nil && fallbackFreePort {
		if host, _, splitErr := net.SplitHostPort(listenAddr); splitErr == nil {
			srv, err = tryNew(net.JoinHostPort(host, "0"))
		}
	}
	if err != nil {
		webCancel()
		return "start web companion failed: " + err.Error(), err
	}

	a.webMu.Lock()
	a.webServer = srv
	a.webCancel = webCancel
	a.webToken = tok
	a.webScheduler = sched
	a.webMu.Unlock()
	srv.SetNodeTaskDispatcher(a.dispatchNodeSubAgent)

	go func() {
		_ = srv.Serve(webCtx)
	}()

	if !hasExactCached {
		go func(targetSrv *daemon.Server, ver string) {
			if fetchedDir, derr := daemon.EnsureWebBundle(webCtx, ver, nil); derr == nil && fetchedDir != "" {
				targetSrv.SetWebBundleDir(fetchedDir)
			}
		}(srv, a.version)
	}

	pairURL, _, _ := a.remotePairingURL(false)
	a.recordLink(pairURL, "PwnTerm Companion")

	var b strings.Builder
	fmt.Fprintf(&b, "web companion attached: %s\n", srv.URL())
	if fp := srv.CertFingerprintSHA256(); fp != "" {
		fmt.Fprintf(&b, "tls 1.3 cert sha256: %s\n", fp)
	}
	if dir, meta, ok := daemon.ActiveWebBundle(a.version); ok && meta.SHA256 != "" {
		fmt.Fprintf(&b, "web bundle: v%s sha256=%s (%s)\n", meta.Version, meta.SHA256, dir)
	}
	fmt.Fprintf(&b, "access token: %s\n", tok)
	b.WriteString("(use `/remote stop` or `/web stop` anytime to close the port)")
	return b.String(), nil
}

func (a *App) stopWebCompanion() bool {
	a.webMu.Lock()
	srv := a.webServer
	cancel := a.webCancel
	a.webServer = nil
	a.webCancel = nil
	a.webToken = ""
	a.webScheduler = nil
	a.webMu.Unlock()

	if srv == nil {
		return false
	}
	if cancel != nil {
		cancel()
	}
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer shutCancel()
	_ = srv.Shutdown(shutCtx)
	return true
}
