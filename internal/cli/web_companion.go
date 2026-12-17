package cli

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"autopentest-go/internal/daemon"
	"autopentest-go/internal/notify"
	"autopentest-go/internal/orchestrator"
	"autopentest-go/internal/platform"
	"autopentest-go/internal/storage"
)

// boardText renders the live attack-graph Situation Board and Egress Scope Proxy
// telemetry directly inside the Claude-Code-style terminal REPL.
func (a *App) boardText() string {
	var b strings.Builder
	if a.egressGateway != nil {
		st := a.egressGateway.Stats()
		fmt.Fprintf(&b, "egress scope gateway: %s (allowed=%d, blocked=%d, waf_trips=%d)\n",
			a.egressGateway.HTTPProxyURL(), st.AllowedRequests, st.BlockedRequests, st.WAFBlocks)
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

// webCommand lets the operator attach or detach the optional Web remote companion
// plugin on demand from inside the interactive CLI session without restarting.
//
// Usage:
//
//	/web                         show current Web companion status
//	/web start [addr] [--tls]    start optional Web companion (auto-enables TLS 1.3 + random token on non-loopback)
//	/web stop                    stop Web companion and close its port
func (a *App) webCommand(args []string) string {
	action := "status"
	if len(args) > 0 {
		action = strings.ToLower(strings.TrimSpace(args[0]))
	}

	switch action {
	case "status":
		a.webMu.Lock()
		srv := a.webServer
		tok := a.webToken
		a.webMu.Unlock()
		if srv == nil {
			return "web companion: off (pure CLI mode — run `/web start` for local viewer or `/web start 0.0.0.0:8787 --tls` for encrypted remote access)"
		}
		var b strings.Builder
		fmt.Fprintf(&b, "web companion: running at %s\n", srv.URL())
		if fp := srv.CertFingerprintSHA256(); fp != "" {
			fmt.Fprintf(&b, "tls 1.3 cert sha256: %s\n", fp)
		}
		if tok != "" {
			fmt.Fprintf(&b, "access token: %s", tok)
		}
		return b.String()

	case "stop", "off":
		if !a.stopWebCompanion() {
			return "web companion is already off"
		}
		return "web companion stopped (CLI session continues unaffected)"

	case "start", "on":
		a.webMu.Lock()
		if a.webServer != nil {
			url := a.webServer.URL()
			a.webMu.Unlock()
			return "web companion is already running at " + url
		}
		a.webMu.Unlock()

		if a.platform == nil {
			return "workspace database is unavailable; cannot start web companion"
		}

		listenAddr := "127.0.0.1:8787"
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
			}
		}

		// Automatically enable TLS 1.3 whenever binding to a non-loopback interface.
		if host, _, err := net.SplitHostPort(listenAddr); err == nil {
			h := strings.ToLower(strings.TrimSpace(host))
			ip := net.ParseIP(h)
			if h != "localhost" && (ip == nil || !ip.IsLoopback()) {
				tlsAuto = true
			}
		}

		tok := strings.TrimSpace(os.Getenv("AUTOPENTEST_DAEMON_TOKEN"))
		if tok == "" {
			generated, err := daemon.GenerateRandomToken()
			if err != nil {
				return "generate access token: " + err.Error()
			}
			tok = generated
		}

		webCtx, webCancel := context.WithCancel(a.ctx)
		sched := orchestrator.New(orchestrator.Config{
			Cwd:            a.config.Cwd,
			Platform:       a.platform,
			PluginRegistry: a.pluginRegistry,
			SessionManager: a.sessionManager,
			Egress:         a.egressGateway,
			ModelTargets:   a.ModelTargets,
			RetryPolicy:    a.EffectiveRetry,
			ExtraTools:     a.MCPTools,
		})
		bridge := notify.NewBridge(notify.Config{
			Platform:       a.platform,
			Controller:     sched,
			TelegramToken:  strings.TrimSpace(os.Getenv("AUTOPENTEST_TELEGRAM_TOKEN")),
			TelegramChatID: strings.TrimSpace(os.Getenv("AUTOPENTEST_TELEGRAM_CHAT_ID")),
		})
		a.platform.SetNotifyHook(func(ev platform.NotifyEvent) {
			go bridge.DispatchNotifyEvent(webCtx, ev)
		})

		srv, err := daemon.New(daemon.Config{
			ListenAddr:     listenAddr,
			AuthToken:      tok,
			AllowedCIDRs:   allowCIDRs,
			AllowedOrigins: corsOrigins,
			TLSAuto:        tlsAuto,
			TLSAutoDir:     storage.Current().Home + "/tls",
			Platform:       a.platform,
			Scheduler:      sched,
			Egress:         a.egressGateway,
			Sessions:       a.sessionManager,
			NotifyBridge:   bridge,
		})
		if err != nil {
			webCancel()
			return "start web companion failed: " + err.Error()
		}

		a.webMu.Lock()
		a.webServer = srv
		a.webCancel = webCancel
		a.webToken = tok
		a.webScheduler = sched
		a.webMu.Unlock()

		go func() {
			_ = srv.Serve(webCtx)
		}()

		var b strings.Builder
		fmt.Fprintf(&b, "web companion attached: %s\n", srv.URL())
		if fp := srv.CertFingerprintSHA256(); fp != "" {
			fmt.Fprintf(&b, "tls 1.3 cert sha256: %s\n", fp)
		}
		fmt.Fprintf(&b, "access token: %s\n", tok)
		b.WriteString("(use `/web stop` anytime to close the port)")
		return b.String()

	default:
		return "usage: /web [status | start [listen_addr] [--tls] [--allow-cidr=...] [--cors-origin=...] | stop]"
	}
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
