package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/expiol/pwnterm/internal/cli"
	"github.com/expiol/pwnterm/internal/daemon"
	"github.com/expiol/pwnterm/internal/notify"
	"github.com/expiol/pwnterm/internal/orchestrator"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/storage"
)

var (
	daemonListenFlag       string
	daemonTokenFlag        string
	daemonTGTokenFlag      string
	daemonTGChatFlag       string
	daemonStartTask        string
	daemonTLSAutoFlag      bool
	daemonTLSCertFlag      string
	daemonTLSKeyFlag       string
	daemonTLSClientCAFlag  string
	daemonAllowCIDRFlag    []string
	daemonCORSOriginFlag   []string
	daemonInsecureHTTPFlag bool
	daemonDisableWebUpdate bool

	notifyKindFlag   string
	notifySecretFlag string
	notifyEventsFlag []string

	apvTaskFlag   string
	apvStatusFlag string

	hubListenFlag       string
	hubTokenFlag        string
	hubAdminUserFlag    string
	hubAdminPassFlag    string
	hubPublicURLFlag    string
	hubTLSAutoFlag      bool
	hubTLSCertFlag      string
	hubTLSKeyFlag       string
	hubAllowCIDRFlag    []string
	hubCORSOriginFlag   []string
	hubMintRuntimeTok   string
	hubDisableWebUpdate bool
)

var hubCmd = &cobra.Command{
	Use:   "hub",
	Short: "Run the self-hosted Cloud Kanban, Asset/Evidence Vault, and Reverse CLI Runtime Hub",
	RunE:  runHubCmd,
}

var daemonCmd = &cobra.Command{
	Use:   "daemon",
	Short: "Run the headless autonomous red-team daemon, Web dashboard, and Telegram/Webhook controller",
	RunE:  runDaemonCmd,
}

var steerCmd = &cobra.Command{
	Use:   "steer <task-id> <instruction...>",
	Short: "Push a real-time steering directive into a task's Steering Inbox",
	Args:  cobra.MinimumNArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		svc, closeDB, err := openWorkspace()
		if err != nil {
			return err
		}
		defer closeDB()
		msg, err := svc.Store().PushSteering(context.Background(), args[0], "cli", "operator", strings.Join(args[1:], " "))
		if err != nil {
			return err
		}
		fmt.Printf("Queued steering #%d for task %s\n", msg.Seq, msg.TaskID)
		return nil
	},
}

var approvalCmd = &cobra.Command{
	Use:   "approval",
	Short: "Inspect and resolve non-blocking L3 branch approvals",
}

var approvalListCmd = &cobra.Command{
	Use:   "list",
	Short: "List tool/branch approval requests",
	RunE: func(cmd *cobra.Command, args []string) error {
		svc, closeDB, err := openWorkspace()
		if err != nil {
			return err
		}
		defer closeDB()
		items, err := svc.Store().ListApprovals(context.Background(), apvTaskFlag, apvStatusFlag, 100)
		if err != nil {
			return err
		}
		if len(items) == 0 {
			fmt.Println("No approvals.")
			return nil
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tSTATUS\tTASK\tRISK\tTOOL\tREASON")
		for _, a := range items {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", a.ID, a.Status, a.TaskID, a.RiskLevel, a.ToolName, a.RiskReason)
		}
		return w.Flush()
	},
}

var approvalDecideCmd = &cobra.Command{
	Use:   "decide <approval-id> <approved|denied> [feedback...]",
	Short: "Approve or deny a frozen L3 hypothesis branch",
	Args:  cobra.MinimumNArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		svc, closeDB, err := openWorkspace()
		if err != nil {
			return err
		}
		defer closeDB()
		feedback := ""
		if len(args) > 2 {
			feedback = strings.Join(args[2:], " ")
		}
		app, hyp, err := svc.Store().ResolveHypothesisApproval(context.Background(), args[0], strings.ToLower(args[1]), "cli-operator", feedback)
		if err != nil {
			return err
		}
		fmt.Printf("Approval %s -> %s\n", app.ID, app.Decision)
		if hyp != nil {
			fmt.Printf("Hypothesis %s (%s) -> %s\n", hyp.ID, hyp.Title, hyp.Status)
		}
		return nil
	},
}

var notifyCmd = &cobra.Command{
	Use:   "notify",
	Short: "Manage outbound signed Webhook and Feishu notification channels",
}

var notifyListCmd = &cobra.Command{
	Use:   "list",
	Short: "List configured notification channels",
	RunE: func(cmd *cobra.Command, args []string) error {
		svc, closeDB, err := openWorkspace()
		if err != nil {
			return err
		}
		defer closeDB()
		channels, err := svc.Store().ListNotifyChannels(context.Background())
		if err != nil {
			return err
		}
		if len(channels) == 0 {
			fmt.Println("No notification channels configured.")
			return nil
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tKIND\tENABLED\tNAME\tURL")
		for _, ch := range channels {
			fmt.Fprintf(w, "%s\t%s\t%v\t%s\t%s\n", ch.ID, ch.Kind, ch.Enabled, ch.Name, ch.URL)
		}
		return w.Flush()
	},
}

var notifyAddCmd = &cobra.Command{
	Use:   "add <name> <url>",
	Short: "Register a signed webhook or feishu notification endpoint",
	Args:  cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		svc, closeDB, err := openWorkspace()
		if err != nil {
			return err
		}
		defer closeDB()
		ch, err := svc.Store().SaveNotifyChannel(context.Background(), platform.NotifyChannel{
			Name:    args[0],
			Kind:    notifyKindFlag,
			URL:     args[1],
			Secret:  notifySecretFlag,
			Events:  notifyEventsFlag,
			Enabled: true,
		})
		if err != nil {
			return err
		}
		fmt.Printf("Registered channel %s (%s -> %s)\n", ch.ID, ch.Kind, ch.URL)
		return nil
	},
}

var notifyRemoveCmd = &cobra.Command{
	Use:   "remove <channel-id>",
	Short: "Delete a notification channel",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		svc, closeDB, err := openWorkspace()
		if err != nil {
			return err
		}
		defer closeDB()
		if err := svc.Store().DeleteNotifyChannel(context.Background(), args[0]); err != nil {
			return err
		}
		fmt.Printf("Removed channel %s\n", args[0])
		return nil
	},
}

func initDaemonCmds() {
	daemonCmd.Flags().StringVar(&daemonListenFlag, "listen", "127.0.0.1:8787", "HTTP(S)/WebSocket control server listen address")
	daemonCmd.Flags().StringVar(&daemonTokenFlag, "token", "", "Access token (auto-generated and printed when none is supplied; env PWNTERM_DAEMON_TOKEN)")
	daemonCmd.Flags().BoolVar(&daemonTLSAutoFlag, "tls-auto", false, "Enable TLS 1.3 with an auto-generated persistent ECDSA P-256 certificate")
	daemonCmd.Flags().StringVar(&daemonTLSCertFlag, "tls-cert", "", "Path to TLS server certificate PEM")
	daemonCmd.Flags().StringVar(&daemonTLSKeyFlag, "tls-key", "", "Path to TLS server private key PEM")
	daemonCmd.Flags().StringVar(&daemonTLSClientCAFlag, "tls-client-ca", "", "Optional client CA PEM to enforce mutual TLS (mTLS)")
	daemonCmd.Flags().StringSliceVar(&daemonAllowCIDRFlag, "allow-cidr", nil, "Restrict remote access to specific source IPs/CIDRs (comma-separated)")
	daemonCmd.Flags().StringSliceVar(&daemonCORSOriginFlag, "cors-origin", nil, "Allowed frontend Origin URLs when hosting Web UI separately (e.g. https://panel.example.com)")
	daemonCmd.Flags().BoolVar(&daemonInsecureHTTPFlag, "insecure-allow-http", false, "Allow plain HTTP on non-loopback interfaces (use only behind an encrypted tunnel)")
	daemonCmd.Flags().BoolVar(&daemonDisableWebUpdate, "disable-web-update", false, "Disable one-click self-update from the Web Workspace (env PWNTERM_WEB_UPDATE=0 also disables)")
	daemonCmd.Flags().StringVar(&daemonTGTokenFlag, "telegram-token", "", "Telegram Bot token for long-polling control (env PWNTERM_TELEGRAM_TOKEN)")
	daemonCmd.Flags().StringVar(&daemonTGChatFlag, "telegram-chat", "", "Authorized Telegram chat ID (env PWNTERM_TELEGRAM_CHAT_ID)")
	daemonCmd.Flags().StringVar(&daemonStartTask, "auto-start", "", "optional task ID to start autonomously immediately on boot")

	approvalListCmd.Flags().StringVar(&apvTaskFlag, "task", "", "filter by task id")
	approvalListCmd.Flags().StringVar(&apvStatusFlag, "status", "pending", "filter by status (pending|approved|denied|all)")
	approvalCmd.AddCommand(approvalListCmd, approvalDecideCmd)

	notifyAddCmd.Flags().StringVar(&notifyKindFlag, "kind", "webhook", "webhook or feishu")
	notifyAddCmd.Flags().StringVar(&notifySecretFlag, "secret", "", "optional HMAC-SHA256 signing secret")
	notifyAddCmd.Flags().StringSliceVar(&notifyEventsFlag, "events", []string{"all"}, "subscribed events")
	notifyCmd.AddCommand(notifyListCmd, notifyAddCmd, notifyRemoveCmd)

	hubCmd.Flags().StringVar(&hubListenFlag, "listen", "0.0.0.0:8787", "HTTPS/WebSocket listen address for PwnTerm Hub")
	hubCmd.Flags().StringVar(&hubTokenFlag, "token", "", "Master access token (env PWNTERM_DAEMON_TOKEN)")
	hubCmd.Flags().StringVar(&hubAdminUserFlag, "admin-user", "", "Create or update admin username (env PWNTERM_HUB_ADMIN_USER)")
	hubCmd.Flags().StringVar(&hubAdminPassFlag, "admin-pass", "", "Admin password, min 8 chars (env PWNTERM_HUB_ADMIN_PASS)")
	hubCmd.Flags().StringVar(&hubPublicURLFlag, "public-url", "", "External HTTPS URL advertised in runtime pairing commands")
	hubCmd.Flags().BoolVar(&hubTLSAutoFlag, "tls-auto", true, "Enable TLS 1.3 with auto-generated persistent ECDSA P-256 certificate")
	hubCmd.Flags().StringVar(&hubTLSCertFlag, "tls-cert", "", "Path to TLS server certificate PEM")
	hubCmd.Flags().StringVar(&hubTLSKeyFlag, "tls-key", "", "Path to TLS server private key PEM")
	hubCmd.Flags().StringSliceVar(&hubAllowCIDRFlag, "allow-cidr", nil, "Optional source IP/CIDR allowlist")
	hubCmd.Flags().StringSliceVar(&hubCORSOriginFlag, "cors-origin", nil, "Optional allowed CORS Origin URLs")
	hubCmd.Flags().StringVar(&hubMintRuntimeTok, "mint-runtime-token", "", "Mint a revocable pwn_rt_... runtime connection token on startup with this name")
	hubCmd.Flags().BoolVar(&hubDisableWebUpdate, "disable-web-update", false, "Disable one-click self-update from the Hub Workspace (env PWNTERM_WEB_UPDATE=0 also disables)")

	rootCmd.AddCommand(daemonCmd, hubCmd, steerCmd, approvalCmd, notifyCmd)
}

// webUpdateEnabled resolves the one-click Web update policy. It defaults to
// enabled for standalone daemon/hub operators and can be turned off with the
// --disable-web-update flag or PWNTERM_WEB_UPDATE=0/false.
func webUpdateEnabled(disabled bool) bool {
	if disabled {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("PWNTERM_WEB_UPDATE"))) {
	case "0", "false", "no", "off":
		return false
	}
	return true
}

func runDaemonCmd(cmd *cobra.Command, args []string) error {
	cfg := buildConfig()
	// The long-lived daemon is a live console: resume the most recent durable
	// conversation so /remote shows the same chat the CLI last used. Explicit
	// --session/--fork still override this.
	cfg.ContinueSession = true
	app := cli.NewApp(cfg, version)
	if err := app.Initialize(); err != nil {
		return err
	}
	defer app.Shutdown()
	app.ConnectMCP()

	if app.Platform() == nil {
		return fmt.Errorf("workspace database is required for daemon mode")
	}
	if n, rerr := app.Platform().Store().ReconcileOrphanRuns(context.Background(), time.Now().UTC()); rerr == nil && n > 0 {
		fmt.Fprintf(os.Stderr, "reconciled %d orphaned running run(s) as interrupted\n", n)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	sched := orchestrator.New(orchestrator.Config{
		Cwd:                 app.Config().Cwd,
		Platform:            app.Platform(),
		PluginRegistry:      app.PluginRegistry(),
		SessionManager:      app.SessionManager(),
		Egress:              app.EgressGateway(),
		ModelTargets:        app.ModelTargets,
		ModelTargetsForRole: app.ModelTargetsForRole,
		PerAgentMaxCostUSD:  app.PerAgentMaxCostUSD,
		RetryPolicy:         app.EffectiveRetry,
		ExtraTools:          app.MCPTools,
		ProxyPrecheck:       app.ProxyPermissionPrecheck,
		OnTrace:             app.RecordTrace,
	})

	authToken := strings.TrimSpace(daemonTokenFlag)
	if authToken == "" {
		authToken = strings.TrimSpace(os.Getenv("PWNTERM_DAEMON_TOKEN"))
	}
	generatedToken := false
	if authToken == "" {
		// Loopback daemons are authenticated by default too; otherwise any local
		// browser page could drive the CLI via no-cors POST/DNS rebinding.
		tok, gerr := daemon.GenerateRandomToken()
		if gerr != nil {
			return fmt.Errorf("generate daemon access token: %w", gerr)
		}
		authToken = tok
		generatedToken = true
	}
	tgToken := strings.TrimSpace(daemonTGTokenFlag)
	if tgToken == "" {
		tgToken = strings.TrimSpace(os.Getenv("PWNTERM_TELEGRAM_TOKEN"))
	}
	tgChat := strings.TrimSpace(daemonTGChatFlag)
	if tgChat == "" {
		tgChat = strings.TrimSpace(os.Getenv("PWNTERM_TELEGRAM_CHAT_ID"))
	}

	bridge := notify.NewBridge(notify.Config{
		Platform:       app.Platform(),
		Controller:     sched,
		TelegramToken:  tgToken,
		TelegramChatID: tgChat,
	})
	app.Platform().SetNotifyHook(func(ev platform.NotifyEvent) {
		go bridge.DispatchNotifyEvent(ctx, ev)
	})

	bundleDir, exactCached := daemon.HasCachedWebBundle(version)
	if !exactCached {
		if bestDir, ok := daemon.BestAvailableWebBundle(version); ok {
			bundleDir = bestDir
		} else {
			bundleDir = ""
		}
	}

	layout := storage.Current()
	srv, err := daemon.New(daemon.Config{
		ListenAddr:        daemonListenFlag,
		AuthToken:         authToken,
		WebBundleDir:      bundleDir,
		CookieSecretFile:  filepath.Join(layout.Home, "cookie-secret.hex"),
		Version:           version,
		AllowedCIDRs:      daemonAllowCIDRFlag,
		AllowedOrigins:    daemonCORSOriginFlag,
		TLSCertFile:       daemonTLSCertFlag,
		TLSKeyFile:        daemonTLSKeyFlag,
		TLSAuto:           daemonTLSAutoFlag,
		TLSAutoDir:        layout.Home + "/tls",
		TLSClientCAFile:   daemonTLSClientCAFlag,
		InsecureAllowHTTP: daemonInsecureHTTPFlag,
		UpdateMode:        "restart",
		WebUpdateEnabled:  webUpdateEnabled(daemonDisableWebUpdate),
		OnBeforeRestart: func() {
			app.Shutdown()
			if app.Platform() != nil && app.Platform().Store() != nil {
				_ = app.Platform().Store().Close()
			}
		},
		Platform:        app.Platform(),
		Scheduler:       sched,
		LiveController:  app,
		Egress:          app.EgressGateway(),
		Sessions:        app.SessionManager(),
		NotifyBridge:    bridge,
		InputPrechecker: app,
		Browser:         app.BrowserManager(),
	})
	if err != nil {
		return err
	}
	if !exactCached {
		go func() {
			bgCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
			defer cancel()
			if dir, derr := daemon.EnsureWebBundle(bgCtx, version, nil); derr == nil {
				if srv.SetWebBundleDir(dir) {
					srv.Broadcast(map[string]any{"kind": "ui_bundle_ready", "version": version})
				}
			}
		}()
	}

	fmt.Fprintf(os.Stderr, "PwnTerm v%s Remote Companion Daemon running\n", version)
	fmt.Fprintf(os.Stderr, "  Web Console URL    : %s\n", srv.URL())
	if fp := srv.CertFingerprintSHA256(); fp != "" {
		fmt.Fprintf(os.Stderr, "  TLS 1.3 Cert SHA256: %s\n", fp)
	}
	if dir, meta, ok := daemon.ActiveWebBundle(version); ok {
		if meta.SHA256 != "" {
			fmt.Fprintf(os.Stderr, "  Web Bundle         : v%s sha256=%s (%s)\n", meta.Version, meta.SHA256, dir)
		} else {
			fmt.Fprintf(os.Stderr, "  Web Bundle         : v%s sha256=unverified-upload (%s)\n", meta.Version, dir)
		}
	}
	if generatedToken {
		fmt.Fprintf(os.Stderr, "  Access Token (save): %s\n", authToken)
	} else if authToken != "" {
		fmt.Fprintf(os.Stderr, "  Access Control     : token required + HttpOnly session cookie + brute-force lockout\n")
	}
	if app.EgressGateway() != nil {
		fmt.Fprintf(os.Stderr, "  Egress Scope Proxy : %s (SOCKS5: %s)\n", app.EgressGateway().HTTPProxyURL(), app.EgressGateway().SOCKS5ProxyURL())
	}
	if tgToken != "" && tgChat != "" {
		fmt.Fprintf(os.Stderr, "  Telegram Long-Poll : enabled (chat_id=%s)\n", tgChat)
	}
	if startID := strings.TrimSpace(daemonStartTask); startID != "" {
		go func() {
			time.Sleep(150 * time.Millisecond)
			if err := sched.StartTask(ctx, startID); err != nil {
				fmt.Fprintf(os.Stderr, "[daemon] auto-start %s failed: %v\n", startID, err)
			}
		}()
	}

	return srv.Serve(ctx)
}

func runHubCmd(cmd *cobra.Command, args []string) error {
	cfg := buildConfig()
	app := cli.NewApp(cfg, version)
	if err := app.Initialize(); err != nil {
		return err
	}
	defer app.Shutdown()

	if app.Platform() == nil {
		return fmt.Errorf("workspace database is required for hub mode")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	store := app.Platform().Store()

	adminUser := strings.TrimSpace(hubAdminUserFlag)
	if adminUser == "" {
		adminUser = strings.TrimSpace(os.Getenv("PWNTERM_HUB_ADMIN_USER"))
	}
	adminPass := strings.TrimSpace(hubAdminPassFlag)
	if adminPass == "" {
		adminPass = strings.TrimSpace(os.Getenv("PWNTERM_HUB_ADMIN_PASS"))
	}
	if adminUser != "" && adminPass != "" {
		if _, err := store.UpsertHubUser(ctx, adminUser, adminPass, "admin"); err != nil {
			return fmt.Errorf("configure hub admin user: %w", err)
		}
	}

	authToken := strings.TrimSpace(hubTokenFlag)
	if authToken == "" {
		authToken = strings.TrimSpace(os.Getenv("PWNTERM_DAEMON_TOKEN"))
	}
	generatedToken := false
	if authToken == "" && store.CountHubUsers(ctx) == 0 {
		tok, err := daemon.GenerateRandomToken()
		if err != nil {
			return err
		}
		authToken = tok
		generatedToken = true
	}

	bundleDir, exactCached := daemon.HasCachedWebBundle(version)
	if !exactCached {
		if bestDir, ok := daemon.BestAvailableWebBundle(version); ok {
			bundleDir = bestDir
		} else {
			bundleDir = ""
		}
	}

	sched := orchestrator.New(orchestrator.Config{
		Cwd:                 app.Config().Cwd,
		Platform:            app.Platform(),
		PluginRegistry:      app.PluginRegistry(),
		SessionManager:      app.SessionManager(),
		Egress:              app.EgressGateway(),
		ModelTargets:        app.ModelTargets,
		ModelTargetsForRole: app.ModelTargetsForRole,
		PerAgentMaxCostUSD:  app.PerAgentMaxCostUSD,
		RetryPolicy:         app.EffectiveRetry,
		ExtraTools:          app.MCPTools,
		ProxyPrecheck:       app.ProxyPermissionPrecheck,
		OnTrace:             app.RecordTrace,
	})
	bridge := notify.NewBridge(notify.Config{
		Platform:       app.Platform(),
		Controller:     sched,
		TelegramToken:  strings.TrimSpace(os.Getenv("PWNTERM_TELEGRAM_TOKEN")),
		TelegramChatID: strings.TrimSpace(os.Getenv("PWNTERM_TELEGRAM_CHAT_ID")),
	})
	app.Platform().SetNotifyHook(func(ev platform.NotifyEvent) {
		go bridge.DispatchNotifyEvent(ctx, ev)
	})

	layout := storage.Current()
	srv, err := daemon.New(daemon.Config{
		ListenAddr:       hubListenFlag,
		AuthToken:        authToken,
		HubMode:          true,
		WebBundleDir:     bundleDir,
		CookieSecretFile: filepath.Join(layout.Home, "cookie-secret.hex"),
		Version:          version,
		PublicURL:        strings.TrimSpace(hubPublicURLFlag),
		AllowedCIDRs:     hubAllowCIDRFlag,
		AllowedOrigins:   hubCORSOriginFlag,
		TLSCertFile:      hubTLSCertFlag,
		TLSKeyFile:       hubTLSKeyFlag,
		TLSAuto:          hubTLSAutoFlag && hubTLSCertFlag == "",
		TLSAutoDir:       layout.Home + "/tls",
		UpdateMode:       "restart",
		WebUpdateEnabled: webUpdateEnabled(hubDisableWebUpdate),
		OnBeforeRestart: func() {
			app.Shutdown()
			if app.Platform() != nil && app.Platform().Store() != nil {
				_ = app.Platform().Store().Close()
			}
		},
		Platform:        app.Platform(),
		Scheduler:       sched,
		Egress:          app.EgressGateway(),
		Sessions:        app.SessionManager(),
		NotifyBridge:    bridge,
		InputPrechecker: app,
		Browser:         app.BrowserManager(),
	})
	if err != nil {
		return err
	}
	if !exactCached {
		go func() {
			bgCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
			defer cancel()
			if dir, derr := daemon.EnsureWebBundle(bgCtx, version, nil); derr == nil {
				if srv.SetWebBundleDir(dir) {
					srv.Broadcast(map[string]any{"kind": "ui_bundle_ready", "version": version})
				}
			}
		}()
	}

	pubURL := strings.TrimSpace(hubPublicURLFlag)
	if pubURL == "" {
		pubURL = srv.URL()
	}
	fmt.Fprintf(os.Stderr, "PwnTerm Hub v%s running (Kanban + Asset/Evidence Vault + Reverse Runtime Hub)\n", version)
	fmt.Fprintf(os.Stderr, "  Workspace URL      : %s\n", pubURL)
	if fp := srv.CertFingerprintSHA256(); fp != "" {
		fmt.Fprintf(os.Stderr, "  TLS 1.3 Cert SHA256: %s\n", fp)
	}
	if dir, meta, ok := daemon.ActiveWebBundle(version); ok {
		if meta.SHA256 != "" {
			fmt.Fprintf(os.Stderr, "  Web Bundle         : v%s sha256=%s (%s)\n", meta.Version, meta.SHA256, dir)
		} else {
			fmt.Fprintf(os.Stderr, "  Web Bundle         : v%s sha256=unverified-upload (%s)\n", meta.Version, dir)
		}
	}
	if adminUser != "" && adminPass != "" {
		fmt.Fprintf(os.Stderr, "  Admin Account      : %s (PBKDF2-SHA256 password login enabled)\n", adminUser)
	}
	if generatedToken {
		fmt.Fprintf(os.Stderr, "  Access Token (save): %s\n", authToken)
	}
	if mintName := strings.TrimSpace(hubMintRuntimeTok); mintName != "" {
		runtimeID := platform.NewID("rt")
		if _, plain, merr := store.CreateHubRuntimeToken(ctx, mintName, runtimeID); merr != nil {
			fmt.Fprintf(os.Stderr, "  Runtime Token Mint : failed (%v)\n", merr)
		} else {
			pinArg := ""
			if fp := srv.CertFingerprintSHA256(); fp != "" {
				pinArg = " --pin " + fp
			}
			fmt.Fprintf(os.Stderr, "  CLI Connect Cmd    : /remote connect %s %s --runtime-id %s%s\n", pubURL, plain, runtimeID, pinArg)
		}
	}

	return srv.Serve(ctx)
}
