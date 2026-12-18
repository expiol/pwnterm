package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/expiol/pwnterm/internal/drone"
)

func newDroneCommand() *cobra.Command {
	var (
		stdio      bool
		connect    string
		tokenStdin bool
		id         string
		name       string
		role       string
		tags       string
		pin        string
		ephemeral  bool
		cwd        string
	)
	cmd := &cobra.Command{
		Use:   "drone",
		Short: "Run a stateless, zero-credential edge worker (no LLM keys, no DB)",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg := drone.Config{
				ID:               id,
				Name:             name,
				Role:             role,
				Stdio:            stdio,
				ConnectURL:       connect,
				PinnedCertSHA256: pin,
				Cwd:              cwd,
				Ephemeral:        ephemeral,
			}
			if tags != "" {
				for _, t := range strings.Split(tags, ",") {
					if v := strings.TrimSpace(t); v != "" {
						cfg.Tags = append(cfg.Tags, v)
					}
				}
			}
			if !stdio && strings.TrimSpace(connect) == "" {
				return fmt.Errorf("drone requires --stdio or --connect")
			}
			if !stdio {
				cfg.Token = strings.TrimSpace(os.Getenv("PWNTERM_RUNTIME_TOKEN"))
				if tokenStdin {
					rd := bufio.NewReader(os.Stdin)
					line, _ := rd.ReadString('\n')
					if v := strings.TrimSpace(line); v != "" {
						cfg.Token = v
					}
				}
				if cfg.Token == "" {
					return fmt.Errorf("drone --connect requires a token via --token-stdin or PWNTERM_RUNTIME_TOKEN")
				}
			}

			d, err := drone.New(cfg)
			if err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return d.Run(ctx)
		},
	}
	cmd.Flags().BoolVar(&stdio, "stdio", false, "Serve frames over stdin/stdout (zero open ports; used by SSH supervision)")
	cmd.Flags().StringVar(&connect, "connect", "", "Coordinator URL to dial, e.g. wss://hub:8787 or http://127.0.0.1:8787")
	cmd.Flags().BoolVar(&tokenStdin, "token-stdin", false, "Read the pwn_rt_ token from stdin (never pass --token in argv)")
	cmd.Flags().StringVar(&id, "id", "", "Stable runtime ID (default: rt_<hostname>)")
	cmd.Flags().StringVar(&name, "name", "", "Display name (default: hostname)")
	cmd.Flags().StringVar(&role, "role", "auto", "Role: recon | verify | relay | oob | worker (auto infers from tools)")
	cmd.Flags().StringVar(&tags, "tags", "", "Comma-separated node tags")
	cmd.Flags().StringVar(&pin, "pin", "", "TLS SHA-256 fingerprint pin for the Coordinator (self-signed)")
	cmd.Flags().StringVar(&pin, "insecure-tls-pin", "", "Alias for --pin")
	cmd.Flags().BoolVar(&ephemeral, "ephemeral", false, "Single-session: do not auto-reconnect")
	cmd.Flags().StringVar(&cwd, "cwd", "", "Working directory for exec/session commands")
	return cmd
}
