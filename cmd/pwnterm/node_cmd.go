package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/expiol/pwnterm/internal/fleet"
)

func newNodeCommand() *cobra.Command {
	node := &cobra.Command{
		Use:   "node",
		Short: "Manage distributed drone nodes enrolled with the local Coordinator",
	}
	node.AddCommand(newNodeListCmd())
	node.AddCommand(newNodeAddCmd())
	node.AddCommand(newNodeRemoveCmd())
	node.AddCommand(newNodeRelayCmd())
	return node
}

func nodeHubFlag(cmd *cobra.Command, hub *string) {
	cmd.Flags().StringVar(hub, "hub", "", "Coordinator base URL (default http://127.0.0.1:8787)")
}

func nodeTokenFlag(cmd *cobra.Command, tok *string) {
	cmd.Flags().StringVar(tok, "token", "", "Coordinator access token (default PWNTERM_DAEMON_TOKEN)")
}

func nodeAuth(cmd *cobra.Command, hub, tok string) (string, string, error) {
	if hub == "" {
		hub = os.Getenv("PWNTERM_HUB_URL")
	}
	if hub == "" {
		hub = "http://127.0.0.1:8787"
	}
	if tok == "" {
		tok = os.Getenv("PWNTERM_DAEMON_TOKEN")
	}
	return strings.TrimRight(hub, "/"), strings.TrimSpace(tok), nil
}

func nodeAPI(cmd *cobra.Command, hub, tok, method, path string, body any) (map[string]any, error) {
	hub, tok, err := nodeAuth(cmd, hub, tok)
	if err != nil {
		return nil, err
	}
	var reader io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, hub+path, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	if resp.StatusCode >= 300 {
		msg := ""
		if out != nil && out["error"] != nil {
			msg = fmt.Sprintf("%v", out["error"])
		}
		if msg == "" {
			msg = strings.TrimSpace(string(raw))
		}
		return out, fmt.Errorf("HTTP %d: %s", resp.StatusCode, msg)
	}
	return out, nil
}

func newNodeListCmd() *cobra.Command {
	var hub, tok string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List enrolled nodes",
		RunE: func(cmd *cobra.Command, args []string) error {
			out, err := nodeAPI(cmd, hub, tok, http.MethodGet, "/api/v1/fleet/nodes", nil)
			if err != nil {
				return err
			}
			nodes, _ := out["nodes"].([]any)
			w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "ID\tNAME\tROLE\tSTATUS\tTRANSPORT\tEGRESS IP\tTOOLS")
			for _, raw := range nodes {
				m, _ := raw.(map[string]any)
				tools, _ := m["tools"].([]any)
				fmt.Fprintf(w, "%v\t%v\t%v\t%v\t%v\t%v\t%v\n",
					m["id"], m["name"], m["role"], m["status"], m["transport"], m["egressIp"], len(tools))
			}
			return w.Flush()
		},
	}
	nodeHubFlag(cmd, &hub)
	nodeTokenFlag(cmd, &tok)
	return cmd
}

func newNodeAddCmd() *cobra.Command {
	var (
		hub, tok     string
		name         string
		role         string
		port         int
		identityFile string
		ephemeral    bool
		noUpload     bool
	)
	cmd := &cobra.Command{
		Use:   "add <user@host>",
		Short: "Enroll a remote host as a supervised drone over SSH",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			req := fleet.SSHNodeAddRequest{
				Target:        args[0],
				Name:          name,
				Role:          role,
				Port:          port,
				IdentityFile:  identityFile,
				Ephemeral:     ephemeral,
				AutoUpload:    !noUpload,
				DisableUpload: noUpload,
			}
			out, err := nodeAPI(cmd, hub, tok, http.MethodPost, "/api/v1/fleet/nodes", map[string]any{"action": "add_ssh", "ssh": req})
			if err != nil {
				return err
			}
			node, _ := out["node"].(map[string]any)
			fmt.Printf("✓ Enrolled node %v (%v) role=%v transport=%v\n", node["id"], node["name"], node["role"], node["transport"])
			return nil
		},
	}
	nodeHubFlag(cmd, &hub)
	nodeTokenFlag(cmd, &tok)
	cmd.Flags().StringVar(&name, "name", "", "Display name")
	cmd.Flags().StringVar(&role, "role", "auto", "Role: recon | verify | relay | oob | worker")
	// Do not use -p here: the root command reserves -p for --print, and Cobra
	// panics while merging the persistent flag into this subcommand.
	cmd.Flags().IntVar(&port, "port", 0, "SSH port (default 22)")
	cmd.Flags().StringVarP(&identityFile, "identity", "i", "", "SSH identity file")
	cmd.Flags().BoolVar(&ephemeral, "ephemeral", false, "Upload into /tmp and clean up on disconnect")
	cmd.Flags().BoolVar(&noUpload, "no-upload", false, "Do not upload a binary; assume pwnterm is already installed")
	return cmd
}

func newNodeRemoveCmd() *cobra.Command {
	var hub, tok string
	cmd := &cobra.Command{
		Use:   "remove <node>",
		Short: "Remove a node (disconnect, revoke token, delete record)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, err := nodeAPI(cmd, hub, tok, http.MethodDelete, "/api/v1/fleet/nodes/"+args[0], nil)
			if err != nil {
				return err
			}
			fmt.Printf("✓ Removed node %s\n", args[0])
			return nil
		},
	}
	nodeHubFlag(cmd, &hub)
	nodeTokenFlag(cmd, &tok)
	return cmd
}

func newNodeRelayCmd() *cobra.Command {
	var hub, tok string
	cmd := &cobra.Command{
		Use:   "relay <node> <via|none>",
		Short: "Set (or clear) a node's default relay/pivot",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			via := args[1]
			if strings.EqualFold(via, "none") {
				via = ""
			}
			_, err := nodeAPI(cmd, hub, tok, http.MethodPost, "/api/v1/fleet/nodes/"+args[0]+"/relay", map[string]any{"via": via})
			if err != nil {
				return err
			}
			fmt.Printf("✓ Relay for %s set to %s\n", args[0], args[1])
			return nil
		},
	}
	nodeHubFlag(cmd, &hub)
	nodeTokenFlag(cmd, &tok)
	return cmd
}
