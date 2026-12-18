package daemon

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/drone"
	"github.com/expiol/pwnterm/internal/fleet"
)

// TestSSHHelperProcess is not a normal test. The fake ssh executable below
// invokes this test binary as a child; it speaks the same stdio drone protocol
// as a real remote `pwnterm drone --stdio` process.
func TestSSHHelperProcess(t *testing.T) {
	if os.Getenv("PWNTERM_TEST_SSH_HELPER") != "1" {
		return
	}

	var args []string
	for i, arg := range os.Args {
		if arg == "--" {
			args = os.Args[i+1:]
			break
		}
	}
	joined := strings.Join(args, " ")
	if strings.Contains(joined, "uname -s -m") {
		fmt.Println("Linux x86_64")
		os.Exit(0)
	}
	if !strings.Contains(joined, "drone --stdio") {
		fmt.Fprintf(os.Stderr, "unexpected fake ssh command: %s\n", joined)
		os.Exit(2)
	}

	id, name, role := "", "helper-node", "worker"
	for i, arg := range args {
		if i+1 >= len(args) {
			continue
		}
		switch arg {
		case "--id":
			id = args[i+1]
		case "--name":
			name = args[i+1]
		case "--role":
			role = args[i+1]
		}
	}
	if id == "" {
		fmt.Fprintln(os.Stderr, "fake ssh helper: missing --id")
		os.Exit(2)
	}

	d, err := drone.New(drone.Config{
		ID:     id,
		Name:   name,
		Role:   role,
		Stdio:  true,
		Reader: os.Stdin,
		Writer: os.Stdout,
		Closer: os.Stdin,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := d.Run(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

func TestSSHNodeSupervisorOutlivesEnrollmentContext(t *testing.T) {
	srv, _, _, _ := newFleetServer(t)

	dir := t.TempDir()
	script := filepath.Join(dir, "fake-ssh")
	content := "#!/bin/sh\n" +
		"export PWNTERM_TEST_SSH_HELPER=1\n" +
		"exec \"$PWNTERM_TEST_BIN\" -test.run '^TestSSHHelperProcess$' -- \"$@\"\n"
	if err := os.WriteFile(script, []byte(content), 0o700); err != nil {
		t.Fatalf("write fake ssh: %v", err)
	}
	t.Setenv("PWNTERM_TEST_BIN", os.Args[0])
	oldSSH := sshBin
	sshBin = script
	t.Cleanup(func() { sshBin = oldSSH })

	const id = "rt_ssh_supervisor_lifetime"
	ctx, cancel := context.WithCancel(context.Background())
	node, err := srv.Fleet().AddSSHNode(ctx, fleet.SSHNodeAddRequest{
		ID:         id,
		Name:       "ctx-node",
		Target:     "ubuntu@test.invalid",
		Role:       "recon",
		RemoteBin:  "/tmp/fake-pwnterm",
		AutoUpload: false,
	})
	if err != nil {
		cancel()
		t.Fatalf("AddSSHNode: %v", err)
	}
	if node.ID != id {
		cancel()
		t.Fatalf("node.ID = %q, want %q", node.ID, id)
	}
	if !srv.runtimeHub.IsOnline(id) {
		cancel()
		t.Fatalf("node did not come online during enrollment")
	}
	t.Cleanup(func() {
		_ = srv.Fleet().RemoveNode(context.Background(), id)
	})

	// A tool/HTTP request context is cancelled as soon as enrollment returns.
	// The supervised ssh child must remain alive for the server lifetime.
	cancel()
	time.Sleep(500 * time.Millisecond)
	if !srv.runtimeHub.IsOnline(id) {
		t.Fatalf("SSH node went offline when the enrollment context was cancelled")
	}
}
