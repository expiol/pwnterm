package cli

import (
	"context"
	"os/exec"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/constants"
)

func TestCloudDeployVersionUsesReleasedSemver(t *testing.T) {
	got, err := cloudDeployVersion("v1.2.3")
	if err != nil || got != "1.2.3" {
		t.Fatalf("cloudDeployVersion(v1.2.3) = %q, %v; want 1.2.3", got, err)
	}
	for _, unsafe := range []string{"", "dev", "1.1.3-3-ga146dae", "1.2.3;id", "../1.2.3"} {
		got, err := cloudDeployVersion(unsafe)
		if err != nil {
			t.Fatalf("cloudDeployVersion(%q) returned error: %v", unsafe, err)
		}
		if got != constants.Version {
			t.Fatalf("cloudDeployVersion(%q) = %q; want fallback %q", unsafe, got, constants.Version)
		}
	}
}

func TestCloudDeployRejectsShellInjectionPayloads(t *testing.T) {
	if err := validateCloudAdminPassword("Pwn_0123456789abc"); err != nil {
		t.Fatalf("valid admin password rejected: %v", err)
	}
	for _, pass := range []string{
		"short",
		"Pwn_12345678\nEOF\nid",
		"Pwn_12345678;id",
		"Pwn_12345678$(id)",
		"Pwn_12345678'",
		"Pwn_12345678\"",
	} {
		if err := validateCloudAdminPassword(pass); err == nil {
			t.Fatalf("unsafe admin password accepted: %q", pass)
		}
	}
}

func TestCloudDeployRejectsUnsafePublicHost(t *testing.T) {
	for _, host := range []string{"203.0.113.10", "board.example.com", "2001:db8::1"} {
		if err := validateCloudPublicHost(host); err != nil {
			t.Fatalf("valid public host %q rejected: %v", host, err)
		}
	}
	for _, host := range []string{"", "evil.example;id", "bad_host.example", "-bad.example", "bad-.example", "a..example", "board.example:8787", "board.example/path", "bad`example"} {
		if err := validateCloudPublicHost(host); err == nil {
			t.Fatalf("unsafe public host accepted: %q", host)
		}
	}
}

func TestCloudDeployFunctionRejectsUnsafeInputsBeforeConfirmation(t *testing.T) {
	app := &App{}
	if _, err := app.deployCloudHub(context.Background(), CloudDeploySpec{
		SSHTarget: "root@203.0.113.10",
		AdminPass: "Pwn_12345678\nEOF\nid",
	}); err == nil {
		t.Fatal("deployCloudHub accepted a newline/heredoc injection in the admin password")
	}
	if _, err := app.deployCloudHub(context.Background(), CloudDeploySpec{
		SSHTarget: "root@203.0.113.10",
		Domain:    "board.example;id",
	}); err == nil {
		t.Fatal("deployCloudHub accepted shell metacharacters in cloud_domain")
	}
}

func TestCloudDeployScriptIsPinnedAndChecksumVerified(t *testing.T) {
	script := buildCloudHubDeployScript("1.2.3", "admin", "Pwn_0123456789abc", "https://203.0.113.10:8787", "operator-laptop", 8787)
	for _, want := range []string{
		"releases/download/v1.2.3",
		"checksums.txt",
		"sha256sum",
		"--proto '=https'",
		"UMask=0077",
		"PWNTERM_HUB_HEALTH",
		"bundle-meta.json",
		"WEBSHA=",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("deploy script missing %q", want)
		}
	}
	if strings.Contains(script, "releases/latest") {
		t.Fatal("deploy script still downloads the mutable latest release")
	}
	// The local CLI must not pass a master token to the remote host; the script
	// generates it server-side and only prints the minted pwn_rt_ runtime token.
	if strings.Contains(script, "master_token") {
		t.Fatal("deploy script still receives a local master token")
	}
	if bash, err := exec.LookPath("bash"); err == nil {
		if out, err := exec.Command(bash, "-n", "-c", script).CombinedOutput(); err != nil {
			t.Fatalf("deploy script failed bash syntax check: %v\n%s", err, out)
		}
	}
}
