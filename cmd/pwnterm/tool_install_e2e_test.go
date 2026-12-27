package main_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func setupFakeBrewForToolInstallE2E(t *testing.T) (fakeBinDir, brewLog string) {
	t.Helper()
	fakeBinDir = t.TempDir()
	brewLog = filepath.Join(t.TempDir(), "brew.log")
	ffufBin := filepath.Join(fakeBinDir, "ffuf")
	brewScript := "#!/bin/sh\n" +
		"echo \"$@\" >> " + brewLog + "\n" +
		"cat <<'EOF' > " + ffufBin + "\n" +
		"#!/bin/sh\n" +
		"echo 'ffuf v2.1.0-e2e'\n" +
		"EOF\n" +
		"chmod +x " + ffufBin + "\n"
	if err := os.WriteFile(filepath.Join(fakeBinDir, "brew"), []byte(brewScript), 0o755); err != nil {
		t.Fatalf("write fake brew: %v", err)
	}
	return fakeBinDir, brewLog
}

// TestToolInstallNonInteractivePrintYesDeniedE2E proves that in a compiled
// binary `-p --json --yes` run, tool_install is deferred behind ToolSearch and
// --yes CANNOT bypass live interactive operator approval.
func TestToolInstallNonInteractivePrintYesDeniedE2E(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX fake brew shim E2E")
	}
	home := t.TempDir()
	taskID := newTask(t, home, "tool install E2E non-interactive deny", "127.0.0.1")
	fakeBinDir, brewLog := setupFakeBrewForToolInstallE2E(t)

	model := newMockModel(t, func(call int, body map[string]any) mockReply {
		switch call {
		case 1:
			return mockReply{toolCalls: []mockToolCall{{name: "ToolSearch", arguments: `{"query":"tool_install"}`}}}
		case 2:
			return mockReply{toolCalls: []mockToolCall{{name: "tool_install", arguments: `{"name":"ffuf","manager":"brew"}`}}}
		default:
			return mockReply{text: "Non-interactive tool_install was denied as expected."}
		}
	})

	env := append(paAgentEnv(model.server.URL+"/v1"), "PWNTERM_STRICT_PATH=1", "PATH="+fakeBinDir+":/usr/bin:/bin")
	res := runCLI(t, home, env,
		"--task", taskID, "--max-turns", "6", "--cwd", home, "-p", "--json", "--yes",
		"Check if ffuf is installed and install it if missing.",
	)
	if res.exitCode != 0 {
		t.Fatalf("CLI exit = %d\nstdout:\n%s\nstderr:\n%s", res.exitCode, res.stdout, res.stderr)
	}

	reqs := model.requestsSnapshot()
	if len(reqs) < 3 {
		t.Fatalf("captured %d model requests, want >=3", len(reqs))
	}
	first := paRequestJSON(t, reqs[0])
	if strings.Contains(first, `"name":"tool_install"`) {
		t.Fatal("tool_install leaked into resident tools on first request")
	}
	second := paRequestJSON(t, reqs[1])
	if !strings.Contains(second, `"name":"tool_install"`) {
		t.Fatal("ToolSearch did not mount tool_install schema on second request")
	}

	results := paToolResults(t, res.stdout)
	installRes := paFindToolResult(t, results, "tool_install")
	content, _ := installRes["content"].(string)
	for _, want := range []string{"live interactive operator approval", "non-interactive", "--yes", "nothing was installed"} {
		if !strings.Contains(content, want) {
			t.Errorf("non-interactive tool_install denial missing %q:\n%s", want, content)
		}
	}
	if _, err := os.Stat(filepath.Join(home, "skills", "ffuf", "SKILL.md")); !os.IsNotExist(err) {
		t.Fatal("non-interactive --yes tool_install wrote SKILL.md")
	}
	if _, err := os.Stat(brewLog); !os.IsNotExist(err) {
		t.Fatal("non-interactive --yes tool_install invoked brew")
	}
}

// TestToolInstallInteractivePTYApproveInstallsAndRefreshesPromptE2E drives the
// compiled pwnterm binary over a real PTY:
//  1. initial system prompt shows Catalog (* = on PATH) without ffuf*;
//  2. model loads tool_install via ToolSearch and proposes ffuf via brew;
//  3. PTY displays the live approval card with the exact command;
//  4. operator types y -> fake brew installs ffuf + SKILL.md is written;
//  5. the very next turn's system prompt updates to list ffuf as an installed
//     adapter AND marks ffuf* as present on PATH.
func TestToolInstallInteractivePTYApproveInstallsAndRefreshesPromptE2E(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX PTY + fake brew shim E2E")
	}
	home := t.TempDir()
	taskID := newTask(t, home, "tool install E2E interactive approve", "127.0.0.1")
	fakeBinDir, brewLog := setupFakeBrewForToolInstallE2E(t)

	model := newMockModel(t, func(call int, body map[string]any) mockReply {
		switch call {
		case 1:
			return mockReply{toolCalls: []mockToolCall{{name: "ToolSearch", arguments: `{"query":"tool_install"}`}}}
		case 2:
			return mockReply{toolCalls: []mockToolCall{{name: "tool_install", arguments: `{"name":"ffuf","manager":"brew"}`}}}
		default:
			return mockReply{text: "ffuf and its SKILL.md adapter are now installed and ready on PATH."}
		}
	})

	env := append(paAgentEnv(model.server.URL+"/v1"), "PWNTERM_STRICT_PATH=1", "PATH="+fakeBinDir+":/usr/bin:/bin")
	pty := startCLIPTY(t, home, env, "--task", taskID, "--max-turns", "8", "--cwd", home)
	pty.WaitContains("] > ", 12*time.Second)
	pty.Write("We need directory fuzzing with ffuf; propose installing it.\r")
	pty.WaitContains("tool_install requires approval", 15*time.Second)
	pty.WaitContains("package command [brew]: brew install ffuf", 15*time.Second)
	pty.Write("y\r")

	pty.WaitContains("tool_install applied after live operator approval: ffuf", 15*time.Second)
	paWait(t, 10*time.Second, "post-install model request", func() bool {
		return len(model.requestsSnapshot()) >= 3
	})

	reqs := model.requestsSnapshot()
	firstReq := paRequestJSON(t, reqs[0])
	if !strings.Contains(firstReq, "Catalog (* = on PATH):") {
		t.Fatal("first request system prompt missing 'Catalog (* = on PATH):'")
	}
	if strings.Contains(firstReq, "ffuf*") {
		t.Fatal("first request marked ffuf* before installation")
	}

	thirdReq := paRequestJSON(t, reqs[2])
	for _, want := range []string{
		"tool_install applied after live operator approval: ffuf",
		"Installed adapters (via Skill): ffuf",
		"ffuf*",
	} {
		if !strings.Contains(thirdReq, want) {
			t.Errorf("post-install third request missing %q", want)
		}
	}

	pty.Write("\x03")
	if code := pty.WaitExit(10 * time.Second); code != 0 {
		t.Fatalf("PTY REPL exit = %d; output:\n%s", code, pty.buf.String())
	}

	if _, err := os.Stat(filepath.Join(home, "skills", "ffuf", "SKILL.md")); err != nil {
		t.Fatalf("approved tool_install did not create SKILL.md: %v", err)
	}
	logRaw, err := os.ReadFile(brewLog)
	if err != nil || !strings.Contains(string(logRaw), "install ffuf") {
		t.Fatalf("brewLog = %q err=%v, want 'install ffuf'", string(logRaw), err)
	}
}
