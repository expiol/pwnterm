package utils

import (
	"reflect"
	"testing"
)

func TestSplitCommandWithOperators(t *testing.T) {
	parts := SplitCommandWithOperators("ls -la && pwd || echo fail")
	// The operators are preserved as their own tokens between segments.
	joined := FilterControlOperators(parts)
	want := []string{"ls -la", "pwd", "echo fail"}
	if !reflect.DeepEqual(joined, want) {
		t.Fatalf("FilterControlOperators = %#v, want %#v", joined, want)
	}
}

func TestFilterControlOperatorsRemovesOperators(t *testing.T) {
	in := []string{"ls", "&&", "pwd", ";", "echo hi", "||"}
	got := FilterControlOperators(in)
	want := []string{"ls", "pwd", "echo hi"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("FilterControlOperators = %#v, want %#v", got, want)
	}
}

func TestSplitCommandSingleSegment(t *testing.T) {
	parts := SplitCommandWithOperators("echo hello")
	got := FilterControlOperators(parts)
	if len(got) != 1 || got[0] != "echo hello" {
		t.Fatalf("single command = %#v, want [\"echo hello\"]", got)
	}
}

func TestIsHelpCommand(t *testing.T) {
	if !IsHelpCommand("ls --help") {
		t.Error("ls --help should be a help command")
	}
	if !IsHelpCommand("git --help") {
		t.Error("git --help should be a help command")
	}
	if IsHelpCommand("ls -la") {
		t.Error("ls -la is not a help command")
	}
	if IsHelpCommand(`echo "--help"`) {
		t.Error("quoted --help should be rejected")
	}
	if IsHelpCommand("rm -rf / --help") {
		t.Error("command with dangerous non-help flags should be rejected")
	}
}

func TestExtractOutputRedirections(t *testing.T) {
	cmd, redirs, dangerous := ExtractOutputRedirections("echo hi > out.txt")
	if len(redirs) != 1 {
		t.Fatalf("redirections = %#v, want 1", redirs)
	}
	if redirs[0].Operator != ">" || redirs[0].Target != "out.txt" {
		t.Fatalf("redirection = %+v, want > out.txt", redirs[0])
	}
	_ = dangerous
	if cmd == "" {
		t.Fatal("command without redirections should be non-empty")
	}
}

func TestExtractOutputRedirectionsAppend(t *testing.T) {
	_, redirs, _ := ExtractOutputRedirections("echo hi >> log.txt")
	if len(redirs) != 1 || redirs[0].Operator != ">>" {
		t.Fatalf("append redirection = %#v, want >>", redirs)
	}
}

func TestExtractHeredocsHandlesQuotedAndUnquotedDelimitersWithoutPanic(t *testing.T) {
	cases := []struct {
		name string
		cmd  string
	}{
		{
			name: "single-quoted python heredoc",
			cmd:  "cd /tmp && python3 - <<'PY'\nimport urllib.request\nx = 1 << 8\nprint(x)\nPY",
		},
		{
			name: "double-quoted heredoc with dash",
			cmd:  "cat <<-\"EOF\" > hosts.txt\n\tpat.bot\n\twww.pat.bot\n\tEOF",
		},
		{
			name: "two sequential quoted heredocs",
			cmd:  "cat <<'EOF1' > a.txt\nalpha\nEOF1\ncat <<'EOF2' > b.txt\nbeta\nEOF2",
		},
		{
			name: "mismatched quote heredoc ignored safely",
			cmd:  "cat <<'EOF\" > a.txt\nalpha\nEOF",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parts := SplitCommandWithOperators(tc.cmd)
			if len(parts) == 0 {
				t.Fatalf("SplitCommandWithOperators(%q) returned empty", tc.cmd)
			}
			res := BashCommandIsSafe(tc.cmd)
			if res.Behavior == "" {
				t.Fatalf("BashCommandIsSafe(%q) returned empty behavior", tc.cmd)
			}
		})
	}
}

func TestValidateWrapperCommandsStopsAtWrappedCommand(t *testing.T) {
	safeCommands := []string{
		"cd /Users/yanghong/.pwnterm/scratchpad && timeout 180 /Users/yanghong/go/bin/subfinder -d pat.bot -silent 2>&1 | head -80",
		"timeout -k 5 60 httpx -l hosts.txt -status-code -title -json",
		"timeout --kill-after=5s --signal=TERM 30 naabu -host pat.bot -p 80,443",
		"env FOO=1 BAR=2 curl -sS -D - https://pat.bot/",
		"stdbuf -oL subfinder -d pat.bot -silent",
	}
	for _, cmd := range safeCommands {
		res := BashCommandIsSafe(cmd)
		if res.Behavior != "allow" {
			t.Fatalf("BashCommandIsSafe(%q) = %+v, want allow (no wrapper flag false-positive)", cmd, res)
		}
	}

	unsafeWrapperCommands := []string{
		"timeout --bogus-flag 30 ls",
		"timeout -z 30 ls",
		"env -S 'sh -c id'",
		"stdbuf -x ls",
	}
	for _, cmd := range unsafeWrapperCommands {
		res := BashCommandIsSafe(cmd)
		if res.Behavior != "ask" {
			t.Fatalf("BashCommandIsSafe(%q) = %+v, want ask", cmd, res)
		}
	}
}
