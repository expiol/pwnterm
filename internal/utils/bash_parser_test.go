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
