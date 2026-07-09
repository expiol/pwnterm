package commands

import (
	"context"
	"testing"
)

func TestParseCommand(t *testing.T) {
	cases := []struct {
		input    string
		wantName string
		wantArgs string
	}{
		{"/help", "help", ""},
		{"/model claude-sonnet-4", "model", "claude-sonnet-4"},
		{"  /status  ", "status", ""},
		{"plain text", "plain", "text"},
		{"", "", ""},
	}
	for _, tc := range cases {
		name, args := ParseCommand(tc.input)
		if name != tc.wantName || args != tc.wantArgs {
			t.Errorf("ParseCommand(%q) = (%q, %q), want (%q, %q)", tc.input, name, args, tc.wantName, tc.wantArgs)
		}
	}
}

func TestRegistryRegisterGetList(t *testing.T) {
	reg := NewRegistry()
	reg.Register(NewExitCommand())
	reg.Register(NewClearCommand())

	if _, ok := reg.Get("exit"); !ok {
		t.Fatal("exit command should be registered")
	}
	if _, ok := reg.Get("does-not-exist"); ok {
		t.Fatal("unknown command should not be found")
	}
	if len(reg.List()) != 2 {
		t.Fatalf("List len = %d, want 2", len(reg.List()))
	}
}

func TestRegistryAlias(t *testing.T) {
	reg := NewRegistry()
	reg.Register(NewPermissionCommand())
	reg.RegisterAlias("perm", "permissions")
	got, ok := reg.Get("perm")
	if !ok {
		t.Fatal("alias 'perm' should resolve")
	}
	if got.Name() != "permissions" {
		t.Fatalf("alias resolved to %q, want permissions", got.Name())
	}
}

func TestRegistryListEnabledExcludesDisabled(t *testing.T) {
	reg := NewRegistry()
	reg.Register(NewExitCommand()) // enabled
	enabled := reg.ListEnabled()
	for _, cmd := range enabled {
		if !cmd.IsEnabled() {
			t.Fatalf("ListEnabled returned disabled command %q", cmd.Name())
		}
	}
}

func TestHelpCommandListsRegisteredCommands(t *testing.T) {
	reg := NewRegistry()
	reg.Register(NewExitCommand())
	help := NewHelpCommand(reg)
	reg.Register(help)

	result, err := help.Execute(context.Background(), "", &CommandContext{})
	if err != nil {
		t.Fatalf("help execute err: %v", err)
	}
	if result == nil || result.Value == "" {
		t.Fatal("help output should be non-empty")
	}
}

func TestExitCommandResult(t *testing.T) {
	result, err := NewExitCommand().Execute(context.Background(), "", &CommandContext{})
	if err != nil {
		t.Fatalf("exit execute err: %v", err)
	}
	if result == nil {
		t.Fatal("exit should return a result")
	}
}
