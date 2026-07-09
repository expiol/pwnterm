package utils

import "testing"

func prefixValue(t *testing.T, command string) string {
	t.Helper()
	result, err := GetCommandPrefixStatic(command)
	if err != nil {
		t.Fatalf("GetCommandPrefixStatic(%q) err: %v", command, err)
	}
	if result == nil || result.CommandPrefix == nil {
		return ""
	}
	return *result.CommandPrefix
}

func TestParseCommandStaticSplitsOnControlOperators(t *testing.T) {
	// ParseCommandStatic segments by control operators (&&, ||, ;) and filters
	// the operators themselves out, leaving the individual command segments.
	parts, err := ParseCommandStatic("ls -la && pwd")
	if err != nil {
		t.Fatalf("ParseCommandStatic err: %v", err)
	}
	if len(parts) != 2 {
		t.Fatalf("parts = %#v, want 2 segments", parts)
	}
	if parts[0] != "ls -la" || parts[1] != "pwd" {
		t.Fatalf("parts = %#v, want [\"ls -la\" \"pwd\"]", parts)
	}
}

func TestGetCommandPrefixStaticSimpleCommand(t *testing.T) {
	// A plain command's prefix should include the base command name.
	got := prefixValue(t, "ls -la")
	if got == "" {
		t.Fatal("expected a non-empty prefix for 'ls -la'")
	}
}

func TestGetCommandPrefixStaticEmptyCommand(t *testing.T) {
	result, err := GetCommandPrefixStatic("")
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if result == nil {
		t.Fatal("result should not be nil for empty command")
	}
	if result.CommandPrefix != nil {
		t.Fatalf("empty command prefix = %q, want nil", *result.CommandPrefix)
	}
}

func TestGetCommandPrefixStaticRecursionGuard(t *testing.T) {
	// Excessive recursion depth returns (nil, nil) rather than looping.
	result, err := GetCommandPrefixStatic("ls", 11)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if result != nil {
		t.Fatalf("deep recursion result = %+v, want nil", result)
	}
}

func TestGetCompoundCommandPrefixesStatic(t *testing.T) {
	prefixes, err := GetCompoundCommandPrefixesStatic("ls && pwd")
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if len(prefixes) == 0 {
		t.Fatal("expected prefixes for a compound command")
	}
}

func TestClearCommandPrefixCachesIsSafe(t *testing.T) {
	// Should not panic and should leave subsequent lookups working.
	ClearCommandPrefixCaches()
	if got := prefixValue(t, "cat file"); got == "" {
		t.Fatal("prefix lookup after cache clear returned empty")
	}
}
