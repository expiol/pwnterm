package utils

import "testing"

func TestQuote(t *testing.T) {
	cases := map[string]string{
		"":           "''",
		"simple":     "simple",
		"with space": "'with space'",
		"a/b-c.d":    "a/b-c.d",
		"semi;colon": "'semi;colon'",
	}
	for in, want := range cases {
		if got := Quote([]string{in}); got != want {
			t.Errorf("Quote(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestQuoteJoinsMultipleArgs(t *testing.T) {
	if got := Quote([]string{"echo", "hello world"}); got != "echo 'hello world'" {
		t.Fatalf("Quote multi = %q", got)
	}
}

func TestQuoteEscapesSingleQuotes(t *testing.T) {
	got := Quote([]string{"it's"})
	if got == "" || got == "it's" {
		t.Fatalf("Quote should escape single quote, got %q", got)
	}
}

func TestIsSafeShellArg(t *testing.T) {
	if !IsSafeShellArg("abc123") {
		t.Error("alphanumeric should be safe")
	}
	if IsSafeShellArg("rm -rf; echo") {
		t.Error("arg with metacharacters should be unsafe")
	}
}

func TestIsSimpleCommand(t *testing.T) {
	if !IsSimpleCommand("ls -la") {
		t.Error("plain command should be simple")
	}
	if IsSimpleCommand("ls | grep x") {
		t.Error("piped command should not be simple")
	}
}

func TestTryQuoteShellArgs(t *testing.T) {
	res := TryQuoteShellArgs([]any{"echo", "a b"})
	if !res.Success {
		t.Fatalf("TryQuoteShellArgs failed: %+v", res)
	}
	if res.Quoted == "" {
		t.Fatal("expected quoted output")
	}
}
