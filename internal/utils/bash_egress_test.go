package utils

import (
	"strings"
	"testing"
)

func TestBashEgressBypassDenied(t *testing.T) {
	commands := []string{
		"curl --noproxy '*' https://example.test/",
		"curl --noproxy=example.test https://example.test/",
		"wget --no-proxy https://example.test/",
		"env -u HTTPS_PROXY curl https://example.test/",
		"env --unset HTTP_PROXY curl https://example.test/",
		"env --unset=ALL_PROXY curl https://example.test/",
		"env -i curl https://example.test/",
		"unset HTTP_PROXY HTTPS_PROXY; curl https://example.test/",
		"HTTP_PROXY=http://evil.example:8080 curl https://example.test/",
		"HTTPS_PROXY= curl https://example.test/",
		"export HTTPS_PROXY=http://evil.example:8080; curl https://example.test/",
		"env HTTP_PROXY=http://evil.example:8080 curl https://example.test/",
		"curl -x http://evil.example:8080 https://example.test/",
		"curl --proxy http://evil.example:8080 https://example.test/",
		"curl --socks5-hostname evil.example:1080 https://example.test/",
		"git -c http.proxy=http://evil.example:8080 clone https://example.test/repo.git",
	}
	for _, command := range commands {
		result := BashCommandIsSafe(command)
		if result.Behavior != "deny" {
			t.Errorf("BashCommandIsSafe(%q) = %s (%s), want deny", command, result.Behavior, result.Message)
		}
	}
}

func TestBashEgressRawToolsRequireApproval(t *testing.T) {
	commands := []string{
		"nmap -p 80,443 example.test",
		"masscan -p80 example.test",
		"ssh user@example.test",
		"nc -vz example.test 80",
		"socat - TCP:example.test:80",
		"openssl s_client -connect example.test:443",
		"dig example.test",
	}
	for _, command := range commands {
		result := BashCommandIsSafe(command)
		if result.Behavior != "ask" {
			t.Errorf("BashCommandIsSafe(%q) = %s (%s), want ask", command, result.Behavior, result.Message)
		}
		if !strings.Contains(result.Message, "raw network") && !strings.Contains(result.Message, "egress proxy") {
			t.Errorf("message for %q = %q, want egress proxy warning", command, result.Message)
		}
	}
}

func TestBashEgressProxyCompatibleCommandsStillAllowed(t *testing.T) {
	commands := []string{
		"curl https://example.test/api",
		"curl -sS -D - https://example.test/api",
		"wget https://example.test/",
		"ls -la",
		"echo HTTP_PROXY=x",
		"printf 'unset HTTP_PROXY'",
		"openssl version",
		"git status",
	}
	for _, command := range commands {
		result := BashCommandIsSafe(command)
		if result.Behavior != "allow" {
			t.Errorf("BashCommandIsSafe(%q) = %s (%s), want allow", command, result.Behavior, result.Message)
		}
	}
}
