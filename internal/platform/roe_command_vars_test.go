package platform

import "testing"

func TestExtractURLTargetIgnoresShellVariableSuffix(t *testing.T) {
	cases := map[string]string{
		"https://enemind.seres.cn$p":        "enemind.seres.cn",
		"https://ipd.seres.cn${path}":       "ipd.seres.cn",
		"https://aitoexcellence.seres.cn/a": "aitoexcellence.seres.cn",
	}
	for raw, want := range cases {
		targets, ports := extractURLTarget(raw)
		if len(targets) != 1 || targets[0] != want {
			t.Fatalf("extractURLTarget(%q) targets = %v, want [%s]", raw, targets, want)
		}
		if len(ports) != 1 || ports[0] != 443 {
			t.Fatalf("extractURLTarget(%q) ports = %v, want [443]", raw, ports)
		}
	}
	if targets, _ := extractURLTarget("https://$host/path"); len(targets) != 0 {
		t.Fatalf("fully variable host should not be treated as a static target: %v", targets)
	}
}

func TestClassifyShellCommandIgnoresLoopFilenamesAndUserAgentVersion(t *testing.T) {
	cmd := `for p in favicon.ico app.js.map login.entry.js; do curl -sS -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" "https://file-psa.seres.cn/$p"; done`
	cls := ClassifyShellCommand(cmd)
	for _, target := range cls.Targets {
		if target != "file-psa.seres.cn" {
			t.Fatalf("shell loop produced false target %q; targets=%v", target, cls.Targets)
		}
	}
}

func TestClassifyShellCommandIgnoresHeaderIPAndFunctionWrapper(t *testing.T) {
	cmd := `t() { curl -sS -A "Mozilla/5.0 (Windows NT 10.0)" "$@"; }; t "root XFF" -H "X-Forwarded-For: 127.0.0.1" "https://ipd.seres.cn/"`
	cls := ClassifyShellCommand(cmd)
	for _, target := range cls.Targets {
		if target != "ipd.seres.cn" {
			t.Fatalf("header/function wrapper produced false target %q; targets=%v", target, cls.Targets)
		}
	}
}

func TestClassifyShellCommandKeepsQuotedSemicolon(t *testing.T) {
	cmd := `curl -sS -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" "https://file-psa.seres.cn/$p"`
	cls := ClassifyShellCommand(cmd)
	if len(cls.Targets) != 1 || cls.Targets[0] != "file-psa.seres.cn" {
		t.Fatalf("quoted semicolon broke URL target extraction: targets=%v", cls.Targets)
	}
}

func TestClassifyShellCommandIgnoresOriginHeaderURL(t *testing.T) {
	cmd := `curl -sS -H "Origin: https://evil.example" "https://auto.seres.cn/api/"`
	cls := ClassifyShellCommand(cmd)
	if len(cls.Targets) != 1 || cls.Targets[0] != "auto.seres.cn" {
		t.Fatalf("Origin header URL leaked into targets: %v", cls.Targets)
	}
}
