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
