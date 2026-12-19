package plugin

import (
	"strings"
	"testing"
)

func TestAgentSubprocessSentinelHelpers(t *testing.T) {
	t.Setenv(AgentSubprocessEnv, "")
	if IsAgentSubprocess() {
		t.Fatal("IsAgentSubprocess() = true with empty env")
	}
	if err := RejectAgentSubprocess("pwnterm plugin"); err != nil {
		t.Fatalf("RejectAgentSubprocess unset = %v, want nil", err)
	}
	for _, v := range []string{"1", "true", "TRUE", "yes", "on"} {
		t.Setenv(AgentSubprocessEnv, v)
		if !IsAgentSubprocess() {
			t.Fatalf("IsAgentSubprocess() = false with %q", v)
		}
		err := RejectAgentSubprocess("pwnterm plugin")
		if err == nil || !strings.Contains(err.Error(), AgentSubprocessEnv) || !strings.Contains(err.Error(), "operator-only") {
			t.Fatalf("RejectAgentSubprocess(%q) = %v", v, err)
		}
	}
	for _, v := range []string{"0", "false", "off", "", "random"} {
		t.Setenv(AgentSubprocessEnv, v)
		if IsAgentSubprocess() {
			t.Fatalf("IsAgentSubprocess() = true with %q", v)
		}
	}

	base := []string{"PATH=/usr/bin", AgentSubprocessEnv + "=1", "HOME=/tmp/x", "pwnterm_agent_subprocess=1", "EXTRA=1"}
	stripped := StripAgentSubprocessEnv(base)
	joined := strings.Join(stripped, "\n")
	if strings.Contains(strings.ToLower(joined), strings.ToLower(AgentSubprocessEnv)) {
		t.Fatalf("sentinel not stripped: %v", stripped)
	}
	if !strings.Contains(joined, "PATH=/usr/bin") || !strings.Contains(joined, "EXTRA=1") {
		t.Fatalf("unrelated env lost: %v", stripped)
	}

	adapterEnv := AdapterEnvironment(base, map[string]string{"PWNTERM_ADAPTER_MODE": "readonly", "HOME": "/private/adapter"})
	adapterJoined := strings.Join(adapterEnv, "\n")
	if strings.Contains(adapterJoined, AgentSubprocessEnv+"=") {
		t.Fatalf("AdapterEnvironment leaked the agent sentinel: %v", adapterEnv)
	}
	if !strings.Contains(adapterJoined, "PWNTERM_ADAPTER_MODE=readonly") {
		t.Fatalf("AdapterEnvironment missing extra: %v", adapterEnv)
	}
}
