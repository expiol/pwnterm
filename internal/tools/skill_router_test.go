package tools

import (
	"strings"
	"testing"
)

func TestSkillPromptSectionsAutoLoadsDevSkillForRebuild(t *testing.T) {
	t.Setenv("PWNTERM_HOME", t.TempDir())
	sections := SkillPromptSections("帮我重新编译最新的remote的local")
	combined := strings.Join(sections, "\n\n")
	if !strings.Contains(combined, "# Auto-loaded skill: pwnterm-dev") {
		t.Fatalf("rebuild request should auto-load pwnterm-dev:\n%s", combined)
	}
	if strings.Contains(combined, "# Auto-loaded skill: pwnterm-settings") {
		t.Fatalf("only the highest-priority skill should be auto-loaded:\n%s", combined)
	}
	if !strings.Contains(combined, "# Skill catalog") || !strings.Contains(combined, "pwnterm-settings:") {
		t.Fatalf("catalog missing from skill sections:\n%s", combined)
	}
	if !strings.Contains(combined, "references/web-ui.md") {
		t.Fatalf("auto-loaded dev skill should expose its progressive reference map:\n%s", combined)
	}
	if strings.Contains(combined, "COPYFILE_DISABLE") {
		t.Fatalf("dev reference body should not be eagerly loaded:\n%s", combined)
	}
}

func TestSkillPromptSectionsAutoLoadsSettingsForRemoteRuntime(t *testing.T) {
	t.Setenv("PWNTERM_HOME", t.TempDir())
	combined := strings.Join(SkillPromptSections("打开 pwnterm 的 /remote local"), "\n\n")
	if !strings.Contains(combined, "# Auto-loaded skill: pwnterm-settings") {
		t.Fatalf("runtime /remote request should auto-load pwnterm-settings:\n%s", combined)
	}
	if strings.Contains(combined, "# Auto-loaded skill: pwnterm-dev") {
		t.Fatalf("runtime /remote request should not auto-load pwnterm-dev:\n%s", combined)
	}
	if !strings.Contains(combined, "references/remote-and-hub.md") {
		t.Fatalf("settings map should list remote reference:\n%s", combined)
	}
	if strings.Contains(combined, "cloud_ssh_host") {
		t.Fatalf("settings reference body should stay on demand:\n%s", combined)
	}
}

func TestSettingsSkillDoesNotAutoLoadForSSOProxyMentions(t *testing.T) {
	t.Setenv("PWNTERM_HOME", t.TempDir())
	combined := strings.Join(SkillPromptSections("继续 itsms 收尾验证：检查 SSO proxy、proxy.html 和 /douc SSO proxy 的 redirect；不要测试 javascript:"), "\n\n")
	if strings.Contains(combined, "# Auto-loaded skill: pwnterm-settings") {
		t.Fatalf("SSO proxy mention wrongly auto-loaded pwnterm-settings:\n%s", combined)
	}
	explicit := strings.Join(SkillPromptSections("请用 configure_runtime 设置 proxy profile 并 pin proxy"), "\n\n")
	if !strings.Contains(explicit, "# Auto-loaded skill: pwnterm-settings") {
		t.Fatalf("operator runtime proxy request should still auto-load pwnterm-settings:\n%s", explicit)
	}
}

func TestSkillPromptSectionsUnmatchedStillProvidesCatalog(t *testing.T) {
	t.Setenv("PWNTERM_HOME", t.TempDir())
	combined := strings.Join(SkillPromptSections("explain the weather"), "\n\n")
	if strings.Contains(combined, "# Auto-loaded skill:") {
		t.Fatalf("unmatched prompt should not auto-load a skill:\n%s", combined)
	}
	if !strings.Contains(combined, "# Skill catalog") || !strings.Contains(combined, "pwnterm-dev:") {
		t.Fatalf("catalog should always be present:\n%s", combined)
	}
}

func TestBuiltinSkillsDeclareTriggersAndPriority(t *testing.T) {
	t.Setenv("PWNTERM_HOME", t.TempDir())
	skills, errs := LoadSkillDefinitions("")
	if len(errs) > 0 {
		t.Fatalf("unexpected load errors: %v", errs)
	}
	dev, ok := findSkillForTest(skills, "pwnterm-dev")
	if !ok {
		t.Fatal("pwnterm-dev not loaded")
	}
	if dev.Priority <= 0 || len(dev.Triggers) == 0 {
		t.Fatalf("pwnterm-dev triggers/priority missing: %+v", dev)
	}
	settings, ok := findSkillForTest(skills, "pwnterm-settings")
	if !ok || len(settings.Triggers) == 0 {
		t.Fatalf("pwnterm-settings triggers missing: %+v", settings)
	}
	if dev.Priority <= settings.Priority {
		t.Fatalf("pwnterm-dev priority %d should outrank settings %d for rebuild prompts", dev.Priority, settings.Priority)
	}
}

func TestSkillNameMatchingUsesTokenBoundaries(t *testing.T) {
	skills := []SkillDefinition{{Name: "go"}}
	if got := MatchSkillsByTrigger("explain google search", skills); len(got) != 0 {
		t.Fatalf("short skill name matched inside another word: %+v", got)
	}
	if got := MatchSkillsByTrigger("please use go here", skills); len(got) != 1 {
		t.Fatalf("standalone skill name did not match: %+v", got)
	}
}
