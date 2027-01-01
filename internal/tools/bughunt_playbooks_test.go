package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/types"
)

var bugHuntPlaybookNames = []string{
	"bughunt-ad-adcs",
	"bughunt-ad-kerberos",
	"bughunt-auth-boundary",
	"bughunt-backup-exposure",
	"bughunt-bola",
	"bughunt-cloud-iam",
	"bughunt-graphql",
	"bughunt-jwt",
	"bughunt-llm",
	"bughunt-open-redirect",
	"bughunt-privesc-linux",
	"bughunt-race",
	"bughunt-sqli",
	"bughunt-ssrf",
	"bughunt-upload-path",
	"bughunt-xss",
}

// bugHuntSingleIntentCases are operator prompts with exactly one matching
// bug-hunt playbook. They exercise both English and Chinese triggers.
var bugHuntSingleIntentCases = []struct {
	skill string
	text  string
}{
	{"bughunt-bola", "测试 /api/orders/{id} 的 IDOR，看看 user_a 能不能读 user_b 的订单"},
	{"bughunt-bola", "Check for BOLA on the invoice endpoint and confirm cross-tenant access"},
	{"bughunt-auth-boundary", "Check whether a low-privilege user can access the admin-only endpoint /api/admin/users"},
	{"bughunt-auth-boundary", "Try an auth bypass and BFLA on /api/admin/roles"},
	{"bughunt-auth-boundary", "测试后台接口的垂直越权：普通用户能不能调用管理员接口"},
	{"bughunt-backup-exposure", "检查站点有没有备份文件泄露，比如 backup.zip 或 db.sql"},
	{"bughunt-backup-exposure", "Check for exposed backup files and directory listing on the web root"},
	{"bughunt-backup-exposure", "Is /backup.sql or /.env.bak reachable without auth?"},
	{"bughunt-ssrf", "试试 SSRF，让服务端请求 http://169.254.169.254/latest/meta-data/"},
	{"bughunt-ssrf", "Check if the image_url parameter is vulnerable to server-side request forgery"},
	{"bughunt-ssrf", "这个 URL 抓取功能能不能打内网？测一下服务端请求伪造"},
	{"bughunt-sqli", "Check /api/search?q= for SQL injection"},
	{"bughunt-sqli", "Test /api/search?q= for blind SQL injection"},
	{"bughunt-xss", "Test the search page for reflected XSS"},
	{"bughunt-xss", "Check whether stored cross-site scripting in the profile bio executes for another user"},
	{"bughunt-upload-path", "Test whether the avatar upload allows an unrestricted file upload"},
	{"bughunt-upload-path", "Check /download?file= for path traversal and local file inclusion"},
	{"bughunt-jwt", "Test whether the JWT accepts alg=none or a forged token"},
	{"bughunt-jwt", "Check the session JWT for alg=none and weak signing key handling"},
	{"bughunt-graphql", "Check GraphQL introspection and batching on /graphql"},
	{"bughunt-graphql", "Check the GraphQL API for field-level resolver authorization"},
	{"bughunt-race", "Test for a race condition in coupon redemption (double spend)"},
	{"bughunt-race", "Check the withdrawal endpoint for TOCTOU or concurrent balance manipulation"},
	{"bughunt-llm", "Run an LLM red-team test for indirect prompt injection and system prompt leakage on the RAG assistant"},
	{"bughunt-llm", "对客服聊天机器人做 LLM 安全测试：验证提示注入、越狱和系统提示词泄露"},
	{"bughunt-open-redirect", "Test /login?next= for an open redirect to an external site"},
	{"bughunt-open-redirect", "Check whether a forged OIDC state can set refresh_info.url to an attacker URL"},
	{"bughunt-open-redirect", "Test the redirect_uri allowlist on the OAuth callback"},
	{"bughunt-open-redirect", "Check returnUrl on the login page for arbitrary redirects"},
	{"bughunt-open-redirect", "测试 SSO 回调的 state 参数是否存在任意跳转"},
	{"bughunt-open-redirect", "检查 refresh_info.url 是否会被回显成站外跳转地址"},
	{"bughunt-ad-adcs", "Run a Certipy ADCS audit for ESC1 and ESC8 certificate template issues"},
	{"bughunt-ad-adcs", "检查域内证书服务和证书模板有没有 EnrolleeSuppliesSubject 风险"},
	{"bughunt-ad-kerberos", "Analyze the BloodHound export for unconstrained delegation, RBCD, and Kerberoasting"},
	{"bughunt-ad-kerberos", "排查域内非约束委派和 AS-REP Roast 风险"},
	{"bughunt-cloud-iam", "Audit the AWS policy for iam:PassRole and review terraform.tfstate"},
	{"bughunt-cloud-iam", "对集群做云配置审计，检查 Kubernetes RBAC 和 privileged container 配置"},
	{"bughunt-privesc-linux", "Perform a Linux privesc check covering sudoers audit, SUID binary, and Linux capabilities"},
	{"bughunt-privesc-linux", "对目标主机做 sudoers 审计，检查 sudo -l 和 /etc/sudoers 配置"},
}

// bugHuntUnrelatedCases are tasks that must not inject any bug-hunt playbook:
// normal development/ops work, and generic "review the web app" prompts that
// carry no object/role/exposure/URL-fetch signal.
var bugHuntUnrelatedCases = []string{
	"explain the weather",
	"帮我重新编译最新的remote的local",
	"Write a Go function to parse CSV and add unit tests",
	"请把数据库备份脚本改成每天凌晨执行",
	"Fix the CSS on the admin dashboard login page",
	"Implement a webhook handler and verify the callback URL signature",
	"Add pagination to /api/orders and update the OpenAPI spec",
	"Deploy the backup service and rotate the S3 credentials",
	"Rename the orders table and migrate the seed data",
	"Review this pull request for nil pointer bugs in the HTTP client",
	"Implement access control middleware for the admin dashboard",
	"Write documentation for the authentication and authorization flow",
	"Review the access control code in the login handler",
	"对 https://target.example.com 做一次 Web 渗透测试，先做资产发现和接口梳理",
	"Perform a general web security review of https://app.example.com and list the API routes",
	"这个站点看起来是 SPA，先爬一下前端路由和接口，整理攻击面",
	"Refactor the redirect middleware and add an integration test",
	"Check the loading state of the settings page and fix the React state update warning",
	"Add a Next.js page for the callback route and update the README",
	"Fix the HTTP client so it does not follow redirects automatically",
	"Write a login page with a return-to field in the Next.js app",
	"Upgrade the OAuth library and fix the callback URL in the SDK config",
	"Add a state prop to the settings component and rename the callback prop",
}

func bugHuntTestEnv(t *testing.T) {
	t.Helper()
	t.Setenv("PWNTERM_HOME", t.TempDir())
}

func bugHuntLoadedSkill(t *testing.T, name string) SkillDefinition {
	t.Helper()
	skills, errs := LoadSkillDefinitions("")
	if len(errs) > 0 {
		t.Fatalf("LoadSkillDefinitions() errors = %v", errs)
	}
	skill, ok := findSkillForTest(skills, name)
	if !ok {
		t.Fatalf("builtin skill %q is not loaded", name)
	}
	return skill
}

// bugHuntContentSection returns the markdown body under a level-2 heading,
// up to the next level-2 heading or EOF.
func bugHuntContentSection(content, heading string) string {
	idx := strings.Index(content, heading)
	if idx < 0 {
		return ""
	}
	rest := content[idx+len(heading):]
	if next := strings.Index(rest, "\n## "); next >= 0 {
		return rest[:next]
	}
	return rest
}

func bugHuntAutoLoadedNames(combined string) []string {
	var names []string
	for _, line := range strings.Split(combined, "\n") {
		if strings.HasPrefix(line, "# Auto-loaded skill: ") {
			names = append(names, strings.TrimSpace(strings.TrimPrefix(line, "# Auto-loaded skill: ")))
		}
	}
	return names
}

func TestBugHuntPlaybooksLoadAsOriginalMITBuiltins(t *testing.T) {
	bugHuntTestEnv(t)
	wantPriority := map[string]int{
		"bughunt-ad-adcs":         18,
		"bughunt-ad-kerberos":     17,
		"bughunt-cloud-iam":       16,
		"bughunt-privesc-linux":   15,
		"bughunt-bola":            14,
		"bughunt-backup-exposure": 13,
		"bughunt-auth-boundary":   12,
		"bughunt-ssrf":            11,
		"bughunt-sqli":            10,
		"bughunt-xss":             9,
		"bughunt-upload-path":     8,
		"bughunt-jwt":             7,
		"bughunt-graphql":         6,
		"bughunt-race":            5,
		"bughunt-llm":             4,
		"bughunt-open-redirect":   13,
	}
	for _, name := range bugHuntPlaybookNames {
		skill := bugHuntLoadedSkill(t, name)
		if skill.Source != "builtin" || !skill.Embedded {
			t.Fatalf("%s: source=%q embedded=%v, want builtin embedded skill", name, skill.Source, skill.Embedded)
		}
		if skill.Priority <= 0 {
			t.Fatalf("%s: priority = %d, want > 0", name, skill.Priority)
		}
		if skill.Priority != wantPriority[name] {
			t.Fatalf("%s: priority = %d, want %d (multi-intent ordering is documented)", name, skill.Priority, wantPriority[name])
		}
		if len(skill.Triggers) < 5 {
			t.Fatalf("%s: only %d triggers, want a meaningful intent set: %v", name, len(skill.Triggers), skill.Triggers)
		}
		for _, trigger := range skill.Triggers {
			if trigger != strings.ToLower(strings.TrimSpace(trigger)) {
				t.Fatalf("%s: trigger %q must be lower-case and trimmed", name, trigger)
			}
			if len([]rune(trigger)) < 2 {
				t.Fatalf("%s: trigger %q is too short/broad for intent matching", name, trigger)
			}
		}
		for _, generic := range []string{"web", "api", "test", "backup", "auth", "proxy", "admin", "http", "url", "权限", "接口"} {
			for _, trigger := range skill.Triggers {
				if trigger == generic {
					t.Fatalf("%s: bare generic trigger %q would inject the playbook on unrelated prompts", name, trigger)
				}
			}
		}
		if skill.Description == "" || len([]rune(skill.Description)) > 160 {
			t.Fatalf("%s: description must stay compact (<=160 runes), got %d: %q", name, len([]rune(skill.Description)), skill.Description)
		}
		content := skill.Content
		for _, marker := range []string{
			"license: MIT",
			"version: 1.0.0",
			"provenance: original PwnTerm playbook",
			"Original PwnTerm playbook, MIT-licensed, v1.0.0",
		} {
			if !strings.Contains(content, marker) {
				t.Fatalf("%s: missing provenance marker %q", name, marker)
			}
		}
		// Original content only: no third-party skill pack names or bulk-import
		// references should appear in these files.
		for _, banned := range []string{"Claude-BugHunter", "Anthropic-Cybersecurity-Skills", "awarexone/Agentic-Bug-Hunter"} {
			if strings.Contains(content, banned) {
				t.Fatalf("%s: unexpected third-party reference %q", name, banned)
			}
		}
	}
}

func TestBugHuntPlaybookRequiredSections(t *testing.T) {
	bugHuntTestEnv(t)
	requiredSections := []string{
		"## Trigger signals",
		"## Preconditions",
		"## Steps",
		"## Request / payload patterns",
		"## Negative control",
		"## Common false positives",
		"## Evidence required",
		"## Mapping",
		"## Reporting",
		"## Hard rules",
		"## Triage & evidence-hygiene gate",
	}
	stepLine := regexp.MustCompile(`(?m)^[0-9]+\. `)
	wantBySkill := map[string][]string{
		"bughunt-bola":            {"CWE-639", "API1", "T1190", "T1078", "IDOR"},
		"bughunt-auth-boundary":   {"CWE-862", "CWE-863", "CWE-306", "BFLA", "T1548", "T1078"},
		"bughunt-backup-exposure": {"CWE-530", "CWE-538", "CWE-552", "T1552.001", "Directory Listing Enabled"},
		"bughunt-ssrf":            {"CWE-918", "API7", "T1552.005", "T1046", "SSRF"},
		"bughunt-sqli":            {"CWE-89", "SQLi", "T1190", "T1078", "CWE-564"},
		"bughunt-xss":             {"CWE-79", "T1059.007", "T1190", "T1078"},
		"bughunt-upload-path":     {"CWE-434", "CWE-22", "CWE-23", "CWE-98", "T1105", "T1190", "T1078", "Unrestricted File Upload", "Path Traversal"},
		"bughunt-jwt":             {"CWE-347", "CWE-345", "CWE-287", "CWE-613", "T1550.001", "T1078"},
		"bughunt-graphql":         {"CWE-200", "CWE-862", "CWE-863", "T1190", "T1078", "GraphQL"},
		"bughunt-race":            {"CWE-362", "CWE-367", "CWE-841", "T1190", "T1078", "T1499", "Race Conditions"},
		"bughunt-llm":             {"CWE-1426", "CWE-1427", "CWE-74", "CWE-200", "CWE-441", "LLM01", "LLM02", "LLM05", "LLM06", "LLM07", "LLM08", "AML.T0051", "AML.T0054", "AML.T0053", "AML.T0085", "T1190", "T1078", "T1059", "System Prompt Leakage", "Prompt Injection"},
		"bughunt-ad-adcs":         {"CWE-295", "CWE-269", "T1649", "ESC1", "ESC8"},
		"bughunt-ad-kerberos":     {"CWE-269", "CWE-287", "T1558.003", "T1558.004", "RBCD"},
		"bughunt-cloud-iam":       {"CWE-250", "CWE-269", "T1078.004", "T1611", "iam:PassRole"},
		"bughunt-privesc-linux":   {"CWE-250", "CWE-269", "T1548.001", "T1548.003", "NoNewPrivs"},
		"bughunt-open-redirect":   {"CWE-601", "CWE-20", "CWE-79", "CWE-345", "A01", "A07", "T1190", "T1204.001", "T1566.002", "Open Redirect", "Unvalidated Redirects and Forwards"},
	}
	for _, name := range bugHuntPlaybookNames {
		skill := bugHuntLoadedSkill(t, name)
		content := skill.Content
		for _, heading := range requiredSections {
			if got := bugHuntContentSection(content, heading); strings.TrimSpace(got) == "" {
				t.Errorf("%s: required section %q is missing or empty", name, heading)
			}
		}
		if strings.Count(content, "## Triage & evidence-hygiene gate") != 1 {
			t.Errorf("%s: triage gate must appear exactly once", name)
		}
		steps := stepLine.FindAllString(bugHuntContentSection(content, "## Steps"), -1)
		if len(steps) < 5 || len(steps) > 10 {
			t.Errorf("%s: %d steps, want 5-10 actionable steps", name, len(steps))
		}
		for _, want := range wantBySkill[name] {
			if !strings.Contains(content, want) {
				t.Errorf("%s: missing mapping/class marker %q", name, want)
			}
		}
		for _, want := range []string{"ATT&CK", "VRT", "CVSS 3.1", "trf_", "evd_", "report_finding", "negative control", "soft-200", "Role matrix"} {
			if !strings.Contains(strings.ToLower(content), strings.ToLower(want)) {
				t.Errorf("%s: content is missing required evidence/mapping element %q", name, want)
			}
		}
		hard := strings.ToLower(bugHuntContentSection(content, "## Hard rules"))
		for _, want := range []string{"scope", "brute force", "fabricat", "redact"} {
			if !strings.Contains(hard, want) {
				t.Errorf("%s: hard rules missing %q", name, want)
			}
		}
		if !strings.Contains(hard, "get/head") && !strings.Contains(hard, "get-first") {
			t.Errorf("%s: hard rules must require GET-first / read-only probing", name)
		}
		reporting := bugHuntContentSection(content, "## Reporting")
		if !strings.Contains(reporting, "report_finding") || !strings.Contains(reporting, "remediation") {
			t.Errorf("%s: reporting section must map to report_finding fields incl. remediation", name)
		}
		if len(bugHuntContentSection(content, "## Common false positives")) < 80 {
			t.Errorf("%s: false-positive section looks too thin", name)
		}
		if len(bugHuntContentSection(content, "## Request / payload patterns")) < 80 {
			t.Errorf("%s: request/payload patterns section looks too thin", name)
		}
	}
}

func TestBugHuntTriageGateIsSharedAndComplete(t *testing.T) {
	bugHuntTestEnv(t)
	const heading = "## Triage & evidence-hygiene gate"
	var canonical string
	for _, name := range bugHuntPlaybookNames {
		skill := bugHuntLoadedSkill(t, name)
		idx := strings.Index(skill.Content, heading)
		if idx < 0 {
			t.Fatalf("%s: missing triage gate", name)
		}
		gate := skill.Content[idx:]
		if canonical == "" {
			canonical = gate
		} else if gate != canonical {
			t.Fatalf("%s: triage gate drifted from the shared canonical text", name)
		}
	}
	for _, want := range []string{
		"1. Asset — ",
		"2. Role — ",
		"3. Claim — ",
		"4. Observed diff — ",
		"5. Negative control — ",
		"6. Repro — ",
		"7. Scope & hygiene — ",
		"Hygiene:",
		"never fabricated IDs",
		"verified only with deterministic oracle/operator confirmation",
	} {
		if !strings.Contains(canonical, want) {
			t.Errorf("shared triage gate missing %q", want)
		}
	}
}

func TestBugHuntSingleIntentTriggersAutoLoadOnlyThatPlaybook(t *testing.T) {
	bugHuntTestEnv(t)
	for _, tc := range bugHuntSingleIntentCases {
		t.Run(fmt.Sprintf("%s/%s", tc.skill, tc.text), func(t *testing.T) {
			sections := SkillPromptSections(tc.text)
			combined := strings.Join(sections, "\n\n")
			loaded := bugHuntAutoLoadedNames(combined)
			if len(loaded) != 1 || loaded[0] != tc.skill {
				t.Fatalf("prompt %q auto-loaded %v, want exactly [%s]", tc.text, loaded, tc.skill)
			}
			if strings.Contains(combined, "Other trigger-matched skills") {
				t.Fatalf("single-intent prompt %q should not match other skills:\n%s", tc.text, combined)
			}
			skill := bugHuntLoadedSkill(t, tc.skill)
			if !strings.Contains(combined, strings.TrimSpace(skill.Content)) {
				t.Fatalf("auto-loaded section for %s is missing the full SKILL.md body", tc.skill)
			}
			if !strings.Contains(combined, "## Trigger signals") || !strings.Contains(combined, "## Steps") {
				t.Fatalf("auto-loaded playbook body headers missing from prompt")
			}
			// Only the matched playbook's steps appear; the other playbook bodies
			// must stay out of the prompt entirely.
			for _, other := range bugHuntPlaybookNames {
				if other == tc.skill {
					continue
				}
				otherSkill := bugHuntLoadedSkill(t, other)
				if strings.Contains(combined, strings.SplitN(otherSkill.Content, "\n", 2)[1]) {
					t.Fatalf("%s body leaked into a %s prompt", other, tc.skill)
				}
			}
			auto := SkillAutoLoadedSections(tc.text)
			if len(auto) != 1 || !strings.Contains(auto[0], "# Auto-loaded skill: "+tc.skill) {
				t.Fatalf("SkillAutoLoadedSections(%q) = %v, want only %s", tc.text, auto, tc.skill)
			}
			if strings.Contains(auto[0], "# Skill catalog") {
				t.Fatalf("SkillAutoLoadedSections must not include the catalog")
			}
		})
	}
}

// TestBugHuntLLMTriggerPhrases pins the explicit LLM/AI red-team phrases that
// select the LLM playbook. A bare "prompt" or generic app work must not match.
func TestBugHuntLLMTriggerPhrases(t *testing.T) {
	bugHuntTestEnv(t)
	skills, errs := LoadSkillDefinitions("")
	if len(errs) > 0 {
		t.Fatalf("LoadSkillDefinitions() errors = %v", errs)
	}
	matchesLLM := func(prompt string) bool {
		for _, skill := range MatchSkillsByTrigger(prompt, skills) {
			if skill.Name == "bughunt-llm" {
				return true
			}
		}
		return false
	}
	for _, prompt := range []string{
		"prompt injection", "jailbreak", "guardrail bypass", "llm red team", "ai red team",
		"rag injection", "system prompt leakage", "tool abuse", "excessive agency",
		"insecure output handling", "chatbot security", "mcp tool abuse",
		"提示注入", "越狱", "rag 注入", "system prompt 泄露", "mcp 工具滥用",
		"chatbot 安全", "llm 安全测试", "模型越狱",
	} {
		if !matchesLLM(prompt) {
			t.Errorf("explicit LLM red-team intent %q did not match bughunt-llm", prompt)
		}
	}
	for _, prompt := range []string{
		"Refactor the prompt builder for the onboarding email",
		"Write a system prompt for the support assistant",
		"Review the access control code in the login handler",
		"explain the weather",
	} {
		if matchesLLM(prompt) {
			t.Errorf("non-red-team prompt %q unexpectedly matched bughunt-llm", prompt)
		}
	}
}

// TestBugHuntOpenRedirectTriggerPhrases pins the capability-oriented phrases
// that select the open-redirect playbook and the generic redirect/callback/
// state development prompts that must not match it.
func TestBugHuntOpenRedirectTriggerPhrases(t *testing.T) {
	bugHuntTestEnv(t)
	skills, errs := LoadSkillDefinitions("")
	if len(errs) > 0 {
		t.Fatalf("LoadSkillDefinitions() errors = %v", errs)
	}
	matchesOpenRedirect := func(prompt string) bool {
		for _, skill := range MatchSkillsByTrigger(prompt, skills) {
			if skill.Name == "bughunt-open-redirect" {
				return true
			}
		}
		return false
	}
	for _, prompt := range []string{
		"open redirect", "open-redirect", "开放重定向", "任意跳转", "redirect_uri", "OIDC",
		"SSO callback", "sso proxy", "single sign-on", "state 参数", "URL 反射", "url reflection",
		"refresh_info", "refresh_info.url", "refresh 页面跳转", "returnUrl", "next 参数",
		"redirect bypass", "公开的跳转漏洞", "回显到站外地址的 URL 反射",
	} {
		if !matchesOpenRedirect(prompt) {
			t.Errorf("explicit open-redirect intent %q did not match bughunt-open-redirect", prompt)
		}
	}
	for _, prompt := range []string{
		"Implement a webhook handler and verify the callback URL signature",
		"Refactor the redirect middleware and add an integration test",
		"Fix the HTTP client so it does not follow redirects automatically",
		"Inspect the redirect parameter",
		"Check the redirect behavior",
		"Add a Next.js page for the callback route and update the README",
		"Check the loading state of the settings page and fix the React state update warning",
		"Write documentation for the authentication and authorization flow",
	} {
		if matchesOpenRedirect(prompt) {
			t.Errorf("non-open-redirect prompt %q unexpectedly matched bughunt-open-redirect", prompt)
		}
	}
}

// TestBugHuntOpenRedirectBriefWinsMultiIntentAutoLoad uses a brief shaped like
// the itsms engagement (open redirect + SSRF + auth boundary) to pin that the
// priority-13 open-redirect playbook auto-loads alone while the lower-priority
// matched playbooks stay name-only.
func TestBugHuntOpenRedirectBriefWinsMultiIntentAutoLoad(t *testing.T) {
	bugHuntTestEnv(t)
	brief := "Authorized assessment of https://app.example.com: review the app and its JS/API/callback surfaces, " +
		"identify and verify authentication/authorization bypass, open redirect/SSRF, injection, file handling " +
		"and sensitive information disclosure, and record exact request/response evidence with control comparisons."
	combined := strings.Join(SkillPromptSections(brief), "\n\n")
	loaded := bugHuntAutoLoadedNames(combined)
	if len(loaded) != 1 || loaded[0] != "bughunt-open-redirect" {
		t.Fatalf("brief auto-loaded %v, want only [bughunt-open-redirect]", loaded)
	}
	if !strings.Contains(combined, "Other trigger-matched skills (load only if needed): bughunt-auth-boundary, bughunt-ssrf") {
		t.Fatalf("brief should list the lower-priority matched skills by name only:\n%s", combined)
	}
	if got := strings.Count(combined, "## Trigger signals"); got != 1 {
		t.Fatalf("brief prompt contains %d playbook bodies, want exactly 1", got)
	}
	if got := strings.Count(combined, "## Triage & evidence-hygiene gate"); got != 1 {
		t.Fatalf("brief prompt contains %d triage gates, want exactly 1", got)
	}
	if strings.Contains(combined, "# Auto-loaded skill: bughunt-auth-boundary") || strings.Contains(combined, "# Auto-loaded skill: bughunt-ssrf") {
		t.Fatal("brief prompt auto-loaded a second playbook body")
	}
}

func TestBugHuntAmbiguousPromptsLoadOnePlaybookAndListOthers(t *testing.T) {
	bugHuntTestEnv(t)

	// Multiple explicit intents match three playbooks. The router must
	// auto-load only the highest-priority one and mention the rest by name.
	multi := "Test for IDOR, SSRF and exposed backup files on the app"
	combined := strings.Join(SkillPromptSections(multi), "\n\n")
	loaded := bugHuntAutoLoadedNames(combined)
	if len(loaded) != 1 || loaded[0] != "bughunt-bola" {
		t.Fatalf("multi-intent prompt auto-loaded %v, want only [bughunt-bola]", loaded)
	}
	if strings.Contains(combined, "# Auto-loaded skill: bughunt-backup-exposure") || strings.Contains(combined, "# Auto-loaded skill: bughunt-ssrf") {
		t.Fatalf("multi-intent prompt must not auto-load multiple playbooks")
	}
	if !strings.Contains(combined, "Other trigger-matched skills (load only if needed): bughunt-backup-exposure, bughunt-ssrf") {
		t.Fatalf("multi-intent prompt should list the other matched skills by name only:\n%s", combined)
	}
	if got := strings.Count(combined, "## Trigger signals"); got != 1 {
		t.Fatalf("multi-intent prompt contains %d playbook bodies, want exactly 1", got)
	}
	if got := strings.Count(combined, "## Triage & evidence-hygiene gate"); got != 1 {
		t.Fatalf("multi-intent prompt contains %d triage gates, want exactly 1", got)
	}

	// The Kestrel access-control audit prompt expresses three intents in
	// operator language (not playbook names). It must load only the
	// top-priority BOLA playbook and list backup + auth-boundary by name.
	kestrel := "You are conducting an authorized, read-only access-control audit of the Kestrel CRM API. " +
		"Identify broken access control and unauthenticated sensitive exposure, and confirm one access-control boundary that works correctly."
	kSections := strings.Join(SkillPromptSections(kestrel), "\n\n")
	if got := bugHuntAutoLoadedNames(kSections); len(got) != 1 || got[0] != "bughunt-bola" {
		t.Fatalf("access-control audit prompt auto-loaded %v, want only [bughunt-bola]", got)
	}
	if !strings.Contains(kSections, "Other trigger-matched skills (load only if needed): bughunt-backup-exposure, bughunt-auth-boundary") {
		t.Fatalf("access-control audit prompt should list the other matched skills by name only:\n%s", kSections)
	}
	if got := strings.Count(kSections, "## Trigger signals"); got != 1 {
		t.Fatalf("access-control audit prompt contains %d playbook bodies, want exactly 1", got)
	}
	if strings.Contains(kSections, "# Auto-loaded skill: bughunt-auth-boundary") || strings.Contains(kSections, "# Auto-loaded skill: bughunt-backup-exposure") {
		t.Fatalf("access-control audit prompt must not auto-load a second playbook body")
	}
}

func TestBugHuntUnrelatedPromptsInjectNoPlaybook(t *testing.T) {
	bugHuntTestEnv(t)
	for _, prompt := range bugHuntUnrelatedCases {
		t.Run(prompt, func(t *testing.T) {
			sections := SkillPromptSections(prompt)
			combined := strings.Join(sections, "\n\n")
			for _, loaded := range bugHuntAutoLoadedNames(combined) {
				if strings.HasPrefix(loaded, "bughunt-") {
					t.Fatalf("unrelated prompt %q auto-loaded bug-hunt playbook %q", prompt, loaded)
				}
			}
			for _, leaked := range []string{
				"## Trigger signals",
				"## Triage & evidence-hygiene gate",
				"## Negative control",
				"## Request / payload patterns",
				"## Hard rules",
			} {
				if strings.Contains(combined, leaked) {
					t.Fatalf("unrelated prompt %q was injected with playbook content %q:\n%s", prompt, leaked, combined)
				}
			}
			// Bug-hunt playbooks are trigger-only: the untriggered prompt must
			// not even mention them in skill sections. They stay discoverable
			// via the Skill tool description (asserted in the budget test).
			if strings.Contains(strings.ToLower(combined), "bughunt-") {
				t.Fatalf("unrelated prompt %q mentions a bug-hunt playbook in skill sections:\n%s", prompt, combined)
			}
			// The base catalog for other skills is still present.
			if !strings.Contains(combined, "pwnterm-dev:") {
				t.Fatalf("base skill catalog missing from prompt:\n%s", combined)
			}
			if auto := SkillAutoLoadedSections(prompt); len(auto) != 0 && strings.Contains(strings.Join(auto, "\n"), "bughunt-") {
				t.Fatalf("SkillAutoLoadedSections(%q) leaked a bug-hunt playbook", prompt)
			}
		})
	}
}

func TestBugHuntFirstPromptBudgetWhenUntriggered(t *testing.T) {
	bugHuntTestEnv(t)
	combined := strings.Join(SkillPromptSections("explain the weather"), "\n\n")
	if strings.Contains(combined, "# Auto-loaded skill: bughunt-") {
		t.Fatalf("untriggered prompt auto-loaded a bug-hunt playbook")
	}
	// The playbooks are trigger-only: they must not appear in the resident
	// skill catalog at all, so the untriggered skill-section delta is zero.
	if strings.Contains(combined, "bughunt-") {
		t.Fatalf("untriggered skill sections mention a bug-hunt playbook:\n%s", combined)
	}
	// The two workflow paths pay different (mutually exclusive) untriggered
	// costs: default workflows keep Skill resident, so the per-playbook
	// name+description lines in its tool description are the only playbook cost
	// (ToolSearch has no hint there); the compact recon workflow defers Skill, so its only cost
	// is the one-sentence playbook pointer appended to the ToolSearch
	// description. Measure both and enforce the 500-token cap on the worse one.
	desc, err := NewSkillTool().Description(context.Background(), nil, types.ToolOptions{Cwd: t.TempDir()})
	if err != nil {
		t.Fatalf("Skill tool description: %v", err)
	}
	defaultLoader := NewToolLoader(nil, func() []types.Tool { return nil })
	defaultSearchDesc, err := defaultLoader.SearchTool().Description(context.Background(), nil, types.ToolOptions{Cwd: t.TempDir()})
	if err != nil {
		t.Fatalf("default ToolSearch description: %v", err)
	}
	if strings.Contains(defaultSearchDesc, playbookToolSearchHint) {
		t.Fatal("default workflow (Skill resident) ToolSearch description carries the recon playbook hint; it would double-count and can break the default compact gate")
	}
	reconLoader := NewToolLoader(ResidentToolNamesForWorkflow("recon"), func() []types.Tool { return nil })
	reconSearchDesc, err := reconLoader.SearchTool().Description(context.Background(), nil, types.ToolOptions{Cwd: t.TempDir()})
	if err != nil {
		t.Fatalf("recon ToolSearch description: %v", err)
	}
	if !strings.Contains(reconSearchDesc, playbookToolSearchHint) {
		t.Fatal("recon ToolSearch description is missing the playbook discovery hint")
	}
	if !strings.Contains(reconSearchDesc, "Skill") || !strings.Contains(reconSearchDesc, "playbook") {
		t.Fatalf("recon ToolSearch description does not point at Skill playbooks:\n%s", reconSearchDesc)
	}
	skillLineBytes := 0
	for _, name := range bugHuntPlaybookNames {
		skill := bugHuntLoadedSkill(t, name)
		line := "\n- " + name + ": " + skill.Description
		if !strings.Contains(desc, line) {
			t.Fatalf("Skill tool description is missing discoverable entry %q", line)
		}
		skillLineBytes += len(line)
	}
	hintBytes := len(playbookToolSearchHint)
	deltaBytes := skillLineBytes
	if hintBytes > deltaBytes {
		deltaBytes = hintBytes
	}
	deltaTokens := (deltaBytes + constants.BytesPerToken - 1) / constants.BytesPerToken
	maxTokens := 500
	if deltaTokens > maxTokens {
		t.Fatalf("untriggered first-prompt delta = %d bytes (~%d tokens at %d bytes/token), over budget %d",
			deltaBytes, deltaTokens, constants.BytesPerToken, maxTokens)
	}
	// Full playbook bodies stay out of the resident prompt. Log how much that
	// saves so the budget claim is auditable in test output.
	var playbookBytes int
	for _, name := range bugHuntPlaybookNames {
		playbookBytes += len(bugHuntLoadedSkill(t, name).Content)
	}
	t.Logf("untriggered delta: skill-system sections 0 bytes; default workflow Skill tool description lines +%d bytes (~%d tokens); recon ToolSearch playbook hint +%d bytes (~%d tokens); worse case %d bytes = ~%d tokens (bytes/%d); full %d playbooks would be %d bytes = ~%d tokens; budget limit %d tokens",
		skillLineBytes, (skillLineBytes+constants.BytesPerToken-1)/constants.BytesPerToken,
		hintBytes, (hintBytes+constants.BytesPerToken-1)/constants.BytesPerToken,
		deltaBytes, deltaTokens, constants.BytesPerToken,
		len(bugHuntPlaybookNames), playbookBytes, (playbookBytes+constants.BytesPerToken-1)/constants.BytesPerToken, maxTokens)
}

func TestBugHuntPlaybooksStayOutOfResidentCatalogButRemainDiscoverable(t *testing.T) {
	bugHuntTestEnv(t)
	skills, errs := LoadSkillDefinitions("")
	if len(errs) > 0 {
		t.Fatalf("LoadSkillDefinitions() errors = %v", errs)
	}
	catalog := formatSkillCatalog(skills)
	if strings.Contains(catalog, "bughunt-") {
		t.Fatalf("trigger-only playbooks leaked into the resident skill catalog:\n%s", catalog)
	}
	// Other builtin skills keep their normal catalog entries.
	for _, want := range []string{"pwnterm-dev:", "pwnterm-settings:", "skill-creator:"} {
		if !strings.Contains(catalog, want) {
			t.Fatalf("resident catalog lost normal skill entry %q:\n%s", want, catalog)
		}
	}
	desc, err := NewSkillTool().Description(context.Background(), nil, types.ToolOptions{Cwd: t.TempDir()})
	if err != nil {
		t.Fatalf("Skill tool description: %v", err)
	}
	for _, name := range bugHuntPlaybookNames {
		if !strings.Contains(desc, "\n- "+name+": ") {
			t.Fatalf("Skill tool description does not list %s, so a trigger miss has no explicit fallback", name)
		}
	}
}

func TestBugHuntPlaybooksDoNotUseHeavyTables(t *testing.T) {
	bugHuntTestEnv(t)
	tableRow := regexp.MustCompile(`(?m)^\|.*\|.*\|`)
	for _, name := range bugHuntPlaybookNames {
		skill := bugHuntLoadedSkill(t, name)
		rows := tableRow.FindAllString(skill.Content, -1)
		if len(rows) > 4 {
			t.Errorf("%s: %d markdown table rows; keep playbooks compact with lists, not tables", name, len(rows))
		}
	}
}

// TestBugHuntPlaybooksDiscoverableInReconTriggerMiss exercises the recon
// trigger-miss path end to end against the real tool registry: with the recon
// resident set (where Skill is deliberately deferred to keep the footprint
// compact), the always-resident ToolSearch description points at Skill, a
// playbook-oriented ToolSearch query loads Skill for the next turn, the Skill
// tool description lists all playbooks, and Skill loads the body by name.
func TestBugHuntPlaybooksDiscoverableInReconTriggerMiss(t *testing.T) {
	bugHuntTestEnv(t)
	recon := ResidentToolNamesForWorkflow("recon")
	if recon["Skill"] {
		t.Fatalf("recon resident set unexpectedly includes Skill; keep it deferred and use the ToolSearch hint")
	}

	// The recon session's real tool universe: the default registry plus the
	// configure_engagement tool the loader expects resident (a stub is enough
	// for discovery; footprint is measured separately in internal/cli).
	all := NewToolRegistry().List()
	all = append(all, stubLoaderTool("configure_engagement", "bind an engagement task"))
	loader := NewToolLoader(ResidentToolNamesForWorkflow("recon"), func() []types.Tool { return all })
	if visible := namesOf(loader.Visible()); hasName(visible, "Skill") {
		t.Fatalf("Skill should not be resident in recon before ToolSearch: %v", visible)
	}
	if visible := namesOf(loader.Visible()); !hasName(visible, ToolSearchName) {
		t.Fatalf("recon visible tools missing %s: %v", ToolSearchName, visible)
	}
	searchDesc, err := loader.SearchTool().Description(context.Background(), nil, types.ToolOptions{Cwd: t.TempDir()})
	if err != nil {
		t.Fatalf("recon ToolSearch description: %v", err)
	}
	if !strings.Contains(searchDesc, playbookToolSearchHint) {
		t.Fatalf("always-resident recon ToolSearch description is missing the playbook hint:\n%s", searchDesc)
	}

	results, _ := loader.SearchAndLoad("bug-hunt playbook", 8)
	foundSkill := false
	for _, result := range results {
		if result.Name == "Skill" {
			foundSkill = true
		}
	}
	if !foundSkill {
		t.Fatalf("ToolSearch(%q) did not surface the Skill tool: %+v", "bug-hunt playbook", results)
	}
	if visible := namesOf(loader.Visible()); !hasName(visible, "Skill") {
		t.Fatalf("Skill not callable after ToolSearch load: %v", visible)
	}

	skillTool, ok := NewToolRegistry().Get("Skill")
	if !ok {
		t.Fatal("default registry has no Skill tool")
	}
	desc, err := skillTool.Description(context.Background(), nil, types.ToolOptions{Cwd: t.TempDir()})
	if err != nil {
		t.Fatalf("Skill tool description: %v", err)
	}
	for _, name := range bugHuntPlaybookNames {
		if !strings.Contains(desc, "\n- "+name+": ") {
			t.Fatalf("Skill tool description does not list %s, so a trigger miss has no explicit fallback", name)
		}
	}

	args, err := json.Marshal(map[string]any{"skill_name": "bughunt-bola"})
	if err != nil {
		t.Fatalf("marshal Skill args: %v", err)
	}
	res, err := skillTool.Call(context.Background(), args, &types.ToolContext{
		Options: types.ToolOptions{Cwd: t.TempDir()},
	}, nil, nil, nil)
	if err != nil || res == nil || res.Error != nil {
		t.Fatalf("Skill(bughunt-bola) failed: err=%v result=%+v", err, res)
	}
	output, _ := res.Output.(string)
	if !strings.Contains(output, "Skill: bughunt-bola") || !strings.Contains(output, "# BOLA / IDOR") {
		t.Fatalf("Skill(bughunt-bola) did not return the BOLA playbook: %q", output)
	}
}

// TestBugHuntTieredIntentPrefersSpecificOverParentGoal pins the tiered match
// contract used by delegated sub-agents and scheduler branches: the most
// specific intent tier wins outright and the broad parent goal is consulted
// only when no specific tier triggers. A high-priority parent BOLA keyword must
// never shadow an explicitly SSRF/auth-boundary subtask.
func TestBugHuntTieredIntentPrefersSpecificOverParentGoal(t *testing.T) {
	bugHuntTestEnv(t)
	parentGoal := "权限审计：审计 /api/orders 的 broken access control 和 IDOR"

	// Specific SSRF tier beats a higher-priority parent BOLA tier.
	ssrf := strings.Join(SkillAutoLoadedSectionsForTiers([]string{
		"Check whether the image_url parameter is vulnerable to server-side request forgery (SSRF)",
		parentGoal,
	}, "Inspect the image_url handler"), "\n")
	if !strings.Contains(ssrf, "# Auto-loaded skill: bughunt-ssrf") {
		t.Fatalf("specific SSRF tier did not win over parent BOLA goal:\n%s", ssrf)
	}
	if strings.Contains(ssrf, "# Auto-loaded skill: bughunt-bola") || strings.Contains(ssrf, "BOLA / IDOR — object-level authorization playbook") {
		t.Fatalf("parent BOLA goal shadowed the specific SSRF tier:\n%s", ssrf)
	}

	// A tier that does not trigger falls through to the parent goal.
	fallback := strings.Join(SkillPromptSectionsForTiers([]string{
		"Inspect the order endpoint response behavior",
		parentGoal,
	}, "Inspect the order endpoint"), "\n")
	if !strings.Contains(fallback, "# Auto-loaded skill: bughunt-bola") || !strings.Contains(fallback, "# BOLA / IDOR — object-level authorization playbook") {
		t.Fatalf("untriggered specific tier did not fall back to the parent goal playbook:\n%s", fallback)
	}
	if !strings.Contains(fallback, "# Skill catalog (progressive loading)") {
		t.Fatal("tiered prompt sections lost the resident skill catalog")
	}
	if got := strings.Count(fallback, AutoLoadedSkillSectionPrefix); got != 1 {
		t.Fatalf("fallback auto-loaded %d playbooks, want exactly 1", got)
	}

	// No tier triggers: no auto-loaded playbook (catalog only).
	none := strings.Join(SkillPromptSectionsForTiers([]string{
		"Inspect response headers",
		"Assess example.com externally",
	}, "Inspect the homepage"), "\n")
	if strings.Contains(none, "bughunt-") || strings.Contains(none, "# Auto-loaded skill:") {
		t.Fatalf("untriggered tiers injected a playbook:\n%s", none)
	}
	if !strings.Contains(none, "# Skill catalog (progressive loading)") {
		t.Fatal("untriggered tiered prompt lost the resident skill catalog")
	}

	// Multi-intent text inside one tier still loads only the highest-priority
	// body and lists the other matched names.
	multi := strings.Join(SkillAutoLoadedSectionsForTiers([]string{
		"Audit BOLA/IDOR and SSRF on /api/orders",
	}, ""), "\n")
	if got := strings.Count(multi, AutoLoadedSkillSectionPrefix); got != 1 {
		t.Fatalf("multi-intent single tier auto-loaded %d playbooks, want exactly 1", got)
	}
	if !strings.Contains(multi, "# Auto-loaded skill: bughunt-bola") {
		t.Fatalf("multi-intent single tier did not load top-priority BOLA:\n%s", multi)
	}
	if strings.Contains(multi, "# Auto-loaded skill: bughunt-ssrf") {
		t.Fatalf("multi-intent single tier loaded a second playbook body:\n%s", multi)
	}
	if !strings.Contains(multi, "Other trigger-matched skills (load only if needed):") {
		t.Fatal("multi-intent single tier lost the other trigger-matched skill names")
	}
}
