package settings

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSaveLoadAndResolveProfile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("PWNTERM_HOME", home)
	t.Setenv("API_PROVIDER", "")
	t.Setenv("OPENAI_API_KEY", "")
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("OPENAI_BASE_URL", "")
	t.Setenv("ANTHROPIC_BASE_URL", "")
	t.Setenv("PWNTERM_MODEL", "")
	t.Setenv("OPENAI_MODEL", "")
	t.Setenv("PWNTERM_PROMPT_STYLE", "")

	cfg := Default()
	if err := cfg.SetProfile("local", Profile{Provider: "openai", BaseURL: "http://localhost:11434/v1", Model: "qwen", PromptStyle: "aggressive"}, true); err != nil {
		t.Fatal(err)
	}
	if err := Save(cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := filepath.Abs(home); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	eff := loaded.Resolve(Overrides{})
	if eff.Provider != "openai" || eff.Model != "qwen" || eff.PromptStyle != "aggressive" {
		t.Fatalf("effective = %+v", eff)
	}
}

func TestResolveOverrideWins(t *testing.T) {
	cfg := Default()
	cfg.SetProfile("cloud", Profile{Provider: "anthropic", Model: "claude-sonnet-4"}, true)
	eff := cfg.Resolve(Overrides{Model: "override-model"})
	if eff.Model != "override-model" {
		t.Fatalf("Model = %q, want override-model", eff.Model)
	}
}

func clearContextEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		"PWNTERM_CONTEXT_WINDOW", "PWNTERM_CONTEXT_TOKENS", "PWNTERM_CONTEXT_CHARS",
		"PWNTERM_CONTEXT_RESERVE_TOKENS", "PWNTERM_KEEP_RECENT_TOKENS",
	} {
		t.Setenv(name, "")
	}
}

func TestContextWindowDefaultsAutoAndPrecedence(t *testing.T) {
	home := t.TempDir()
	t.Setenv("PWNTERM_HOME", home)
	clearContextEnv(t)

	cfg := Default()
	if cfg.Version != 2 || cfg.ContextWindow != 0 {
		t.Fatalf("default config = version %d window %d; want version 2 and auto window", cfg.Version, cfg.ContextWindow)
	}
	if cfg.ContextReserveTokens != 16384 || cfg.KeepRecentTokens != 20000 {
		t.Fatalf("default reserve/keep = %d/%d", cfg.ContextReserveTokens, cfg.KeepRecentTokens)
	}
	cfg.SetProfile("ds", Profile{Provider: "deepseek", ProviderID: "deepseek", Model: "deepseek-flash"}, true)
	eff := cfg.Resolve(Overrides{})
	if eff.ContextWindow != 1048576 || eff.ContextWindowSource != "auto" {
		t.Fatalf("deepseek auto window = %d (%s), want 1048576 auto", eff.ContextWindow, eff.ContextWindowSource)
	}
	if eff.ContextReserveTokens != 16384 || eff.KeepRecentTokens != 20000 {
		t.Fatalf("deepseek reserve/keep = %d/%d", eff.ContextReserveTokens, eff.KeepRecentTokens)
	}

	cfg.ContextWindow = 300000
	if got := cfg.Resolve(Overrides{}).ContextWindow; got != 300000 {
		t.Fatalf("config window = %d, want 300000", got)
	}
	t.Setenv("PWNTERM_CONTEXT_WINDOW", "1m")
	if got := cfg.Resolve(Overrides{}).ContextWindow; got != 1000000 {
		t.Fatalf("env window = %d, want 1000000", got)
	}
	if got := cfg.Resolve(Overrides{}).ContextWindowSource; got != "env" {
		t.Fatalf("env source = %q", got)
	}
	t.Setenv("PWNTERM_CONTEXT_WINDOW", "")
	t.Setenv("PWNTERM_CONTEXT_CHARS", "220000")
	if got := cfg.Resolve(Overrides{}).ContextWindow; got != 220000 {
		t.Fatalf("legacy env window = %d, want 220000", got)
	}
	if got := cfg.Resolve(Overrides{ContextWindow: 120000}).ContextWindow; got != 120000 {
		t.Fatalf("flag window = %d, want 120000", got)
	}

	// A legacy char budget larger than the model token window is capped/falls
	// back to auto instead of letting a 1M model overflow.
	cfg.SetProfile("gpt", Profile{Provider: "openai", ProviderID: "openai", Model: "gpt-4o"}, true)
	t.Setenv("PWNTERM_CONTEXT_CHARS", "300000")
	capped := cfg.Resolve(Overrides{})
	if capped.ContextWindow != 128000 || !strings.Contains(capped.ContextWindowSource, "capped") {
		t.Fatalf("legacy env cap = window %d source %q, want 128000 capped", capped.ContextWindow, capped.ContextWindowSource)
	}

	// Small model windows scale reserve/keep so compaction can actually move
	// context below the trigger threshold.
	t.Setenv("PWNTERM_CONTEXT_CHARS", "")
	cfg.ContextWindow = 32768
	small := cfg.Resolve(Overrides{})
	if small.ContextReserveTokens >= 16384 || small.KeepRecentTokens > (small.ContextWindow-small.ContextReserveTokens)/2 {
		t.Fatalf("small window was not normalized: %+v", small)
	}
}

func TestSaveLoadContextWindow(t *testing.T) {
	home := t.TempDir()
	t.Setenv("PWNTERM_HOME", home)
	clearContextEnv(t)
	cfg := Default()
	cfg.ContextWindow = 300000
	cfg.ContextReserveTokens = 8000
	cfg.KeepRecentTokens = 10000
	if err := Save(cfg); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.ContextWindow != 300000 || loaded.ContextReserveTokens != 8000 || loaded.KeepRecentTokens != 10000 {
		t.Fatalf("loaded token context = window %d reserve %d keep %d", loaded.ContextWindow, loaded.ContextReserveTokens, loaded.KeepRecentTokens)
	}
}

func TestLoadMigratesLegacyContextCharsAsTokens(t *testing.T) {
	home := t.TempDir()
	t.Setenv("PWNTERM_HOME", home)
	clearContextEnv(t)
	path := filepath.Join(home, "config.json")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	legacy := `{"version":1,"contextChars":300000,"profiles":{"ds":{"provider":"deepseek","model":"deepseek-flash"}}}`
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Version != 2 || cfg.ContextWindow != 300000 {
		t.Fatalf("legacy migration = version %d window %d, want version 2 window 300000", cfg.Version, cfg.ContextWindow)
	}
	if err := Save(cfg); err != nil {
		t.Fatal(err)
	}
	// An oversized legacy char budget (common when operators set a huge char
	// limit) must not become an oversized token override. It falls back to auto
	// and resolves to the model's 1M token window.
	bigHome := t.TempDir()
	bigPath := filepath.Join(bigHome, "config.json")
	if err := os.MkdirAll(bigHome, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bigPath, []byte(`{"version":1,"contextChars":2200000,"activeProfile":"ds","profiles":{"ds":{"provider":"openai","providerId":"deepseek","model":"deepseek-flash"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PWNTERM_HOME", bigHome)
	big, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if big.ContextWindow != 0 {
		t.Fatalf("oversized legacy budget migrated to explicit window %d, want auto", big.ContextWindow)
	}
	if got := big.Resolve(Overrides{}).ContextWindow; got != 1048576 {
		t.Fatalf("oversized legacy budget resolved window = %d, want 1048576", got)
	}
	t.Setenv("PWNTERM_HOME", home)
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(saved), "contextChars") {
		t.Fatalf("legacy contextChars should not be written after migration: %s", saved)
	}
	if !strings.Contains(string(saved), `"contextWindow": 300000`) {
		t.Fatalf("migrated token window missing from config: %s", saved)
	}
}

func TestResolveInfersProviderFromEnvKeysAndEndpoint(t *testing.T) {
	for _, name := range []string{"API_PROVIDER", "LLM_PROVIDER", "AI_PROVIDER", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_BASE_URL", "ANTHROPIC_BASE_URL", "OPENAI_MODEL", "PWNTERM_MODEL", "DEEPSEEK_API_KEY", "MOONSHOT_API_KEY"} {
		t.Setenv(name, "")
	}
	cfg := Default()
	t.Setenv("DEEPSEEK_API_KEY", "sk-ds-env")
	eff := cfg.Resolve(Overrides{})
	if eff.Provider != "openai" || eff.ProviderID != "deepseek" || eff.BaseURL != "https://api.deepseek.com/v1" || eff.Model != "deepseek-flash" || eff.APIKey != "sk-ds-env" {
		t.Fatalf("deepseek env inference = %+v", eff)
	}
	if eff.Category != "china" {
		t.Fatalf("category = %q, want china", eff.Category)
	}
	t.Setenv("DEEPSEEK_API_KEY", "")
	t.Setenv("OPENAI_API_KEY", "sk-openai")
	eff = cfg.Resolve(Overrides{Model: "gpt-4o-mini"})
	if eff.Provider != "openai" || eff.ProviderID != "openai" {
		t.Fatalf("openai env inference = %+v", eff)
	}
}

func TestProxyProfilesConfigRoundTripAndLegacyCompatibility(t *testing.T) {
	home := t.TempDir()
	t.Setenv("PWNTERM_HOME", home)
	// Write a legacy v3.1 config with no proxyProfiles key at all.
	legacy := `{"version":2,"activeProfile":"","promptStyle":"auto","workflow":"attack","permissionMode":"default"}`
	path := filepath.Join(home, "config.json")
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load()
	if err != nil {
		t.Fatalf("legacy Load: %v", err)
	}
	if len(cfg.ProxyProfiles) != 0 {
		t.Fatalf("legacy config should have no proxy profiles, got %v", cfg.ProxyProfiles)
	}
	if names := cfg.ProxyProfileNames(); len(names) != 0 {
		t.Fatalf("ProxyProfileNames on legacy config = %v", names)
	}

	cfg.ProxyProfiles = map[string]ProxyProfile{
		"default-cn": {URL: "socks5h://127.0.0.1:7897", Description: "clash"},
		"burp":       {URL: "http://user:${PROXY_BURP_PASS}@127.0.0.1:8080", RemoteDNS: false, AllowedTasks: []string{"PWN-1"}},
	}
	if err := Save(cfg); err != nil {
		t.Fatalf("Save with profiles: %v", err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("config.json mode = %o, want 600", st.Mode().Perm())
	}
	loaded, err := Load()
	if err != nil {
		t.Fatalf("Load with profiles: %v", err)
	}
	if names := loaded.ProxyProfileNames(); strings.Join(names, ",") != "burp,default-cn" {
		t.Fatalf("ProxyProfileNames = %v", names)
	}
	if p := loaded.ProxyProfiles["burp"]; p.URL != "http://user:${PROXY_BURP_PASS}@127.0.0.1:8080" || p.RemoteDNS || len(p.AllowedTasks) != 1 {
		t.Fatalf("loaded burp profile = %+v", p)
	}
}

func TestProxyProfileEnvRefsAndResolution(t *testing.T) {
	refs := ProxyProfileEnvRefs("http://u:${A}@h:1?x=${B}&y=${A}")
	if strings.Join(refs, ",") != "A,B" {
		t.Fatalf("refs = %v, want [A B]", refs)
	}
	t.Setenv("A", "pa:ss")
	t.Setenv("B", "bbb")
	resolved, refs, err := ResolveProxyProfileEnv("http://u:${A}@h:1/${B}", nil)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if resolved != "http://u:pa:ss@h:1/bbb" || strings.Join(refs, ",") != "A,B" {
		t.Fatalf("resolved = %q refs=%v", resolved, refs)
	}
	t.Setenv("B", "")
	if _, _, err := ResolveProxyProfileEnv("http://u:${A}@h:1/${B}", nil); err == nil || !strings.Contains(err.Error(), "B") {
		t.Fatalf("missing env ref should be explicit error, got %v", err)
	}
}

func TestValidateProxyProfileID(t *testing.T) {
	for _, good := range []string{"burp", "us-exit", "profile_b", "a1"} {
		if err := ValidateProxyProfileID(good); err != nil {
			t.Errorf("ValidateProxyProfileID(%q) = %v, want nil", good, err)
		}
	}
	for _, bad := range []string{"", "Burp", "has space", "user:pass@host", "a/b", "a.b", strings.Repeat("a", 65)} {
		if err := ValidateProxyProfileID(bad); err == nil {
			t.Errorf("ValidateProxyProfileID(%q) = nil, want error", bad)
		}
	}
}

func TestRoleProfilesAndPerAgentMaxCostRoundTrip(t *testing.T) {
	home := t.TempDir()
	t.Setenv("PWNTERM_HOME", home)
	for _, name := range []string{"API_PROVIDER", "LLM_PROVIDER", "AI_PROVIDER", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "PWNTERM_MODEL", "OPENAI_MODEL"} {
		t.Setenv(name, "")
	}

	cfg := Default()
	_ = cfg.SetProfile("sonnet", Profile{Provider: "anthropic", Model: "claude-sonnet-4"}, true)
	_ = cfg.SetProfile("opus", Profile{Provider: "anthropic", Model: "claude-opus-4"}, false)
	_ = cfg.SetProfile("haiku", Profile{Provider: "anthropic", Model: "claude-3-5-haiku"}, false)
	cfg.RoleProfiles = map[string]string{
		"Planner":    "opus",
		"challenger": "opus",
		"worker":     "sonnet",
		"subagent":   "haiku",
	}
	cfg.PerAgentMaxCostUSD = 1.25

	if err := Save(cfg); err != nil {
		t.Fatalf("Save: %v", err)
	}
	loaded, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.PerAgentMaxCostUSD != 1.25 {
		t.Fatalf("PerAgentMaxCostUSD = %v, want 1.25", loaded.PerAgentMaxCostUSD)
	}
	if got := loaded.ProfileForRole(RolePlanner); got != "opus" {
		t.Fatalf("ProfileForRole(planner) = %q, want opus", got)
	}
	if got := loaded.ResolveForRole(RolePlanner, Overrides{}).Model; got != "claude-opus-4" {
		t.Fatalf("ResolveForRole(planner).Model = %q, want claude-opus-4", got)
	}
	if got := loaded.ResolveForRole(RoleSubagent, Overrides{}).Model; got != "claude-3-5-haiku" {
		t.Fatalf("ResolveForRole(subagent).Model = %q, want claude-3-5-haiku", got)
	}
	// Missing/unknown role falls back to ActiveProfile ("sonnet").
	if got := loaded.ResolveForRole("unknown", Overrides{}).Model; got != "claude-sonnet-4" {
		t.Fatalf("ResolveForRole(unknown).Model = %q, want claude-sonnet-4", got)
	}
	// Explicit override wins over role profile.
	if got := loaded.ResolveForRole(RolePlanner, Overrides{Profile: "haiku"}).Model; got != "claude-3-5-haiku" {
		t.Fatalf("ResolveForRole override Model = %q, want claude-3-5-haiku", got)
	}
}
