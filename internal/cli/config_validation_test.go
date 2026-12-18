package cli

import (
	"slices"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/settings"
)

func newValidationApp(cfg *Config) *App {
	return &App{config: cfg, settings: settings.Default()}
}

func TestReloadRuntimeValidationRejectsInvalidValues(t *testing.T) {
	cases := []struct {
		name string
		cfg  *Config
		want string
	}{
		{"unknown provider", &Config{Provider: "bogus"}, "unknown provider"},
		{"unknown profile", &Config{Profile: "missing"}, "unknown profile"},
		{"unknown prompt style", &Config{Provider: "openai", PromptStyle: "wild"}, "unknown prompt style"},
		{"unknown workflow", &Config{Provider: "openai", Workflow: "nope"}, "unknown workflow"},
		{"unknown permission mode", &Config{Provider: "openai", PermissionMode: "superuser"}, "unknown permission mode"},
		{"unresolved bare model", &Config{Model: "mystery-model-xyz"}, "cannot determine API provider"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			app := newValidationApp(tc.cfg)
			err := app.reloadRuntime()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("reloadRuntime error = %v, want containing %q", err, tc.want)
			}
		})
	}
}

func TestReloadRuntimeAcceptsValidProvidersAndRoutesBareModels(t *testing.T) {
	// Known protocols + catalog providers should build an API client.
	for _, prov := range []string{"openai", "anthropic", "deepseek", "bedrock", "vertex", "foundry", "openrouter"} {
		app := newValidationApp(&Config{Provider: prov, Model: "claude-sonnet-4-20250514"})
		if err := app.reloadRuntime(); err != nil {
			t.Errorf("reloadRuntime(%s) error = %v", prov, err)
		}
	}
	app := newValidationApp(&Config{Model: "gpt-4o-mini"})
	if err := app.reloadRuntime(); err != nil {
		t.Fatalf("bare gpt model error = %v", err)
	}
	if app.effective.ProviderID != "openai" || app.effective.Provider != "openai" {
		t.Fatalf("bare gpt model effective = %+v", app.effective)
	}
	if !slices.Contains([]string{"openai"}, app.effective.Provider) {
		t.Fatalf("provider = %q", app.effective.Provider)
	}
}
