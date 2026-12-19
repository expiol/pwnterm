package c2ref

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/plugin"
)

// TestC2ExampleManifestsAreValid keeps the shipped c2-mock / c2-caldera /
// c2-sliver example manifests structurally valid: c2-adapter kind, builtin
// entrypoint, spawn permission, a known provider, the six fixed operations,
// and (for network providers) an allowlisted host:port plus env: secret refs.
// They are executable kinds, so installing them still requires an operator
// trusted signature (covered by the c2broker / internal/cli E2E tests).
func TestC2ExampleManifestsAreValid(t *testing.T) {
	root := filepath.Join("..", "..", "..", "examples", "plugins")
	wantProvider := map[string]string{"c2-mock": "mock", "c2-caldera": "caldera", "c2-sliver": "sliver"}
	for id, provider := range wantProvider {
		raw, err := os.ReadFile(filepath.Join(root, id, plugin.ManifestFileName))
		if err != nil {
			t.Fatalf("%s: read example manifest: %v", id, err)
		}
		m, err := plugin.ParseManifest(raw)
		if err != nil {
			t.Fatalf("%s: ParseManifest: %v", id, err)
		}
		if m.Kind != plugin.KindC2Adapter || m.ID != id {
			t.Fatalf("%s: kind/id = %q/%q", id, m.Kind, m.ID)
		}
		if m.Entrypoint == nil || m.Entrypoint.Type != plugin.EntrypointBuiltin {
			t.Fatalf("%s: entrypoint = %+v, want builtin", id, m.Entrypoint)
		}
		if m.Permissions == nil || !m.Permissions.Spawn {
			t.Fatalf("%s: permissions.spawn must be true", id)
		}
		if m.C2 == nil || m.C2.Provider != provider {
			t.Fatalf("%s: c2 provider = %+v, want %q", id, m.C2, provider)
		}
		gotOps := append([]string(nil), m.C2.Operations...)
		sort.Strings(gotOps)
		wantOps := append([]string(nil), plugin.C2AllowedOperations...)
		sort.Strings(wantOps)
		if strings.Join(gotOps, ",") != strings.Join(wantOps, ",") {
			t.Fatalf("%s: operations = %v, want all fixed operations %v", id, gotOps, wantOps)
		}
		if m.C2.Provider != "mock" {
			if len(m.Permissions.Network) == 0 {
				t.Fatalf("%s: network provider must declare permissions.network", id)
			}
			if len(m.Permissions.Secrets) == 0 {
				t.Fatalf("%s: network provider must declare env: secret refs", id)
			}
			for _, ref := range m.Permissions.Secrets {
				if !strings.HasPrefix(ref, "env:") {
					t.Fatalf("%s: secret ref %q is not an env: reference", id, ref)
				}
			}
		}
	}
}
