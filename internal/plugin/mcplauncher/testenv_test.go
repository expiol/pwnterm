package mcplauncher

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin"
)

// mcpTestEnv bundles a real plugin store, a real platform workspace/task and a
// fresh test signing key. Plugins are installed through the real
// Store.Install path (signed with the ephemeral key) so the launcher exercises
// the genuine four-layer plugin gate.
type mcpTestEnv struct {
	home  string
	store *plugin.Store
	ps    *platform.Store
	task  platform.Task
	pub   ed25519.PublicKey
	priv  ed25519.PrivateKey
}

func newMCPTestEnv(t *testing.T) *mcpTestEnv {
	t.Helper()
	home := t.TempDir()
	store := plugin.NewStore(home)
	ps, err := platform.Open(filepath.Join(home, "platform.db"))
	if err != nil {
		t.Fatalf("platform.Open: %v", err)
	}
	t.Cleanup(func() { _ = ps.Close() })
	task, err := ps.CreateTask(t.Context(), platform.CreateTaskInput{Goal: "mcp launcher test", Scope: []string{"example.test"}})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	pub, priv, err := plugin.GenerateSigningKey()
	if err != nil {
		t.Fatalf("GenerateSigningKey: %v", err)
	}
	return &mcpTestEnv{home: home, store: store, ps: ps, task: task, pub: pub, priv: priv}
}

// installSigned stages a package, signs its manifest with the env key, installs
// it (must remain disabled by default), enables it, and grants it to the test
// task via the real operator grant helper.
func (e *mcpTestEnv) installSigned(t *testing.T, m plugin.Manifest, files map[string][]byte) plugin.LockEntry {
	t.Helper()
	dir := t.TempDir()
	m.Files = map[string]string{}
	for rel, data := range files {
		m.Files[rel] = plugin.SHA256Bytes(data)
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, data, 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	raw, err := json.MarshalIndent(&m, "", "  ")
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, plugin.ManifestFileName), raw, 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	digest, err := plugin.ComputeDirSHA256(dir)
	if err != nil {
		t.Fatalf("ComputeDirSHA256: %v", err)
	}
	sig := plugin.SignManifestEd25519(e.priv, raw)
	res, err := e.store.Install(t.Context(), plugin.InstallOptions{
		Source:      dir,
		SHA256:      digest,
		Signature:   sig,
		TrustedKeys: []plugin.TrustedKey{plugin.TrustedKeyFromEd25519(e.pub)},
	})
	if err != nil {
		t.Fatalf("install %s: %v", m.ID, err)
	}
	if res.Entry.Enabled {
		t.Fatalf("plugin %s must be installed disabled", m.ID)
	}
	if _, err := e.store.SetEnabled(m.ID, true); err != nil {
		t.Fatalf("enable %s: %v", m.ID, err)
	}
	if _, err := plugin.GrantPluginForTask(t.Context(), e.ps, e.store, m.ID, e.task.IssueKey); err != nil {
		t.Fatalf("grant %s: %v", m.ID, err)
	}
	fresh, err := e.ps.GetTask(t.Context(), e.task.ID)
	if err != nil {
		t.Fatalf("reload task: %v", err)
	}
	e.task = fresh
	entry, _ := e.store.Get(m.ID)
	return entry
}

func roTool(name string) plugin.ToolSpec {
	return plugin.ToolSpec{Name: name, Description: "Read-only test tool " + name, ReadOnly: true, Risk: "read", Approval: "task"}
}

func roScopedTool(name string, scopeArgs ...string) plugin.ToolSpec {
	spec := roTool(name)
	spec.ScopeArgs = scopeArgs
	return spec
}

func stdioManifest(id string, tools []plugin.ToolSpec, secrets ...string) plugin.Manifest {
	return plugin.Manifest{
		SchemaVersion: plugin.ManifestSchemaVersion,
		ID:            id,
		Version:       "1.0.0",
		Name:          "Test MCP adapter " + id,
		Description:   "Deterministic first-party builtin test adapter",
		License:       "MIT",
		Kind:          plugin.KindStdioMCP,
		RiskLevel:     "low",
		Compat:        plugin.Compat{PwnTerm: ">=3.3.0 <4"},
		Capabilities:  []string{"tools"},
		Entrypoint:    &plugin.Entrypoint{Type: plugin.EntrypointBuiltin},
		Permissions:   &plugin.Permissions{Spawn: true, Secrets: secrets},
		Tools:         tools,
	}
}

func httpManifest(id, url string, network []string, tools []plugin.ToolSpec) plugin.Manifest {
	return plugin.Manifest{
		SchemaVersion: plugin.ManifestSchemaVersion,
		ID:            id,
		Version:       "1.0.0",
		Name:          "Test HTTP MCP adapter " + id,
		Description:   "Deterministic HTTP MCP test server",
		License:       "MIT",
		Kind:          plugin.KindHTTPMCP,
		RiskLevel:     "low",
		Compat:        plugin.Compat{PwnTerm: ">=3.3.0 <4"},
		Capabilities:  []string{"tools"},
		Entrypoint:    &plugin.Entrypoint{Type: plugin.EntrypointHTTP, URL: url},
		Permissions:   &plugin.Permissions{Network: network},
		Tools:         tools,
	}
}

// toolNames returns the namespaced names of a discovery result.
func toolNames(tools []DiscoveredTool) []string {
	out := make([]string, 0, len(tools))
	for _, t := range tools {
		out = append(out, t.Name)
	}
	return out
}

func findTool(tools []DiscoveredTool, name string) (DiscoveredTool, bool) {
	for _, t := range tools {
		if t.Name == name {
			return t, true
		}
	}
	return DiscoveredTool{}, false
}

// options injects the host gates the CLI App normally wires: a real target
// approval gate against the test workspace store, and (unless the test
// overrides it) a permissive egress guard. HTTP egress tests override the
// guard explicitly; a nil guard is tested via a bare NewManager.
func (e *mcpTestEnv) options(opt Options) Options {
	if opt.TargetGate == nil {
		opt.TargetGate = func(ctx context.Context, task platform.Task, target string) error {
			dec, err := e.ps.CheckTargetGate(ctx, task.ID, target)
			if err != nil {
				return err
			}
			if !dec.Allowed {
				reason := dec.Reason
				if reason == "" {
					reason = "target " + dec.Host + " is " + dec.State
				}
				return fmt.Errorf("%s: %s", dec.State, reason)
			}
			return nil
		}
	}
	if opt.EgressGuard == nil {
		opt.EgressGuard = func(context.Context, platform.Task, string) error { return nil }
	}
	return opt
}

func (e *mcpTestEnv) newManager(t *testing.T) *Manager {
	t.Helper()
	mgr := NewManagerWithOptions(e.store, e.options(Options{}))
	t.Cleanup(mgr.Close)
	return mgr
}

func (e *mcpTestEnv) newManagerWithOptions(t *testing.T, opt Options) *Manager {
	t.Helper()
	mgr := NewManagerWithOptions(e.store, e.options(opt))
	t.Cleanup(mgr.Close)
	return mgr
}
