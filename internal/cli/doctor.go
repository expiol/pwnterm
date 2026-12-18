package cli

import (
	"context"
	"fmt"

	"github.com/expiol/pwnterm/internal/contextbudget"
	"os/exec"
	"strings"

	"github.com/expiol/pwnterm/internal/storage"
)

// Diagnostic is one doctor check result.
type Diagnostic struct {
	Level  string // ok | warn | fail
	Name   string
	Detail string
}

// Doctor runs local environment diagnostics.
func (a *App) Doctor() []Diagnostic {
	var out []Diagnostic
	layout := storage.Current()
	if err := layout.Ensure(); err != nil {
		out = append(out, Diagnostic{"fail", "home", fmt.Sprintf("%s not usable: %v", layout.Home, err)})
	} else {
		out = append(out, Diagnostic{"ok", "home", layout.Home})
	}
	if a.effective.APIKey == "" {
		out = append(out, Diagnostic{"warn", "credentials", "no API key resolved; set one with `pwnterm config set --api-key ...` or environment variables"})
	} else {
		out = append(out, Diagnostic{"ok", "credentials", "API key present for provider " + a.effective.Provider})
	}
	out = append(out, Diagnostic{"ok", "model", a.effective.Model})
	out = append(out, Diagnostic{"ok", "prompt", fmt.Sprintf("%s (%s)", a.style, a.styleWhy)})
	out = append(out, Diagnostic{"ok", "context", fmt.Sprintf("%s tokens window (%s), reserve %s, keep recent %s",
		contextbudget.FormatTokens(a.effective.ContextWindow), a.effective.ContextWindowSource,
		contextbudget.FormatTokens(a.effective.ContextReserveTokens), contextbudget.FormatTokens(a.effective.KeepRecentTokens))})
	if a.platform == nil {
		out = append(out, Diagnostic{"warn", "workspace", "platform database unavailable"})
	} else {
		stats, err := a.platform.Store().Dashboard(context.Background())
		if err != nil {
			out = append(out, Diagnostic{"fail", "workspace", err.Error()})
		} else {
			out = append(out, Diagnostic{"ok", "workspace", fmt.Sprintf("%d tasks, %d findings, %d assets", stats.Tasks, stats.Findings, stats.Assets)})
		}
	}
	if a.catalog != nil {
		out = append(out, Diagnostic{"ok", "catalog", fmt.Sprintf("%d embedded adapter packs", len(a.catalog.Catalog().Packs))})
		if names := a.catalog.InstalledNames(); len(names) > 0 {
			out = append(out, Diagnostic{"ok", "adapters", strings.Join(names, ", ")})
			for _, name := range names {
				pack, ok := a.catalog.Catalog().Find(name)
				if !ok || strings.TrimSpace(pack.Verify) == "" {
					continue
				}
				bin := strings.Fields(pack.Verify)[0]
				if bin == "python3" || bin == "sudo" {
					bin = strings.Fields(pack.Verify)[0]
				}
				if _, err := exec.LookPath(bin); err != nil {
					out = append(out, Diagnostic{"warn", "binary:" + bin, "adapter installed but binary not found on PATH"})
				} else {
					out = append(out, Diagnostic{"ok", "binary:" + bin, "on PATH"})
				}
			}
		} else {
			out = append(out, Diagnostic{"warn", "adapters", "none installed; run `pwnterm tools list` and `pwnterm tools install <name>`"})
		}
	}
	for _, bin := range []string{"git", "sh"} {
		if _, err := exec.LookPath(bin); err != nil {
			out = append(out, Diagnostic{"warn", "binary:" + bin, "not found on PATH"})
		} else {
			out = append(out, Diagnostic{"ok", "binary:" + bin, "on PATH"})
		}
	}
	return out
}
