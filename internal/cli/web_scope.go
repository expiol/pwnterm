package cli

import (
	"context"
	"fmt"
	"strings"

	"github.com/expiol/pwnterm/internal/platform"
)

// webFetchScopeCheck enforces the active engagement's authorized scope for
// WebFetch before any request (and on every redirect). WebFetch is not a
// free-form internet client: when no engagement task/scope is bound it fails
// closed, and out-of-scope targets are rejected even if the operator approved
// the WebFetch tool call.
func (a *App) webFetchScopeCheck(ctx context.Context, rawURL string) error {
	if a == nil || a.platform == nil {
		return fmt.Errorf("WebFetch requires the engagement workspace and an authorized scope")
	}
	a.taskMu.RLock()
	current := a.task
	a.taskMu.RUnlock()
	if current == nil {
		return fmt.Errorf("WebFetch requires a bound engagement scope; bind a task with configure_engagement or use http_request after binding scope")
	}
	task, err := a.platform.Store().GetTask(ctx, current.ID)
	if err != nil {
		return fmt.Errorf("WebFetch scope check failed: %w", err)
	}
	if len(task.ScopePolicy.Include) == 0 {
		return fmt.Errorf("task %s has no authorized scope; add scope before using WebFetch", task.ID)
	}
	if ok, reason := platform.EvaluateScope(task.ScopePolicy, strings.TrimSpace(rawURL)); !ok {
		return fmt.Errorf("WebFetch target is outside the authorized scope (%s)", reason)
	}
	return nil
}
