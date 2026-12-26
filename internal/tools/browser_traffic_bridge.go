package tools

import (
	"context"
	"net/url"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/browser"
	"github.com/expiol/pwnterm/internal/platform"
)

// installBrowserTrafficBridge attaches a zero-MITM CDP HTTP/HTTPS exchange sink
// on the browser manager so every in-scope SPA XHR/Fetch/Document/GraphQL
// exchange is redacted and persisted into the active task's traffic store
// (automatically populating traffic_fts trigram search and the resource_objects
// ID dataflow graph).
func installBrowserTrafficBridge(manager *browser.Manager, platformSvc *platform.Service, activeTask func() string) {
	if manager == nil || platformSvc == nil || activeTask == nil {
		return
	}
	manager.SetExchangeSink(func(ex browser.CapturedExchange) {
		taskID := strings.TrimSpace(activeTask())
		if taskID == "" {
			return
		}
		store := platformSvc.Store()
		if store == nil {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		task, err := store.GetTask(ctx, taskID)
		if err != nil {
			return
		}
		if ok, _ := platform.EvaluateScope(task.ScopePolicy, ex.URL); !ok {
			return
		}
		if err := enforceTargetGate(ctx, store, taskID, ex.URL); err != nil {
			return
		}

		parsed, err := url.Parse(ex.URL)
		if err != nil || parsed.Host == "" {
			return
		}

		role := inferBrowserExchangeRole(ctx, store, taskID, ex.Profile, ex.RequestHeaders)
		method := strings.ToUpper(strings.TrimSpace(ex.Method))
		if method == "" {
			method = "GET"
		}

		_, _ = store.RecordTraffic(ctx, platform.Traffic{
			TaskID:          taskID,
			Method:          method,
			URL:             ex.URL,
			Host:            parsed.Host,
			Path:            parsed.Path,
			StatusCode:      ex.StatusCode,
			RequestHeaders:  formatRedactedHeaderLines(ex.RequestHeaders),
			RequestBody:     ex.RequestBody,
			ResponseHeaders: formatRedactedHeaderLines(ex.ResponseHeaders),
			ResponseBody:    ex.ResponseBody,
			IsBinary:        ex.IsBinary,
			DurationMS:      ex.DurationMS,
			Source:          "browser:cdp",
			ProxyProfile:    ex.ProxyProfile,
			IdentityRole:    role,
		})
	})
}

func inferBrowserExchangeRole(ctx context.Context, store *platform.Store, taskID, profile string, reqHeaders map[string]string) string {
	prof := strings.TrimSpace(profile)
	if prof != "" {
		if ident, err := store.GetIdentityByRole(ctx, taskID, prof); err == nil {
			return ident.RoleName
		}
		if items, err := store.ListIdentities(ctx, taskID); err == nil {
			for _, cand := range items {
				if strings.EqualFold(strings.TrimSpace(cand.RoleName), prof) {
					return cand.RoleName
				}
			}
		}
	}
	if !requestHasCredentialHeader(reqHeaders) {
		return platform.EndpointRoleUnauth
	}
	return ""
}
