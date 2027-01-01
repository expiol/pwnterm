package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
)

const duplicateProbeWindow = 5 * time.Minute

// recentDuplicateGET looks for an identical unauth GET/HEAD captured by the
// HTTP tools within duplicateProbeWindow. It is intentionally narrow:
//   - only GET/HEAD with no caller-supplied headers, body, mutator, proxy or
//     redirect following;
//   - only role "unauth" (authenticated identities can rotate tokens/cookies,
//     and explicit headers can change semantics);
//   - URLs whose values were redacted are never collapsed (different tokens/
//     secrets would otherwise look identical);
//   - recent 408/429/5xx responses are not reused because they are transient.
//
// The caller must also check node/via/proxy constraints before calling.
func recentDuplicateGET(ctx context.Context, store *platform.Store, taskID, method, rawURL, identityRole string) (*platform.Traffic, time.Duration, bool) {
	if store == nil {
		return nil, 0, false
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if method != http.MethodGet && method != http.MethodHead {
		return nil, 0, false
	}
	if strings.TrimSpace(identityRole) != platform.EndpointRoleUnauth {
		return nil, 0, false
	}
	cleanURL := strings.TrimSpace(rawURL)
	if cleanURL == "" || platform.RedactURL(cleanURL) != cleanURL {
		return nil, 0, false
	}
	rows, err := store.FindRecentTrafficForDedupe(ctx, taskID, method, cleanURL, identityRole, time.Now().Add(-duplicateProbeWindow), 10)
	if err != nil {
		return nil, 0, false
	}
	for _, row := range rows {
		if row.StatusCode == http.StatusRequestTimeout || row.StatusCode == http.StatusTooManyRequests || row.StatusCode >= 500 {
			continue
		}
		full, gerr := store.GetTraffic(ctx, row.ID)
		if gerr != nil {
			full = row
		}
		age := time.Since(full.CreatedAt)
		if age < 0 {
			age = 0
		}
		return &full, age, true
	}
	return nil, 0, false
}

func formatHTTPDuplicateReuse(tr platform.Traffic, age time.Duration) string {
	var out strings.Builder
	fmt.Fprintf(&out, "HTTP %d %s (recent duplicate preflight; no new request sent; reused exchange captured %ds ago)\n", tr.StatusCode, http.StatusText(tr.StatusCode), int(age.Seconds()))
	out.WriteString(strings.TrimRight(tr.ResponseHeaders, "\n") + "\n\n")
	out.WriteString(clipString(tr.ResponseBody, maxHTTPOutputChars))
	fmt.Fprintf(&out, "\n\n[traffic %s — duplicate suppressed: identical unauth %s %s within %s. Use traffic_search(traffic_id=%q) for the recorded exchange. If you need a fresh confirmation/retest after a state change, resend with force_retest=true.]",
		tr.ID, tr.Method, platform.RedactURL(tr.URL), duplicateProbeWindow, tr.ID)
	return out.String()
}

func formatRawDuplicateReuse(tr platform.Traffic, age time.Duration) string {
	payload := map[string]any{
		"duplicate_suppressed":  true,
		"traffic_id":            tr.ID,
		"method":                tr.Method,
		"url":                   platform.RedactURL(tr.URL),
		"status_code":           tr.StatusCode,
		"duration_ms":           tr.DurationMS,
		"age_seconds":           int(age.Seconds()),
		"identity_role":         tr.IdentityRole,
		"response_headers":      tr.ResponseHeaders,
		"response_body_preview": clipString(tr.ResponseBody, maxHTTPOutputChars),
		"note":                  fmt.Sprintf("No new request was sent: an identical unauth %s was captured within %s. Use traffic_search(traffic_id=%q) for the full exchange, or resend with force_retest=true if you need a fresh confirmation/retest after a state change.", tr.Method, duplicateProbeWindow, tr.ID),
	}
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return fmt.Sprintf("duplicate suppressed: no new request sent; traffic_id=%s", tr.ID)
	}
	return string(raw)
}
