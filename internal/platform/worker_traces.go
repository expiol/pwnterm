package platform

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
)

// P1b worker trace sharing: a small, safe, task-scoped record of what
// autonomous workers did. Only bounded, redacted summaries of tool calls are
// stored here; raw tool input/output, assistant reasoning and images never
// are. The read-only search_worker_traces tool exposes these rows to the model.
const (
	WorkerKindSchedulerWorker = "scheduler_worker"
	WorkerKindSubagent        = "subagent"
	WorkerKindPlanner         = "planner"

	// WorkerTraceSearchToolName is the read-only search tool. Recorders skip
	// events for this tool so searching traces never generates trace noise.
	WorkerTraceSearchToolName = "search_worker_traces"

	// MaxWorkerTraceInputChars / MaxWorkerTraceOutputChars bound each stored
	// summary (runes, including the truncation marker). Error summaries are
	// bounded separately.
	MaxWorkerTraceInputChars  = 800
	MaxWorkerTraceOutputChars = 1500
	MaxWorkerTraceErrorChars  = 600

	// MaxWorkerTracesPerTask is the retention cap: on insert the oldest rows for
	// the same task are pruned so a task never stores more than this many rows.
	MaxWorkerTracesPerTask = 2000
)

// workerTraceRowCap is a variable so tests can exercise pruning without
// inserting 2000+ rows. Production uses MaxWorkerTracesPerTask.
var workerTraceRowCap = MaxWorkerTracesPerTask

const (
	workerTraceMaxLabelChars     = 200
	workerTraceMaxRefChars       = 120
	workerTraceMaxToolNameChars  = 64
	workerTraceMaxToolUseIDChars = 120
	workerTraceMaxDecisionChars  = 64
	workerTraceTruncationMarker  = " …[truncated]"
	workerTraceSearchDefaultLim  = 10
	workerTraceSearchMaxLimit    = 50
)

// WorkerTrace is one redacted, truncated tool-call summary recorded from a
// scheduler worker, a subagent or a planner pass.
type WorkerTrace struct {
	ID            string    `json:"id"`
	TaskID        string    `json:"task_id"`
	WorkerKind    string    `json:"worker_kind"`
	WorkerRef     string    `json:"worker_ref,omitempty"`
	WorkerLabel   string    `json:"worker_label,omitempty"`
	HypothesisID  string    `json:"hypothesis_id,omitempty"`
	AgentRunID    string    `json:"agent_run_id,omitempty"`
	ToolName      string    `json:"tool_name"`
	ToolUseID     string    `json:"tool_use_id,omitempty"`
	Decision      string    `json:"decision,omitempty"`
	InputSummary  string    `json:"input_summary"`
	OutputSummary string    `json:"output_summary"`
	ErrorSummary  string    `json:"error_summary,omitempty"`
	IsError       bool      `json:"is_error"`
	DurationMs    int64     `json:"duration_ms"`
	CreatedAt     time.Time `json:"created_at"`
}

// WorkerTraceInput is what a recorder passes in for one tool call. The raw
// tool input/output are scrubbed and truncated by AddWorkerTrace before they
// are persisted; callers never write raw values directly.
type WorkerTraceInput struct {
	TaskID       string
	WorkerKind   string
	WorkerRef    string
	WorkerLabel  string
	HypothesisID string
	AgentRunID   string
	ToolName     string
	ToolUseID    string
	Decision     string
	ToolInput    string
	ToolOutput   string
	Error        string
	IsError      bool
	DurationMs   int64
	// CreatedAt is optional; zero means now. It exists for deterministic tests
	// and age-window searches.
	CreatedAt time.Time
}

// WorkerTraceFilter selects task-scoped worker traces. TaskID is mandatory at
// the store layer so no query can ever span tasks.
type WorkerTraceFilter struct {
	TaskID       string
	Query        string
	WorkerKind   string
	ToolName     string
	WorkerRef    string
	HypothesisID string
	AgentRunID   string
	Since        time.Time
	Limit        int
}

var (
	// The inline header patterns find credential headers even when they are
	// embedded in a curl command or a sentence rather than at the start of a
	// line. Cookie values run to the end of the line (or closing quote), while
	// single-token headers stop at whitespace/semicolon so harmless trailing
	// text (e.g. "retry later") survives in the summary.
	traceCookieHeaderRe = regexp.MustCompile(`(?i)\b((?:set-)?cookie)\s*[:=]\s*(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\r\n'"]*)`)
	traceAuthHeaderRe   = regexp.MustCompile(`(?i)\b((?:proxy-)?authorization)\s*[:=]\s*["']?(?:[A-Za-z]+\s+)?[^\s"']+`)
	traceKeyHeaderRe    = regexp.MustCompile(`(?i)\b(x-api-key|api-key|apikey|x-auth-token|x-access-token|x-session-token|x-csrf-token|x-xsrf-token|x-amz-security-token|x-session-id|session-id|sessionid|x-auth|x-authentication)\s*[:=]\s*(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s"';]+)`)
	// traceJSONPairRe matches "quoted key": value pairs in JSON fragments
	// embedded in free text. Full JSON documents are parsed and walked instead.
	traceJSONPairRe = regexp.MustCompile(`("(?:[^"\\]|\\.)*")(\s*:\s*)("(?:[^"\\]|\\.)*"|[^,}\]\s]+)`)
	traceBearerRe   = regexp.MustCompile(`(?i)\b((?:bearer|basic)\s+)[A-Za-z0-9._~+/=-]{4,}`)
	// traceSecretAssignRe covers key=value / key: value forms and env-style
	// assignments such as AWS_SECRET_ACCESS_KEY=..., GITHUB_TOKEN=... or
	// DB_PASSWORD=..., including quoted values.
	traceSecretAssignRe = regexp.MustCompile(`(?i)\b((?:[A-Za-z0-9_.\-]*?)(?:password|passwd|pwd|secret|tokens?|api[_-]?key|apikey|access[_-]?key|private[_-]?key|sess(?:ion)?[_-]?(?:id|token|key)?|cookie|credentials?|jwt|csrf|xsrf|signature|auth[_-]?key|client[_-]?secret|authorization|auth[_-]?tokens?)[A-Za-z0-9_.\-]*\s*[:=]\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^"'\s,;&]+)`)
	traceFlagSecretRe   = regexp.MustCompile(`(?i)((?:^|\s)--?(?:password|passwd|token|api-key|api_key|apikey|secret|auth-token|access-token|client-secret|cookie|signature)(?:=|\s+))(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s"']+)`)
	traceUserFlagRe     = regexp.MustCompile(`(?i)((?:^|\s)(?:-u|--user|--proxy-user)(?:=|\s+))(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s"']+)`)
	tracePEMRe          = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`)
	traceURLRe          = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.\-]*://[^\s"'<>]+`)
	traceUserInfoRe     = regexp.MustCompile(`\b([A-Za-z0-9._%+\-]{2,}):([^\s@'"<>/]{2,})@([A-Za-z0-9.\-]+(?::\d+)?)\b`)
	traceDataURLRe      = regexp.MustCompile(`(?i)data:image/[a-z0-9.+\-]+(?:;[a-z0-9=.\-]+)*;base64,[A-Za-z0-9+/=]+`)
	traceImageBase64Re  = regexp.MustCompile(`(?:iVBORw0KGgo|/9j/4AAQ|R0lGODlh|UklGR|PHN2Zy)[A-Za-z0-9+/=]{16,}`)
	traceLongBase64Re   = regexp.MustCompile(`[A-Za-z0-9+/]{240,}={0,2}`)
	traceLongBase64URL  = regexp.MustCompile(`[A-Za-z0-9_\-]{300,}`)
	traceSensitiveObjRe = regexp.MustCompile(`(?i)("(?:renewal_recipe|renewalRecipe|renewal_recipe_json|renewalRecipeJson|vars)"\s*:\s*)\{[^{}]*\}`)
	traceIdentityHdrsRe = regexp.MustCompile(`(?i)("(?:headers|custom_headers|customHeaders)"\s*:\s*)\{[^{}]*\}`)
)

// sensitiveTraceKey reports whether a JSON-style key names a credential or
// session value. It is deliberately conservative: redacting a benign "token"
// counter is preferable to persisting a live credential.
func sensitiveTraceKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	if k == "" {
		return false
	}
	compact := strings.NewReplacer("-", "", "_", "", " ", "", ".", "").Replace(k)
	switch compact {
	case "authorization", "proxyauthorization", "auth", "xauth", "cookie", "setcookie", "apikey", "xapikey",
		"password", "passwd", "pwd", "pass", "secret", "token", "session", "credentials", "credential",
		"jwt", "bearer", "authentication", "authtoken", "accesskey", "privatekey", "secretkey", "clientsecret",
		"sessionid", "sessionkey", "sessiontoken", "sess", "sessid", "csrf", "xsrf", "csrftoken", "xsrftoken",
		"signature", "requesttoken", "renewalrecipe", "renewalrecipejson", "vars":
		return true
	}
	for _, kw := range []string{
		"password", "passwd", "secret", "secretkey", "token", "apikey", "accesskey", "privatekey",
		"credential", "cookie", "sessid", "sessionid", "sessiontoken", "sessionkey", "authorization", "authkey",
		"authtoken", "csrf", "xsrf", "signature",
	} {
		if strings.HasPrefix(compact, kw) || strings.HasSuffix(compact, kw) {
			return true
		}
	}
	return strings.HasSuffix(compact, "keyid") || strings.HasSuffix(compact, "base64")
}

func sanitizeTraceControlChars(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

func redactTraceURLMatch(raw string) string {
	trimmed := strings.TrimRight(raw, ").,;:!?>]}")
	suffix := raw[len(trimmed):]
	return RedactURL(trimmed) + suffix
}

func redactTraceJSONPairs(text string) string {
	return traceJSONPairRe.ReplaceAllStringFunc(text, func(m string) string {
		sub := traceJSONPairRe.FindStringSubmatch(m)
		if len(sub) != 4 {
			return m
		}
		var key string
		if err := json.Unmarshal([]byte(sub[1]), &key); err != nil {
			return m
		}
		if !sensitiveTraceKey(key) {
			return m
		}
		return sub[1] + sub[2] + `"<redacted>"`
	})
}

func isIdentityTraceTool(toolName string) bool {
	t := strings.ToLower(strings.TrimSpace(toolName))
	switch t {
	case "upsert_identity", "identity_session":
		return true
	}
	for _, suffix := range []string{"__upsert_identity", "__identity_session", ".upsert_identity", ".identity_session", "/upsert_identity", "/identity_session"} {
		if strings.HasSuffix(t, suffix) {
			return true
		}
	}
	return false
}

func isTraceHeadersMapKey(key string) bool {
	compact := strings.NewReplacer("-", "", "_", "", " ", "", ".", "").Replace(strings.ToLower(strings.TrimSpace(key)))
	switch compact {
	case "headers", "requestheaders", "responseheaders", "extraheaders", "customheaders":
		return true
	default:
		return false
	}
}

func isCustomAuthHeaderName(headerName string) bool {
	if sensitiveTraceKey(headerName) {
		return true
	}
	lower := strings.ToLower(strings.TrimSpace(headerName))
	if sensitiveHeaders[lower] {
		return true
	}
	for _, kw := range []string{
		"auth", "token", "secret", "apikey", "api-key", "api_key",
		"cookie", "session", "passwd", "password", "jwt", "bearer",
		"credential", "signature", "csrf", "xsrf", "ticket",
	} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func scrubTraceHeadersMap(hdrs map[string]any, toolName string, forceAll bool) map[string]any {
	out := make(map[string]any, len(hdrs))
	redactAll := forceAll || isIdentityTraceTool(toolName)
	for hk, hv := range hdrs {
		if redactAll || isCustomAuthHeaderName(hk) {
			out[hk] = "<redacted>"
			continue
		}
		switch tv := hv.(type) {
		case string:
			clean := sanitizeTraceControlChars(tv)
			redacted := RedactHeaderValue(hk, clean)
			out[hk] = scrubWorkerTracePlainText(redacted)
		case []any:
			arr := make([]any, len(tv))
			for i, elem := range tv {
				if es, ok := elem.(string); ok {
					clean := sanitizeTraceControlChars(es)
					arr[i] = scrubWorkerTracePlainText(RedactHeaderValue(hk, clean))
				} else {
					arr[i] = scrubTraceJSON(elem, toolName)
				}
			}
			out[hk] = arr
		default:
			out[hk] = scrubTraceJSON(hv, toolName)
		}
	}
	return out
}

func scrubTraceJSON(v any, toolName string) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			if sensitiveTraceKey(k) {
				out[k] = "<redacted>"
				continue
			}
			if hdrMap, ok := val.(map[string]any); ok && isTraceHeadersMapKey(k) {
				forceAll := strings.EqualFold(strings.ReplaceAll(strings.TrimSpace(k), "_", ""), "customheaders")
				out[k] = scrubTraceHeadersMap(hdrMap, toolName, forceAll)
				continue
			}
			out[k] = scrubTraceJSON(val, toolName)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i := range t {
			out[i] = scrubTraceJSON(t[i], toolName)
		}
		return out
	case string:
		return scrubWorkerTracePlainTextForTool(toolName, sanitizeTraceControlChars(t))
	default:
		return v
	}
}

// scrubWorkerTracePlainText removes credential shapes from free-form tool
// input/output text. It reuses RedactText and layers URL userinfo, JSON
// fragments, inline headers, env-style assignments, PEM blocks and image/base64
// blobs on top.
func scrubWorkerTracePlainText(text string) string {
	return scrubWorkerTracePlainTextForTool("", text)
}

func scrubWorkerTracePlainTextForTool(toolName, text string) string {
	if strings.TrimSpace(text) == "" {
		return text
	}
	out := RedactText(text)
	out = traceSensitiveObjRe.ReplaceAllString(out, `${1}"<redacted>"`)
	if isIdentityTraceTool(toolName) {
		out = traceIdentityHdrsRe.ReplaceAllString(out, `${1}"<redacted>"`)
	}
	out = traceURLRe.ReplaceAllStringFunc(out, redactTraceURLMatch)
	out = tracePEMRe.ReplaceAllString(out, "[private key omitted]")
	out = traceCookieHeaderRe.ReplaceAllStringFunc(out, func(m string) string {
		sub := traceCookieHeaderRe.FindStringSubmatch(m)
		if len(sub) > 1 {
			return sub[1] + ": <redacted>"
		}
		return "<redacted>"
	})
	out = traceAuthHeaderRe.ReplaceAllStringFunc(out, func(m string) string {
		sub := traceAuthHeaderRe.FindStringSubmatch(m)
		if len(sub) > 1 {
			return sub[1] + ": <redacted>"
		}
		return "<redacted>"
	})
	out = traceKeyHeaderRe.ReplaceAllStringFunc(out, func(m string) string {
		sub := traceKeyHeaderRe.FindStringSubmatch(m)
		if len(sub) > 1 {
			return sub[1] + ": <redacted>"
		}
		return "<redacted>"
	})
	out = redactTraceJSONPairs(out)
	out = traceBearerRe.ReplaceAllString(out, "${1}<redacted>")
	out = traceSecretAssignRe.ReplaceAllString(out, "${1}<redacted>")
	out = traceFlagSecretRe.ReplaceAllString(out, "${1}<redacted>")
	out = traceUserFlagRe.ReplaceAllString(out, "${1}<redacted>")
	out = traceUserInfoRe.ReplaceAllStringFunc(out, func(m string) string {
		sub := traceUserInfoRe.FindStringSubmatch(m)
		if len(sub) > 3 {
			return "redacted:redacted@" + sub[3]
		}
		return "redacted:redacted"
	})
	out = traceDataURLRe.ReplaceAllString(out, "[image data omitted]")
	out = traceImageBase64Re.ReplaceAllString(out, "[image data omitted]")
	out = traceLongBase64Re.ReplaceAllString(out, "[binary/base64 data omitted]")
	out = traceLongBase64URL.ReplaceAllString(out, "[binary/base64url data omitted]")
	return out
}

// scrubWorkerTraceText scrubs a tool input/output summary. Full JSON documents
// are decoded with UseNumber, walked key-by-key (sensitive keys become
// "<redacted>"), and re-encoded without HTML escaping; everything else goes
// through the free-text scrubber.
func scrubWorkerTraceText(text string) string {
	return scrubWorkerTraceTextForTool("", text)
}

func scrubWorkerTraceTextForTool(toolName, text string) string {
	if strings.TrimSpace(text) == "" {
		return strings.TrimSpace(text)
	}
	text = sanitizeTraceControlChars(text)
	trimmed := strings.TrimSpace(text)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err == nil {
			var extra any
			if err := dec.Decode(&extra); err == io.EOF {
				var buf bytes.Buffer
				enc := json.NewEncoder(&buf)
				enc.SetEscapeHTML(false)
				if err := enc.Encode(scrubTraceJSON(v, toolName)); err == nil {
					return strings.TrimRight(buf.String(), "\n")
				}
			}
		}
	}
	return scrubWorkerTracePlainTextForTool(toolName, text)
}

func truncateWorkerTraceText(text string, maxRunes int) string {
	text = strings.TrimSpace(text)
	if maxRunes <= 0 {
		return text
	}
	runes := []rune(text)
	if len(runes) <= maxRunes {
		return text
	}
	marker := []rune(workerTraceTruncationMarker)
	if maxRunes <= len(marker) {
		return string(marker[:maxRunes])
	}
	cut := strings.TrimRight(string(runes[:maxRunes-len(marker)]), " \t\r\n")
	return cut + workerTraceTruncationMarker
}

func truncateWorkerTraceField(text string, maxRunes int) string {
	text = strings.TrimSpace(text)
	if maxRunes <= 0 {
		return text
	}
	runes := []rune(text)
	if len(runes) <= maxRunes {
		return text
	}
	if maxRunes <= 1 {
		return string(runes[:maxRunes])
	}
	return strings.TrimRight(string(runes[:maxRunes-1]), " \t\r\n") + "…"
}

func normalizeWorkerTraceKind(kind string) string {
	return strings.ToLower(strings.TrimSpace(kind))
}

// AddWorkerTrace scrubs and bounds one tool-call summary, then persists it and
// prunes the oldest rows for the task beyond MaxWorkerTracesPerTask. It is
// safe for concurrent callers (the store serializes writes on one connection).
func (s *Store) AddWorkerTrace(ctx context.Context, in WorkerTraceInput) (WorkerTrace, error) {
	taskID := strings.TrimSpace(in.TaskID)
	if taskID == "" {
		return WorkerTrace{}, fmt.Errorf("task_id is required for a worker trace")
	}
	kind := normalizeWorkerTraceKind(in.WorkerKind)
	switch kind {
	case WorkerKindSchedulerWorker, WorkerKindSubagent, WorkerKindPlanner:
	default:
		return WorkerTrace{}, fmt.Errorf("worker_kind must be one of %s, %s, %s", WorkerKindSchedulerWorker, WorkerKindSubagent, WorkerKindPlanner)
	}
	toolName := truncateWorkerTraceField(scrubWorkerTraceText(in.ToolName), workerTraceMaxToolNameChars)
	if toolName == "" {
		return WorkerTrace{}, fmt.Errorf("tool_name is required for a worker trace")
	}
	createdAt := in.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	duration := in.DurationMs
	if duration < 0 {
		duration = 0
	}
	trace := WorkerTrace{
		ID:            NewID("wtr"),
		TaskID:        taskID,
		WorkerKind:    kind,
		WorkerRef:     truncateWorkerTraceField(scrubWorkerTraceText(in.WorkerRef), workerTraceMaxRefChars),
		WorkerLabel:   truncateWorkerTraceField(scrubWorkerTraceText(in.WorkerLabel), workerTraceMaxLabelChars),
		HypothesisID:  truncateWorkerTraceField(scrubWorkerTraceText(in.HypothesisID), workerTraceMaxRefChars),
		AgentRunID:    truncateWorkerTraceField(scrubWorkerTraceText(in.AgentRunID), workerTraceMaxRefChars),
		ToolName:      toolName,
		ToolUseID:     truncateWorkerTraceField(scrubWorkerTraceText(in.ToolUseID), workerTraceMaxToolUseIDChars),
		Decision:      truncateWorkerTraceField(scrubWorkerTraceText(in.Decision), workerTraceMaxDecisionChars),
		InputSummary:  truncateWorkerTraceText(scrubWorkerTraceTextForTool(toolName, in.ToolInput), MaxWorkerTraceInputChars),
		OutputSummary: truncateWorkerTraceText(scrubWorkerTraceTextForTool(toolName, in.ToolOutput), MaxWorkerTraceOutputChars),
		ErrorSummary:  truncateWorkerTraceText(scrubWorkerTraceTextForTool(toolName, in.Error), MaxWorkerTraceErrorChars),
		IsError:       in.IsError || strings.TrimSpace(in.Error) != "",
		DurationMs:    duration,
		CreatedAt:     createdAt,
	}
	rowCap := workerTraceRowCap
	if rowCap <= 0 {
		rowCap = MaxWorkerTracesPerTask
	}
	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO worker_traces
			(id, task_id, worker_kind, worker_ref, worker_label, hypothesis_id, agent_run_id,
			 tool_name, tool_use_id, decision, input_summary, output_summary, error_summary,
			 is_error, duration_ms, created_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			trace.ID, trace.TaskID, trace.WorkerKind, trace.WorkerRef, trace.WorkerLabel,
			trace.HypothesisID, trace.AgentRunID, trace.ToolName, trace.ToolUseID, trace.Decision,
			trace.InputSummary, trace.OutputSummary, trace.ErrorSummary, boolToInt(trace.IsError),
			trace.DurationMs, ms(trace.CreatedAt)); err != nil {
			return err
		}
		// Retention: keep only the newest rowCap rows for this task. Rows of
		// other tasks are untouched and the ordering matches search (newest
		// first, insertion order as tie-breaker).
		_, err := tx.ExecContext(ctx, `DELETE FROM worker_traces WHERE task_id = ? AND rowid NOT IN (
			SELECT rowid FROM worker_traces WHERE task_id = ? ORDER BY created_at DESC, rowid DESC LIMIT ?
		)`, taskID, taskID, rowCap)
		return err
	})
	if err != nil {
		return WorkerTrace{}, err
	}
	return trace, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func escapeWorkerTraceLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

func scanWorkerTrace(sc interface{ Scan(...any) error }) (WorkerTrace, error) {
	var t WorkerTrace
	var created int64
	var isError int
	if err := sc.Scan(&t.ID, &t.TaskID, &t.WorkerKind, &t.WorkerRef, &t.WorkerLabel,
		&t.HypothesisID, &t.AgentRunID, &t.ToolName, &t.ToolUseID, &t.Decision,
		&t.InputSummary, &t.OutputSummary, &t.ErrorSummary, &isError, &t.DurationMs, &created); err != nil {
		return WorkerTrace{}, err
	}
	t.IsError = isError != 0
	t.CreatedAt = fromMS(created)
	return t, nil
}

const workerTraceSelectColumns = `id, task_id, worker_kind, worker_ref, worker_label, hypothesis_id, agent_run_id,
	tool_name, tool_use_id, decision, input_summary, output_summary, error_summary, is_error, duration_ms, created_at`

// SearchWorkerTraces returns task-scoped worker traces, newest first. TaskID is
// mandatory: there is no cross-task code path. limit defaults to 10 and is
// capped at 50. Query is a case-insensitive substring match over the tool name,
// redacted input/output/error summaries, worker label and worker references
// (escaped so "%" and "_" are literal).
func (s *Store) SearchWorkerTraces(ctx context.Context, filter WorkerTraceFilter) ([]WorkerTrace, error) {
	taskID := strings.TrimSpace(filter.TaskID)
	if taskID == "" {
		return nil, fmt.Errorf("task_id is required for worker trace search")
	}
	limit := filter.Limit
	if limit <= 0 {
		limit = workerTraceSearchDefaultLim
	}
	if limit > workerTraceSearchMaxLimit {
		limit = workerTraceSearchMaxLimit
	}
	query := `SELECT ` + workerTraceSelectColumns + ` FROM worker_traces WHERE task_id = ?`
	args := []any{taskID}
	if kind := normalizeWorkerTraceKind(filter.WorkerKind); kind != "" {
		query += ` AND worker_kind = ?`
		args = append(args, kind)
	}
	if tool := strings.TrimSpace(filter.ToolName); tool != "" {
		query += ` AND tool_name = ?`
		args = append(args, tool)
	}
	if ref := strings.TrimSpace(filter.WorkerRef); ref != "" {
		query += ` AND worker_ref = ?`
		args = append(args, ref)
	}
	if hyp := strings.TrimSpace(filter.HypothesisID); hyp != "" {
		query += ` AND hypothesis_id = ?`
		args = append(args, hyp)
	}
	if run := strings.TrimSpace(filter.AgentRunID); run != "" {
		query += ` AND agent_run_id = ?`
		args = append(args, run)
	}
	if !filter.Since.IsZero() {
		query += ` AND created_at >= ?`
		args = append(args, ms(filter.Since.UTC()))
	}
	if q := strings.TrimSpace(filter.Query); q != "" {
		like := "%" + escapeWorkerTraceLike(strings.ToLower(q)) + "%"
		query += ` AND (LOWER(tool_name) LIKE ? ESCAPE '\' OR LOWER(input_summary) LIKE ? ESCAPE '\' OR LOWER(output_summary) LIKE ? ESCAPE '\' OR LOWER(error_summary) LIKE ? ESCAPE '\' OR LOWER(worker_label) LIKE ? ESCAPE '\' OR LOWER(worker_ref) LIKE ? ESCAPE '\' OR LOWER(hypothesis_id) LIKE ? ESCAPE '\' OR LOWER(agent_run_id) LIKE ? ESCAPE '\')`
		for i := 0; i < 8; i++ {
			args = append(args, like)
		}
	}
	query += ` ORDER BY created_at DESC, rowid DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.ReadDB().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]WorkerTrace, 0, limit)
	for rows.Next() {
		trace, err := scanWorkerTrace(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, trace)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// ListWorkerTraces is a convenience wrapper around SearchWorkerTraces returning
// the newest traces for one task.
func (s *Store) ListWorkerTraces(ctx context.Context, taskID string, limit int) ([]WorkerTrace, error) {
	return s.SearchWorkerTraces(ctx, WorkerTraceFilter{TaskID: taskID, Limit: limit})
}
