package plugin

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/expiol/pwnterm/internal/platform"
)

const (
	// ColdArtifactThresholdBytes archives raw command/tool outputs larger than 8 KiB
	// into the cold artifact store and returns a compact summary to the LLM.
	ColdArtifactThresholdBytes = 8 * 1024
	maxInlinePreviewLines      = 30
)

// DistillRequest carries raw tool output for deterministic parsing and World Graph ingestion.
type DistillRequest struct {
	TaskID       string
	HypothesisID string
	ToolName     string
	CommandHint  string // e.g. shell command line when ToolName == "Bash"
	RawOutput    []byte
}

// DistillResult reports what was ingested into the World Graph and the compact text for the LLM.
type DistillResult struct {
	ArtifactID        string
	AssetsIngested    int
	HypothesesCreated int
	FindingsCreated   int
	DistilledText     string
	Progressed        bool // true when new graph entities or meaningful signals were produced
}

// DistillAndIngest parses structured security tool outputs (httpx, subfinder,
// naabu, nuclei, semgrep, or oversized raw logs), updates the SQLite World Graph
// deterministically, saves raw data as a cold Artifact when appropriate, and
// returns a token-efficient summary for the model context.
func DistillAndIngest(ctx context.Context, store *platform.Store, req DistillRequest) (DistillResult, error) {
	if store == nil || strings.TrimSpace(req.TaskID) == "" || len(req.RawOutput) == 0 {
		return DistillResult{DistilledText: string(req.RawOutput)}, nil
	}

	task, err := store.GetTask(ctx, req.TaskID)
	if err != nil {
		return DistillResult{DistilledText: string(req.RawOutput)}, nil
	}

	kind := detectDistillerKind(req.ToolName, req.CommandHint, req.RawOutput)
	var res DistillResult

	switch kind {
	case "httpx":
		res = distillHTTPX(ctx, store, task, req)
	case "naabu":
		res = distillNaabu(ctx, store, task, req)
	case "nuclei":
		res = distillNuclei(ctx, store, task, req)
	case "subfinder":
		res = distillSubfinder(ctx, store, task, req)
	default:
		if len(req.RawOutput) < ColdArtifactThresholdBytes {
			return DistillResult{DistilledText: string(req.RawOutput)}, nil
		}
		res = distillGenericLargeOutput(req.RawOutput)
	}

	// Persist raw output to cold Artifact Store only when meaningful entities/signals
	// were produced or raw output exceeded the cold threshold (never pollute the store
	// with empty 0-result small scanner runs).
	hasSignal := res.AssetsIngested > 0 || res.FindingsCreated > 0 || res.HypothesesCreated > 0 || res.Progressed
	if (kind != "" && hasSignal) || len(req.RawOutput) >= ColdArtifactThresholdBytes {
		toolLabel := req.ToolName
		if kind != "" {
			toolLabel = kind
		}
		art, aerr := store.SaveArtifact(ctx, platform.Artifact{
			TaskID:           req.TaskID,
			HypothesisID:     req.HypothesisID,
			ToolName:         toolLabel,
			Kind:             "tool_output",
			DistilledSummary: res.DistilledText,
		}, req.RawOutput)
		if aerr == nil {
			res.ArtifactID = art.ID
			res.DistilledText = fmt.Sprintf("%s\n\n[cold artifact %s · %d bytes · sha256=%s — call read_artifact_slice(artifact_id=%q) for raw details]",
				strings.TrimSpace(res.DistilledText), art.ID, art.ByteSize, art.SHA256[:12], art.ID)
		}
	}
	return res, nil
}

func detectDistillerKind(toolName, cmdHint string, raw []byte) string {
	lowerCmd := strings.ToLower(toolName + " " + cmdHint)
	firstLine := firstNonEmptyLine(raw)

	if strings.HasPrefix(firstLine, "{") {
		var probe map[string]any
		if json.Unmarshal([]byte(firstLine), &probe) == nil {
			if _, ok := probe["template-id"]; ok {
				return "nuclei"
			}
			if _, ok := probe["status_code"]; ok && (probe["url"] != nil || probe["input"] != nil) {
				return "httpx"
			}
			if _, ok := probe["status-code"]; ok && probe["url"] != nil {
				return "httpx"
			}
			if probe["port"] != nil && (probe["host"] != nil || probe["ip"] != nil) && probe["url"] == nil {
				return "naabu"
			}
			if probe["host"] != nil && probe["source"] != nil && len(probe) <= 5 {
				return "subfinder"
			}
		}
	}
	if isSubfinderInvocation(lowerCmd) {
		return "subfinder"
	}
	return ""
}

func isSubfinderInvocation(lowerCmd string) bool {
	if !strings.Contains(lowerCmd, "subfinder") {
		return false
	}
	if strings.Contains(lowerCmd, "command -v") || strings.Contains(lowerCmd, "which ") || strings.Contains(lowerCmd, "--version") {
		return false
	}
	return strings.Contains(lowerCmd, " -d ") ||
		strings.Contains(lowerCmd, " -dl ") ||
		strings.Contains(lowerCmd, " -list ") ||
		strings.HasPrefix(strings.TrimSpace(lowerCmd), "subfinder ")
}

func distillHTTPX(ctx context.Context, store *platform.Store, task platform.Task, req DistillRequest) DistillResult {
	var res DistillResult
	var highlights []string
	skippedScope := 0

	scanner := bufio.NewScanner(bytes.NewReader(req.RawOutput))
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var row struct {
			URL        string   `json:"url"`
			Host       string   `json:"host"`
			IP         string   `json:"ip"`
			Port       any      `json:"port"`
			Title      string   `json:"title"`
			StatusCode int      `json:"status_code"`
			StatusAlt  int      `json:"status-code"`
			Tech       []string `json:"tech"`
		}
		if json.Unmarshal([]byte(line), &row) != nil || row.URL == "" {
			continue
		}
		if len(task.ScopePolicy.Include) > 0 {
			if ok, _ := platform.EvaluateScope(task.ScopePolicy, row.URL); !ok {
				skippedScope++
				continue
			}
		}
		code := row.StatusCode
		if code == 0 {
			code = row.StatusAlt
		}
		port := parseAnyInt(row.Port)
		ip := row.IP
		if ip == "" {
			ip = row.Host
		}
		_, err := store.UpsertAsset(ctx, platform.Asset{
			TaskID:     task.ID,
			Type:       platform.AssetURL,
			Value:      row.URL,
			URL:        row.URL,
			IP:         ip,
			Port:       port,
			Title:      row.Title,
			StatusCode: code,
			Tech:       row.Tech,
			Source:     "distiller:httpx",
		})
		if err == nil {
			res.AssetsIngested++
			if len(highlights) < 15 {
				techStr := ""
				if len(row.Tech) > 0 {
					techStr = " [" + strings.Join(row.Tech, ",") + "]"
				}
				highlights = append(highlights, fmt.Sprintf("- [%d] %s %q%s", code, row.URL, row.Title, techStr))
			}
		}
	}
	res.Progressed = res.AssetsIngested > 0
	var b strings.Builder
	fmt.Fprintf(&b, "[distiller:httpx] Auto-ingested %d in-scope web asset(s) into World Graph", res.AssetsIngested)
	if skippedScope > 0 {
		fmt.Fprintf(&b, " (%d out-of-scope filtered)", skippedScope)
	}
	b.WriteString(".\n")
	if len(highlights) > 0 {
		b.WriteString(strings.Join(highlights, "\n"))
	}
	res.DistilledText = b.String()
	return res
}

func distillSubfinder(ctx context.Context, store *platform.Store, task platform.Task, req DistillRequest) DistillResult {
	var res DistillResult
	var sample []string
	skipped := 0

	scanner := bufio.NewScanner(bytes.NewReader(req.RawOutput))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		host := line
		if strings.HasPrefix(line, "{") {
			var obj struct {
				Host string `json:"host"`
			}
			if json.Unmarshal([]byte(line), &obj) == nil && obj.Host != "" {
				host = obj.Host
			}
		}
		host = strings.ToLower(strings.TrimSpace(host))
		if host == "" || strings.ContainsAny(host, " \t/") {
			continue
		}
		if len(task.ScopePolicy.Include) > 0 {
			if ok, _ := platform.EvaluateScope(task.ScopePolicy, host); !ok {
				skipped++
				continue
			}
		}
		if _, err := store.UpsertAsset(ctx, platform.Asset{
			TaskID: task.ID,
			Type:   platform.AssetDomain,
			Value:  host,
			Source: "distiller:subfinder",
		}); err == nil {
			res.AssetsIngested++
			if len(sample) < 15 {
				sample = append(sample, "- "+host)
			}
		}
	}
	res.Progressed = res.AssetsIngested > 0
	var b strings.Builder
	fmt.Fprintf(&b, "[distiller:subfinder] Auto-ingested %d in-scope subdomain(s) into World Graph", res.AssetsIngested)
	if skipped > 0 {
		fmt.Fprintf(&b, " (%d out-of-scope filtered)", skipped)
	}
	b.WriteString(".\n")
	if len(sample) > 0 {
		b.WriteString(strings.Join(sample, "\n"))
	}
	res.DistilledText = b.String()
	return res
}

func distillNaabu(ctx context.Context, store *platform.Store, task platform.Task, req DistillRequest) DistillResult {
	var res DistillResult
	byHost := map[string][]int{}

	scanner := bufio.NewScanner(bytes.NewReader(req.RawOutput))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var row struct {
			Host string `json:"host"`
			IP   string `json:"ip"`
			Port int    `json:"port"`
		}
		if json.Unmarshal([]byte(line), &row) != nil || row.Port <= 0 {
			continue
		}
		targetHost := row.Host
		if targetHost == "" {
			targetHost = row.IP
		}
		if targetHost == "" {
			continue
		}
		val := fmt.Sprintf("%s:%d", targetHost, row.Port)
		if len(task.ScopePolicy.Include) > 0 {
			if ok, _ := platform.EvaluateScope(task.ScopePolicy, val); !ok {
				continue
			}
		}
		if _, err := store.UpsertAsset(ctx, platform.Asset{
			TaskID: task.ID,
			Type:   platform.AssetService,
			Value:  val,
			IP:     row.IP,
			Port:   row.Port,
			Source: "distiller:naabu",
		}); err == nil {
			res.AssetsIngested++
			byHost[targetHost] = append(byHost[targetHost], row.Port)
		}
	}
	res.Progressed = res.AssetsIngested > 0
	var b strings.Builder
	fmt.Fprintf(&b, "[distiller:naabu] Auto-ingested %d open service port(s) across %d host(s):\n", res.AssetsIngested, len(byHost))
	shown := 0
	for host, ports := range byHost {
		if shown >= 15 {
			break
		}
		fmt.Fprintf(&b, "- %s: ports %v\n", host, ports)
		shown++
	}
	res.DistilledText = strings.TrimRight(b.String(), "\n")
	return res
}

func distillNuclei(ctx context.Context, store *platform.Store, task platform.Task, req DistillRequest) DistillResult {
	var res DistillResult
	var lines []string

	scanner := bufio.NewScanner(bytes.NewReader(req.RawOutput))
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var row struct {
			TemplateID string `json:"template-id"`
			MatchedAt  string `json:"matched-at"`
			Host       string `json:"host"`
			Request    string `json:"request"`
			Response   string `json:"response"`
			Info       struct {
				Name        string `json:"name"`
				Severity    string `json:"severity"`
				Description string `json:"description"`
			} `json:"info"`
		}
		if json.Unmarshal([]byte(line), &row) != nil || row.TemplateID == "" {
			continue
		}
		target := row.MatchedAt
		if target == "" {
			target = row.Host
		}
		sev := platform.NormalizeSeverity(row.Info.Severity)
		title := row.Info.Name
		if title == "" {
			title = row.TemplateID
		}
		// High/critical signals create a verification Hypothesis + candidate Finding;
		// info/low signals create a low-priority Hypothesis to avoid unverified noise.
		if sev == platform.SeverityCritical || sev == platform.SeverityHigh || sev == platform.SeverityMedium {
			_, err := store.CreateFinding(ctx, platform.Finding{
				TaskID:     task.ID,
				Title:      title,
				Severity:   sev,
				Confidence: 0.75,
				// Scanner output is an unverified candidate until trusted evidence
				// verification; it must never be counted as a confirmed finding.
				Status:      platform.FindingCandidate,
				Category:    row.TemplateID,
				Target:      row.Host,
				URL:         row.MatchedAt,
				Description: row.Info.Description,
				Request:     row.Request,
				Response:    truncateText(row.Response, 4000),
				Source:      "distiller:nuclei",
				Tool:        "nuclei",
			})
			if err == nil {
				res.FindingsCreated++
			}
		} else {
			_, err := store.CreateHypothesis(ctx, platform.Hypothesis{
				TaskID:      task.ID,
				Domain:      "web",
				TargetValue: target,
				Title:       "Verify " + title + " on " + target,
				Rationale:   "Nuclei template " + row.TemplateID + " matched (" + sev + ")",
				Priority:    45,
				RiskLevel:   platform.RiskL1LowActive,
			})
			if err == nil {
				res.HypothesesCreated++
			}
		}
		if len(lines) < 15 {
			lines = append(lines, fmt.Sprintf("- [%s] %s (%s) @ %s", sev, title, row.TemplateID, target))
		}
	}
	res.Progressed = (res.FindingsCreated + res.HypothesesCreated) > 0
	res.DistilledText = fmt.Sprintf("[distiller:nuclei] Ingested %d finding(s) and %d verification hypothesis node(s):\n%s",
		res.FindingsCreated, res.HypothesesCreated, strings.Join(lines, "\n"))
	return res
}

func distillGenericLargeOutput(raw []byte) DistillResult {
	lines := strings.Split(string(raw), "\n")
	if len(lines) <= maxInlinePreviewLines*2 {
		return DistillResult{DistilledText: truncateText(string(raw), ColdArtifactThresholdBytes)}
	}
	head := strings.Join(lines[:maxInlinePreviewLines], "\n")
	tail := strings.Join(lines[len(lines)-maxInlinePreviewLines:], "\n")
	omitted := len(lines) - (maxInlinePreviewLines * 2)
	return DistillResult{
		DistilledText: fmt.Sprintf("%s\n\n... [%d intermediate lines archived to cold artifact store] ...\n\n%s",
			head, omitted, tail),
	}
}

func firstNonEmptyLine(raw []byte) string {
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		if s := strings.TrimSpace(sc.Text()); s != "" {
			return s
		}
	}
	return ""
}

func parseAnyInt(v any) int {
	switch val := v.(type) {
	case float64:
		return int(val)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(val))
		return n
	default:
		return 0
	}
}

func truncateText(s string, max int) string {
	if max <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max]) + "\n...[truncated]"
}
