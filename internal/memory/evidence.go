package memory

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"autopentest-go/internal/utils"
)

var (
	evidenceURLPattern    = regexp.MustCompile(`https?://[^\s"'<>]+`)
	evidencePathPattern   = regexp.MustCompile(`(?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_.-]+(?::\d+)?`)
	evidenceStatusPattern = regexp.MustCompile(`(?i)\b(?:status|http(?:/[\d.]+)?|code)[\s:=]+([1-5][0-9]{2})\b|\[[1-5][0-9]{2}\]`)
	evidencePortPattern   = regexp.MustCompile(`(?i)\b(?:open port|port open|port)\s+([0-9]{1,5})\b|(?:tcp|udp)/([0-9]{1,5})\b|\b([0-9]{1,5})/(?:tcp|udp)\s+open\b`)
	evidenceCVEPattern    = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,}\b`)
)

func (s *Service) ListEvidence(sessionID string) ([]EvidenceEntry, error) {
	if strings.TrimSpace(sessionID) == "" {
		sessionID = s.CurrentSessionID()
	}
	if !ValidSessionID(sessionID) {
		return nil, fmt.Errorf("invalid session id")
	}
	return s.loadEvidenceEntries(context.Background(), sessionID)
}

func (s *Service) DeleteEvidence(sessionID, evidenceID string) error {
	if !ValidSessionID(sessionID) {
		return fmt.Errorf("invalid session id")
	}
	evidenceID = strings.TrimSpace(evidenceID)
	if evidenceID == "" {
		return fmt.Errorf("evidence id is required")
	}
	_, err := s.db.ExecContext(context.Background(), `DELETE FROM evidence_entries WHERE session_id = ? AND id = ?`, sessionID, evidenceID)
	return err
}

func (s *Service) ExportEvidence(sessionID string) (string, error) {
	items, err := s.ListEvidence(sessionID)
	if err != nil {
		return "", err
	}
	data, err := json.MarshalIndent(items, "", "  ")
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func (s *Service) RecordToolEvidence(sessionID, turnID, toolName, toolInput, content string, isError bool) (EvidenceEntry, bool, error) {
	if !ValidSessionID(sessionID) || isError || strings.TrimSpace(content) == "" {
		return EvidenceEntry{}, false, nil
	}
	if !isSecurityEvidence(toolName, toolInput, content) {
		return EvidenceEntry{}, false, nil
	}
	text, redacted := redactSensitive(content)
	if containsSensitive(text) && !redacted {
		return EvidenceEntry{}, false, nil
	}
	evidence := shortEvidenceText(text)
	if evidence == "" {
		return EvidenceEntry{}, false, nil
	}
	now := time.Now().UnixMilli()
	target := inferTarget(text)
	if target == "" {
		target = inferTarget(toolInput)
	}
	entry := EvidenceEntry{
		ID:         utils.GenerateUUID(),
		SessionID:  sessionID,
		TurnID:     turnID,
		Source:     "tool_result",
		ToolName:   strings.TrimSpace(toolName),
		Title:      evidenceTitle(toolName, evidence),
		Evidence:   evidence,
		Severity:   inferSeverity(text),
		Target:     target,
		Path:       inferPath(text),
		Timestamp:  now,
		Confidence: 0.72,
	}
	if err := s.insertEvidenceEntry(context.Background(), entry); err != nil {
		return EvidenceEntry{}, false, err
	}
	return entry, true, nil
}

func (s *Service) loadEvidenceEntries(ctx context.Context, sessionID string) ([]EvidenceEntry, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, session_id, turn_id, source, tool_name, title, evidence, severity, target, path, timestamp, confidence FROM evidence_entries WHERE session_id = ? ORDER BY timestamp DESC`, sessionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []EvidenceEntry
	for rows.Next() {
		var item EvidenceEntry
		if err := rows.Scan(&item.ID, &item.SessionID, &item.TurnID, &item.Source, &item.ToolName, &item.Title, &item.Evidence, &item.Severity, &item.Target, &item.Path, &item.Timestamp, &item.Confidence); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Service) insertEvidenceEntry(ctx context.Context, entry EvidenceEntry) error {
	if !ValidSessionID(entry.SessionID) {
		return fmt.Errorf("invalid session id")
	}
	if entry.Timestamp <= 0 {
		entry.Timestamp = time.Now().UnixMilli()
	}
	if err := s.ensureSession(ctx, entry.SessionID, entry.Timestamp); err != nil && err != sql.ErrNoRows {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO evidence_entries(id, session_id, turn_id, source, tool_name, title, evidence, severity, target, path, timestamp, confidence) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		entry.ID, entry.SessionID, entry.TurnID, entry.Source, entry.ToolName, entry.Title, entry.Evidence, entry.Severity, entry.Target, entry.Path, entry.Timestamp, entry.Confidence)
	return err
}

func isSecurityEvidence(toolName, toolInput, content string) bool {
	lowerTool := strings.ToLower(strings.TrimSpace(toolName))
	if lowerTool == "bash" || lowerTool == "shell" {
		return bashOutputHasExplicitSecurityFinding(toolInput, content)
	}
	return containsAny(lowerTool, securityToolNames()) && hasConcreteSecuritySignal(content)
}

func bashOutputHasExplicitSecurityFinding(toolInput, content string) bool {
	lower := strings.ToLower(content)
	if looksLikeRawToolDump(content) || looksLikeSourceOrKeywordList(toolInput, content) {
		return false
	}
	lowerInput := strings.ToLower(toolInput)
	hasSecuritySource := containsAny(lowerInput, securityToolNames()) || containsAny(lower, securityToolNames())
	explicit := []string{
		"cve-", "[critical]", "[high]", "[medium]", "severity: critical", "severity: high",
		"open port", "unauthorized access", "directory listing", "xss", "sqli", "rce",
		"漏洞", "复现成功", "命中模板", "开放端口", "未授权访问",
	}
	if !hasSecuritySource && !containsAny(lower, explicit) {
		return false
	}
	if !hasSecuritySource && !hasStrongStandaloneBashFinding(lower) {
		return false
	}
	return hasConcreteSecuritySignal(content)
}

func shortEvidenceText(content string) string {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		if looksLikeSourceOrKeywordList("", line) {
			continue
		}
		if strings.Contains(lower, "cve-") || strings.Contains(lower, "matched") || strings.Contains(lower, "vulnerab") ||
			strings.Contains(lower, "severity:") || strings.Contains(lower, "open port") || strings.Contains(lower, "unauthorized") ||
			strings.Contains(lower, "漏洞") || strings.Contains(lower, "命中模板") || strings.Contains(lower, "开放端口") || strings.Contains(lower, "未授权访问") {
			return compactEvidenceText(line)
		}
	}
	return compactEvidenceText(content)
}

func compactEvidenceText(text string) string {
	text = strings.Join(strings.Fields(text), " ")
	runes := []rune(text)
	if len(runes) > 220 {
		return string(runes[:220]) + "..."
	}
	return text
}

func evidenceTitle(toolName, evidence string) string {
	toolName = strings.TrimSpace(toolName)
	if toolName == "" {
		toolName = "Evidence"
	}
	if cve := evidenceCVEPattern.FindString(evidence); cve != "" {
		return toolName + " " + strings.ToUpper(cve)
	}
	if status := evidenceHTTPStatus(evidence); status != "" {
		return toolName + " HTTP " + status
	}
	return toolName + " finding"
}

func hasConcreteSecuritySignal(content string) bool {
	if looksLikeSourceOrKeywordList("", content) {
		return false
	}
	lower := strings.ToLower(content)
	signals := []string{
		"cve-", "vulnerability", "vulnerable", "exploit", "poc", "misconfig", "exposure",
		"open port", "matched", "severity:", "[critical]", "[high]", "[medium]",
		"unauthorized", "directory listing", "xss", "sqli", "rce",
		"漏洞", "复现成功", "命中模板", "开放端口", "未授权访问", "高危", "中危", "低危",
	}
	if containsAny(lower, signals) {
		return true
	}
	return evidenceStatusPattern.MatchString(content) || evidencePortPattern.MatchString(content) || evidenceURLPattern.MatchString(content)
}

func hasStrongStandaloneBashFinding(lower string) bool {
	return (strings.Contains(lower, "cve-") && (strings.Contains(lower, "matched") || strings.Contains(lower, "vulnerab") || strings.Contains(lower, "severity:"))) ||
		strings.Contains(lower, "open port") ||
		strings.Contains(lower, "unauthorized access") ||
		strings.Contains(lower, "复现成功") ||
		strings.Contains(lower, "命中模板") ||
		strings.Contains(lower, "未授权访问")
}

func looksLikeSourceOrKeywordList(toolInput, content string) bool {
	lowerInput := strings.ToLower(toolInput)
	lower := strings.ToLower(content)
	if strings.Contains(lowerInput, "grep") || strings.Contains(lowerInput, "rg ") || strings.Contains(lowerInput, "sed ") {
		if strings.Contains(lower, "regexp.mustcompile") || strings.Contains(lower, "[]string") || strings.Contains(lower, "signals :=") || strings.Contains(lower, "explicit :=") {
			return true
		}
	}
	lines := strings.Split(content, "\n")
	sourceLike := 0
	listLike := 0
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		lowerLine := strings.ToLower(trimmed)
		if strings.Contains(lowerLine, "regexp.mustcompile") || strings.Contains(lowerLine, "[]string") || strings.Contains(lowerLine, "strings.contains") ||
			strings.HasPrefix(trimmed, "\"") || strings.HasPrefix(trimmed, "'") {
			sourceLike++
		}
		if strings.Contains(trimmed, `",`) || strings.Contains(trimmed, `", "`) || strings.Contains(trimmed, `',`) {
			listLike++
		}
	}
	return sourceLike >= 1 && (sourceLike+listLike >= 2 || strings.Count(content, ",") >= 3)
}

func securityToolNames() []string {
	return []string{"nuclei", "httpx", "naabu", "ffuf", "katana", "subfinder", "amass", "gowitness", "nmap", "masscan", "sqlmap"}
}

func inferSeverity(content string) string {
	lower := strings.ToLower(content)
	switch {
	case strings.Contains(lower, "critical") || strings.Contains(lower, "严重"):
		return "critical"
	case strings.Contains(lower, "high") || strings.Contains(lower, "高危"):
		return "high"
	case strings.Contains(lower, "medium") || strings.Contains(lower, "中危"):
		return "medium"
	case strings.Contains(lower, "low") || strings.Contains(lower, "低危"):
		return "low"
	default:
		return "info"
	}
}

func inferTarget(text string) string {
	if url := evidenceURLPattern.FindString(text); url != "" {
		return compactEvidenceText(url)
	}
	if match := evidencePortPattern.FindStringSubmatch(text); len(match) > 0 {
		for _, group := range match[1:] {
			if group != "" {
				return "port " + group
			}
		}
	}
	return ""
}

func inferPath(text string) string {
	if rawURL := evidenceURLPattern.FindString(text); rawURL != "" {
		if parsed, err := url.Parse(rawURL); err == nil {
			path := parsed.EscapedPath()
			if parsed.RawQuery != "" {
				path += "?" + parsed.RawQuery
			}
			if path != "" {
				return compactEvidenceText(path)
			}
		}
	}
	if path := evidencePathPattern.FindString(text); path != "" && !strings.HasPrefix(path, "http") {
		return compactEvidenceText(path)
	}
	return ""
}

func evidenceHTTPStatus(text string) string {
	match := evidenceStatusPattern.FindStringSubmatch(text)
	if len(match) == 0 {
		return ""
	}
	for _, group := range match[1:] {
		if group != "" {
			return group
		}
	}
	status := evidenceStatusPattern.FindString(text)
	status = strings.Trim(status, "[]")
	if len(status) == 3 {
		return status
	}
	return ""
}

func containsAny(text string, needles []string) bool {
	for _, needle := range needles {
		if strings.Contains(text, needle) {
			return true
		}
	}
	return false
}
