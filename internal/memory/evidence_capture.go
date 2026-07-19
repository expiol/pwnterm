package memory

import (
	"net/url"
	"regexp"
	"strings"
)

// This file holds the pure heuristics that decide whether a piece of tool or
// agent output is worth retaining as evidence, plus the inference helpers that
// enrich a raw string into a structured EvidenceEntry (severity, target, path,
// title). None of these functions touch storage; they are deterministic and
// independently testable.

var (
	evidenceURLPattern    = regexp.MustCompile(`https?://[^\s"'<>]+`)
	evidencePathPattern   = regexp.MustCompile(`(?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_.-]+(?::\d+)?`)
	evidenceStatusPattern = regexp.MustCompile(`(?i)\b(?:status|http(?:/[\d.]+)?|code)[\s:=]+([1-5][0-9]{2})\b|\[[1-5][0-9]{2}\]`)
	evidencePortPattern   = regexp.MustCompile(`(?i)\b(?:open port|port open|port)\s+([0-9]{1,5})\b|(?:tcp|udp)/([0-9]{1,5})\b|\b([0-9]{1,5})/(?:tcp|udp)\s+open\b`)
	evidenceCVEPattern    = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,}\b`)
)

// isSecurityEvidence reports whether output plausibly contains a security fact.
func isSecurityEvidence(toolName, toolInput, content string) bool {
	lowerTool := strings.ToLower(strings.TrimSpace(toolName))
	if lowerTool == "bash" || lowerTool == "shell" {
		return bashOutputHasExplicitSecurityFinding(toolInput, content)
	}
	return containsAny(lowerTool, securityToolNames()) && hasConcreteSecuritySignal(content)
}

// isImmediateToolEvidence reports whether a tool result carries a concrete,
// standalone finding worth saving the instant it is observed.
func isImmediateToolEvidence(toolName, toolInput, content string) bool {
	if !isSecurityEvidence(toolName, toolInput, content) || looksLikeNoisyEnumeration(content) {
		return false
	}
	lowerTool := strings.ToLower(strings.TrimSpace(toolName))
	lowerInput := strings.ToLower(toolInput)
	if containsAny(lowerTool, []string{"nmap", "naabu", "masscan"}) || containsAny(lowerInput, []string{"nmap ", "naabu ", "masscan "}) {
		return evidencePortPattern.MatchString(content)
	}
	return hasImmediateFindingSignal(content)
}

// isLiveToolEvidence is deliberately narrower than the run-digest gate.
// Generic shell tools frequently combine scanner output, file listings, logs,
// and ad-hoc summaries in one transcript. Keep those grounded observations in
// the run digest, but defer user-visible evidence to the evidence curator.
func isLiveToolEvidence(toolName, toolInput, content string) bool {
	switch strings.ToLower(strings.TrimSpace(toolName)) {
	case "bash", "shell":
		return false
	default:
		return isRetainableToolEvidence(toolName, toolInput, content)
	}
}

// isRetainableToolEvidence is the slightly broader gate used for atomic capture:
// it keeps immediate findings plus other high-signal facts (exposed ports, auth
// enforcement, target metadata) while still rejecting noise, raw dumps, and
// source/keyword lists.
func isRetainableToolEvidence(toolName, toolInput, content string) bool {
	if isImmediateToolEvidence(toolName, toolInput, content) {
		return true
	}
	if !isSecurityEvidence(toolName, toolInput, content) {
		return false
	}
	if looksLikeNoisyEnumeration(content) || looksLikeRawToolDump(content) || looksLikeSourceOrKeywordList(toolInput, content) {
		return false
	}
	return hasUsefulEvidenceSignal(content)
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

func hasImmediateFindingSignal(content string) bool {
	if looksLikeSourceOrKeywordList("", content) || looksLikeRawToolDump(content) {
		return false
	}
	lower := strings.ToLower(content)
	signals := []string{
		"cve-", "vulnerability", "vulnerable", "exploit", "poc", "misconfig", "exposure",
		"matched", "severity:", "[critical]", "[high]", "[medium]",
		"unauthorized", "directory listing", "xss", "sqli", "rce",
		"漏洞", "复现成功", "命中模板", "未授权访问", "高危", "中危", "低危",
	}
	return containsAny(lower, signals) || evidencePortPattern.MatchString(content)
}

func hasUsefulEvidenceSignal(content string) bool {
	if looksLikeSourceOrKeywordList("", content) || looksLikeRawToolDump(content) || looksLikeNoisyEnumeration(content) {
		return false
	}
	if hasImmediateFindingSignal(content) {
		return true
	}
	lower := strings.ToLower(content)
	if evidencePortPattern.MatchString(content) {
		return true
	}
	authSignals := []string{"requires auth", "requires authentication", "invalid token", "not auth", "stok", "401", "需要认证", "需要 stok", "认证", "令牌"}
	if containsAny(lower, authSignals) && containsAny(lower, []string{"api", "endpoint", "接口", "luci", "stok", "token", "401"}) {
		return true
	}
	metadataSignals := []string{"secacc", "routerid", "firmware", "model", "init_info", "topo_graph", "设备型号", "固件", "路由器"}
	if containsAny(lower, metadataSignals) && (evidenceURLPattern.MatchString(content) || strings.Contains(lower, "192.168.") || strings.Contains(lower, "router")) {
		return true
	}
	negativeSignals := []string{"no vulnerability", "no vulnerabilities", "not vulnerable", "未发现漏洞", "没有找到漏洞", "未命中", "nuclei 没有"}
	return containsAny(lower, negativeSignals)
}

func hasGroundedFindings(digest TaskRunDigest) bool {
	for _, finding := range digest.Findings {
		if strings.TrimSpace(finding) != "" {
			return true
		}
	}
	return false
}

func looksLikeNoisyEnumeration(content string) bool {
	lower := strings.ToLower(content)
	if strings.Count(lower, "invalid token") >= 3 || strings.Count(lower, `{"code":401`) >= 3 {
		return true
	}
	if strings.Contains(lower, "catch-all") || strings.Contains(lower, "all paths") || strings.Contains(lower, "所有路径都返回") {
		return true
	}
	lines := strings.Split(content, "\n")
	statusLines := 0
	for _, line := range lines {
		line = strings.TrimSpace(strings.ToLower(line))
		if line == "" {
			continue
		}
		if strings.Contains(line, "status:") || strings.Contains(line, "[status:") || evidenceStatusPattern.MatchString(line) {
			statusLines++
		}
	}
	return statusLines >= 8 && !hasImmediateFindingSignal(content)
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
	return []string{"nuclei", "httpx", "naabu", "ffuf", "katana", "subfinder", "amass", "gowitness", "nmap", "masscan", "sqlmap", "curl"}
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

func normalizeSeverity(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical", "high", "medium", "low", "info":
		return strings.ToLower(strings.TrimSpace(severity))
	default:
		return ""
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

func compactEvidenceTitle(text string) string {
	text = strings.Join(strings.Fields(strings.TrimSpace(text)), " ")
	runes := []rune(text)
	if len(runes) > 80 {
		return string(runes[:80]) + "..."
	}
	return text
}

// normalizeEvidenceIdentity produces the stable dedup key for an evidence entry
// (target + path + evidence text, whitespace-normalized and lowercased).
func normalizeEvidenceIdentity(text string) string {
	return strings.ToLower(strings.Join(strings.Fields(text), " "))
}

func rejectEvidenceProposal(proposal EvidenceProposal, reason string) EvidenceProposal {
	proposal.Reason = appendReason(proposal.Reason, reason)
	return proposal
}

func containsAny(text string, needles []string) bool {
	for _, needle := range needles {
		if strings.Contains(text, needle) {
			return true
		}
	}
	return false
}
