package platform

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Service is the domain facade over Store. It owns report rendering and the
// activity fan-out consumed by CLI hooks.
type Service struct {
	store      *Store
	onActivity func(Activity)
	onNotify   func(NotifyEvent)
	onComment  func(TaskComment)
}

// NewService wraps a store.
func NewService(store *Store) *Service {
	return &Service{store: store}
}

// Store returns the underlying repository.
func (s *Service) Store() *Store { return s.store }

// SetNotifyHook registers the host notifier invoked for workspace events.
func (s *Service) SetNotifyHook(hook func(NotifyEvent)) {
	s.onNotify = hook
}

func (s *Service) emitNotify(event NotifyEvent) {
	if s.onNotify != nil {
		s.onNotify(event)
	}
}

// SetCommentSink registers a listener notified whenever a task comment or milestone is recorded.
func (s *Service) SetCommentSink(sink func(TaskComment)) {
	s.onComment = sink
}

// PostTaskComment records an issue comment or milestone update and fans it out to connected Web/Hub sinks.
func (s *Service) PostTaskComment(ctx context.Context, c TaskComment) (TaskComment, error) {
	saved, err := s.store.AddTaskComment(ctx, c)
	if err != nil {
		return TaskComment{}, err
	}
	if s.onComment != nil {
		s.onComment(saved)
	}
	return saved, nil
}

// NotifyFinding emits a finding event and posts a Multica-style milestone comment on the issue card.
func (s *Service) NotifyFinding(ctx context.Context, finding Finding) {
	taskName := finding.TaskID
	issueKey := ""
	if task, err := s.store.GetTask(ctx, finding.TaskID); err == nil {
		taskName = task.Name
		issueKey = task.IssueKey
	}
	prefix := ""
	if issueKey != "" {
		prefix = "[" + issueKey + "] "
	}
	title := fmt.Sprintf("%s发现 [%s] %s", prefix, finding.Severity, finding.Title)
	s.emitNotify(NotifyEvent{
		Kind: NotifyEventFinding, Title: title, Text: finding.Target, TaskID: finding.TaskID,
		TaskName: taskName, Severity: finding.Severity, URL: finding.URL,
	})
	body := fmt.Sprintf("### [%s] %s\n- **Target**: `%s`\n", strings.ToUpper(finding.Severity), finding.Title, firstNonEmptyStr(finding.URL, finding.Target))
	if finding.Impact != "" {
		body += "- **Impact**: " + finding.Impact + "\n"
	}
	if finding.Reproduction != "" {
		body += "- **Proof**: " + truncateRunes(finding.Reproduction, 280)
	}
	_, _ = s.PostTaskComment(ctx, TaskComment{
		TaskID:     finding.TaskID,
		AuthorType: "agent",
		AuthorName: "pwnterm",
		Kind:       "milestone",
		Milestone:  "finding_confirmed",
		Body:       body,
		Metadata:   map[string]any{"findingId": finding.ID, "severity": finding.Severity},
	})
}

// NotifyTaskDone emits a completion event and records a handoff milestone comment on the issue card.
func (s *Service) NotifyTaskDone(ctx context.Context, taskID, summary string) {
	taskName := taskID
	issueKey := ""
	if task, err := s.store.GetTask(ctx, taskID); err == nil {
		taskName = task.Name
		issueKey = task.IssueKey
	}
	prefix := ""
	if issueKey != "" {
		prefix = "[" + issueKey + "] "
	}
	s.emitNotify(NotifyEvent{
		Kind: NotifyEventTask, Title: prefix + "任务完成：" + taskName, Text: summary,
		TaskID: taskID, TaskName: taskName,
	})
	if strings.TrimSpace(summary) != "" {
		_, _ = s.PostTaskComment(ctx, TaskComment{
			TaskID:     taskID,
			AuthorType: "agent",
			AuthorName: "pwnterm",
			Kind:       "deliverable",
			Milestone:  "completed",
			Body:       "### Engagement Completed\n" + strings.TrimSpace(summary),
		})
	}
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// NotifyApprovalRequested emits a non-blocking approval request event for IM/Webhook channels.
func (s *Service) NotifyApprovalRequested(app Approval, hyp Hypothesis) {
	title := fmt.Sprintf("待审批 [%s] %s", app.RiskLevel, hyp.Title)
	detail := fmt.Sprintf("工具: %s\n原因: %s\n参数: %s", app.ToolName, app.RiskReason, truncateRunes(app.ToolInput, 260))
	s.emitNotify(NotifyEvent{
		Kind:         NotifyEventApproval,
		Title:        title,
		Text:         detail,
		TaskID:       app.TaskID,
		ApprovalID:   app.ID,
		HypothesisID: hyp.ID,
	})
}

// SetActivitySink registers a callback invoked for every appended activity.
// The callback must not block: it is called inline from agent-facing paths.
func (s *Service) SetActivitySink(sink func(Activity)) {
	s.onActivity = sink
}

// RecordActivity appends a timeline event and notifies the sink.
func (s *Service) RecordActivity(ctx context.Context, activity Activity) (int64, error) {
	seq, err := s.store.AppendActivity(ctx, activity)
	if err != nil {
		return 0, err
	}
	activity.Seq = seq
	if activity.CreatedAt.IsZero() {
		activity.CreatedAt = time.Now()
	}
	if s.onActivity != nil {
		s.onActivity(activity)
	}
	return seq, nil
}

// GenerateReport renders and persists a Markdown or HTML engagement report.
func (s *Service) GenerateReport(ctx context.Context, taskID, format string) (Report, error) {
	task, err := s.store.GetTask(ctx, taskID)
	if err != nil {
		return Report{}, err
	}
	findings, err := s.store.ListFindings(ctx, FindingFilter{TaskID: taskID, Limit: 500})
	if err != nil {
		return Report{}, err
	}
	findings = FilterDuplicates(findings)
	assets, err := s.store.ListAssets(ctx, taskID, "", 1000)
	if err != nil {
		return Report{}, err
	}
	format = strings.ToLower(strings.TrimSpace(format))
	if format != "html" {
		format = "markdown"
	}
	title := task.Name + " — 渗透测试报告"
	body := renderMarkdown(task, findings, assets)
	if format == "html" {
		body = renderReportHTML(task, findings, assets)
	}
	report, err := s.store.AddReport(ctx, Report{
		TaskID:       taskID,
		Title:        title,
		Format:       format,
		Content:      body,
		FindingCount: len(findings),
	})
	if err == nil {
		s.emitNotify(NotifyEvent{
			Kind: NotifyEventReport, Title: "报告已生成：" + task.Name, Text: title,
			TaskID: taskID, TaskName: task.Name,
		})
		inRev := BoardInReview
		if task.BoardStatus == BoardInProgress || task.BoardStatus == BoardTodo {
			_, _ = s.store.UpdateTask(ctx, task.ID, UpdateTaskInput{BoardStatus: &inRev})
		}
		_, _ = s.PostTaskComment(ctx, TaskComment{
			TaskID:     task.ID,
			AuthorType: "agent",
			AuthorName: "pwnterm",
			Kind:       "deliverable",
			Milestone:  "in_review",
			Body:       fmt.Sprintf("### Report Ready for Review (%s)\nGenerated **%s** covering **%d** verified findings across **%d** discovered assets.", strings.ToUpper(format), title, len(findings), len(assets)),
			Metadata:   map[string]any{"reportId": report.ID, "format": format, "findingCount": len(findings)},
		})
	}
	return report, err
}

// ScopeAllows reports whether target falls inside the scope entries while
// honoring "!" or "-" prefixed exclusion entries (exclusions always win).
func ScopeAllows(scope []string, target string) bool {
	_, policy := mergeScopeAndPolicy(scope, nil)
	ok, _ := EvaluateScope(policy, target)
	return ok
}

// EvaluateScope checks target (URL, host:port, IP) against a ScopePolicy,
// returning whether it is allowed and a human-readable reason on denial.
func EvaluateScope(policy ScopePolicy, target string) (bool, string) {
	target = strings.TrimSpace(target)
	if target == "" {
		return false, "empty target"
	}
	if len(policy.Include) == 0 {
		return false, "no authorized scope configured"
	}
	for _, ex := range policy.Exclude {
		ex = strings.TrimSpace(ex)
		if ex == "" {
			continue
		}
		if entryMatches(ex, target) {
			return false, fmt.Sprintf("target %q matches excluded scope rule %q", target, ex)
		}
	}
	if len(policy.AllowedPorts) > 0 {
		if port := portOf(target); port > 0 {
			allowedPort := false
			for _, p := range policy.AllowedPorts {
				if p == port {
					allowedPort = true
					break
				}
			}
			if !allowedPort {
				return false, fmt.Sprintf("port %d is not in allowed ports %v", port, policy.AllowedPorts)
			}
		}
	}
	for _, inc := range policy.Include {
		if entryMatches(strings.TrimSpace(inc), target) {
			return true, ""
		}
	}
	return false, fmt.Sprintf("target %q is outside authorized include scope (%s)", target, strings.Join(policy.Include, ", "))
}

// ValidateDialIP performs post-DNS IP verification to stop DNS rebinding,
// cloud-metadata SSRF pivots, and CNAMEs pointing to out-of-scope private nets.
func ValidateDialIP(policy ScopePolicy, host string, ip net.IP) (bool, string) {
	if ip == nil {
		return false, "resolved nil IP"
	}
	ipStr := ip.String()
	// Check explicit IP/CIDR exclusions first.
	for _, ex := range policy.Exclude {
		ex = strings.TrimSpace(ex)
		if ex == "" {
			continue
		}
		if strings.Contains(ex, "/") && !strings.Contains(ex, "://") {
			if _, network, err := net.ParseCIDR(ex); err == nil && network.Contains(ip) {
				return false, fmt.Sprintf("resolved IP %s falls in excluded CIDR %s", ipStr, ex)
			}
		}
		if exIP := net.ParseIP(hostOf(ex)); exIP != nil && exIP.Equal(ip) {
			return false, fmt.Sprintf("resolved IP %s is explicitly excluded", ipStr)
		}
	}
	// Cloud metadata link-local/shared addresses (169.254.169.254,
	// 100.100.100.200, fd00:ec2::254) are hard-blocked: a wildcard or domain
	// entry never authorizes them. Reaching one requires both the explicit
	// AllowPrivateIPs policy and an exact metadata IP/CIDR include.
	if isCloudMetadataIP(ip) && !(policy.AllowPrivateIPs && explicitlyIncludesIP(policy.Include, ip, host)) {
		return false, fmt.Sprintf("resolved IP %s is a protected cloud metadata endpoint", ipStr)
	}
	// Loopback, private RFC1918, and link-local addresses are blocked when the
	// policy relies on domain wildcards unless AllowPrivateIPs is true OR the
	// private IP/CIDR/localhost was explicitly authorized in Include.
	if (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()) && !policy.AllowPrivateIPs {
		if !explicitlyIncludesIP(policy.Include, ip, host) {
			return false, fmt.Sprintf("host %q resolved to internal/private IP %s (DNS rebinding / internal pivot blocked)", host, ipStr)
		}
	}
	return true, ""
}

func isCloudMetadataIP(ip net.IP) bool {
	s := ip.String()
	return s == "169.254.169.254" || s == "100.100.100.200" || strings.EqualFold(s, "fd00:ec2::254")
}

// IsCloudMetadataIP reports whether ip is a protected cloud metadata address
// (AWS/GCP/Azure 169.254.169.254, Alibaba 100.100.100.200, AWS IPv6 fd00:ec2::254).
func IsCloudMetadataIP(ip net.IP) bool { return isCloudMetadataIP(ip) }

// explicitlyIncludesIP reports whether the scope literally authorizes this
// IP/CIDR/localhost. Wildcard entries ("*", "*.example.com") deliberately do
// NOT count: they authorize hostnames, not arbitrary private/metadata IPs.
func explicitlyIncludesIP(includes []string, ip net.IP, dialHost string) bool {
	lowerHost := strings.ToLower(strings.TrimSpace(hostOf(dialHost)))
	for _, entry := range includes {
		entry = strings.TrimSpace(entry)
		if entry == "" || entry == "*" || strings.HasPrefix(entry, "*.") || strings.HasPrefix(entry, "*/") {
			continue
		}
		if strings.Contains(entry, "/") && !strings.Contains(entry, "://") {
			if _, network, err := net.ParseCIDR(entry); err == nil && network.Contains(ip) {
				return true
			}
		}
		eh := hostOf(entry)
		if eh == "localhost" && (lowerHost == "localhost" || ip.IsLoopback()) {
			return true
		}
		if parsedIP := net.ParseIP(eh); parsedIP != nil && parsedIP.Equal(ip) {
			return true
		}
	}
	return false
}

func entryMatches(entry, target string) bool {
	if entry == "" {
		return false
	}
	if entry == "*" {
		return true
	}
	// Path or substring wildcard exclusion/inclusion (e.g. "*/logout*", "https://app.example.com/admin/*")
	if strings.Contains(entry, "/") && (strings.Contains(entry, "://") || strings.HasPrefix(entry, "*/") || strings.HasPrefix(entry, "/")) {
		return matchURLPattern(entry, target)
	}
	return entryAllows(entry, target)
}

func matchURLPattern(pattern, target string) bool {
	pLower := strings.ToLower(strings.TrimSpace(pattern))
	tLower := strings.ToLower(strings.TrimSpace(target))
	if strings.HasPrefix(pLower, "/") {
		// Path-only rule such as "/logout"
		if strings.Contains(tLower, "://") {
			if u, err := url.Parse(tLower); err == nil {
				return wildcardMatch(pLower, u.Path)
			}
		}
		return false
	}
	return wildcardMatch(pLower, tLower)
}

func wildcardMatch(pattern, value string) bool {
	if pattern == "*" {
		return true
	}
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return value == pattern || strings.HasPrefix(value, strings.TrimSuffix(pattern, "/")+"/")
	}
	if !strings.HasPrefix(value, parts[0]) {
		return false
	}
	rem := value[len(parts[0]):]
	for i := 1; i < len(parts)-1; i++ {
		if parts[i] == "" {
			continue
		}
		idx := strings.Index(rem, parts[i])
		if idx < 0 {
			return false
		}
		rem = rem[idx+len(parts[i]):]
	}
	last := parts[len(parts)-1]
	return strings.HasSuffix(rem, last)
}

func portOf(value string) int {
	value = strings.TrimSpace(value)
	if strings.Contains(value, "://") {
		if u, err := url.Parse(value); err == nil {
			if p := u.Port(); p != "" {
				var port int
				_, _ = fmt.Sscanf(p, "%d", &port)
				return port
			}
			if u.Scheme == "https" {
				return 443
			}
			if u.Scheme == "http" {
				return 80
			}
		}
	}
	if _, p, err := net.SplitHostPort(value); err == nil {
		var port int
		_, _ = fmt.Sscanf(p, "%d", &port)
		return port
	}
	return 0
}

func entryAllows(entry, target string) bool {
	if entry == "" {
		return false
	}
	if entry == "*" {
		return true
	}
	host := hostOf(target)
	entryHost := hostOf(entry)

	if strings.Contains(entry, "/") && !strings.Contains(entry, "://") {
		if _, network, err := net.ParseCIDR(entry); err == nil {
			ip := net.ParseIP(host)
			return ip != nil && network.Contains(ip)
		}
	}
	if strings.HasPrefix(entry, "*.") {
		suffix := strings.TrimPrefix(entry, "*.")
		return host == suffix || strings.HasSuffix(host, "."+suffix)
	}
	if ip := net.ParseIP(entryHost); ip != nil {
		return host == entryHost
	}
	return host == entryHost || strings.HasSuffix(host, "."+entryHost)
}

func hostOf(value string) string {
	value = strings.TrimSpace(value)
	if strings.Contains(value, "://") {
		if parsed, err := url.Parse(value); err == nil && parsed.Hostname() != "" {
			return strings.ToLower(parsed.Hostname())
		}
	}
	value = strings.TrimSuffix(value, "/")
	if i := strings.Index(value, "/"); i >= 0 {
		value = value[:i]
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		return strings.ToLower(host)
	}
	return strings.ToLower(value)
}

// ---------------------------------------------------------------------------
// Report rendering

var severityOrder = []string{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo}

var severityLabel = map[string]string{
	SeverityCritical: "严重", SeverityHigh: "高危", SeverityMedium: "中危", SeverityLow: "低危", SeverityInfo: "信息",
}

func renderMarkdown(task Task, findings []Finding, assets []Asset) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", task.Name)
	fmt.Fprintf(&b, "> 生成时间：%s · 任务 ID：`%s` · 状态：%s\n\n", time.Now().Format("2006-01-02 15:04"), task.ID, task.Status)

	b.WriteString("## 1. 任务概述\n\n")
	if task.Goal != "" {
		fmt.Fprintf(&b, "**目标**：%s\n\n", task.Goal)
	}
	if task.Description != "" {
		fmt.Fprintf(&b, "**说明**：%s\n\n", task.Description)
	}
	b.WriteString("**授权范围**：\n\n")
	if len(task.Scope) == 0 {
		b.WriteString("- （未填写）\n\n")
	} else {
		for _, s := range task.Scope {
			fmt.Fprintf(&b, "- `%s`\n", s)
		}
		b.WriteString("\n")
	}

	bySeverity := map[string]int{}
	for _, f := range findings {
		bySeverity[f.Severity]++
	}
	b.WriteString("## 2. 风险概览\n\n")
	b.WriteString("| 等级 | 数量 |\n| --- | --- |\n")
	for _, sev := range severityOrder {
		fmt.Fprintf(&b, "| %s | %d |\n", severityLabel[sev], bySeverity[sev])
	}
	fmt.Fprintf(&b, "| **合计** | **%d** |\n\n", len(findings))

	b.WriteString("## 3. 资产清单\n\n")
	if len(assets) == 0 {
		b.WriteString("_暂无资产记录。_\n\n")
	} else {
		b.WriteString("| 类型 | 资产 | 标题 | 状态码 | 最近发现 |\n| --- | --- | --- | --- | --- |\n")
		for _, a := range assets {
			value := a.Value
			if a.URL != "" {
				value = a.URL
			}
			fmt.Fprintf(&b, "| %s | `%s` | %s | %d | %s |\n", a.Type, value,
				escapePipe(a.Title), a.StatusCode, a.LastSeenAt.Format("2006-01-02 15:04"))
		}
		b.WriteString("\n")
	}

	b.WriteString("## 4. 漏洞详情\n\n")
	if len(findings) == 0 {
		b.WriteString("_本次评估未记录漏洞。_\n\n")
	}
	for i, f := range findings {
		fmt.Fprintf(&b, "### 4.%d %s\n\n", i+1, f.Title)
		fmt.Fprintf(&b, "- **等级**：%s（置信度 %.0f%%）\n", severityLabel[NormalizeSeverity(f.Severity)], f.Confidence*100)
		fmt.Fprintf(&b, "- **状态**：%s\n", f.Status)
		if f.Target != "" {
			fmt.Fprintf(&b, "- **目标**：`%s`\n", f.Target)
		}
		if f.URL != "" {
			fmt.Fprintf(&b, "- **URL**：%s\n", f.URL)
		}
		if f.CVE != "" {
			fmt.Fprintf(&b, "- **CVE**：%s\n", f.CVE)
		}
		if f.CVSS > 0 {
			fmt.Fprintf(&b, "- **CVSS**：%.1f\n", f.CVSS)
		}
		b.WriteString("\n")
		writeSection(&b, "描述", f.Description)
		writeSection(&b, "影响", f.Impact)
		writeSection(&b, "复现步骤", f.Reproduction)
		writeSection(&b, "修复建议", f.Remediation)
		if f.Request != "" {
			b.WriteString("**请求**\n\n```http\n" + strings.TrimSpace(f.Request) + "\n```\n\n")
		}
		if f.Response != "" {
			body := f.Response
			if len(body) > 4000 {
				body = body[:4000] + "\n… (截断)"
			}
			b.WriteString("**响应**\n\n```http\n" + strings.TrimSpace(body) + "\n```\n\n")
		}
	}
	return b.String()
}

func writeSection(b *strings.Builder, title, content string) {
	content = strings.TrimSpace(content)
	if content == "" {
		return
	}
	fmt.Fprintf(b, "**%s**\n\n%s\n\n", title, content)
}

func escapePipe(s string) string {
	return strings.ReplaceAll(strings.TrimSpace(s), "|", "\\|")
}

// SortFindingsBySeverity returns findings ordered critical → info, newest first
// inside a severity, without mutating the input slice.
func SortFindingsBySeverity(findings []Finding) []Finding {
	out := append([]Finding(nil), findings...)
	rank := map[string]int{}
	for i, sev := range severityOrder {
		rank[sev] = i
	}
	sort.SliceStable(out, func(i, j int) bool {
		ri, rj := rank[out[i].Severity], rank[out[j].Severity]
		if ri != rj {
			return ri < rj
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}
