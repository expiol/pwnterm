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

// NotifyFinding emits a finding event and posts a Multica-style milestone comment
// on the issue card. Findings without server-verified supporting evidence are
// announced as unverified candidates (milestone "finding_candidate") and never
// as confirmed findings. Classification is always derived from the evidence
// ledger: a legacy FindingConfirmed/open workflow status without a trusted
// deterministic_rule/operator verification is still announced as a candidate.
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
	truth, terr := s.store.EvaluateFindingVerification(ctx, finding)
	verified := terr == nil && truth.Verified
	title := fmt.Sprintf("%s候选发现（未验证） [%s] %s", prefix, finding.Severity, finding.Title)
	text := strings.TrimSpace("未验证候选 (candidate) · " + finding.Target)
	if verified {
		title = fmt.Sprintf("%s发现 [%s] %s", prefix, finding.Severity, finding.Title)
		text = finding.Target
	}
	s.emitNotify(NotifyEvent{
		Kind: NotifyEventFinding, Title: title, Text: text, TaskID: finding.TaskID,
		TaskName: taskName, Severity: finding.Severity, URL: finding.URL,
	})
	body := fmt.Sprintf("### [%s] %s\n- **Target**: `%s`\n", strings.ToUpper(finding.Severity), finding.Title, firstNonEmptyStr(finding.URL, finding.Target))
	if finding.Impact != "" {
		body += "- **Impact**: " + finding.Impact + "\n"
	}
	if finding.Reproduction != "" {
		body += "- **Proof**: " + truncateRunes(finding.Reproduction, 280)
	}
	milestone := "finding_confirmed"
	metadata := map[string]any{"findingId": finding.ID, "severity": finding.Severity, "verification": VerificationCandidate}
	if !verified {
		milestone = "finding_candidate"
		body += "- **验证状态**: 未验证候选 (candidate) — 未经确定性 oracle 或人工复核，仅列入报告附录，不是已确认漏洞。\n"
		if terr == nil && strings.TrimSpace(truth.Reason) != "" {
			body += "- **验证缺口**: " + truncateRunes(truth.Reason, 280) + "\n"
		}
		metadata["verification"] = VerificationCandidate
	} else {
		metadata["verification"] = VerificationVerified
		if len(truth.VerifiedBy) > 0 {
			metadata["verifiedBy"] = strings.Join(truth.VerifiedBy, ",")
		}
	}
	_, _ = s.PostTaskComment(ctx, TaskComment{
		TaskID:     finding.TaskID,
		AuthorType: "agent",
		AuthorName: "pwnterm",
		Kind:       "milestone",
		Milestone:  milestone,
		Body:       body,
		Metadata:   metadata,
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

// GenerateReport renders and persists a Markdown or HTML engagement report
// using the default "standard" template. It is equivalent to
// GenerateReportWithOptions(ctx, taskID, format, ReportOptions{}).
func (s *Service) GenerateReport(ctx context.Context, taskID, format string) (Report, error) {
	return s.GenerateReportWithOptions(ctx, taskID, format, ReportOptions{})
}

// GenerateReportWithOptions renders and persists a Markdown or HTML engagement
// report with an optional template preset:
//
//   - standard (default): the historical detailed report;
//   - executive: concise management view (scope, verified finding
//     title/severity/CVSS with key impact/remediation, candidate count and
//     limitations) that never includes raw request/response, reproduction
//     steps, evidence bodies, traffic or identity secrets;
//   - technical: the standard detailed report plus technical appendices for
//     evidence inventory, verification ledger, coverage and attack-path
//     evidence index.
//
// The persisted Report keeps the same schema and Report.Format; only Title and
// Content reflect the selected template. Findings are split by evidence-derived
// verification authority (see verification_truth.go): only verified findings
// appear in the formal findings section; unverified candidates appear only in
// the appendix and are never presented as confirmed. The persisted
// Report.FindingCount counts only the formal verified findings (merged
// duplicates and false positives excluded, and candidates excluded). Candidate
// totals are exposed separately in the report body, in task comment metadata
// (candidateFindingCount/totalFindingCount, reportTemplate) and in the evidence
// bundle manifest.
func (s *Service) GenerateReportWithOptions(ctx context.Context, taskID, format string, opts ReportOptions) (Report, error) {
	template, err := NormalizeReportTemplate(opts.Template)
	if err != nil {
		return Report{}, err
	}
	task, err := s.store.GetTask(ctx, taskID)
	if err != nil {
		return Report{}, err
	}
	taskID = task.ID
	findings, err := s.store.ListFindings(ctx, FindingFilter{TaskID: taskID, Limit: 500})
	if err != nil {
		return Report{}, err
	}
	findings = FilterDuplicates(findings)
	sections, err := s.store.SplitFindingsByVerification(ctx, taskID, findings)
	if err != nil {
		return Report{}, err
	}
	assets, err := s.store.ListAssets(ctx, taskID, "", 1000)
	if err != nil {
		return Report{}, err
	}
	format = strings.ToLower(strings.TrimSpace(format))
	if format != "html" {
		format = "markdown"
	}
	title := reportTitleForTemplate(task, template)
	extras := s.loadReportExtras(ctx, taskID)
	var body string
	switch template {
	case ReportTemplateExecutive:
		if format == "html" {
			body = renderExecutiveHTML(task, sections, assets, extras)
		} else {
			body = renderExecutiveMarkdown(task, sections, assets, extras)
		}
	case ReportTemplateTechnical:
		data := s.loadReportTemplateData(ctx, taskID)
		if format == "html" {
			body = renderTechnicalHTML(task, sections, assets, extras, data)
		} else {
			body = renderTechnicalMarkdown(task, sections, assets, extras, data)
		}
	case ReportTemplateHackerOne:
		data := s.loadReportTemplateData(ctx, taskID)
		if format == "html" {
			body = renderHackerOneHTML(task, sections, data)
		} else {
			body = renderHackerOneMarkdown(task, sections, data)
		}
	case ReportTemplateBugcrowd:
		data := s.loadReportTemplateData(ctx, taskID)
		if format == "html" {
			body = renderBugcrowdHTML(task, sections, data)
		} else {
			body = renderBugcrowdMarkdown(task, sections, data)
		}
	default:
		body = renderMarkdownV2(task, sections, assets, extras)
		if format == "html" {
			body = renderReportHTMLV2(task, sections, assets, extras)
		}
	}
	verifiedCount, candidateCount := len(sections.Verified), len(sections.Candidates)
	totalFindings := sections.Count()
	report, err := s.store.AddReport(ctx, Report{
		TaskID:       taskID,
		Title:        title,
		Format:       format,
		Content:      body,
		FindingCount: verifiedCount,
	})
	if err == nil {
		s.emitNotify(NotifyEvent{
			Kind: NotifyEventReport, Title: "报告已生成：" + task.Name,
			Text:   fmt.Sprintf("%s — %d verified findings, %d unverified candidates", title, verifiedCount, candidateCount),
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
			Body: fmt.Sprintf("### Report Ready for Review (%s)\nGenerated **%s** covering **%d** verified finding(s) and **%d** unverified candidate(s) in the appendix across **%d** discovered asset(s).\n\nOnly verified findings (supporting evidence confirmed by a deterministic oracle or operator) are formal conclusions; candidates are not confirmed findings.",
				strings.ToUpper(format), title, verifiedCount, candidateCount, len(assets)),
			Metadata: map[string]any{
				"reportId": report.ID, "format": format, "reportTemplate": template,
				"findingCount": verifiedCount, "verifiedFindingCount": verifiedCount,
				"candidateFindingCount": candidateCount, "totalFindingCount": totalFindings,
			},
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
	// Path or substring wildcard exclusion/inclusion (e.g. "*/logout*",
	// "https://app.example.com/admin/*", "api.acme.com/admin", "localhost:8080/admin")
	if strings.Contains(entry, "/") {
		if !strings.Contains(entry, "://") {
			if _, _, err := net.ParseCIDR(entry); err == nil {
				return entryAllows(entry, target)
			}
		}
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
	if !strings.Contains(pLower, "://") && !strings.HasPrefix(pLower, "*") {
		// Scheme-less host[:port]/path rule such as "localhost:8080/admin" or "api.acme.com/admin*"
		if idx := strings.Index(tLower, "://"); idx >= 0 {
			tLower = tLower[idx+3:]
		}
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

// reportExtras carries the 2.0 structured world-state sections rendered in
// Markdown and HTML reports (RoE, criteria matrix, attack paths, attempts,
// cleanup and detection signals).
type reportExtras struct {
	RoE         RoEVersion
	Objective   *Objective
	Criteria    []Criterion
	GoalGate    GoalGateVerdict
	AttackPaths []AttackPath
	Attempts    []AttemptRecord
	Cleanup     []CleanupItem
	Detections  []DetectionSignal
}

func (s *Service) loadReportExtras(ctx context.Context, taskID string) reportExtras {
	extras := reportExtras{}
	if s == nil || s.store == nil {
		return extras
	}
	if roe, err := s.store.GetActiveRoE(ctx, taskID); err == nil {
		extras.RoE = roe
	}
	if obj, err := s.store.GetObjective(ctx, taskID); err == nil && obj.ID != "" {
		copyObj := obj
		extras.Objective = &copyObj
	}
	if criteria, err := s.store.ListCriteria(ctx, taskID); err == nil {
		extras.Criteria = criteria
	}
	if gate, err := s.store.EvaluateGoalGate(ctx, taskID); err == nil {
		extras.GoalGate = gate
	}
	if paths, err := s.store.QueryAttackPaths(ctx, taskID, "", "", 6, 15); err == nil {
		extras.AttackPaths = paths
	}
	if attempts, err := s.store.ListAttempts(ctx, taskID, 200); err == nil {
		extras.Attempts = attempts
	}
	if cleanup, err := s.store.ListCleanupItems(ctx, taskID, "all"); err == nil {
		extras.Cleanup = cleanup
	}
	if detections, err := s.store.ListDetectionSignals(ctx, taskID, 200); err == nil {
		extras.Detections = detections
	}
	return extras
}

func renderMarkdownV2(task Task, sections ReportFindings, assets []Asset, extras reportExtras) string {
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

	b.WriteString("## 2. 风险概览\n\n")
	b.WriteString("> 只有经服务端验证（确定性 oracle 或人工复核）的“已验证发现”属于正式漏洞结论；“未验证候选”仅列入附录，**不是已确认漏洞**。\n\n")
	bySeverityVerified := map[string]int{}
	bySeverityCandidate := map[string]int{}
	for _, f := range sections.Verified {
		bySeverityVerified[f.Severity]++
	}
	for _, f := range sections.Candidates {
		bySeverityCandidate[f.Severity]++
	}
	b.WriteString("| 等级 | 已验证发现 | 未验证候选 | 合计 |\n| --- | --- | --- | --- |\n")
	for _, sev := range severityOrder {
		fmt.Fprintf(&b, "| %s | %d | %d | %d |\n", severityLabel[sev],
			bySeverityVerified[sev], bySeverityCandidate[sev], bySeverityVerified[sev]+bySeverityCandidate[sev])
	}
	fmt.Fprintf(&b, "| **合计** | **%d** | **%d** | **%d** |\n\n",
		len(sections.Verified), len(sections.Candidates), sections.Count())
	if len(sections.FalsePositives) > 0 {
		fmt.Fprintf(&b, "另有 %d 条已标记为误报（false_positive）的记录未计入发现清单。\n\n", len(sections.FalsePositives))
	}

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

	b.WriteString("## 4. 已验证漏洞详情 (Verified Findings)\n\n")
	b.WriteString("> 本节只包含支持证据已被服务端验证（deterministic_rule 或 operator）的发现。未验证候选见附录 11。\n\n")
	if len(sections.Verified) == 0 {
		b.WriteString("_本次评估尚无经服务端验证的漏洞。_\n\n")
	}
	for i, f := range sections.Verified {
		writeMarkdownFinding(&b, fmt.Sprintf("4.%d", i+1), f, sections.Truths[f.ID], false)
	}
	writeMarkdownReportV2Sections(&b, extras)
	writeMarkdownCandidateAppendix(&b, sections)
	return b.String()
}

// writeMarkdownFinding renders one finding detail block. Candidate blocks are
// explicitly marked unverified and never use confirmed wording.
func writeMarkdownFinding(b *strings.Builder, number string, f Finding, truth FindingVerification, candidate bool) {
	fmt.Fprintf(b, "### %s %s\n\n", number, f.Title)
	fmt.Fprintf(b, "- **等级**：%s（置信度 %.0f%%）\n", severityLabel[NormalizeSeverity(f.Severity)], f.Confidence*100)
	fmt.Fprintf(b, "- **工作流状态**：%s\n", f.Status)
	if candidate {
		b.WriteString("- **验证状态**：未验证候选（candidate）— 不是已确认漏洞，未进入正式发现段。\n")
		if strings.TrimSpace(truth.Reason) != "" {
			fmt.Fprintf(b, "- **验证缺口**：%s\n", truth.Reason)
		}
		if len(truth.SupportingEvidenceIDs) > 0 {
			fmt.Fprintf(b, "- **关联证据**：%s（未通过可信验证）\n", strings.Join(truth.SupportingEvidenceIDs, ", "))
		} else {
			b.WriteString("- **关联证据**：无\n")
		}
	} else {
		fmt.Fprintf(b, "- **验证状态**：verified（证据：%s；验证者：%s）\n",
			strings.Join(truth.VerifiedEvidenceIDs, ", "), strings.Join(truth.VerifiedBy, ", "))
	}
	if f.Target != "" {
		fmt.Fprintf(b, "- **目标**：`%s`\n", f.Target)
	}
	if f.URL != "" {
		fmt.Fprintf(b, "- **URL**：%s\n", f.URL)
	}
	if f.CVE != "" {
		fmt.Fprintf(b, "- **CVE**：%s\n", f.CVE)
	}
	if f.CVSS > 0 {
		fmt.Fprintf(b, "- **CVSS**：%.1f\n", f.CVSS)
	}
	b.WriteString("\n")
	if candidate {
		b.WriteString("> 以下描述、PoC 与请求/响应为 finding 自述字段，服务端未验证；可能包含误报。\n\n")
	}
	writeSection(b, "描述", f.Description)
	writeSection(b, "影响", f.Impact)
	writeSection(b, "前提假设 (Assumptions)", f.Assumptions)
	writeSection(b, "反证与边界 (Counterevidence)", f.Counterevidence)
	writeSection(b, "复现步骤", f.Reproduction)
	writeSection(b, "修复建议", f.Remediation)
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

// writeMarkdownCandidateAppendix renders unverified candidates in a clearly
// separated appendix. Candidates are never presented as confirmed findings.
func writeMarkdownCandidateAppendix(b *strings.Builder, sections ReportFindings) {
	b.WriteString("## 11. 附录：未验证候选 (Unverified Candidates / Appendix)\n\n")
	b.WriteString("> 以下记录**未通过服务端验证**（没有经 deterministic_rule 或 operator 验证过的支持证据），**不是已确认漏洞**，不得作为正式发现引用或计入验收结论。它们来自模型/工具声明或未经复核的证据，可能包含误报。\n\n")
	if len(sections.Candidates) == 0 {
		b.WriteString("_无未验证候选。_\n\n")
		return
	}
	for i, f := range sections.Candidates {
		writeMarkdownFinding(b, fmt.Sprintf("A.%d", i+1), f, sections.Truths[f.ID], true)
	}
}

func criterionStatusLabel(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case CriterionVerified:
		return "已验证 (verified)"
	case CriterionPartial:
		return "部分验证 (partial)"
	case CriterionUnmet:
		return "未满足 (unmet)"
	case CriterionFalsified:
		return "已证伪 (falsified)"
	default:
		if strings.TrimSpace(status) == "" {
			return "未满足 (unmet)"
		}
		return status
	}
}

func writeMarkdownReportV2Sections(b *strings.Builder, extras reportExtras) {
	// 5. RoE authorization scope & version hash.
	b.WriteString("## 5. RoE 授权范围与版本哈希\n\n")
	if extras.RoE.Version == 0 && extras.RoE.Hash == "" {
		b.WriteString("_未记录生效 RoE。_\n\n")
	} else {
		roe := extras.RoE.RoE.Normalized()
		fmt.Fprintf(b, "- **版本**：v%d（状态：%s）\n", extras.RoE.Version, extras.RoE.Status)
		fmt.Fprintf(b, "- **SHA-256 哈希**：`%s`\n", extras.RoE.Hash)
		if extras.RoE.ApprovedBy != "" {
			fmt.Fprintf(b, "- **批准人**：%s\n", extras.RoE.ApprovedBy)
		}
		fmt.Fprintf(b, "- **授权范围 (Include)**：%s\n", inlineCodeList(roe.Targets.Include))
		fmt.Fprintf(b, "- **排除范围 (Exclude)**：%s\n", inlineCodeList(roe.Targets.Exclude))
		fmt.Fprintf(b, "- **禁止系统**：%s\n", inlineCodeList(roe.Targets.ForbiddenSystems))
		if len(roe.Targets.Ports) > 0 {
			fmt.Fprintf(b, "- **允许端口**：%v\n", roe.Targets.Ports)
		} else {
			b.WriteString("- **允许端口**：未限制\n")
		}
		fmt.Fprintf(b, "- **允许私有地址**：%v\n", roe.Targets.AllowPrivateIPs)
		fmt.Fprintf(b, "- **允许手法**：%s\n", inlineCodeList(roe.Techniques.Allow))
		fmt.Fprintf(b, "- **禁止手法**：%s\n", inlineCodeList(roe.Techniques.Deny))
		if roe.Authorization.ExpiresAt != "" {
			fmt.Fprintf(b, "- **授权有效期**：%s\n", roe.Authorization.ExpiresAt)
		}
		if roe.Authorization.KillSwitch {
			b.WriteString("- **紧急停止（Kill Switch）**：已启用\n")
		}
		if len(roe.TimeWindows) > 0 {
			b.WriteString("- **时间窗**：\n")
			for _, w := range roe.TimeWindows {
				days := strings.Join(w.Days, ",")
				if days == "" {
					days = "每日"
				}
				fmt.Fprintf(b, "  - %s %s-%s (%s)\n", days, w.Start, w.End, w.TZ)
			}
		}
		b.WriteString("\n")
	}

	// 6. Objective & Criteria matrix.
	b.WriteString("## 6. Objective & Criteria 达成矩阵\n\n")
	if extras.Objective != nil && strings.TrimSpace(extras.Objective.Statement) != "" {
		fmt.Fprintf(b, "**Objective**：%s\n\n", extras.Objective.Statement)
	} else {
		b.WriteString("**Objective**：未设置\n\n")
	}
	fmt.Fprintf(b, "**GoalGate**：allowed=%v · recommendedStatus=%s · required=%d · verified=%d\n\n",
		extras.GoalGate.Allowed, extras.GoalGate.RecommendedStatus, extras.GoalGate.TotalRequired, extras.GoalGate.VerifiedRequired)
	if len(extras.Criteria) == 0 {
		b.WriteString("_未定义验收标准（Criteria）。_\n\n")
	} else {
		b.WriteString("| ID | 验收标准 | 必需 | 状态 | 置信度 | 证据 | 阻塞/缺口 |\n| --- | --- | --- | --- | --- | --- | --- |\n")
		for _, c := range extras.Criteria {
			required := "否"
			if c.Required {
				required = "是"
			}
			evidenceIDs := "无"
			if len(c.EvidenceIDs) > 0 {
				evidenceIDs = strings.Join(c.EvidenceIDs, ", ")
			}
			fmt.Fprintf(b, "| `%s` | %s | %s | %s | %.2f | %s | %s |\n",
				escapePipe(c.ID), escapePipe(c.Statement), required, escapePipe(criterionStatusLabel(c.Status)),
				c.Confidence, escapePipe(evidenceIDs), escapePipe(c.Blocker))
		}
		b.WriteString("\n")
	}
	if len(extras.GoalGate.Blockers) > 0 {
		b.WriteString("**已知阻塞**：\n\n")
		for _, blocker := range extras.GoalGate.Blockers {
			fmt.Fprintf(b, "- %s\n", blocker)
		}
		b.WriteString("\n")
	}

	// 7. Directed attack paths.
	b.WriteString("## 7. 有向攻击路径与证据缺口 (Gap)\n\n")
	b.WriteString("> 模型整理，等级以证据为准（paths/steps are model-summarized; the evidence grade follows the evidence ledger, not the narrative）。\n\n")
	b.WriteString("> 路径的 Evidence Grade / fullyVerified / 缺口在每次读取时按任务内证据及其可信验证动态计算；删除证据、反证或跨任务证据会立即降级。\n\n")
	if len(extras.AttackPaths) == 0 {
		b.WriteString("_未记录有向攻击路径。_\n\n")
	} else {
		for i, path := range extras.AttackPaths {
			fmt.Fprintf(b, "### 7.%d 攻击路径（Evidence Grade: %s · fullyVerified=%v · minConfidence=%.2f）\n\n",
				i+1, path.EvidenceGrade, path.FullyVerified, path.MinConfidence)
			if strings.TrimSpace(path.UnverifiedGap) != "" {
				fmt.Fprintf(b, "**未验证缺口 (Gap)**：%s\n\n", path.UnverifiedGap)
			}
			for _, hop := range path.Hops {
				fmt.Fprintf(b, "- `%s` -[%s]-> `%s` · verified=%v · confidence=%.2f · evidence=%s · attempt=%s\n",
					hop.Src, hop.Rel, hop.Dst, hop.Verified, hop.Confidence,
					firstNonEmptyStr(hop.EvidenceID, "-"), firstNonEmptyStr(hop.AttemptID, "-"))
			}
			b.WriteString("\n")
		}
	}

	// 8. Attempts summary.
	b.WriteString("## 8. Attempts 尝试与死胡同摘要\n\n")
	if len(extras.Attempts) == 0 {
		b.WriteString("_暂无尝试记录。_\n\n")
	} else {
		counts := map[string]int{}
		for _, attempt := range extras.Attempts {
			counts[attempt.Result]++
		}
		fmt.Fprintf(b, "共 %d 条尝试记录（success=%d · failed=%d · blocked=%d · detected=%d · pending/unknown=%d）。\n\n",
			len(extras.Attempts), counts["success"], counts["failed"], counts["blocked"], counts["detected"],
			counts["pending"]+counts["unknown"])
		shown := 0
		for _, attempt := range extras.Attempts {
			if shown >= 100 {
				fmt.Fprintf(b, "- … 其余 %d 条省略\n", len(extras.Attempts)-shown)
				break
			}
			fmt.Fprintf(b, "- [%s] %s @ `%s` · tool=%s · technique=%s · noise=%s · started=%s\n",
				attempt.Result, attempt.Tool, firstNonEmptyStr(attempt.TargetAddr, "-"),
				attempt.Tool, firstNonEmptyStr(attempt.Technique, "-"), attempt.NoiseLevel,
				attempt.StartedAt.Format("2006-01-02 15:04"))
			shown++
		}
		b.WriteString("\n")
	}

	// 9. Cleanup manifest.
	b.WriteString("## 9. Cleanup 待清理清单\n\n")
	if len(extras.Cleanup) == 0 {
		b.WriteString("_无待清理项。_\n\n")
	} else {
		b.WriteString("| 类型 | 目标 | 状态 | 说明 | 清理命令 |\n| --- | --- | --- | --- | --- |\n")
		for _, item := range extras.Cleanup {
			fmt.Fprintf(b, "| %s | `%s` | %s | %s | %s |\n",
				escapePipe(item.Kind), escapePipe(item.Target), escapePipe(item.Status),
				escapePipe(item.Detail), escapePipe(item.CleanupCmd))
		}
		b.WriteString("\n")
	}

	// 10. Detection signals.
	b.WriteString("## 10. 蓝队检测信号 (Blue-team)\n\n")
	b.WriteString("> 注意：未观测到告警不代表未被蓝队检测。\n\n")
	if len(extras.Detections) == 0 {
		b.WriteString("_未观测到明确检测告警信号。_\n\n")
	} else {
		for _, sig := range extras.Detections {
			fmt.Fprintf(b, "- [%s] %s @ `%s` · confidence=%.2f · noise=%s · observed=%s\n",
				sig.Source, sig.Signal, firstNonEmptyStr(sig.Target, "-"), sig.Confidence,
				sig.NoiseLevel, sig.ObservedAt.Format("2006-01-02 15:04"))
		}
		b.WriteString("\n")
	}
}

func inlineCodeList(items []string) string {
	if len(items) == 0 {
		return "无"
	}
	quoted := make([]string, 0, len(items))
	for _, item := range items {
		quoted = append(quoted, "`"+item+"`")
	}
	return strings.Join(quoted, ", ")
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
