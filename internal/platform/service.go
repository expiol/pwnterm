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
// activity fan-out consumed by the desktop event bridge.
type Service struct {
	store      *Store
	onActivity func(Activity)
	onNotify   func(NotifyEvent)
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

// NotifyFinding emits a finding event (used by UI and agent paths alike).
func (s *Service) NotifyFinding(ctx context.Context, finding Finding) {
	taskName := finding.TaskID
	if task, err := s.store.GetTask(ctx, finding.TaskID); err == nil {
		taskName = task.Name
	}
	title := fmt.Sprintf("发现 [%s] %s", finding.Severity, finding.Title)
	s.emitNotify(NotifyEvent{
		Kind: NotifyEventFinding, Title: title, Text: finding.Target, TaskID: finding.TaskID,
		TaskName: taskName, Severity: finding.Severity, URL: finding.URL,
	})
}

// NotifyTaskDone emits a completion event.
func (s *Service) NotifyTaskDone(ctx context.Context, taskID, summary string) {
	taskName := taskID
	if task, err := s.store.GetTask(ctx, taskID); err == nil {
		taskName = task.Name
	}
	s.emitNotify(NotifyEvent{
		Kind: NotifyEventTask, Title: "任务完成：" + taskName, Text: summary,
		TaskID: taskID, TaskName: taskName,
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
	}
	return report, err
}

// ScopeAllows reports whether target falls inside one of the scope entries.
// Entries may be domains (example.com matches example.com and *.example.com),
// CIDRs (10.0.0.0/8), bare IPs, or URLs (matched by host).
func ScopeAllows(scope []string, target string) bool {
	target = strings.TrimSpace(target)
	if target == "" {
		return false
	}
	for _, entry := range scope {
		if entryAllows(strings.TrimSpace(entry), target) {
			return true
		}
	}
	return false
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
