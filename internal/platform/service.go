package platform

import (
	"context"
	"fmt"
	"html"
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
}

// NewService wraps a store.
func NewService(store *Store) *Service {
	return &Service{store: store}
}

// Store returns the underlying repository.
func (s *Service) Store() *Store { return s.store }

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
		body = renderHTML(title, body)
	}
	return s.store.AddReport(ctx, Report{
		TaskID:       taskID,
		Title:        title,
		Format:       format,
		Content:      body,
		FindingCount: len(findings),
	})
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

func renderHTML(title, markdown string) string {
	// Deliberately simple: the desktop UI renders Markdown itself, so the HTML
	// export only needs to be a readable, printable document.
	var b strings.Builder
	b.WriteString("<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">")
	fmt.Fprintf(&b, "<title>%s</title>", html.EscapeString(title))
	b.WriteString(`<style>
body{font:15px/1.7 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;max-width:920px;margin:40px auto;padding:0 24px;color:#1f2328}
h1{border-bottom:1px solid #d0d7de;padding-bottom:.3em}h2{margin-top:2em;border-bottom:1px solid #d8dee4;padding-bottom:.3em}
code{background:#f6f8fa;padding:.15em .35em;border-radius:4px;font-size:.9em}
pre{background:#f6f8fa;padding:14px;border-radius:6px;overflow:auto}
table{border-collapse:collapse;width:100%}th,td{border:1px solid #d0d7de;padding:6px 10px;text-align:left}
blockquote{color:#57606a;border-left:4px solid #d0d7de;margin:0;padding-left:14px}
</style></head><body><pre style="white-space:pre-wrap;background:none;padding:0">`)
	b.WriteString(html.EscapeString(markdown))
	b.WriteString("</pre></body></html>")
	return b.String()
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
