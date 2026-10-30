package platform

import (
	"fmt"
	"html"
	"strings"
	"time"
)

// renderReportHTML produces a self-contained, printable engagement report.
// Everything interpolated is escaped; markdown is not involved so the output is
// safe to open from the filesystem.
func renderReportHTML(task Task, findings []Finding, assets []Asset) string {
	bySeverity := map[string]int{}
	for _, finding := range findings {
		bySeverity[finding.Severity]++
	}
	var b strings.Builder
	b.WriteString(`<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">`)
	fmt.Fprintf(&b, `<title>%s</title>`, html.EscapeString(task.Name))
	b.WriteString(`<style>
:root{--fg:#1f2328;--muted:#57606a;--line:#d0d7de;--accent:#0f766e;--bg:#fff}
*{box-sizing:border-box}
body{margin:0;padding:48px 24px;background:#f6f8fa;color:var(--fg);font:15px/1.7 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif}
.page{max-width:920px;margin:0 auto;background:var(--bg);border:1px solid var(--line);border-radius:12px;padding:44px 52px;box-shadow:0 8px 28px rgba(16,24,40,.06)}
h1{margin:0 0 6px;font-size:28px;line-height:1.3}
h2{margin:34px 0 12px;font-size:19px;border-bottom:1px solid var(--line);padding-bottom:6px}
h3{margin:24px 0 8px;font-size:16px}
.meta{color:var(--muted);font-size:13px}
.grid{display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin:22px 0 6px}
.kpi{border:1px solid var(--line);border-radius:10px;padding:12px 14px;background:#fbfcfd}
.kpi b{display:block;font-size:24px;line-height:1.2}
.kpi span{color:var(--muted);font-size:12px}
.badge{display:inline-block;padding:1px 9px;border-radius:99px;font-size:12px;font-weight:600;border:1px solid transparent}
.critical{background:#fee4e2;color:#b42318;border-color:#fecdca}
.high{background:#ffead5;color:#b54708;border-color:#fedf89}
.medium{background:#fef7c3;color:#854a0e;border-color:#feee95}
.low{background:#e0f2fe;color:#175cd3;border-color:#b9e6fe}
.info{background:#f2f4f7;color:#475467;border-color:#e4e7ec}
table{width:100%;border-collapse:collapse;margin:10px 0 6px;font-size:13.5px}
th,td{border:1px solid var(--line);padding:7px 10px;text-align:left;vertical-align:top}
th{background:#f6f8fa;color:var(--muted);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.03em}
code{background:#f6f8fa;border:1px solid var(--line);border-radius:5px;padding:.1em .35em;font-size:.88em}
pre{background:#0d1117;color:#e6edf3;border-radius:8px;padding:14px 16px;overflow:auto;font-size:12.5px;line-height:1.55}
.finding{border:1px solid var(--line);border-radius:10px;padding:18px 20px;margin:16px 0}
.finding h3{margin-top:0;display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.finding .field{margin:8px 0}
.finding .label{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.finding .value{white-space:pre-wrap}
ul{margin:6px 0 6px 20px;padding:0}
footer{margin-top:36px;color:var(--muted);font-size:12px;border-top:1px solid var(--line);padding-top:12px}
@media print{body{background:#fff;padding:0}.page{border:0;box-shadow:none;padding:0}}
</style></head><body><div class="page">`)
	fmt.Fprintf(&b, "<h1>%s</h1>", html.EscapeString(task.Name))
	fmt.Fprintf(&b, `<div class="meta">生成时间 %s · 任务 <code>%s</code> · 状态 %s</div>`,
		time.Now().Format("2006-01-02 15:04"), html.EscapeString(task.ID), html.EscapeString(task.Status))

	b.WriteString(`<h2>1. 任务概述</h2>`)
	if task.Goal != "" {
		fmt.Fprintf(&b, `<div class="field"><div class="label">目标</div><div class="value">%s</div></div>`, html.EscapeString(task.Goal))
	}
	if task.Description != "" {
		fmt.Fprintf(&b, `<div class="field"><div class="label">说明</div><div class="value">%s</div></div>`, html.EscapeString(task.Description))
	}
	b.WriteString(`<div class="field"><div class="label">授权范围</div>`)
	if len(task.Scope) == 0 {
		b.WriteString(`<div class="value">未填写</div>`)
	} else {
		b.WriteString(`<ul>`)
		for _, scope := range task.Scope {
			fmt.Fprintf(&b, `<li><code>%s</code></li>`, html.EscapeString(scope))
		}
		b.WriteString(`</ul>`)
	}
	b.WriteString(`</div>`)

	b.WriteString(`<h2>2. 风险概览</h2><div class="grid">`)
	for _, severity := range severityOrder {
		fmt.Fprintf(&b, `<div class="kpi"><b>%d</b><span>%s</span></div>`, bySeverity[severity], severityLabel[severity])
	}
	b.WriteString(`</div>`)
	fmt.Fprintf(&b, `<div class="meta">共 %d 条发现</div>`, len(findings))

	b.WriteString(`<h2>3. 资产清单</h2>`)
	if len(assets) == 0 {
		b.WriteString(`<p class="meta">暂无资产记录。</p>`)
	} else {
		b.WriteString(`<table><thead><tr><th>类型</th><th>资产</th><th>标题</th><th>状态码</th><th>最近发现</th></tr></thead><tbody>`)
		for _, asset := range assets {
			value := asset.URL
			if value == "" {
				value = asset.Value
			}
			fmt.Fprintf(&b, `<tr><td>%s</td><td><code>%s</code></td><td>%s</td><td>%d</td><td>%s</td></tr>`,
				html.EscapeString(asset.Type), html.EscapeString(value), html.EscapeString(asset.Title),
				asset.StatusCode, asset.LastSeenAt.Format("2006-01-02 15:04"))
		}
		b.WriteString(`</tbody></table>`)
	}

	b.WriteString(`<h2>4. 漏洞详情</h2>`)
	if len(findings) == 0 {
		b.WriteString(`<p class="meta">本次评估未记录漏洞。</p>`)
	}
	for index, finding := range findings {
		severity := NormalizeSeverity(finding.Severity)
		fmt.Fprintf(&b, `<div class="finding"><h3><span class="badge %s">%s</span>4.%d %s</h3>`,
			severity, severityLabel[severity], index+1, html.EscapeString(finding.Title))
		fmt.Fprintf(&b, `<div class="meta">状态 %s · 置信度 %.0f%%%s%s</div>`,
			html.EscapeString(finding.Status), finding.Confidence*100,
			optionalField(" · CVE ", finding.CVE), optionalCVSS(finding.CVSS))
		if finding.Target != "" || finding.URL != "" {
			fmt.Fprintf(&b, `<div class="field"><div class="label">目标</div><div class="value"><code>%s</code> %s</div></div>`,
				html.EscapeString(finding.Target), html.EscapeString(finding.URL))
		}
		writeHTMLField(&b, "描述", finding.Description)
		writeHTMLField(&b, "影响", finding.Impact)
		writeHTMLField(&b, "复现步骤", finding.Reproduction)
		writeHTMLField(&b, "修复建议", finding.Remediation)
		writeHTTPSnippet(&b, "请求", finding.Request)
		writeHTTPSnippet(&b, "响应", finding.Response)
		b.WriteString(`</div>`)
	}
	fmt.Fprintf(&b, `<footer>AutoPentest Go · %s · 报告由本机工作区生成</footer>`, time.Now().Format("2006-01-02 15:04"))
	b.WriteString(`</div></body></html>`)
	return b.String()
}

func optionalField(label, value string) string {
	if strings.TrimSpace(value) == "" {
		return ""
	}
	return label + html.EscapeString(value)
}

func optionalCVSS(cvss float64) string {
	if cvss <= 0 {
		return ""
	}
	return fmt.Sprintf(" · CVSS %.1f", cvss)
}

func writeHTMLField(b *strings.Builder, label, value string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return
	}
	fmt.Fprintf(b, `<div class="field"><div class="label">%s</div><div class="value">%s</div></div>`,
		label, html.EscapeString(value))
}

func writeHTTPSnippet(b *strings.Builder, label, value string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return
	}
	if len(value) > 8000 {
		value = value[:8000] + "\n…（截断）"
	}
	fmt.Fprintf(b, `<div class="field"><div class="label">%s</div><pre>%s</pre></div>`,
		label, html.EscapeString(value))
}
