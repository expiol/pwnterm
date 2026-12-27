package platform

import (
	"fmt"
	"html"
	"strings"
	"time"
)

// reportHTMLStyle is the self-contained stylesheet shared by the standard,
// executive and technical HTML report templates.
const reportHTMLStyle = `<style>
:root{--fg:#1f2328;--muted:#57606a;--line:#d0d7de;--accent:#0f766e;--bg:#fff}
*{box-sizing:border-box}
body{margin:0;padding:48px 24px;background:#f6f8fa;color:var(--fg);font:15px/1.7 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif}
.page{max-width:920px;margin:0 auto;background:var(--bg);border:1px solid var(--line);border-radius:12px;padding:44px 52px;box-shadow:0 8px 28px rgba(16,24,40,.06)}
h1{margin:0 0 6px;font-size:28px;line-height:1.3}
h2{margin:34px 0 12px;font-size:19px;border-bottom:1px solid var(--line);padding-bottom:6px}
h3{margin:24px 0 8px;font-size:16px}
.meta{color:var(--muted);font-size:13px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(110px,1fr));gap:10px;margin:22px 0 6px}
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
.notice{border:1px solid #fedf89;background:#fffcf5;border-radius:8px;padding:10px 14px;margin:10px 0;color:#854a0e}
ul{margin:6px 0 6px 20px;padding:0}
footer{margin-top:36px;color:var(--muted);font-size:12px;border-top:1px solid var(--line);padding-top:12px}
@media print{body{background:#fff;padding:0}.page{border:0;box-shadow:none;padding:0}}
</style>`

// renderReportHTMLV2 produces a self-contained, printable engagement report.
// Everything interpolated is escaped; markdown is not involved so the output is
// safe to open from the filesystem. Only evidence-verified findings appear in
// the formal findings section; unverified candidates appear only in the
// appendix and are explicitly labelled as not confirmed.
func renderReportHTMLV2(task Task, sections ReportFindings, assets []Asset, extras reportExtras) string {
	bySeverityVerified := map[string]int{}
	bySeverityCandidate := map[string]int{}
	for _, finding := range sections.Verified {
		bySeverityVerified[finding.Severity]++
	}
	for _, finding := range sections.Candidates {
		bySeverityCandidate[finding.Severity]++
	}
	var b strings.Builder
	b.WriteString(`<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">`)
	fmt.Fprintf(&b, `<title>%s</title>`, html.EscapeString(task.Name))
	b.WriteString(reportHTMLStyle)
	b.WriteString(`</head><body><div class="page">`)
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

	b.WriteString(`<h2>2. 风险概览</h2>`)
	b.WriteString(`<div class="notice">只有经服务端验证（确定性 oracle 或人工复核）的“已验证发现”属于正式漏洞结论；“未验证候选”仅列入附录，不是已确认漏洞。</div>`)
	b.WriteString(`<div class="grid">`)
	fmt.Fprintf(&b, `<div class="kpi"><b>%d</b><span>已验证发现</span></div>`, len(sections.Verified))
	fmt.Fprintf(&b, `<div class="kpi"><b>%d</b><span>未验证候选</span></div>`, len(sections.Candidates))
	for _, severity := range severityOrder {
		fmt.Fprintf(&b, `<div class="kpi"><b>%d</b><span>%s（已验证）</span></div>`, bySeverityVerified[severity], severityLabel[severity])
	}
	b.WriteString(`</div>`)
	fmt.Fprintf(&b, `<div class="meta">共 %d 条发现：已验证 %d 条（正式发现）+ 未验证候选 %d 条（附录 11）</div>`,
		sections.Count(), len(sections.Verified), len(sections.Candidates))
	if len(sections.FalsePositives) > 0 {
		fmt.Fprintf(&b, `<div class="meta">另有 %d 条已标记为误报（false_positive）的记录未计入发现清单。</div>`, len(sections.FalsePositives))
	}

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

	b.WriteString(`<h2>4. 已验证漏洞详情 (Verified Findings)</h2>`)
	b.WriteString(`<div class="notice">本节只包含支持证据已被服务端验证（deterministic_rule 或 operator）的发现。未验证候选见附录 11。</div>`)
	if len(sections.Verified) == 0 {
		b.WriteString(`<p class="meta">本次评估尚无经服务端验证的漏洞。</p>`)
	}
	for index, finding := range sections.Verified {
		writeHTMLFinding(&b, fmt.Sprintf("4.%d", index+1), finding, sections.Truths[finding.ID], false)
	}

	writeHTMLReportV2Sections(&b, extras)
	writeHTMLCandidateAppendix(&b, sections)

	fmt.Fprintf(&b, `<footer>PwnTerm · %s · 报告由本机工作区生成</footer>`, time.Now().Format("2006-01-02 15:04"))
	b.WriteString(`</div></body></html>`)
	return b.String()
}

// writeHTMLFinding renders one finding card. Candidate cards are explicitly
// labelled unverified and never use confirmed wording.
func writeHTMLFinding(b *strings.Builder, number string, finding Finding, truth FindingVerification, candidate bool) {
	severity := NormalizeSeverity(finding.Severity)
	fmt.Fprintf(b, `<div class="finding"><h3><span class="badge %s">%s</span>%s %s</h3>`,
		severity, severityLabel[severity], number, html.EscapeString(finding.Title))
	if candidate {
		fmt.Fprintf(b, `<div class="meta">工作流状态 %s · 未验证候选（unverified candidate） · 置信度 %.0f%%%s%s</div>`,
			html.EscapeString(finding.Status), finding.Confidence*100,
			optionalField(" · CVE ", finding.CVE), optionalCVSS(finding.CVSS))
		b.WriteString(`<div class="notice">未验证候选（candidate）— 不是已确认漏洞，未进入正式发现段。</div>`)
		if strings.TrimSpace(truth.Reason) != "" {
			fmt.Fprintf(b, `<div class="field"><div class="label">验证缺口</div><div class="value">%s</div></div>`, html.EscapeString(truth.Reason))
		}
		if len(truth.SupportingEvidenceIDs) > 0 {
			fmt.Fprintf(b, `<div class="field"><div class="label">关联证据（未通过可信验证）</div><div class="value">%s</div></div>`, html.EscapeString(strings.Join(truth.SupportingEvidenceIDs, ", ")))
		} else {
			b.WriteString(`<div class="field"><div class="label">关联证据</div><div class="value">无</div></div>`)
		}
	} else {
		fmt.Fprintf(b, `<div class="meta">工作流状态 %s · 验证 verified · 置信度 %.0f%%%s%s</div>`,
			html.EscapeString(finding.Status), finding.Confidence*100,
			optionalField(" · CVE ", finding.CVE), optionalCVSS(finding.CVSS))
		fmt.Fprintf(b, `<div class="field"><div class="label">验证状态</div><div class="value">verified（证据：%s；验证者：%s）</div></div>`,
			html.EscapeString(strings.Join(truth.VerifiedEvidenceIDs, ", ")),
			html.EscapeString(strings.Join(truth.VerifiedBy, ", ")))
	}
	if finding.Target != "" || finding.URL != "" {
		fmt.Fprintf(b, `<div class="field"><div class="label">目标</div><div class="value"><code>%s</code> %s</div></div>`,
			html.EscapeString(finding.Target), html.EscapeString(finding.URL))
	}
	if candidate {
		b.WriteString(`<div class="notice">以下描述、PoC 与请求/响应为 finding 自述字段，服务端未验证；可能包含误报。</div>`)
	}
	writeHTMLField(b, "描述", finding.Description)
	writeHTMLField(b, "影响", finding.Impact)
	writeHTMLField(b, "前提假设 (Assumptions)", finding.Assumptions)
	writeHTMLField(b, "反证与边界 (Counterevidence)", finding.Counterevidence)
	writeHTMLField(b, "复现步骤", finding.Reproduction)
	writeHTMLField(b, "修复建议", finding.Remediation)
	writeHTTPSnippet(b, "请求", finding.Request)
	writeHTTPSnippet(b, "响应", finding.Response)
	b.WriteString(`</div>`)
}

// writeHTMLCandidateAppendix renders the unverified-candidate appendix, clearly
// separated from formal verified findings.
func writeHTMLCandidateAppendix(b *strings.Builder, sections ReportFindings) {
	b.WriteString(`<h2>11. 附录：未验证候选 (Unverified Candidates / Appendix)</h2>`)
	b.WriteString(`<div class="notice">以下记录<b>未通过服务端验证</b>（没有经 deterministic_rule 或 operator 验证过的支持证据），<b>不是已确认漏洞</b>，不得作为正式发现引用或计入验收结论。它们来自模型/工具声明或未经复核的证据，可能包含误报。</div>`)
	if len(sections.Candidates) == 0 {
		b.WriteString(`<p class="meta">无未验证候选。</p>`)
		return
	}
	for index, finding := range sections.Candidates {
		writeHTMLFinding(b, fmt.Sprintf("A.%d", index+1), finding, sections.Truths[finding.ID], true)
	}
}

func writeHTMLReportV2Sections(b *strings.Builder, extras reportExtras) {
	// 5. RoE authorization scope & version hash.
	b.WriteString(`<h2>5. RoE 授权范围与版本哈希</h2>`)
	if extras.RoE.Version == 0 && extras.RoE.Hash == "" {
		b.WriteString(`<p class="meta">未记录生效 RoE。</p>`)
	} else {
		roe := extras.RoE.RoE.Normalized()
		b.WriteString(`<table><tbody>`)
		fmt.Fprintf(b, `<tr><th>版本</th><td>v%d（%s）</td></tr>`, extras.RoE.Version, html.EscapeString(extras.RoE.Status))
		fmt.Fprintf(b, `<tr><th>SHA-256 哈希</th><td><code>%s</code></td></tr>`, html.EscapeString(extras.RoE.Hash))
		if extras.RoE.ApprovedBy != "" {
			fmt.Fprintf(b, `<tr><th>批准人</th><td>%s</td></tr>`, html.EscapeString(extras.RoE.ApprovedBy))
		}
		fmt.Fprintf(b, `<tr><th>授权范围 (Include)</th><td>%s</td></tr>`, htmlInlineCodeList(roe.Targets.Include))
		fmt.Fprintf(b, `<tr><th>排除范围 (Exclude)</th><td>%s</td></tr>`, htmlInlineCodeList(roe.Targets.Exclude))
		fmt.Fprintf(b, `<tr><th>禁止系统</th><td>%s</td></tr>`, htmlInlineCodeList(roe.Targets.ForbiddenSystems))
		if len(roe.Targets.Ports) > 0 {
			ports := make([]string, 0, len(roe.Targets.Ports))
			for _, p := range roe.Targets.Ports {
				ports = append(ports, fmt.Sprintf("%d", p))
			}
			fmt.Fprintf(b, `<tr><th>允许端口</th><td>%s</td></tr>`, html.EscapeString(strings.Join(ports, ", ")))
		} else {
			b.WriteString(`<tr><th>允许端口</th><td>未限制</td></tr>`)
		}
		fmt.Fprintf(b, `<tr><th>允许私有地址</th><td>%v</td></tr>`, roe.Targets.AllowPrivateIPs)
		fmt.Fprintf(b, `<tr><th>允许手法</th><td>%s</td></tr>`, htmlInlineCodeList(roe.Techniques.Allow))
		fmt.Fprintf(b, `<tr><th>禁止手法</th><td>%s</td></tr>`, htmlInlineCodeList(roe.Techniques.Deny))
		if roe.Authorization.ExpiresAt != "" {
			fmt.Fprintf(b, `<tr><th>授权有效期</th><td>%s</td></tr>`, html.EscapeString(roe.Authorization.ExpiresAt))
		}
		if roe.Authorization.KillSwitch {
			b.WriteString(`<tr><th>紧急停止</th><td>已启用</td></tr>`)
		}
		if len(roe.TimeWindows) > 0 {
			var windows []string
			for _, w := range roe.TimeWindows {
				days := strings.Join(w.Days, ",")
				if days == "" {
					days = "每日"
				}
				windows = append(windows, fmt.Sprintf("%s %s-%s (%s)", days, w.Start, w.End, w.TZ))
			}
			fmt.Fprintf(b, `<tr><th>时间窗</th><td>%s</td></tr>`, html.EscapeString(strings.Join(windows, "; ")))
		}
		b.WriteString(`</tbody></table>`)
	}

	// 6. Objective & Criteria matrix.
	b.WriteString(`<h2>6. Objective &amp; Criteria 达成矩阵</h2>`)
	if extras.Objective != nil && strings.TrimSpace(extras.Objective.Statement) != "" {
		fmt.Fprintf(b, `<div class="field"><div class="label">Objective</div><div class="value">%s</div></div>`, html.EscapeString(extras.Objective.Statement))
	} else {
		b.WriteString(`<p class="meta">Objective 未设置。</p>`)
	}
	fmt.Fprintf(b, `<p class="meta">GoalGate：allowed=%v · recommendedStatus=%s · required=%d · verified=%d</p>`,
		extras.GoalGate.Allowed, html.EscapeString(extras.GoalGate.RecommendedStatus),
		extras.GoalGate.TotalRequired, extras.GoalGate.VerifiedRequired)
	if len(extras.Criteria) == 0 {
		b.WriteString(`<p class="meta">未定义验收标准（Criteria）。</p>`)
	} else {
		b.WriteString(`<table><thead><tr><th>ID</th><th>验收标准</th><th>必需</th><th>状态</th><th>置信度</th><th>证据</th><th>阻塞/缺口</th></tr></thead><tbody>`)
		for _, c := range extras.Criteria {
			required := "否"
			if c.Required {
				required = "是"
			}
			evidenceIDs := "无"
			if len(c.EvidenceIDs) > 0 {
				evidenceIDs = strings.Join(c.EvidenceIDs, ", ")
			}
			fmt.Fprintf(b, `<tr><td><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td><td>%.2f</td><td>%s</td><td>%s</td></tr>`,
				html.EscapeString(c.ID), html.EscapeString(c.Statement), required,
				html.EscapeString(criterionStatusLabel(c.Status)), c.Confidence,
				html.EscapeString(evidenceIDs), html.EscapeString(c.Blocker))
		}
		b.WriteString(`</tbody></table>`)
	}
	if len(extras.GoalGate.Blockers) > 0 {
		b.WriteString(`<div class="field"><div class="label">已知阻塞</div><ul>`)
		for _, blocker := range extras.GoalGate.Blockers {
			fmt.Fprintf(b, `<li>%s</li>`, html.EscapeString(blocker))
		}
		b.WriteString(`</ul></div>`)
	}

	// 7. Directed attack paths.
	b.WriteString(`<h2>7. 有向攻击路径与证据缺口 (Gap)</h2>`)
	b.WriteString(`<div class="notice">模型整理，等级以证据为准（paths/steps are model-summarized; the evidence grade follows the evidence ledger, not the narrative）。</div>`)
	b.WriteString(`<div class="notice">路径的 Evidence Grade / fullyVerified / 缺口在每次读取时按任务内证据及其可信验证动态计算；删除证据、反证或跨任务证据会立即降级。</div>`)
	if len(extras.AttackPaths) == 0 {
		b.WriteString(`<p class="meta">未记录有向攻击路径。</p>`)
	} else {
		for i, path := range extras.AttackPaths {
			fmt.Fprintf(b, `<h3>7.%d 攻击路径（Evidence Grade: %s · fullyVerified=%v · minConfidence=%.2f）</h3>`,
				i+1, html.EscapeString(path.EvidenceGrade), path.FullyVerified, path.MinConfidence)
			if strings.TrimSpace(path.UnverifiedGap) != "" {
				fmt.Fprintf(b, `<div class="notice">未验证缺口 (Gap)：%s</div>`, html.EscapeString(path.UnverifiedGap))
			}
			b.WriteString(`<ul>`)
			for _, hop := range path.Hops {
				fmt.Fprintf(b, `<li><code>%s</code> -[%s]-&gt; <code>%s</code> · verified=%v · confidence=%.2f · evidence=%s · attempt=%s</li>`,
					html.EscapeString(hop.Src), html.EscapeString(hop.Rel), html.EscapeString(hop.Dst),
					hop.Verified, hop.Confidence,
					html.EscapeString(firstNonEmptyStr(hop.EvidenceID, "-")),
					html.EscapeString(firstNonEmptyStr(hop.AttemptID, "-")))
			}
			b.WriteString(`</ul>`)
		}
	}

	// 8. Attempts summary.
	b.WriteString(`<h2>8. Attempts 尝试与死胡同摘要</h2>`)
	if len(extras.Attempts) == 0 {
		b.WriteString(`<p class="meta">暂无尝试记录。</p>`)
	} else {
		counts := map[string]int{}
		for _, attempt := range extras.Attempts {
			counts[attempt.Result]++
		}
		fmt.Fprintf(b, `<p class="meta">共 %d 条尝试记录（success=%d · failed=%d · blocked=%d · detected=%d · pending/unknown=%d）。</p>`,
			len(extras.Attempts), counts["success"], counts["failed"], counts["blocked"], counts["detected"],
			counts["pending"]+counts["unknown"])
		b.WriteString(`<table><thead><tr><th>结果</th><th>目标</th><th>工具</th><th>手法</th><th>噪声</th><th>开始时间</th></tr></thead><tbody>`)
		for i, attempt := range extras.Attempts {
			if i >= 100 {
				break
			}
			fmt.Fprintf(b, `<tr><td>%s</td><td><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>`,
				html.EscapeString(attempt.Result), html.EscapeString(firstNonEmptyStr(attempt.TargetAddr, "-")),
				html.EscapeString(attempt.Tool), html.EscapeString(firstNonEmptyStr(attempt.Technique, "-")),
				html.EscapeString(attempt.NoiseLevel), attempt.StartedAt.Format("2006-01-02 15:04"))
		}
		b.WriteString(`</tbody></table>`)
	}

	// 9. Cleanup manifest.
	b.WriteString(`<h2>9. Cleanup 待清理清单</h2>`)
	if len(extras.Cleanup) == 0 {
		b.WriteString(`<p class="meta">无待清理项。</p>`)
	} else {
		b.WriteString(`<table><thead><tr><th>类型</th><th>目标</th><th>状态</th><th>说明</th><th>清理命令</th></tr></thead><tbody>`)
		for _, item := range extras.Cleanup {
			fmt.Fprintf(b, `<tr><td>%s</td><td><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td></tr>`,
				html.EscapeString(item.Kind), html.EscapeString(item.Target), html.EscapeString(item.Status),
				html.EscapeString(item.Detail), html.EscapeString(item.CleanupCmd))
		}
		b.WriteString(`</tbody></table>`)
	}

	// 10. Detection signals.
	b.WriteString(`<h2>10. 蓝队检测信号 (Blue-team)</h2>`)
	b.WriteString(`<div class="notice">注意：未观测到告警不代表未被蓝队检测。</div>`)
	if len(extras.Detections) == 0 {
		b.WriteString(`<p class="meta">未观测到明确检测告警信号。</p>`)
	} else {
		b.WriteString(`<table><thead><tr><th>来源</th><th>信号</th><th>目标</th><th>置信度</th><th>噪声</th><th>观测时间</th></tr></thead><tbody>`)
		for _, sig := range extras.Detections {
			fmt.Fprintf(b, `<tr><td>%s</td><td>%s</td><td><code>%s</code></td><td>%.2f</td><td>%s</td><td>%s</td></tr>`,
				html.EscapeString(sig.Source), html.EscapeString(sig.Signal),
				html.EscapeString(firstNonEmptyStr(sig.Target, "-")), sig.Confidence,
				html.EscapeString(sig.NoiseLevel), sig.ObservedAt.Format("2006-01-02 15:04"))
		}
		b.WriteString(`</tbody></table>`)
	}
}

func htmlInlineCodeList(items []string) string {
	if len(items) == 0 {
		return "无"
	}
	parts := make([]string, 0, len(items))
	for _, item := range items {
		parts = append(parts, "<code>"+html.EscapeString(item)+"</code>")
	}
	return strings.Join(parts, ", ")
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
