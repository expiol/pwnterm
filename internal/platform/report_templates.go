package platform

import (
	"context"
	"fmt"
	"html"
	"strings"
	"time"
)

// Report template presets. The zero value of ReportOptions keeps the
// historical detailed report ("standard"); executive and technical are
// additive presets that never change the persisted Report schema.
const (
	ReportTemplateStandard  = "standard"
	ReportTemplateExecutive = "executive"
	ReportTemplateTechnical = "technical"
	ReportTemplateHackerOne = "hackerone"
	ReportTemplateBugcrowd  = "bugcrowd"
)

// ReportOptions controls optional report rendering behavior.
type ReportOptions struct {
	// Template is one of standard, executive, technical, hackerone, bugcrowd. Empty means standard.
	Template string
}

var reportTemplateOrder = []string{
	ReportTemplateStandard,
	ReportTemplateExecutive,
	ReportTemplateTechnical,
	ReportTemplateHackerOne,
	ReportTemplateBugcrowd,
}

// AllowedReportTemplates returns the supported preset names in display order.
func AllowedReportTemplates() []string {
	return append([]string(nil), reportTemplateOrder...)
}

// NormalizeReportTemplate validates and canonicalizes a report template
// preset name. An empty value selects the standard template.
func NormalizeReportTemplate(name string) (string, error) {
	normalized := strings.ToLower(strings.TrimSpace(name))
	if normalized == "" {
		return ReportTemplateStandard, nil
	}
	for _, allowed := range reportTemplateOrder {
		if normalized == allowed {
			return normalized, nil
		}
	}
	return "", fmt.Errorf("unknown report template %q; allowed templates: %s",
		strings.TrimSpace(name), strings.Join(reportTemplateOrder, ", "))
}

func reportTitleForTemplate(task Task, template string) string {
	switch template {
	case ReportTemplateExecutive:
		return task.Name + " — 管理层摘要报告 (Executive Summary)"
	case ReportTemplateTechnical:
		return task.Name + " — 技术详细报告 (Technical Report)"
	case ReportTemplateHackerOne:
		return task.Name + " — HackerOne Vulnerability Disclosure"
	case ReportTemplateBugcrowd:
		return task.Name + " — Bugcrowd Vulnerability Disclosure"
	default:
		return task.Name + " — 渗透测试报告"
	}
}

// reportTemplateData carries the additional read-only evidence/coverage data
// rendered by the technical template appendices.
type reportTemplateData struct {
	Evidence           []Evidence
	Verifications      []EvidenceVerification
	Coverage           TaskCoverage
	CoverageOK         bool
	EndpointCoverage   TaskEndpointRoleCoverage
	EndpointCoverageOK bool
}

func (s *Service) loadReportTemplateData(ctx context.Context, taskID string) reportTemplateData {
	data := reportTemplateData{}
	if s == nil || s.store == nil {
		return data
	}
	if evidence, err := s.store.ListEvidence(ctx, taskID, "", 1000); err == nil {
		data.Evidence = evidence
	}
	if verifications, err := s.store.ListEvidenceVerifications(ctx, taskID); err == nil {
		data.Verifications = verifications
	}
	if coverage, err := s.store.TaskCoverage(ctx, taskID); err == nil {
		data.Coverage = coverage
		data.CoverageOK = true
	}
	if endpoints, err := s.store.EndpointRoleCoverage(ctx, taskID); err == nil {
		data.EndpointCoverage = endpoints
		data.EndpointCoverageOK = true
	}
	return data
}

// redactReportText applies the same conservative credential redaction used for
// evidence text plus URL query/userinfo redaction. It is applied to executive
// template free text so the management view never echoes secrets.
func redactReportText(value string) string {
	return RedactText(RedactURL(value))
}

func redactReportTextList(items []string) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		out = append(out, redactReportText(item))
	}
	return out
}

func escapeReportHTML(value string) string {
	return html.EscapeString(redactReportText(value))
}

// ---------------------------------------------------------------------------
// Executive template (management view)

// renderExecutiveMarkdown renders a concise management summary. It never
// includes raw requests/responses, reproduction steps, evidence bodies,
// traffic, identity secrets or candidate titles. Only evidence-verified
// findings are listed; candidates appear as a count plus limitations.
func renderExecutiveMarkdown(task Task, sections ReportFindings, assets []Asset, extras reportExtras) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s — 管理层摘要 (Executive Summary)\n\n", redactReportText(task.Name))
	fmt.Fprintf(&b, "> 模板：executive · 生成时间：%s · 任务 ID：`%s` · 状态：%s\n\n",
		time.Now().Format("2006-01-02 15:04"), task.ID, task.Status)
	b.WriteString("> 本摘要面向管理层，仅呈现经服务端证据验证的正式发现；不包含原始 HTTP 报文、PoC 复现代码、证据正文、流量记录或身份凭据。未验证候选只给出计数与限制说明，不构成已确认漏洞。\n\n")

	// 1. Scope.
	b.WriteString("## 1. 评估范围 (Scope)\n\n")
	if goal := strings.TrimSpace(task.Goal); goal != "" {
		fmt.Fprintf(&b, "**评估目标**：%s\n\n", redactReportText(goal))
	}
	if desc := strings.TrimSpace(task.Description); desc != "" {
		fmt.Fprintf(&b, "**说明**：%s\n\n", redactReportText(desc))
	}
	b.WriteString("**授权范围**：\n\n")
	if len(task.Scope) == 0 {
		b.WriteString("- （未填写）\n\n")
	} else {
		for _, scope := range task.Scope {
			fmt.Fprintf(&b, "- `%s`\n", redactReportText(scope))
		}
		b.WriteString("\n")
	}
	if extras.RoE.Version != 0 || extras.RoE.Hash != "" {
		roe := extras.RoE.RoE.Normalized()
		fmt.Fprintf(&b, "**RoE 授权**：v%d · SHA-256 `%s`\n\n", extras.RoE.Version, extras.RoE.Hash)
		b.WriteString("- 授权范围 (Include)：" + inlineCodeList(redactReportTextList(roe.Targets.Include)) + "\n")
		b.WriteString("- 排除范围 (Exclude)：" + inlineCodeList(redactReportTextList(roe.Targets.Exclude)) + "\n")
		if len(roe.Targets.Ports) > 0 {
			fmt.Fprintf(&b, "- 允许端口：%v\n", roe.Targets.Ports)
		}
		b.WriteString("\n")
	}

	// 2. Executive overview.
	b.WriteString("## 2. 结论概览 (Executive Overview)\n\n")
	b.WriteString("| 指标 | 数量 |\n| --- | --- |\n")
	fmt.Fprintf(&b, "| 已验证发现（正式结论） | %d |\n", len(sections.Verified))
	fmt.Fprintf(&b, "| 未验证候选（仅列入技术报告附录，不计入正式结论） | %d |\n", len(sections.Candidates))
	fmt.Fprintf(&b, "| 已发现资产 | %d |\n", len(assets))
	if len(sections.FalsePositives) > 0 {
		fmt.Fprintf(&b, "| 已标记误报（不计入发现清单） | %d |\n", len(sections.FalsePositives))
	}
	b.WriteString("\n")
	if len(sections.Verified) > 0 {
		verifiedCounts := map[string]int{}
		for _, finding := range sections.Verified {
			verifiedCounts[NormalizeSeverity(finding.Severity)]++
		}
		b.WriteString("| 等级 | 已验证发现数 |\n| --- | --- |\n")
		for _, severity := range severityOrder {
			if verifiedCounts[severity] == 0 {
				continue
			}
			fmt.Fprintf(&b, "| %s | %d |\n", severityLabel[severity], verifiedCounts[severity])
		}
		b.WriteString("\n")
	}
	b.WriteString("> 只有经服务端验证（deterministic_rule 或 operator）的发现属于正式结论；未验证候选可能包含误报，不是已确认漏洞。\n\n")

	// 3. Verified finding summary (no raw request/response or reproduction).
	b.WriteString("## 3. 已验证发现摘要 (Verified Findings Summary)\n\n")
	if len(sections.Verified) == 0 {
		b.WriteString("_本次评估尚无经服务端验证的漏洞。_\n\n")
	} else {
		ordered := SortFindingsBySeverity(sections.Verified)
		b.WriteString("| 等级 | 标题 | CVSS | CVE | 目标 |\n| --- | --- | --- | --- | --- |\n")
		for _, finding := range ordered {
			cvss := "-"
			if finding.CVSS > 0 {
				cvss = fmt.Sprintf("%.1f", finding.CVSS)
			}
			cve := strings.TrimSpace(finding.CVE)
			if cve == "" {
				cve = "-"
			}
			target := strings.TrimSpace(finding.Target)
			if target == "" {
				target = "-"
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | `%s` |\n",
				severityLabel[NormalizeSeverity(finding.Severity)], escapePipe(redactReportText(finding.Title)),
				cvss, escapePipe(redactReportText(cve)), escapePipe(redactReportText(target)))
		}
		b.WriteString("\n")
		for i, finding := range ordered {
			fmt.Fprintf(&b, "### 3.%d %s\n\n", i+1, redactReportText(finding.Title))
			fmt.Fprintf(&b, "- **等级**：%s\n", severityLabel[NormalizeSeverity(finding.Severity)])
			if finding.CVSS > 0 {
				fmt.Fprintf(&b, "- **CVSS**：%.1f\n", finding.CVSS)
			}
			if strings.TrimSpace(finding.CVE) != "" {
				fmt.Fprintf(&b, "- **CVE**：%s\n", redactReportText(finding.CVE))
			}
			if strings.TrimSpace(finding.Target) != "" {
				fmt.Fprintf(&b, "- **目标**：`%s`\n", redactReportText(finding.Target))
			}
			b.WriteString("\n")
			writeSection(&b, "关键影响 (Impact)", redactReportText(finding.Impact))
			writeSection(&b, "修复建议 (Remediation)", redactReportText(finding.Remediation))
		}
	}

	// 4. Candidate count and limitations.
	b.WriteString("## 4. 未验证候选与报告限制 (Unverified Candidates & Limitations)\n\n")
	fmt.Fprintf(&b, "- 未验证候选 **%d** 条：未通过服务端验证，仅列入技术报告（technical）附录或证据包，**不是已确认漏洞**，不构成本摘要的正式结论。\n", len(sections.Candidates))
	if len(sections.FalsePositives) > 0 {
		fmt.Fprintf(&b, "- 已标记误报 **%d** 条，未计入发现清单。\n", len(sections.FalsePositives))
	}
	b.WriteString("\n**限制 (Limitations)**：\n\n")
	b.WriteString("- 本摘要不包含原始 HTTP 报文、PoC 复现代码、证据正文、流量记录或身份凭据；如需复核请使用 technical 模板或导出证据包。\n")
	b.WriteString("- 仅经 deterministic_rule 或 operator 验证的支持证据才使发现成为正式结论；未验证候选可能包含误报。\n")
	b.WriteString("- 证据采集可能受截断限制（X-Pwnterm-Capture-Truncated）；未观测到蓝队检测告警不代表未被检测。\n")
	b.WriteString("- 本报告为导出时点快照，结论以工作区证据账本为准。\n")
	return b.String()
}

// renderExecutiveHTML renders the same management view as
// renderExecutiveMarkdown, fully HTML-escaped and without raw evidence.
func renderExecutiveHTML(task Task, sections ReportFindings, assets []Asset, extras reportExtras) string {
	var b strings.Builder
	b.WriteString(`<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">`)
	fmt.Fprintf(&b, `<title>%s — Executive Summary</title>`, escapeReportHTML(task.Name))
	b.WriteString(reportHTMLStyle)
	b.WriteString(`</head><body><div class="page">`)
	fmt.Fprintf(&b, `<h1>%s — 管理层摘要 (Executive Summary)</h1>`, escapeReportHTML(task.Name))
	fmt.Fprintf(&b, `<div class="meta">模板 executive · 生成时间 %s · 任务 <code>%s</code> · 状态 %s</div>`,
		time.Now().Format("2006-01-02 15:04"), html.EscapeString(task.ID), html.EscapeString(task.Status))
	b.WriteString(`<div class="notice">本摘要面向管理层，仅呈现经服务端证据验证的正式发现；不包含原始 HTTP 报文、PoC 复现代码、证据正文、流量记录或身份凭据。未验证候选只给出计数与限制说明，不构成已确认漏洞。</div>`)

	// 1. Scope.
	b.WriteString(`<h2>1. 评估范围 (Scope)</h2>`)
	if goal := strings.TrimSpace(task.Goal); goal != "" {
		fmt.Fprintf(&b, `<div class="field"><div class="label">评估目标</div><div class="value">%s</div></div>`, escapeReportHTML(goal))
	}
	if desc := strings.TrimSpace(task.Description); desc != "" {
		fmt.Fprintf(&b, `<div class="field"><div class="label">说明</div><div class="value">%s</div></div>`, escapeReportHTML(desc))
	}
	b.WriteString(`<div class="field"><div class="label">授权范围</div>`)
	if len(task.Scope) == 0 {
		b.WriteString(`<div class="value">未填写</div>`)
	} else {
		b.WriteString(`<ul>`)
		for _, scope := range task.Scope {
			fmt.Fprintf(&b, `<li><code>%s</code></li>`, escapeReportHTML(scope))
		}
		b.WriteString(`</ul>`)
	}
	b.WriteString(`</div>`)
	if extras.RoE.Version != 0 || extras.RoE.Hash != "" {
		roe := extras.RoE.RoE.Normalized()
		fmt.Fprintf(&b, `<div class="field"><div class="label">RoE 授权</div><div class="value">v%d · SHA-256 <code>%s</code></div></div>`,
			extras.RoE.Version, html.EscapeString(extras.RoE.Hash))
		fmt.Fprintf(&b, `<div class="field"><div class="label">Include / Exclude</div><div class="value">%s<br>%s</div></div>`,
			htmlInlineCodeList(redactReportTextList(roe.Targets.Include)), htmlInlineCodeList(redactReportTextList(roe.Targets.Exclude)))
	}

	// 2. Executive overview.
	b.WriteString(`<h2>2. 结论概览 (Executive Overview)</h2>`)
	b.WriteString(`<div class="grid">`)
	fmt.Fprintf(&b, `<div class="kpi"><b>%d</b><span>已验证发现（正式结论）</span></div>`, len(sections.Verified))
	fmt.Fprintf(&b, `<div class="kpi"><b>%d</b><span>未验证候选（不计入）</span></div>`, len(sections.Candidates))
	fmt.Fprintf(&b, `<div class="kpi"><b>%d</b><span>已发现资产</span></div>`, len(assets))
	b.WriteString(`</div>`)
	b.WriteString(`<div class="notice">只有经服务端验证（deterministic_rule 或 operator）的发现属于正式结论；未验证候选可能包含误报，不是已确认漏洞。</div>`)

	// 3. Verified finding summary.
	b.WriteString(`<h2>3. 已验证发现摘要 (Verified Findings Summary)</h2>`)
	if len(sections.Verified) == 0 {
		b.WriteString(`<p class="meta">本次评估尚无经服务端验证的漏洞。</p>`)
	} else {
		ordered := SortFindingsBySeverity(sections.Verified)
		b.WriteString(`<table><thead><tr><th>等级</th><th>标题</th><th>CVSS</th><th>CVE</th><th>目标</th></tr></thead><tbody>`)
		for _, finding := range ordered {
			severity := NormalizeSeverity(finding.Severity)
			cvss := "-"
			if finding.CVSS > 0 {
				cvss = fmt.Sprintf("%.1f", finding.CVSS)
			}
			cve := strings.TrimSpace(finding.CVE)
			if cve == "" {
				cve = "-"
			}
			target := strings.TrimSpace(finding.Target)
			if target == "" {
				target = "-"
			}
			fmt.Fprintf(&b, `<tr><td><span class="badge %s">%s</span></td><td>%s</td><td>%s</td><td>%s</td><td><code>%s</code></td></tr>`,
				severity, severityLabel[severity], escapeReportHTML(finding.Title), html.EscapeString(cvss),
				escapeReportHTML(cve), escapeReportHTML(target))
		}
		b.WriteString(`</tbody></table>`)
		for index, finding := range ordered {
			severity := NormalizeSeverity(finding.Severity)
			fmt.Fprintf(&b, `<div class="finding"><h3><span class="badge %s">%s</span>3.%d %s</h3>`,
				severity, severityLabel[severity], index+1, escapeReportHTML(finding.Title))
			if finding.CVSS > 0 {
				fmt.Fprintf(&b, `<div class="meta">CVSS %.1f</div>`, finding.CVSS)
			}
			if strings.TrimSpace(finding.CVE) != "" {
				fmt.Fprintf(&b, `<div class="meta">CVE %s</div>`, escapeReportHTML(finding.CVE))
			}
			if strings.TrimSpace(finding.Target) != "" {
				fmt.Fprintf(&b, `<div class="meta">目标 <code>%s</code></div>`, escapeReportHTML(finding.Target))
			}
			writeHTMLField(&b, "关键影响 (Impact)", redactReportText(finding.Impact))
			writeHTMLField(&b, "修复建议 (Remediation)", redactReportText(finding.Remediation))
			b.WriteString(`</div>`)
		}
	}

	// 4. Candidate count and limitations.
	b.WriteString(`<h2>4. 未验证候选与报告限制 (Unverified Candidates &amp; Limitations)</h2>`)
	fmt.Fprintf(&b, `<div class="notice">未验证候选 <b>%d</b> 条：未通过服务端验证，仅列入技术报告（technical）附录或证据包，<b>不是已确认漏洞</b>，不构成本摘要的正式结论。</div>`, len(sections.Candidates))
	if len(sections.FalsePositives) > 0 {
		fmt.Fprintf(&b, `<p class="meta">已标记误报 %d 条，未计入发现清单。</p>`, len(sections.FalsePositives))
	}
	b.WriteString(`<div class="field"><div class="label">限制 (Limitations)</div><ul>`)
	b.WriteString(`<li>本摘要不包含原始 HTTP 报文、PoC 复现代码、证据正文、流量记录或身份凭据；如需复核请使用 technical 模板或导出证据包。</li>`)
	b.WriteString(`<li>仅经 deterministic_rule 或 operator 验证的支持证据才使发现成为正式结论；未验证候选可能包含误报。</li>`)
	b.WriteString(`<li>证据采集可能受截断限制（X-Pwnterm-Capture-Truncated）；未观测到蓝队检测告警不代表未被检测。</li>`)
	b.WriteString(`<li>本报告为导出时点快照，结论以工作区证据账本为准。</li>`)
	b.WriteString(`</ul></div>`)
	fmt.Fprintf(&b, `<footer>PwnTerm · %s · 管理层摘要 (executive template)</footer>`, time.Now().Format("2006-01-02 15:04"))
	b.WriteString(`</div></body></html>`)
	return b.String()
}

// ---------------------------------------------------------------------------
// Technical template (standard detailed report + technical appendices)

func renderTechnicalMarkdown(task Task, sections ReportFindings, assets []Asset, extras reportExtras, data reportTemplateData) string {
	base := renderMarkdownV2(task, sections, assets, extras)
	const marker = "> 生成时间："
	if idx := strings.Index(base, marker); idx >= 0 {
		base = base[:idx] + "> 模板：technical（技术详细版）· 标准详细章节 + 技术附录（证据清单 / 验证记录 / 覆盖度 / 攻击路径证据索引）\n" + base[idx:]
	}
	var b strings.Builder
	b.WriteString(base)
	writeMarkdownTechnicalAppendices(&b, data, extras)
	return b.String()
}

func evidenceVerificationLabel(evidenceID string, rows []EvidenceVerification) string {
	var last *EvidenceVerification
	for i := range rows {
		if strings.TrimSpace(rows[i].EvidenceID) != strings.TrimSpace(evidenceID) {
			continue
		}
		if TrustedVerificationRow(rows[i]) {
			last = &rows[i]
		}
	}
	if last == nil {
		return "未验证 (no trusted verification)"
	}
	result := strings.ToLower(strings.TrimSpace(last.Result))
	switch result {
	case "verified":
		return fmt.Sprintf("已验证 (verified · %s)", last.VerifiedBy)
	case "contradicted":
		return fmt.Sprintf("已证伪 (contradicted · %s)", last.VerifiedBy)
	default:
		return fmt.Sprintf("%s (%s)", last.Result, last.VerifiedBy)
	}
}

func writeMarkdownTechnicalAppendices(b *strings.Builder, data reportTemplateData, extras reportExtras) {
	// 12. Evidence inventory.
	b.WriteString("## 12. 技术附录 A：证据清单 (Evidence Inventory)\n\n")
	b.WriteString("> 仅列出证据元数据与验证状态；证据正文/原始产物请查看证据包中的 evidence.json 与 blobs。\n\n")
	if len(data.Evidence) == 0 {
		b.WriteString("_暂无证据记录。_\n\n")
	} else {
		b.WriteString("| ID | 类型 | 标题 | 主机 | 来源工具 | 可信度 | 验证状态 | 大小 | Blob |\n| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
		for _, ev := range data.Evidence {
			blob := ev.BlobRef
			if strings.TrimSpace(blob) == "" {
				blob = "-"
			}
			fmt.Fprintf(b, "| `%s` | %s | %s | `%s` | %s | %s | %s | %d | %s |\n",
				ev.ID, escapePipe(ev.Kind), escapePipe(truncateRunes(ev.Title, 200)),
				escapePipe(firstNonEmptyStr(ev.Host, "-")), escapePipe(firstNonEmptyStr(ev.SourceTool, "-")),
				escapePipe(firstNonEmptyStr(ev.Trust, "-")),
				escapePipe(evidenceVerificationLabel(ev.ID, data.Verifications)),
				ev.Size, escapePipe(blob))
		}
		b.WriteString("\n")
	}

	// 13. Evidence verification ledger.
	b.WriteString("## 13. 技术附录 B：证据验证记录 (Evidence Verifications)\n\n")
	b.WriteString("> 只有 deterministic_rule 或 operator 的验证记录会提升发现/证据的权威状态；verifier_agent 等记录仅供参考。\n\n")
	if len(data.Verifications) == 0 {
		b.WriteString("_暂无证据验证记录。_\n\n")
	} else {
		b.WriteString("| 时间 | 证据 | 结果 | 验证者 | 方法 | 验收标准 | 说明 |\n| --- | --- | --- | --- | --- | --- | --- |\n")
		shown := 0
		for _, v := range data.Verifications {
			if shown >= 200 {
				fmt.Fprintf(b, "| … | 其余 %d 条省略 | | | | | |\n", len(data.Verifications)-shown)
				break
			}
			fmt.Fprintf(b, "| %s | `%s` | %s | %s | %s | %s | %s |\n",
				v.CreatedAt.Format("2006-01-02 15:04"), escapePipe(firstNonEmptyStr(v.EvidenceID, "-")),
				escapePipe(v.Result), escapePipe(v.VerifiedBy), escapePipe(v.Method),
				escapePipe(firstNonEmptyStr(v.CriterionID, "-")),
				escapePipe(truncateRunes(redactReportText(v.Details), 300)))
			shown++
		}
		b.WriteString("\n")
	}

	// 14. Coverage summary.
	b.WriteString("## 14. 技术附录 C：覆盖度摘要 (Coverage)\n\n")
	if !data.CoverageOK {
		b.WriteString("_覆盖度数据不可用。_\n\n")
	} else {
		fmt.Fprintf(b, "- 资产总数：%d\n- 已测试：%d\n- 未测试：%d\n- 主机覆盖率：%.1f%%\n\n",
			data.Coverage.Total, data.Coverage.Tested, data.Coverage.Untested, data.Coverage.Ratio*100)
		if len(data.Coverage.UntestedAssets) > 0 {
			b.WriteString("**未测试资产**：\n\n")
			for i, asset := range data.Coverage.UntestedAssets {
				if i >= 100 {
					fmt.Fprintf(b, "- … 其余 %d 项省略\n", len(data.Coverage.UntestedAssets)-i)
					break
				}
				value := firstNonEmptyStr(asset.URL, asset.Value)
				fmt.Fprintf(b, "- [%s] `%s` %s\n", asset.Type, escapePipe(value), escapePipe(asset.Title))
			}
			b.WriteString("\n")
		}
	}
	if data.EndpointCoverageOK && data.EndpointCoverage.Endpoints > 0 {
		ec := data.EndpointCoverage
		fmt.Fprintf(b, "**端点 × 角色覆盖**：endpoints=%d · total=%d · authorized=%d · tested=%d · untested=%d · blocked=%d · excluded=%d · ratio=%.2f\n\n",
			ec.Endpoints, ec.Total, ec.Authorized, ec.Tested, ec.Untested, ec.Blocked, ec.Excluded, ec.Ratio)
		if len(ec.ByRole) > 0 {
			b.WriteString("| 角色 | 总数 | 已授权 | 已测试 | 未测试 | 阻塞 | 排除 | 覆盖率 |\n| --- | --- | --- | --- | --- | --- | --- | --- |\n")
			for _, role := range ec.ByRole {
				fmt.Fprintf(b, "| %s | %d | %d | %d | %d | %d | %d | %.0f%% |\n",
					escapePipe(role.Role), role.Total, role.Authorized, role.Tested, role.Untested, role.Blocked, role.Excluded, role.Ratio*100)
			}
			b.WriteString("\n")
		}
		if len(ec.UntestedCells) > 0 {
			b.WriteString("**未测试端点×角色单元格**（最多 100 条）：\n\n")
			for i, cell := range ec.UntestedCells {
				if i >= 100 {
					fmt.Fprintf(b, "- … 其余 %d 项省略\n", len(ec.UntestedCells)-i)
					break
				}
				fmt.Fprintf(b, "- `%s %s` [%s] %s\n", cell.Method, escapePipe(cell.Path), escapePipe(cell.Role), escapePipe(cell.Reason))
			}
			b.WriteString("\n")
		}
	}

	// 15. Attack path evidence index.
	b.WriteString("## 15. 技术附录 D：攻击路径证据索引 (Attack Path Evidence Index)\n\n")
	b.WriteString("> 路径为模型整理，等级与缺口以证据账本为准；本索引只列出每条路径的验证状态与证据 ID。\n\n")
	if len(extras.AttackPaths) == 0 {
		b.WriteString("_未记录有向攻击路径。_\n\n")
		return
	}
	b.WriteString("| # | Evidence Grade | fullyVerified | hops | evidence IDs | 未验证缺口 |\n| --- | --- | --- | --- | --- | --- |\n")
	for i, path := range extras.AttackPaths {
		seen := map[string]bool{}
		evidenceIDs := make([]string, 0, len(path.Hops))
		for _, hop := range path.Hops {
			id := strings.TrimSpace(hop.EvidenceID)
			if id == "" || seen[id] {
				continue
			}
			seen[id] = true
			evidenceIDs = append(evidenceIDs, id)
		}
		listed := "无"
		if len(evidenceIDs) > 0 {
			listed = "`" + strings.Join(evidenceIDs, "`, `") + "`"
		}
		fmt.Fprintf(b, "| %d | %s | %v | %d | %s | %s |\n",
			i+1, escapePipe(path.EvidenceGrade), path.FullyVerified, len(path.Hops), listed,
			escapePipe(firstNonEmptyStr(redactReportText(path.UnverifiedGap), "-")))
	}
	b.WriteString("\n")
}

func renderTechnicalHTML(task Task, sections ReportFindings, assets []Asset, extras reportExtras, data reportTemplateData) string {
	base := renderReportHTMLV2(task, sections, assets, extras)
	base = strings.Replace(base, `<div class="meta">生成时间`,
		`<div class="meta">模板 technical（技术详细版）· 标准详细章节 + 证据清单 / 验证记录 / 覆盖度 / 攻击路径证据索引附录</div><div class="meta">生成时间`, 1)
	var ab strings.Builder
	writeHTMLTechnicalAppendices(&ab, data, extras)
	if strings.Contains(base, "<footer>") {
		base = strings.Replace(base, "<footer>", ab.String()+"<footer>", 1)
	} else {
		base += ab.String()
	}
	return base
}

func writeHTMLTechnicalAppendices(b *strings.Builder, data reportTemplateData, extras reportExtras) {
	// 12. Evidence inventory.
	b.WriteString(`<h2>12. 技术附录 A：证据清单 (Evidence Inventory)</h2>`)
	b.WriteString(`<div class="notice">仅列出证据元数据与验证状态；证据正文/原始产物请查看证据包中的 evidence.json 与 blobs。</div>`)
	if len(data.Evidence) == 0 {
		b.WriteString(`<p class="meta">暂无证据记录。</p>`)
	} else {
		b.WriteString(`<table><thead><tr><th>ID</th><th>类型</th><th>标题</th><th>主机</th><th>来源工具</th><th>可信度</th><th>验证状态</th><th>大小</th><th>Blob</th></tr></thead><tbody>`)
		for _, ev := range data.Evidence {
			blob := ev.BlobRef
			if strings.TrimSpace(blob) == "" {
				blob = "-"
			}
			fmt.Fprintf(b, `<tr><td><code>%s</code></td><td>%s</td><td>%s</td><td><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td><td>%d</td><td>%s</td></tr>`,
				html.EscapeString(ev.ID), html.EscapeString(ev.Kind), escapeReportHTML(truncateRunes(ev.Title, 200)),
				escapeReportHTML(firstNonEmptyStr(ev.Host, "-")), escapeReportHTML(firstNonEmptyStr(ev.SourceTool, "-")),
				escapeReportHTML(firstNonEmptyStr(ev.Trust, "-")),
				escapeReportHTML(evidenceVerificationLabel(ev.ID, data.Verifications)),
				ev.Size, escapeReportHTML(blob))
		}
		b.WriteString(`</tbody></table>`)
	}

	// 13. Evidence verifications.
	b.WriteString(`<h2>13. 技术附录 B：证据验证记录 (Evidence Verifications)</h2>`)
	b.WriteString(`<div class="notice">只有 deterministic_rule 或 operator 的验证记录会提升发现/证据的权威状态；verifier_agent 等记录仅供参考。</div>`)
	if len(data.Verifications) == 0 {
		b.WriteString(`<p class="meta">暂无证据验证记录。</p>`)
	} else {
		b.WriteString(`<table><thead><tr><th>时间</th><th>证据</th><th>结果</th><th>验证者</th><th>方法</th><th>验收标准</th><th>说明</th></tr></thead><tbody>`)
		for i, v := range data.Verifications {
			if i >= 200 {
				break
			}
			fmt.Fprintf(b, `<tr><td>%s</td><td><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>`,
				v.CreatedAt.Format("2006-01-02 15:04"), html.EscapeString(firstNonEmptyStr(v.EvidenceID, "-")),
				escapeReportHTML(v.Result), escapeReportHTML(v.VerifiedBy), escapeReportHTML(v.Method),
				escapeReportHTML(firstNonEmptyStr(v.CriterionID, "-")),
				escapeReportHTML(truncateRunes(v.Details, 300)))
		}
		b.WriteString(`</tbody></table>`)
	}

	// 14. Coverage.
	b.WriteString(`<h2>14. 技术附录 C：覆盖度摘要 (Coverage)</h2>`)
	if !data.CoverageOK {
		b.WriteString(`<p class="meta">覆盖度数据不可用。</p>`)
	} else {
		fmt.Fprintf(b, `<p class="meta">资产总数 %d · 已测试 %d · 未测试 %d · 主机覆盖率 %.1f%%</p>`,
			data.Coverage.Total, data.Coverage.Tested, data.Coverage.Untested, data.Coverage.Ratio*100)
		if len(data.Coverage.UntestedAssets) > 0 {
			b.WriteString(`<table><thead><tr><th>类型</th><th>未测试资产</th><th>标题</th></tr></thead><tbody>`)
			for i, asset := range data.Coverage.UntestedAssets {
				if i >= 100 {
					break
				}
				fmt.Fprintf(b, `<tr><td>%s</td><td><code>%s</code></td><td>%s</td></tr>`,
					html.EscapeString(asset.Type), escapeReportHTML(firstNonEmptyStr(asset.URL, asset.Value)), escapeReportHTML(asset.Title))
			}
			b.WriteString(`</tbody></table>`)
		}
	}
	if data.EndpointCoverageOK && data.EndpointCoverage.Endpoints > 0 {
		ec := data.EndpointCoverage
		fmt.Fprintf(b, `<p class="meta">端点 × 角色覆盖：endpoints=%d · total=%d · authorized=%d · tested=%d · untested=%d · blocked=%d · excluded=%d · ratio=%.2f</p>`,
			ec.Endpoints, ec.Total, ec.Authorized, ec.Tested, ec.Untested, ec.Blocked, ec.Excluded, ec.Ratio)
		if len(ec.ByRole) > 0 {
			b.WriteString(`<table><thead><tr><th>角色</th><th>总数</th><th>已授权</th><th>已测试</th><th>未测试</th><th>阻塞</th><th>排除</th><th>覆盖率</th></tr></thead><tbody>`)
			for _, role := range ec.ByRole {
				fmt.Fprintf(b, `<tr><td>%s</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td><td>%.0f%%</td></tr>`,
					escapeReportHTML(role.Role), role.Total, role.Authorized, role.Tested, role.Untested, role.Blocked, role.Excluded, role.Ratio*100)
			}
			b.WriteString(`</tbody></table>`)
		}
		if len(ec.UntestedCells) > 0 {
			b.WriteString(`<table><thead><tr><th>方法</th><th>路径</th><th>角色</th><th>原因</th></tr></thead><tbody>`)
			for i, cell := range ec.UntestedCells {
				if i >= 100 {
					break
				}
				fmt.Fprintf(b, `<tr><td>%s</td><td><code>%s</code></td><td>%s</td><td>%s</td></tr>`,
					escapeReportHTML(cell.Method), escapeReportHTML(cell.Path), escapeReportHTML(cell.Role), escapeReportHTML(cell.Reason))
			}
			b.WriteString(`</tbody></table>`)
		}
	}

	// 15. Attack path evidence index.
	b.WriteString(`<h2>15. 技术附录 D：攻击路径证据索引 (Attack Path Evidence Index)</h2>`)
	b.WriteString(`<div class="notice">路径为模型整理，等级与缺口以证据账本为准；本索引只列出每条路径的验证状态与证据 ID。</div>`)
	if len(extras.AttackPaths) == 0 {
		b.WriteString(`<p class="meta">未记录有向攻击路径。</p>`)
		return
	}
	b.WriteString(`<table><thead><tr><th>#</th><th>Evidence Grade</th><th>fullyVerified</th><th>hops</th><th>evidence IDs</th><th>未验证缺口</th></tr></thead><tbody>`)
	for i, path := range extras.AttackPaths {
		seen := map[string]bool{}
		evidenceIDs := make([]string, 0, len(path.Hops))
		for _, hop := range path.Hops {
			id := strings.TrimSpace(hop.EvidenceID)
			if id == "" || seen[id] {
				continue
			}
			seen[id] = true
			evidenceIDs = append(evidenceIDs, id)
		}
		listed := "无"
		if len(evidenceIDs) > 0 {
			listed = strings.Join(evidenceIDs, ", ")
		}
		fmt.Fprintf(b, `<tr><td>%d</td><td>%s</td><td>%v</td><td>%d</td><td>%s</td><td>%s</td></tr>`,
			i+1, escapeReportHTML(path.EvidenceGrade), path.FullyVerified, len(path.Hops),
			escapeReportHTML(listed), escapeReportHTML(firstNonEmptyStr(path.UnverifiedGap, "-")))
	}
	b.WriteString(`</tbody></table>`)
}
