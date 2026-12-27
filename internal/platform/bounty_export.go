package platform

import (
	"fmt"
	"html"
	"strings"
	"time"
)

// Structured Bug Bounty / Vulnerability Disclosure rendering ("hackerone" and
// "bugcrowd"). Like all external deliverables in PwnTerm, only evidence-verified
// findings (sections.Verified) are emitted as disclosure submissions, and all
// HTTP proofs / reproduction commands pass through conservative credential
// redaction so live tokens, cookies, and passwords never leak.

func deriveCVSSVector(f Finding, cweID string) string {
	for _, field := range []string{f.Description, f.Impact, f.Remediation} {
		if idx := strings.Index(field, "CVSS:3."); idx >= 0 {
			rest := field[idx:]
			end := strings.IndexAny(rest, " \t\r\n,;)\"]'")
			if end > 0 {
				return rest[:end]
			}
			return strings.TrimSpace(rest)
		}
	}
	switch strings.ToUpper(strings.TrimSpace(cweID)) {
	case "CWE-89", "CWE-78", "CWE-94", "CWE-502":
		return "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	case "CWE-918":
		return "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N"
	case "CWE-79":
		return "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
	case "CWE-352", "CWE-601":
		return "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N"
	case "CWE-639", "CWE-862", "CWE-863", "CWE-284":
		if NormalizeSeverity(f.Severity) == SeverityCritical || NormalizeSeverity(f.Severity) == SeverityHigh {
			return "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"
		}
		return "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
	case "CWE-287", "CWE-306":
		return "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
	case "CWE-362":
		return "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:H/A:N"
	}
	switch NormalizeSeverity(f.Severity) {
	case SeverityCritical:
		return "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
	case SeverityHigh:
		return "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
	case SeverityMedium:
		return "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N"
	case SeverityLow:
		return "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N"
	default:
		return "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:N"
	}
}

func bugcrowdPriorityAndVRT(f Finding, cweID string) (string, string) {
	var priority string
	switch NormalizeSeverity(f.Severity) {
	case SeverityCritical:
		priority = "P1"
	case SeverityHigh:
		priority = "P2"
	case SeverityMedium:
		priority = "P3"
	case SeverityLow:
		priority = "P4"
	default:
		priority = "P5"
	}
	vrt := "Server Security Misconfiguration"
	switch strings.ToUpper(strings.TrimSpace(cweID)) {
	case "CWE-89":
		vrt = "Server-Side Injection > SQL Injection"
	case "CWE-78", "CWE-94":
		vrt = "Server-Side Injection > Remote Code Execution / OS Command Injection"
	case "CWE-918":
		vrt = "Server-Side Request Forgery (SSRF)"
	case "CWE-79":
		vrt = "Cross-Site Scripting (XSS)"
	case "CWE-639", "CWE-862", "CWE-863", "CWE-284":
		vrt = "Broken Access Control (BAC) > Insecure Direct Object References (IDOR)"
	case "CWE-287", "CWE-306":
		vrt = "Broken Authentication and Session Management > Authentication Bypass"
	case "CWE-22":
		vrt = "Server-Side Injection > File Inclusion / Path Traversal"
	case "CWE-352":
		vrt = "Cross-Site Request Forgery (CSRF)"
	case "CWE-362":
		vrt = "Application-Level Denial-of-Service / Race Condition"
	case "CWE-200", "CWE-798":
		vrt = "Sensitive Data Exposure"
	}
	return priority, vrt
}

func redactBountyHTTPBlock(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	lines := strings.Split(raw, "\n")
	if len(lines) > 0 {
		fields := strings.Fields(lines[0])
		if len(fields) >= 2 && endpointHTTPMethods[strings.ToUpper(fields[0])] {
			fields[1] = RedactURL(fields[1])
			lines[0] = strings.Join(fields, " ")
		}
	}
	joined := strings.Join(lines, "\n")
	out := RedactText(RedactHeaderText(joined))
	out = bundleTextURLRe.ReplaceAllStringFunc(out, func(u string) string {
		return RedactURL(u)
	})
	if len(out) > 4000 {
		out = out[:4000] + "\n... (truncated)"
	}
	return out
}

func resolveFindingProofAndRepro(f Finding, truth FindingVerification, evidenceList []Evidence) (httpReq, httpResp, reproCmd string) {
	evByID := make(map[string]Evidence, len(evidenceList))
	for _, ev := range evidenceList {
		evByID[ev.ID] = ev
	}
	lookupOrder := append([]string(nil), truth.VerifiedEvidenceIDs...)
	lookupOrder = append(lookupOrder, truth.SupportingEvidenceIDs...)

	httpReq = redactBountyHTTPBlock(f.Request)
	httpResp = redactBountyHTTPBlock(f.Response)

	for _, evID := range lookupOrder {
		ev, ok := evByID[evID]
		if !ok {
			continue
		}
		if reproCmd == "" && strings.TrimSpace(ev.ReproCmd) != "" {
			reproCmd = redactReportText(strings.TrimSpace(ev.ReproCmd))
		}
		if ev.Meta != nil {
			if reproCmd == "" && ev.Meta.Command != nil && strings.TrimSpace(ev.Meta.Command.Command) != "" {
				reproCmd = redactReportText(strings.TrimSpace(ev.Meta.Command.Command))
			}
			if ev.Meta.HTTP != nil {
				if httpReq == "" {
					var reqB strings.Builder
					method := firstNonEmptyStr(ev.Meta.HTTP.Method, "GET")
					target := RedactURL(firstNonEmptyStr(ev.Meta.HTTP.URL, f.URL, f.Target, "/"))
					fmt.Fprintf(&reqB, "%s %s HTTP/1.1\n", method, target)
					if strings.TrimSpace(ev.Meta.HTTP.RequestHeaders) != "" {
						reqB.WriteString(strings.TrimSpace(ev.Meta.HTTP.RequestHeaders) + "\n")
					}
					if strings.TrimSpace(ev.Meta.HTTP.RequestBody) != "" {
						reqB.WriteString("\n" + strings.TrimSpace(ev.Meta.HTTP.RequestBody))
					}
					httpReq = redactBountyHTTPBlock(reqB.String())
				}
				if httpResp == "" {
					var respB strings.Builder
					code := ev.Meta.HTTP.StatusCode
					if code == 0 {
						code = 200
					}
					fmt.Fprintf(&respB, "HTTP/1.1 %d\n", code)
					if strings.TrimSpace(ev.Meta.HTTP.ResponseHeaders) != "" {
						respB.WriteString(strings.TrimSpace(ev.Meta.HTTP.ResponseHeaders) + "\n")
					}
					if strings.TrimSpace(ev.Meta.HTTP.ResponseBody) != "" {
						respB.WriteString("\n" + strings.TrimSpace(ev.Meta.HTTP.ResponseBody))
					}
					httpResp = redactBountyHTTPBlock(respB.String())
				}
			}
		}
		if httpResp == "" && strings.TrimSpace(ev.Content) != "" {
			httpResp = redactBountyHTTPBlock(ev.Content)
		}
	}

	if reproCmd == "" && strings.TrimSpace(f.Reproduction) != "" {
		reproCmd = redactReportText(strings.TrimSpace(f.Reproduction))
	}
	if reproCmd == "" {
		method := firstNonEmptyStr(extractHTTPMethodFromRequest(f.Request), "GET")
		targetURL := RedactURL(firstNonEmptyStr(f.URL, f.Target, "https://target.example/"))
		if !strings.Contains(targetURL, "://") {
			targetURL = "https://" + strings.TrimPrefix(targetURL, "/")
		}
		reproCmd = fmt.Sprintf("curl -isk -X %s '%s'", method, strings.ReplaceAll(targetURL, "'", "'\\''"))
	}
	if httpReq == "" && (strings.TrimSpace(f.URL) != "" || strings.TrimSpace(f.Target) != "") {
		method := firstNonEmptyStr(extractHTTPMethodFromRequest(f.Request), "GET")
		httpReq = redactBountyHTTPBlock(fmt.Sprintf("%s %s HTTP/1.1\nHost: %s",
			method, RedactURL(firstNonEmptyStr(f.URL, "/")), hostOf(firstNonEmptyStr(f.URL, f.Target))))
	}
	return httpReq, httpResp, reproCmd
}

func renderHackerOneMarkdown(task Task, sections ReportFindings, data reportTemplateData) string {
	return renderBountyDisclosureMarkdown(task, sections, data, ReportTemplateHackerOne)
}

func renderBugcrowdMarkdown(task Task, sections ReportFindings, data reportTemplateData) string {
	return renderBountyDisclosureMarkdown(task, sections, data, ReportTemplateBugcrowd)
}

func renderBountyDisclosureMarkdown(task Task, sections ReportFindings, data reportTemplateData, platformName string) string {
	isBugcrowd := platformName == ReportTemplateBugcrowd
	label := "HackerOne"
	if isBugcrowd {
		label = "Bugcrowd"
	}

	var b strings.Builder
	fmt.Fprintf(&b, "# %s — %s Vulnerability Disclosure\n\n", redactReportText(task.Name), label)
	fmt.Fprintf(&b, "> Template: `%s` · Generated: %s · Task ID: `%s` · Verified Submissions: %d · Excluded Unverified Candidates: %d\n\n",
		platformName, time.Now().Format("2006-01-02 15:04"), task.ID, len(sections.Verified), len(sections.Candidates))
	b.WriteString("> Truth & Redaction Policy: Only findings verified by a deterministic oracle or operator are included for external disclosure. Auth headers, cookies, tokens, and URL query secrets in HTTP proofs and reproduction commands are automatically redacted.\n\n")

	if len(sections.Verified) == 0 {
		b.WriteString("_No server-verified findings are eligible for external disclosure._\n")
		if len(sections.Candidates) > 0 {
			fmt.Fprintf(&b, "\n> Note: %d unverified candidate(s) were excluded. Verify supporting evidence before generating external bounty submissions.\n", len(sections.Candidates))
		}
		return b.String()
	}

	ordered := SortFindingsBySeverity(sections.Verified)
	for idx, f := range ordered {
		truth := sections.Truths[f.ID]
		cweID, cweName := inferFindingCWE(f)
		cvssScore := effectiveFindingCVSS(f)
		cvssVector := deriveCVSSVector(f, cweID)
		httpReq, httpResp, reproCmd := resolveFindingProofAndRepro(f, truth, data.Evidence)
		remediation := effectiveRemediationText(f, cweID)
		impact := firstNonEmptyStr(redactReportText(f.Impact),
			"An attacker within the authorized threat model can exploit this verified weakness against the affected asset.")
		summary := firstNonEmptyStr(redactReportText(f.Description), redactReportText(f.Title))
		asset := RedactURL(firstNonEmptyStr(f.URL, f.Target, "in-scope target"))

		if idx > 0 {
			b.WriteString("---\n\n")
		}
		fmt.Fprintf(&b, "## Submission %d: %s\n\n", idx+1, redactReportText(f.Title))
		if isBugcrowd {
			priority, vrt := bugcrowdPriorityAndVRT(f, cweID)
			fmt.Fprintf(&b, "- **Bugcrowd Priority**: `%s` (%s)\n", priority, strings.ToUpper(NormalizeSeverity(f.Severity)))
			fmt.Fprintf(&b, "- **VRT Classification**: %s\n", vrt)
		} else {
			fmt.Fprintf(&b, "- **Severity**: %s\n", strings.ToUpper(NormalizeSeverity(f.Severity)))
		}
		fmt.Fprintf(&b, "- **CVSS 3.1**: `%.1f` (`%s`)\n", cvssScore, cvssVector)
		fmt.Fprintf(&b, "- **Weakness (CWE)**: `%s` — %s\n", cweID, cweName)
		if strings.TrimSpace(f.CVE) != "" {
			fmt.Fprintf(&b, "- **CVE**: `%s`\n", redactReportText(f.CVE))
		}
		fmt.Fprintf(&b, "- **Asset / Endpoint**: `%s`\n", asset)
		fmt.Fprintf(&b, "- **Verification Authority**: `verified` (evidence: `%s`; verified by: `%s`)\n\n",
			strings.Join(truth.VerifiedEvidenceIDs, ", "), strings.Join(truth.VerifiedBy, ", "))

		b.WriteString("### Summary\n\n")
		b.WriteString(summary + "\n\n")

		if strings.TrimSpace(f.Assumptions) != "" {
			b.WriteString("### Preconditions & Assumptions\n\n")
			b.WriteString(redactReportText(f.Assumptions) + "\n\n")
		}
		if strings.TrimSpace(f.Counterevidence) != "" {
			b.WriteString("### Counterevidence & Scope Boundaries\n\n")
			b.WriteString(redactReportText(f.Counterevidence) + "\n\n")
		}

		b.WriteString("### Minimal Reproduction Command\n\n")
		b.WriteString("```bash\n" + reproCmd + "\n```\n\n")

		b.WriteString("### Redacted HTTP Proof\n\n")
		if httpReq == "" && httpResp == "" {
			b.WriteString("_See linked verified evidence artifact for non-HTTP proof._\n\n")
		} else {
			if httpReq != "" {
				b.WriteString("**Request (Redacted)**\n\n```http\n" + httpReq + "\n```\n\n")
			}
			if httpResp != "" {
				b.WriteString("**Response (Redacted)**\n\n```http\n" + httpResp + "\n```\n\n")
			}
		}

		b.WriteString("### Impact\n\n")
		b.WriteString(impact + "\n\n")

		b.WriteString("### Remediation\n\n")
		b.WriteString(remediation + "\n\n")
	}

	if len(sections.Candidates) > 0 {
		fmt.Fprintf(&b, "---\n\n> **Excluded Unverified Candidates (%d)**: Unverified candidate observations are intentionally omitted from this %s disclosure export.\n",
			len(sections.Candidates), label)
	}
	return b.String()
}

func renderHackerOneHTML(task Task, sections ReportFindings, data reportTemplateData) string {
	return renderBountyDisclosureHTML(task, sections, data, ReportTemplateHackerOne)
}

func renderBugcrowdHTML(task Task, sections ReportFindings, data reportTemplateData) string {
	return renderBountyDisclosureHTML(task, sections, data, ReportTemplateBugcrowd)
}

func renderBountyDisclosureHTML(task Task, sections ReportFindings, data reportTemplateData, platformName string) string {
	isBugcrowd := platformName == ReportTemplateBugcrowd
	label := "HackerOne"
	if isBugcrowd {
		label = "Bugcrowd"
	}

	var b strings.Builder
	b.WriteString(`<!doctype html><html lang="en"><head><meta charset="utf-8">`)
	fmt.Fprintf(&b, `<title>%s — %s Disclosure</title>`, escapeReportHTML(task.Name), html.EscapeString(label))
	b.WriteString(reportHTMLStyle)
	b.WriteString(`</head><body><div class="page">`)
	fmt.Fprintf(&b, `<h1>%s — %s Vulnerability Disclosure</h1>`, escapeReportHTML(task.Name), html.EscapeString(label))
	fmt.Fprintf(&b, `<div class="meta">Template <code>%s</code> · Generated %s · Task <code>%s</code> · Verified %d · Excluded Candidates %d</div>`,
		html.EscapeString(platformName), time.Now().Format("2006-01-02 15:04"), html.EscapeString(task.ID),
		len(sections.Verified), len(sections.Candidates))
	b.WriteString(`<div class="notice">Only findings verified by a deterministic oracle or operator are included for external disclosure. Live credentials in HTTP proofs and minimal reproduction commands are automatically redacted.</div>`)

	if len(sections.Verified) == 0 {
		b.WriteString(`<p class="meta">No server-verified findings are eligible for external disclosure.</p>`)
	} else {
		ordered := SortFindingsBySeverity(sections.Verified)
		for idx, f := range ordered {
			sev := NormalizeSeverity(f.Severity)
			truth := sections.Truths[f.ID]
			cweID, cweName := inferFindingCWE(f)
			cvssScore := effectiveFindingCVSS(f)
			cvssVector := deriveCVSSVector(f, cweID)
			httpReq, httpResp, reproCmd := resolveFindingProofAndRepro(f, truth, data.Evidence)
			remediation := effectiveRemediationText(f, cweID)
			impact := firstNonEmptyStr(redactReportText(f.Impact),
				"An attacker within the authorized threat model can exploit this verified weakness against the affected asset.")
			summary := firstNonEmptyStr(redactReportText(f.Description), redactReportText(f.Title))
			asset := RedactURL(firstNonEmptyStr(f.URL, f.Target, "in-scope target"))

			fmt.Fprintf(&b, `<div class="finding"><h3><span class="badge %s">%s</span>Submission %d: %s</h3>`,
				sev, html.EscapeString(strings.ToUpper(sev)), idx+1, escapeReportHTML(f.Title))
			if isBugcrowd {
				priority, vrt := bugcrowdPriorityAndVRT(f, cweID)
				fmt.Fprintf(&b, `<div class="meta">Bugcrowd Priority <code>%s</code> · VRT: %s</div>`,
					html.EscapeString(priority), html.EscapeString(vrt))
			}
			fmt.Fprintf(&b, `<div class="meta">CVSS 3.1 <code>%.1f</code> (<code>%s</code>) · CWE <code>%s</code> (%s) · Asset <code>%s</code></div>`,
				cvssScore, html.EscapeString(cvssVector), html.EscapeString(cweID), html.EscapeString(cweName), html.EscapeString(asset))
			writeHTMLField(&b, "Summary", summary)
			if strings.TrimSpace(f.Assumptions) != "" {
				writeHTMLField(&b, "Preconditions & Assumptions", redactReportText(f.Assumptions))
			}
			if strings.TrimSpace(f.Counterevidence) != "" {
				writeHTMLField(&b, "Counterevidence & Scope Boundaries", redactReportText(f.Counterevidence))
			}
			writeHTTPSnippet(&b, "Minimal Reproduction Command", reproCmd)
			writeHTTPSnippet(&b, "Request (Redacted)", httpReq)
			writeHTTPSnippet(&b, "Response (Redacted)", httpResp)
			writeHTMLField(&b, "Impact", impact)
			writeHTMLField(&b, "Remediation", remediation)
			b.WriteString(`</div>`)
		}
	}
	fmt.Fprintf(&b, `<footer>PwnTerm · %s · %s Disclosure</footer></div></body></html>`,
		time.Now().Format("2006-01-02 15:04"), html.EscapeString(label))
	return b.String()
}
