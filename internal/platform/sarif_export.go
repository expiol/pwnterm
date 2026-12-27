package platform

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// SARIF 2.1.0 schema and version constants.
const (
	SARIFSchemaURI      = "https://json.schemastore.org/sarif-2.1.0.json"
	SARIFVersion        = "2.1.0"
	sarifCoverageRuleID = "PWNTERM-COVERAGE-PASS"
)

var cweExtractRe = regexp.MustCompile(`(?i)\bCWE-(\d{1,5})\b`)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool       sarifTool      `json:"tool"`
	Results    []sarifResult  `json:"results"`
	Properties map[string]any `json:"properties,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string               `json:"name"`
	InformationURI string               `json:"informationUri"`
	Version        string               `json:"version"`
	Rules          []sarifReportingRule `json:"rules"`
	Properties     map[string]any       `json:"properties,omitempty"`
}

type sarifReportingRule struct {
	ID                   string           `json:"id"`
	Name                 string           `json:"name,omitempty"`
	ShortDescription     sarifMessage     `json:"shortDescription"`
	FullDescription      *sarifMessage    `json:"fullDescription,omitempty"`
	DefaultConfiguration *sarifRuleConfig `json:"defaultConfiguration,omitempty"`
	Help                 *sarifMessage    `json:"help,omitempty"`
	Properties           map[string]any   `json:"properties,omitempty"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifMessage struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown,omitempty"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Kind                string            `json:"kind,omitempty"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Fixes               []sarifFix        `json:"fixes,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifFix struct {
	Description sarifMessage `json:"description"`
}

// ExportSARIF renders a task's findings and endpoint coverage into valid
// OASIS SARIF 2.1.0 JSON while preserving PwnTerm's strict verification truth
// boundary:
//   - Only SplitFindingsByVerification Verified findings emit defect results
//     (error/warning/note), carrying partialFingerprints, CVSS
//     security-severity, CWE -> STRIDE tags, and remediation fixes;
//   - Unverified candidates never emit defect results and are summarized only
//     in run.properties.unverifiedCandidateCount;
//   - Tested clean EndpointRoleCoverage cells emit kind:"pass" results as
//     machine-verifiable positive coverage proof.
func (s *Service) ExportSARIF(ctx context.Context, taskID string) ([]byte, error) {
	if s == nil || s.store == nil {
		return nil, fmt.Errorf("platform service is unavailable")
	}
	task, err := s.store.GetTask(ctx, taskID)
	if err != nil {
		return nil, err
	}
	findings, err := s.store.ListFindings(ctx, FindingFilter{TaskID: task.ID, Limit: 1000})
	if err != nil {
		return nil, err
	}
	findings = FilterDuplicates(findings)
	sections, err := s.store.SplitFindingsByVerification(ctx, task.ID, findings)
	if err != nil {
		return nil, err
	}

	verified := SortFindingsBySeverity(sections.Verified)
	rules := make([]sarifReportingRule, 0, len(verified)+1)
	seenRules := map[string]bool{}
	results := make([]sarifResult, 0, len(verified))

	for _, f := range verified {
		truth := sections.Truths[f.ID]
		cweID, cweName := inferFindingCWE(f)
		stride := mapCWEToSTRIDE(cweID, f)
		cvss := effectiveFindingCVSS(f)
		cvssStr := fmt.Sprintf("%.1f", cvss)
		level := sarifLevelForSeverity(f.Severity)
		ruleID := sarifRuleIDForFinding(cweID, f)
		tags := buildSARIFSecurityTags(cweID, stride, f)

		if !seenRules[ruleID] {
			seenRules[ruleID] = true
			shortText := cweName
			if shortText == "" {
				shortText = firstNonEmptyStr(f.Category, f.Title)
			}
			fullText := firstNonEmptyStr(redactReportText(f.Description), shortText)
			helpText := effectiveRemediationText(f, cweID)
			rules = append(rules, sarifReportingRule{
				ID:               ruleID,
				Name:             sanitizeSARIFRuleName(shortText),
				ShortDescription: sarifMessage{Text: shortText},
				FullDescription:  &sarifMessage{Text: fullText},
				DefaultConfiguration: &sarifRuleConfig{
					Level: level,
				},
				Help: &sarifMessage{Text: helpText},
				Properties: map[string]any{
					"security-severity": cvssStr,
					"tags":              tags,
					"cwe":               cweID,
					"stride":            stride,
				},
			})
		}

		locURI := sarifLocationURI(f, task.ID)
		fpInput := strings.Join([]string{
			ruleID,
			strings.ToLower(strings.TrimSpace(locURI)),
			strings.ToLower(strings.TrimSpace(f.Category)),
			strings.ToLower(strings.TrimSpace(f.Title)),
		}, "|")
		fp := sha256Hex([]byte(fpInput))
		remediation := effectiveRemediationText(f, cweID)

		msgParts := []string{fmt.Sprintf("[%s] %s", strings.ToUpper(NormalizeSeverity(f.Severity)), redactReportText(f.Title))}
		if desc := strings.TrimSpace(redactReportText(f.Description)); desc != "" {
			msgParts = append(msgParts, desc)
		}
		if imp := strings.TrimSpace(redactReportText(f.Impact)); imp != "" {
			msgParts = append(msgParts, "Impact: "+imp)
		}

		props := map[string]any{
			"findingId":           f.ID,
			"severity":            NormalizeSeverity(f.Severity),
			"security-severity":   cvssStr,
			"cwe":                 cweID,
			"stride":              stride,
			"tags":                tags,
			"verificationLevel":   VerificationVerified,
			"verifiedBy":          truth.VerifiedBy,
			"verifiedEvidenceIds": truth.VerifiedEvidenceIDs,
		}
		if strings.TrimSpace(f.CVE) != "" {
			props["cve"] = strings.TrimSpace(f.CVE)
		}
		if strings.TrimSpace(f.Assumptions) != "" {
			props["assumptions"] = redactReportText(f.Assumptions)
		}
		if strings.TrimSpace(f.Counterevidence) != "" {
			props["counterevidence"] = redactReportText(f.Counterevidence)
		}

		results = append(results, sarifResult{
			RuleID:  ruleID,
			Kind:    "fail",
			Level:   level,
			Message: sarifMessage{Text: strings.Join(msgParts, " — ")},
			Locations: []sarifLocation{
				{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{URI: locURI},
					},
				},
			},
			PartialFingerprints: map[string]string{
				"primaryLocationLineHash":   fp[:32],
				"pwntermFindingFingerprint": fp,
			},
			Fixes: []sarifFix{
				{
					Description: sarifMessage{Text: remediation},
				},
			},
			Properties: props,
		})
	}

	// Emit kind:"pass" coverage proof results for tested clean EndpointRoleCoverage cells.
	cleanCells := 0
	if epCov, cerr := s.store.EndpointRoleCoverage(ctx, task.ID); cerr == nil && len(epCov.TestedCells) > 0 {
		specs := make([]endpointSpec, 0, len(epCov.TestedCells))
		seenSpec := map[string]bool{}
		for _, cell := range epCov.TestedCells {
			key := cell.Method + " " + cell.Path
			if seenSpec[key] {
				continue
			}
			seenSpec[key] = true
			segs := splitEndpointSegments(cell.Path)
			lits := 0
			for _, seg := range segs {
				if !isEndpointParamSegment(seg) {
					lits++
				}
			}
			specs = append(specs, endpointSpec{
				method:   cell.Method,
				path:     cell.Path,
				segments: segs,
				literals: lits,
			})
		}

		dirtyEndpoints := collectVerifiedDirtyEndpoints(verified, specs)
		for _, cell := range epCov.TestedCells {
			if !cell.Tested || cell.Status != EndpointCellTested {
				continue
			}
			if dirtyEndpoints[cell.Method+" "+cell.Path] || dirtyEndpoints["* "+cell.Path] {
				continue
			}
			if !seenRules[sarifCoverageRuleID] {
				seenRules[sarifCoverageRuleID] = true
				rules = append(rules, sarifReportingRule{
					ID:               sarifCoverageRuleID,
					Name:             "EndpointRoleCoverageVerifiedClean",
					ShortDescription: sarifMessage{Text: "Endpoint x role cell tested with real traffic and no verified vulnerability"},
					DefaultConfiguration: &sarifRuleConfig{
						Level: "none",
					},
					Properties: map[string]any{
						"tags": []string{"security", "coverage", "access-control"},
					},
				})
			}
			cleanCells++
			cellFP := sha256Hex([]byte("coverage|" + cell.Method + "|" + cell.Path + "|" + cell.Role))
			results = append(results, sarifResult{
				RuleID: sarifCoverageRuleID,
				Kind:   "pass",
				Level:  "none",
				Message: sarifMessage{
					Text: fmt.Sprintf("Tested clean endpoint coverage: %s [%s] (%d recorded traffic exchange(s))",
						cell.Endpoint, cell.Role, cell.TrafficCount),
				},
				Locations: []sarifLocation{
					{
						PhysicalLocation: sarifPhysicalLocation{
							ArtifactLocation: sarifArtifactLocation{URI: nonEmptySARIFURI(strings.TrimPrefix(cell.Path, "/"), "root")},
						},
					},
				},
				PartialFingerprints: map[string]string{
					"pwntermCoverageCellFingerprint": cellFP,
				},
				Properties: map[string]any{
					"endpoint":     cell.Endpoint,
					"method":       cell.Method,
					"path":         cell.Path,
					"role":         cell.Role,
					"trafficCount": cell.TrafficCount,
				},
			})
		}
	}

	runProps := map[string]any{
		"taskId":                   task.ID,
		"issueKey":                 task.IssueKey,
		"taskName":                 redactReportText(task.Name),
		"verifiedFindingCount":     len(sections.Verified),
		"unverifiedCandidateCount": len(sections.Candidates),
		"falsePositiveCount":       len(sections.FalsePositives),
		"cleanCoverageCellCount":   cleanCells,
		"truthBoundary":            "strict_verified_only",
	}

	doc := sarifLog{
		Schema:  SARIFSchemaURI,
		Version: SARIFVersion,
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "PwnTerm",
						InformationURI: "https://github.com/expiol/pwnterm",
						Version:        "3.8.0",
						Rules:          rules,
					},
				},
				Results:    results,
				Properties: runProps,
			},
		},
	}
	return json.MarshalIndent(doc, "", "  ")
}

func collectVerifiedDirtyEndpoints(verified []Finding, specs []endpointSpec) map[string]bool {
	dirty := map[string]bool{}
	for _, f := range verified {
		method := extractHTTPMethodFromRequest(f.Request)
		for _, candidate := range []string{f.URL, f.Target, extractHTTPPathFromRequest(f.Request)} {
			normPath := normalizeEndpointPath(candidate)
			if normPath == "" {
				continue
			}
			if method != "" {
				if spec, ok := matchEndpointPath(method, normPath, specs); ok {
					dirty[spec.method+" "+spec.path] = true
					continue
				}
			}
			// If method was not recorded on the finding, mark any matching template path dirty.
			for _, m := range []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"} {
				if spec, ok := matchEndpointPath(m, normPath, specs); ok {
					if method == "" {
						dirty["* "+spec.path] = true
					} else if method == m {
						dirty[spec.method+" "+spec.path] = true
					}
				}
			}
		}
	}
	return dirty
}

func extractHTTPMethodFromRequest(raw string) string {
	line := firstLine(raw)
	fields := strings.Fields(line)
	if len(fields) >= 2 {
		m := strings.ToUpper(strings.TrimSpace(fields[0]))
		if endpointHTTPMethods[m] {
			return m
		}
	}
	return ""
}

func extractHTTPPathFromRequest(raw string) string {
	line := firstLine(raw)
	fields := strings.Fields(line)
	if len(fields) >= 2 && endpointHTTPMethods[strings.ToUpper(strings.TrimSpace(fields[0]))] {
		return strings.TrimSpace(fields[1])
	}
	return ""
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if idx := strings.IndexAny(s, "\r\n"); idx >= 0 {
		return s[:idx]
	}
	return s
}

func sarifLevelForSeverity(severity string) string {
	switch NormalizeSeverity(severity) {
	case SeverityCritical, SeverityHigh:
		return "error"
	case SeverityMedium, SeverityLow:
		return "warning"
	default:
		return "note"
	}
}

func effectiveFindingCVSS(f Finding) float64 {
	if f.CVSS > 0 {
		if f.CVSS > 10.0 {
			return 10.0
		}
		return f.CVSS
	}
	switch NormalizeSeverity(f.Severity) {
	case SeverityCritical:
		return 9.5
	case SeverityHigh:
		return 8.0
	case SeverityMedium:
		return 5.5
	case SeverityLow:
		return 3.1
	default:
		return 0.0
	}
}

func sarifLocationURI(f Finding, taskID string) string {
	raw := firstNonEmptyStr(f.URL, f.Target)
	if raw == "" {
		return "engagement/" + taskID
	}
	redacted := RedactURL(strings.TrimSpace(raw))
	if strings.Contains(redacted, "://") {
		if u, err := url.Parse(redacted); err == nil && u.Host != "" {
			p := strings.TrimPrefix(u.Path, "/")
			if p == "" {
				return u.Host
			}
			return u.Host + "/" + p
		}
	}
	return nonEmptySARIFURI(strings.TrimPrefix(redacted, "/"), "engagement/"+taskID)
}

func nonEmptySARIFURI(uri, fallback string) string {
	trimmed := strings.TrimSpace(uri)
	if trimmed == "" {
		return fallback
	}
	return trimmed
}

func sarifRuleIDForFinding(cweID string, f Finding) string {
	if cweID != "" {
		return "PWNTERM-" + strings.ToUpper(cweID)
	}
	cat := sanitizeSARIFSlug(firstNonEmptyStr(f.Category, NormalizeSeverity(f.Severity)))
	return "PWNTERM-" + strings.ToUpper(cat)
}

func sanitizeSARIFSlug(raw string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range strings.TrimSpace(raw) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			lastDash = false
		default:
			if !lastDash && b.Len() > 0 {
				b.WriteRune('-')
				lastDash = true
			}
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "FINDING"
	}
	return out
}

func sanitizeSARIFRuleName(raw string) string {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9'))
	})
	if len(parts) == 0 {
		return "VerifiedSecurityFinding"
	}
	var b strings.Builder
	for _, p := range parts {
		if p == "" {
			continue
		}
		b.WriteString(strings.ToUpper(p[:1]))
		if len(p) > 1 {
			b.WriteString(p[1:])
		}
	}
	return b.String()
}

type cweCatalogEntry struct {
	id          string
	name        string
	stride      []string
	remediation string
}

var cweCatalog = map[string]cweCatalogEntry{
	"CWE-22":  {id: "CWE-22", name: "Improper Limitation of a Pathname to a Restricted Directory (Path Traversal)", stride: []string{"Information Disclosure", "Tampering"}, remediation: "Canonicalize file paths and enforce strict base-directory containment checks before filesystem access."},
	"CWE-78":  {id: "CWE-78", name: "Improper Neutralization of Special Elements used in an OS Command (OS Command Injection)", stride: []string{"Elevation of Privilege", "Tampering"}, remediation: "Avoid shell invocation with untrusted input; pass arguments as parameterized exec arrays and enforce strict allowlists."},
	"CWE-79":  {id: "CWE-79", name: "Improper Neutralization of Input During Web Page Generation (Cross-site Scripting)", stride: []string{"Tampering", "Spoofing", "Information Disclosure"}, remediation: "Apply context-aware output encoding, sanitize untrusted HTML, and enforce a strict Content-Security-Policy."},
	"CWE-89":  {id: "CWE-89", name: "Improper Neutralization of Special Elements used in an SQL Command (SQL Injection)", stride: []string{"Tampering", "Information Disclosure", "Elevation of Privilege"}, remediation: "Use parameterized queries / prepared statements exclusively and enforce least-privilege database credentials."},
	"CWE-94":  {id: "CWE-94", name: "Improper Control of Generation of Code (Code Injection)", stride: []string{"Elevation of Privilege", "Tampering"}, remediation: "Eliminate dynamic code evaluation of untrusted data and isolate execution environments."},
	"CWE-200": {id: "CWE-200", name: "Exposure of Sensitive Information to an Unauthorized Actor", stride: []string{"Information Disclosure"}, remediation: "Remove sensitive data from unauthorized responses, enforce access controls, and scrub secrets/debug metadata."},
	"CWE-284": {id: "CWE-284", name: "Improper Access Control", stride: []string{"Elevation of Privilege", "Information Disclosure", "Tampering"}, remediation: "Enforce server-side authorization checks on every endpoint and object reference using centralized policy middleware."},
	"CWE-287": {id: "CWE-287", name: "Improper Authentication", stride: []string{"Spoofing", "Elevation of Privilege"}, remediation: "Enforce robust authentication verification on every protected route and reject unverified/forged tokens."},
	"CWE-306": {id: "CWE-306", name: "Missing Authentication for Critical Function", stride: []string{"Spoofing", "Elevation of Privilege"}, remediation: "Require authenticated session verification and role authorization on all sensitive endpoints."},
	"CWE-352": {id: "CWE-352", name: "Cross-Site Request Forgery (CSRF)", stride: []string{"Spoofing", "Tampering"}, remediation: "Require anti-CSRF tokens on state-changing endpoints and set SameSite=Lax/Strict cookies."},
	"CWE-362": {id: "CWE-362", name: "Concurrent Execution using Shared Resource with Improper Synchronization (Race Condition)", stride: []string{"Tampering", "Elevation of Privilege"}, remediation: "Use atomic database transactions, row-level locks, or idempotency keys around state transitions."},
	"CWE-502": {id: "CWE-502", name: "Deserialization of Untrusted Data", stride: []string{"Elevation of Privilege", "Tampering"}, remediation: "Replace unsafe native deserializers with strict schema-validated data formats (e.g., JSON)."},
	"CWE-601": {id: "CWE-601", name: "URL Redirection to Untrusted Site (Open Redirect)", stride: []string{"Spoofing"}, remediation: "Validate redirect targets against an explicit relative-path or trusted-host allowlist."},
	"CWE-611": {id: "CWE-611", name: "Improper Restriction of XML External Entity Reference (XXE)", stride: []string{"Information Disclosure", "Denial of Service"}, remediation: "Disable DTD processing and external entity resolution in all XML parsers."},
	"CWE-639": {id: "CWE-639", name: "Authorization Bypass Through User-Controlled Key (IDOR / BOLA)", stride: []string{"Information Disclosure", "Tampering", "Elevation of Privilege"}, remediation: "Verify object-level ownership and tenant authorization against the authenticated principal on every resource access."},
	"CWE-778": {id: "CWE-778", name: "Insufficient Logging", stride: []string{"Repudiation"}, remediation: "Record tamper-evident audit logs for security-relevant authentication, authorization, and state-mutation events."},
	"CWE-798": {id: "CWE-798", name: "Use of Hard-coded Credentials", stride: []string{"Spoofing", "Information Disclosure", "Elevation of Privilege"}, remediation: "Revoke exposed secrets immediately and load rotated credentials from a managed secret store."},
	"CWE-862": {id: "CWE-862", name: "Missing Authorization", stride: []string{"Elevation of Privilege", "Information Disclosure"}, remediation: "Enforce default-deny server-side role/permission checks before executing business logic."},
	"CWE-863": {id: "CWE-863", name: "Incorrect Authorization", stride: []string{"Elevation of Privilege", "Tampering", "Information Disclosure"}, remediation: "Align resource and action authorization rules with tenant and role boundaries and add negative-control tests."},
	"CWE-918": {id: "CWE-918", name: "Server-Side Request Forgery (SSRF)", stride: []string{"Information Disclosure", "Elevation of Privilege", "Tampering"}, remediation: "Enforce destination host/scheme allowlists and post-DNS IP validation blocking loopback, RFC1918, and cloud metadata IPs."},
	"CWE-400": {id: "CWE-400", name: "Uncontrolled Resource Consumption", stride: []string{"Denial of Service"}, remediation: "Enforce request rate limits, payload size bounds, and execution timeouts."},
}

func inferFindingCWE(f Finding) (string, string) {
	combined := strings.Join([]string{f.CVE, f.Category, f.Title, f.Description}, " ")
	if m := cweExtractRe.FindStringSubmatch(combined); len(m) == 2 {
		id := "CWE-" + strings.TrimLeft(m[1], "0")
		if id == "CWE-" {
			id = "CWE-0"
		}
		if entry, ok := cweCatalog[id]; ok {
			return entry.id, entry.name
		}
		return id, id
	}
	lower := strings.ToLower(combined)
	switch {
	case strings.Contains(lower, "sql") || strings.Contains(lower, "sqli") || strings.Contains(lower, "注入") && strings.Contains(lower, "sql"):
		e := cweCatalog["CWE-89"]
		return e.id, e.name
	case strings.Contains(lower, "ssrf") || strings.Contains(lower, "server-side request"):
		e := cweCatalog["CWE-918"]
		return e.id, e.name
	case strings.Contains(lower, "xss") || strings.Contains(lower, "cross-site scripting") || strings.Contains(lower, "跨站脚本"):
		e := cweCatalog["CWE-79"]
		return e.id, e.name
	case strings.Contains(lower, "idor") || strings.Contains(lower, "bola") || strings.Contains(lower, "越权") || strings.Contains(lower, "object-level"):
		e := cweCatalog["CWE-639"]
		return e.id, e.name
	case strings.Contains(lower, "command injection") || strings.Contains(lower, "cmdi") || strings.Contains(lower, "rce") || strings.Contains(lower, "命令注入") || strings.Contains(lower, "远程代码"):
		e := cweCatalog["CWE-78"]
		return e.id, e.name
	case strings.Contains(lower, "path traversal") || strings.Contains(lower, "lfi") || strings.Contains(lower, "directory traversal") || strings.Contains(lower, "目录遍历"):
		e := cweCatalog["CWE-22"]
		return e.id, e.name
	case strings.Contains(lower, "csrf") || strings.Contains(lower, "cross-site request forgery"):
		e := cweCatalog["CWE-352"]
		return e.id, e.name
	case strings.Contains(lower, "xxe") || strings.Contains(lower, "xml external"):
		e := cweCatalog["CWE-611"]
		return e.id, e.name
	case strings.Contains(lower, "deserial"):
		e := cweCatalog["CWE-502"]
		return e.id, e.name
	case strings.Contains(lower, "race") || strings.Contains(lower, "toctou") || strings.Contains(lower, "并发"):
		e := cweCatalog["CWE-362"]
		return e.id, e.name
	case strings.Contains(lower, "open redirect"):
		e := cweCatalog["CWE-601"]
		return e.id, e.name
	case strings.Contains(lower, "auth bypass") || strings.Contains(lower, "authentication") || strings.Contains(lower, "认证绕过") || strings.Contains(lower, "未授权"):
		e := cweCatalog["CWE-287"]
		return e.id, e.name
	case strings.Contains(lower, "authorization") || strings.Contains(lower, "access control") || strings.Contains(lower, "privilege"):
		e := cweCatalog["CWE-863"]
		return e.id, e.name
	case strings.Contains(lower, "secret") || strings.Contains(lower, "credential") || strings.Contains(lower, "hardcoded") || strings.Contains(lower, "api key"):
		e := cweCatalog["CWE-798"]
		return e.id, e.name
	case strings.Contains(lower, "dos") || strings.Contains(lower, "denial of service"):
		e := cweCatalog["CWE-400"]
		return e.id, e.name
	case strings.Contains(lower, "audit") || strings.Contains(lower, "repudiation") || strings.Contains(lower, "logging"):
		e := cweCatalog["CWE-778"]
		return e.id, e.name
	case strings.Contains(lower, "exposure") || strings.Contains(lower, "disclosure") || strings.Contains(lower, "leak") || strings.Contains(lower, "泄露"):
		e := cweCatalog["CWE-200"]
		return e.id, e.name
	default:
		e := cweCatalog["CWE-284"]
		return e.id, e.name
	}
}

func mapCWEToSTRIDE(cweID string, f Finding) []string {
	if entry, ok := cweCatalog[strings.ToUpper(strings.TrimSpace(cweID))]; ok && len(entry.stride) > 0 {
		return append([]string(nil), entry.stride...)
	}
	num := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(cweID)), "CWE-")
	switch num {
	case "287", "290", "294", "306", "346", "352", "384", "601", "798":
		return []string{"Spoofing"}
	case "20", "74", "77", "78", "79", "89", "91", "94", "362", "434", "502":
		return []string{"Tampering", "Elevation of Privilege"}
	case "117", "223", "778":
		return []string{"Repudiation"}
	case "22", "200", "209", "312", "319", "522", "532", "611", "639", "918":
		return []string{"Information Disclosure"}
	case "400", "770", "789", "835":
		return []string{"Denial of Service"}
	case "250", "269", "284", "285", "732", "862", "863":
		return []string{"Elevation of Privilege"}
	}
	switch NormalizeSeverity(f.Severity) {
	case SeverityCritical, SeverityHigh:
		return []string{"Elevation of Privilege", "Information Disclosure"}
	case SeverityMedium:
		return []string{"Tampering", "Information Disclosure"}
	default:
		return []string{"Information Disclosure"}
	}
}

func buildSARIFSecurityTags(cweID string, stride []string, f Finding) []string {
	seen := map[string]bool{}
	var tags []string
	add := func(t string) {
		t = strings.TrimSpace(t)
		if t == "" || seen[t] {
			return
		}
		seen[t] = true
		tags = append(tags, t)
	}
	add("security")
	if cweID != "" {
		add("external/cwe/" + strings.ToLower(cweID))
	}
	for _, st := range stride {
		slug := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(st), " ", "-"))
		add("stride/" + slug)
	}
	if cat := sanitizeSARIFSlug(f.Category); cat != "" && cat != "FINDING" {
		add("category/" + strings.ToLower(cat))
	}
	sort.Strings(tags[1:])
	return tags
}

func effectiveRemediationText(f Finding, cweID string) string {
	if rem := strings.TrimSpace(redactReportText(f.Remediation)); rem != "" {
		return rem
	}
	if entry, ok := cweCatalog[strings.ToUpper(strings.TrimSpace(cweID))]; ok && entry.remediation != "" {
		return entry.remediation
	}
	return "Validate and authorize all untrusted inputs server-side, apply least-privilege controls, and add regression verification."
}
