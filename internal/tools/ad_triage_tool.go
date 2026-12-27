package tools

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/expiol/pwnterm/internal/types"
)

const (
	toolADTriage = "ad_triage"

	adTriageMaxZipEntries      = 64
	adTriageMaxFileBytes       = 32 * 1024 * 1024
	adTriageMaxOuterZipBytes   = 128 * 1024 * 1024
	adTriageMaxTotalZipDecompB = 128 * 1024 * 1024
)

type adTriageTool struct {
	*BaseTool
}

func newADTriageTool() *adTriageTool {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"path": map[string]any{
				"type":        "string",
				"description": "Local path to an offline BloodHound ZIP/JSON export, Certipy JSON export, or Kerberos ticket/hash artifact file or directory.",
			},
			"max_items": map[string]any{
				"type":        "integer",
				"description": "Maximum number of findings returned (default 50, max 200).",
			},
		},
		"required":             []string{"path"},
		"additionalProperties": false,
	}
	return &adTriageTool{
		BaseTool: newReadOnlyPlatformBase(
			toolADTriage,
			"Offline read-only Active Directory & ADCS configuration auditor. Parses BloodHound ZIP/JSON exports, Certipy JSON exports, and Kerberos hash files locally without network activity to identify certificate template risks (ESC1-ESC4, ESC6-ESC8), delegation settings (unconstrained, constrained, RBCD), key-credential links, pre-authentication gaps, and hashcat format classifications.",
			schema,
		),
	}
}

type adAuditFinding struct {
	Category    string `json:"category"`
	RuleID      string `json:"rule_id"`
	Severity    string `json:"severity"`
	Principal   string `json:"principal"`
	Target      string `json:"target,omitempty"`
	Summary     string `json:"summary"`
	Remediation string `json:"remediation"`
	SourceFile  string `json:"source_file"`
}

type adHashClassification struct {
	Format      string `json:"format"`
	HashcatMode int    `json:"hashcat_mode"`
	Principal   string `json:"principal,omitempty"`
	Preview     string `json:"preview"`
	SourceFile  string `json:"source_file"`
}

var (
	reKrb5TGS   = regexp.MustCompile(`\$krb5tgs\$(23|17|18)\$\*?([^\$\s\*]+)?[^\s]*`)
	reKrb5ASREP = regexp.MustCompile(`\$krb5asrep\$(23|17|18)\$([^\$\s:]+)[^\s]*`)

	clientAuthEKUs = map[string]bool{
		"1.3.6.1.5.5.7.3.2":      true, // Client Authentication
		"1.3.6.1.5.2.3.4":        true, // PKINIT Client Authentication
		"1.3.6.1.4.1.311.20.2.2": true, // Smart Card Logon
		"2.5.29.37.0":            true, // Any Purpose
		"client authentication":  true,
		"smart card logon":       true,
		"pkinit client auth":     true,
		"any purpose":            true,
	}
	certRequestAgentEKUs = map[string]bool{
		"1.3.6.1.4.1.311.20.2.1":    true,
		"certificate request agent": true,
	}
	lowPrivPrincipalTokens = []string{
		"domain users",
		"authenticated users",
		"everyone",
		"domain computers",
		"-513",
		"-515",
		"S-1-1-0",
		"S-1-5-11",
	}
)

func (t *adTriageTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var in struct {
		Path     string `json:"path"`
		MaxItems int    `json:"max_items"`
	}
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return nil, fmt.Errorf("invalid ad_triage input: %w", err)
	}
	resolved, info, err := resolveSafeAuditPath(in.Path)
	if err != nil {
		return nil, err
	}
	maxItems := in.MaxItems
	if maxItems <= 0 {
		maxItems = 50
	}
	if maxItems > 200 {
		maxItems = 200
	}

	var findings []adAuditFinding
	var hashes []adHashClassification
	scannedFiles := 0

	processBlob := func(label string, data []byte) {
		scannedFiles++
		hashes = append(hashes, classifyKerberosHashes(label, data)...)
		trimmed := bytes.TrimSpace(data)
		if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
			findings = append(findings, analyzeADJSONBlob(label, trimmed)...)
		}
	}

	if !info.IsDir() && strings.EqualFold(filepath.Ext(resolved), ".zip") {
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("refusing to read non-regular archive %q", resolved)
		}
		if info.Size() > adTriageMaxOuterZipBytes {
			return nil, fmt.Errorf("zip archive %q exceeds %d MiB offline triage limit", resolved, adTriageMaxOuterZipBytes/(1024*1024))
		}
		zr, zerr := zip.OpenReader(resolved)
		if zerr != nil {
			return nil, fmt.Errorf("open zip %q: %w", resolved, zerr)
		}
		defer zr.Close()
		inspectedEntries := 0
		var totalDecompressed int64
		for _, f := range zr.File {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if f.FileInfo().IsDir() {
				continue
			}
			if inspectedEntries >= adTriageMaxZipEntries || totalDecompressed >= adTriageMaxTotalZipDecompB {
				break
			}
			// Count every non-directory entry upfront so spoofed UncompressedSize64=0
			// entries over adTriageMaxFileBytes cannot spin past adTriageMaxZipEntries.
			inspectedEntries++
			if f.UncompressedSize64 > adTriageMaxFileBytes {
				continue
			}
			remainingBudget := adTriageMaxTotalZipDecompB - totalDecompressed
			entryCap := int64(adTriageMaxFileBytes)
			if remainingBudget < entryCap {
				entryCap = remainingBudget
			}
			rc, oerr := f.Open()
			if oerr != nil {
				continue
			}
			buf, rerr := io.ReadAll(io.LimitReader(rc, entryCap+1))
			_ = rc.Close()
			totalDecompressed += int64(len(buf))
			if rerr != nil || int64(len(buf)) > entryCap {
				continue
			}
			processBlob(filepath.Base(f.Name), buf)
		}
	} else if info.IsDir() {
		_ = filepath.WalkDir(resolved, func(p string, d fs.DirEntry, werr error) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if werr != nil || d.IsDir() {
				return nil
			}
			if scannedFiles >= adTriageMaxZipEntries {
				return fs.SkipAll
			}
			ext := strings.ToLower(filepath.Ext(p))
			switch ext {
			case ".json", ".txt", ".hash", ".hashes", ".log":
			default:
				return nil
			}
			// Resolve symlinks, enforce sensitive operator path guard, check regular-file mode & size cap.
			buf, rerr := readBoundedSafeAuditFile(p, adTriageMaxFileBytes)
			if rerr == nil {
				rel, _ := filepath.Rel(resolved, p)
				processBlob(rel, buf)
			}
			return nil
		})
	} else {
		buf, rerr := readBoundedSafeAuditFile(resolved, adTriageMaxFileBytes)
		if rerr != nil {
			return nil, rerr
		}
		processBlob(filepath.Base(resolved), buf)
	}

	sort.SliceStable(findings, func(i, j int) bool {
		ri, rj := severityRank(findings[i].Severity), severityRank(findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if findings[i].RuleID != findings[j].RuleID {
			return findings[i].RuleID < findings[j].RuleID
		}
		return findings[i].Principal < findings[j].Principal
	})

	totalFindings := len(findings)
	if len(findings) > maxItems {
		findings = findings[:maxItems]
	}

	byRule := map[string]int{}
	for _, f := range findings {
		byRule[f.RuleID]++
	}

	out := map[string]any{
		"scanned_files":  scannedFiles,
		"total_findings": totalFindings,
		"rule_histogram": byRule,
		"findings":       findings,
		"hash_artifacts": hashes,
	}
	pretty, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, err
	}
	return &types.ToolResult{Output: string(pretty), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
}

func severityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func classifyKerberosHashes(source string, data []byte) []adHashClassification {
	text := string(data)
	var out []adHashClassification
	seen := map[string]bool{}
	for _, m := range reKrb5TGS.FindAllStringSubmatch(text, 50) {
		raw := m[0]
		if seen[raw] {
			continue
		}
		seen[raw] = true
		mode := 13100
		switch m[1] {
		case "17":
			mode = 19600
		case "18":
			mode = 19700
		}
		out = append(out, adHashClassification{
			Format:      "krb5tgs_etype_" + m[1],
			HashcatMode: mode,
			Principal:   m[2],
			Preview:     maskKerberosHash(raw),
			SourceFile:  source,
		})
	}
	for _, m := range reKrb5ASREP.FindAllStringSubmatch(text, 50) {
		raw := m[0]
		if seen[raw] {
			continue
		}
		seen[raw] = true
		out = append(out, adHashClassification{
			Format:      "krb5asrep_etype_" + m[1],
			HashcatMode: 18200,
			Principal:   m[2],
			Preview:     maskKerberosHash(raw),
			SourceFile:  source,
		})
	}
	return out
}

func maskKerberosHash(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) <= 28 {
		return "[REDACTED_KRB5_HASH]"
	}
	return fmt.Sprintf("%s...%s", s[:20], s[len(s)-6:])
}

func analyzeADJSONBlob(source string, data []byte) []adAuditFinding {
	var root map[string]any
	if err := json.Unmarshal(data, &root); err != nil {
		return nil
	}
	var findings []adAuditFinding

	// 1. Certipy JSON format ("Certificate Authorities" + "Certificate Templates").
	if cas, ok := root["Certificate Authorities"].(map[string]any); ok {
		findings = append(findings, analyzeCertipyCAs(source, cas)...)
	}
	if tmpls, ok := root["Certificate Templates"].(map[string]any); ok {
		findings = append(findings, analyzeCertipyTemplates(source, tmpls)...)
	}

	// 2. BloodHound v4/v5 JSON format ("data": [...], optional "meta": {"type": ...}).
	if items, ok := root["data"].([]any); ok {
		metaType := ""
		if meta, mok := root["meta"].(map[string]any); mok {
			metaType = strings.ToLower(asString(meta["type"]))
		}
		for _, rawItem := range items {
			obj, ok := rawItem.(map[string]any)
			if !ok {
				continue
			}
			findings = append(findings, analyzeBloodHoundObject(source, metaType, obj)...)
		}
	}
	return findings
}

func analyzeCertipyCAs(source string, cas map[string]any) []adAuditFinding {
	var out []adAuditFinding
	for _, v := range cas {
		ca, ok := v.(map[string]any)
		if !ok {
			continue
		}
		name := firstNonEmptyAD(asString(ca["CA Name"]), asString(ca["DNS Name"]), "EnterpriseCA")
		userSpecSAN := strings.EqualFold(asString(ca["User Specified SAN"]), "Enabled") || asBool(ca["User Specified SAN"])
		if userSpecSAN {
			out = append(out, adAuditFinding{
				Category:    "adcs",
				RuleID:      "ESC6",
				Severity:    "critical",
				Principal:   name,
				Summary:     fmt.Sprintf("Enterprise CA %q enables EDITF_ATTRIBUTESUBJECTALTNAME2 (User Specified SAN), allowing enrollees of any client-auth template to specify arbitrary SANs", name),
				Remediation: "Disable EDITF_ATTRIBUTESUBJECTALTNAME2 on the Enterprise CA (`certutil -setreg policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2`) and restart CertSvc.",
				SourceFile:  source,
			})
		}
		webEnroll := asString(ca["Web Enrollment"])
		if strings.EqualFold(webEnroll, "Enabled") || (strings.Contains(strings.ToLower(webEnroll), "http") && !strings.Contains(strings.ToLower(webEnroll), "disabled")) {
			out = append(out, adAuditFinding{
				Category:    "adcs",
				RuleID:      "ESC8",
				Severity:    "high",
				Principal:   name,
				Summary:     fmt.Sprintf("Enterprise CA %q exposes HTTP Web Enrollment without channel-binding/EPA protection", name),
				Remediation: "Disable HTTP Web Enrollment (/certsrv) or enforce HTTPS with Extended Protection for Authentication (EPA).",
				SourceFile:  source,
			})
		}
		if perms, pok := ca["Permissions"].(map[string]any); pok {
			if access, aok := perms["Access Rights"].(map[string]any); aok {
				for right, whoRaw := range access {
					rLower := strings.ToLower(right)
					if rLower != "manageca" && rLower != "managecertificates" {
						continue
					}
					for _, principal := range extractStringSlice(whoRaw) {
						if isLowPrivADPrincipal(principal) {
							out = append(out, adAuditFinding{
								Category:    "adcs",
								RuleID:      "ESC7",
								Severity:    "critical",
								Principal:   principal,
								Target:      name,
								Summary:     fmt.Sprintf("Low-privilege principal %q holds %s on Enterprise CA %q", principal, right, name),
								Remediation: "Restrict ManageCA and ManageCertificates permissions on the CA solely to tier-0 PKI administrators.",
								SourceFile:  source,
							})
						}
					}
				}
			}
		}
	}
	return out
}

func analyzeCertipyTemplates(source string, tmpls map[string]any) []adAuditFinding {
	var out []adAuditFinding
	for _, v := range tmpls {
		tmpl, ok := v.(map[string]any)
		if !ok {
			continue
		}
		if enabled, exists := tmpl["Enabled"]; exists && !asBool(enabled) {
			continue
		}
		name := firstNonEmptyAD(asString(tmpl["Template Name"]), asString(tmpl["Display Name"]), "CertTemplate")
		suppliesSubject := asBool(tmpl["Enrollee Supplies Subject"])
		clientAuth := asBool(tmpl["Client Authentication"])
		anyPurpose := asBool(tmpl["Any Purpose"])
		enrolleeAgent := asBool(tmpl["Enrollment Agent"])
		reqMgrApproval := asBool(tmpl["Requires Manager Approval"])
		authSigs := asInt(tmpl["Authorized Signatures Required"])

		ekus := extractStringSlice(tmpl["Extended Key Usage"])
		for _, eku := range ekus {
			lower := strings.ToLower(strings.TrimSpace(eku))
			if clientAuthEKUs[lower] {
				clientAuth = true
			}
			if lower == "2.5.29.37.0" || lower == "any purpose" {
				anyPurpose = true
			}
			if certRequestAgentEKUs[lower] {
				enrolleeAgent = true
			}
		}
		if len(ekus) == 0 && tmpl["Extended Key Usage"] != nil {
			anyPurpose = true
			clientAuth = true
		}

		enrollPrincipals := collectCertipyEnrollees(tmpl)
		lowPrivEnroll := ""
		for _, p := range enrollPrincipals {
			if isLowPrivADPrincipal(p) {
				lowPrivEnroll = p
				break
			}
		}

		if lowPrivEnroll != "" && !reqMgrApproval && authSigs == 0 {
			if suppliesSubject && clientAuth {
				out = append(out, adAuditFinding{
					Category:    "adcs",
					RuleID:      "ESC1",
					Severity:    "critical",
					Principal:   lowPrivEnroll,
					Target:      name,
					Summary:     fmt.Sprintf("Template %q allows %q to enroll with EnrolleeSuppliesSubject and Client Authentication without manager approval", name, lowPrivEnroll),
					Remediation: "Disable CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT, require manager approval, or restrict enrollment rights to tightly scoped security groups.",
					SourceFile:  source,
				})
			}
			if anyPurpose {
				out = append(out, adAuditFinding{
					Category:    "adcs",
					RuleID:      "ESC2",
					Severity:    "high",
					Principal:   lowPrivEnroll,
					Target:      name,
					Summary:     fmt.Sprintf("Template %q grants Any Purpose (or empty) EKU enrollment to %q without manager approval", name, lowPrivEnroll),
					Remediation: "Scope template Extended Key Usages to explicit non-privileged purposes and restrict enrollment ACLs.",
					SourceFile:  source,
				})
			}
			if enrolleeAgent {
				out = append(out, adAuditFinding{
					Category:    "adcs",
					RuleID:      "ESC3",
					Severity:    "high",
					Principal:   lowPrivEnroll,
					Target:      name,
					Summary:     fmt.Sprintf("Template %q allows %q to enroll for a Certificate Request Agent certificate without manager approval", name, lowPrivEnroll),
					Remediation: "Restrict Certificate Request Agent templates to dedicated PKI enrollment administrators and enforce issuance requirements on CA.",
					SourceFile:  source,
				})
			}
		}

		for _, writer := range collectCertipyWritePrincipals(tmpl) {
			if isLowPrivADPrincipal(writer) {
				out = append(out, adAuditFinding{
					Category:    "adcs",
					RuleID:      "ESC4",
					Severity:    "critical",
					Principal:   writer,
					Target:      name,
					Summary:     fmt.Sprintf("Low-privilege principal %q holds write/owner ACL permissions over certificate template %q", writer, name),
					Remediation: "Remove GenericAll, GenericWrite, WriteDacl, WriteOwner, and WriteProperty ACEs for non-tier-0 principals on the certificate template.",
					SourceFile:  source,
				})
			}
		}
	}
	return out
}

func collectCertipyEnrollees(tmpl map[string]any) []string {
	var out []string
	out = append(out, extractStringSlice(tmpl["Enrollment Rights"])...)
	if perms, ok := tmpl["Permissions"].(map[string]any); ok {
		if enrollPerms, eok := perms["Enrollment Permissions"].(map[string]any); eok {
			out = append(out, extractStringSlice(enrollPerms["Enrollment Rights"])...)
		}
	}
	return out
}

func collectCertipyWritePrincipals(tmpl map[string]any) []string {
	var out []string
	if perms, ok := tmpl["Permissions"].(map[string]any); ok {
		if objCtrl, ook := perms["Object Control Permissions"].(map[string]any); ook {
			for k, v := range objCtrl {
				kl := strings.ToLower(k)
				if strings.Contains(kl, "owner") || strings.Contains(kl, "write") || strings.Contains(kl, "full control") {
					out = append(out, extractStringSlice(v)...)
				}
			}
		}
	}
	return out
}

func analyzeBloodHoundObject(source, metaType string, obj map[string]any) []adAuditFinding {
	props, _ := obj["Properties"].(map[string]any)
	if props == nil {
		props, _ = obj["properties"].(map[string]any)
	}
	if props == nil {
		return nil
	}
	name := firstNonEmptyAD(asString(props["name"]), asString(props["samaccountname"]), asString(obj["ObjectIdentifier"]))
	enabled := true
	if rawEnabled, exists := props["enabled"]; exists {
		enabled = asBool(rawEnabled)
	}
	var out []adAuditFinding

	// BloodHound v5 CertTemplate object checks.
	if metaType == "certtemplates" || props["enrolleesuppliessubject"] != nil || props["ekus"] != nil {
		supplies := asBool(props["enrolleesuppliessubject"])
		reqMgr := asBool(props["requiresmanagerapproval"])
		authSigs := asInt(props["authorizedsignatures"])
		ekus := extractStringSlice(props["ekus"])
		hasClientAuth := len(ekus) == 0
		hasAnyPurpose := len(ekus) == 0
		hasAgentEKU := false
		for _, eku := range ekus {
			l := strings.ToLower(strings.TrimSpace(eku))
			if clientAuthEKUs[l] {
				hasClientAuth = true
			}
			if l == "2.5.29.37.0" {
				hasAnyPurpose = true
			}
			if certRequestAgentEKUs[l] {
				hasAgentEKU = true
			}
		}
		lowPrivEnroll, lowPrivWrite := inspectBloodHoundTemplateACES(obj["Aces"])
		if lowPrivEnroll != "" && !reqMgr && authSigs == 0 {
			if supplies && hasClientAuth {
				out = append(out, adAuditFinding{
					Category:    "adcs",
					RuleID:      "ESC1",
					Severity:    "critical",
					Principal:   lowPrivEnroll,
					Target:      name,
					Summary:     fmt.Sprintf("BloodHound CertTemplate %q grants enrollment with EnrolleeSuppliesSubject + ClientAuth EKU to %q", name, lowPrivEnroll),
					Remediation: "Disable EnrolleeSuppliesSubject, enforce manager approval, or remove low-privilege enrollment ACEs.",
					SourceFile:  source,
				})
			}
			if hasAnyPurpose {
				out = append(out, adAuditFinding{
					Category:    "adcs",
					RuleID:      "ESC2",
					Severity:    "high",
					Principal:   lowPrivEnroll,
					Target:      name,
					Summary:     fmt.Sprintf("BloodHound CertTemplate %q grants Any Purpose / sub-purpose EKU enrollment to %q", name, lowPrivEnroll),
					Remediation: "Restrict template EKUs and enrollment principals.",
					SourceFile:  source,
				})
			}
			if hasAgentEKU {
				out = append(out, adAuditFinding{
					Category:    "adcs",
					RuleID:      "ESC3",
					Severity:    "high",
					Principal:   lowPrivEnroll,
					Target:      name,
					Summary:     fmt.Sprintf("BloodHound CertTemplate %q grants Certificate Request Agent enrollment to %q", name, lowPrivEnroll),
					Remediation: "Restrict Certificate Request Agent enrollment and configure CA enrollment agent restrictions.",
					SourceFile:  source,
				})
			}
		}
		if lowPrivWrite != "" {
			out = append(out, adAuditFinding{
				Category:    "adcs",
				RuleID:      "ESC4",
				Severity:    "critical",
				Principal:   lowPrivWrite,
				Target:      name,
				Summary:     fmt.Sprintf("Low-privilege principal %q holds dangerous write/owner ACE on CertTemplate %q", lowPrivWrite, name),
				Remediation: "Remove non-admin write/owner ACEs from certificate template DACL.",
				SourceFile:  source,
			})
		}
		return out
	}

	if !enabled {
		return nil
	}

	// Unconstrained delegation on non-DC hosts/users.
	isDC := asBool(props["isdc"])
	if asBool(props["unconstraineddelegation"]) && !isDC {
		out = append(out, adAuditFinding{
			Category:    "delegation",
			RuleID:      "AD-DELEG-UNCONSTRAINED",
			Severity:    "high",
			Principal:   name,
			Summary:     fmt.Sprintf("Enabled non-DC principal %q has Unconstrained Kerberos Delegation enabled (TRUSTED_FOR_DELEGATION)", name),
			Remediation: "Migrate from unconstrained delegation to constrained or resource-based constrained delegation and place tier-0 accounts in Protected Users.",
			SourceFile:  source,
		})
	}

	// Constrained delegation with protocol transition (T2A4D).
	allowedToDelegate := extractStringSlice(props["allowedtodelegate"])
	if len(allowedToDelegate) == 0 {
		allowedToDelegate = extractPrincipalTargets(obj["AllowedToDelegate"])
	}
	if asBool(props["trustedtoauth"]) && len(allowedToDelegate) > 0 {
		out = append(out, adAuditFinding{
			Category:    "delegation",
			RuleID:      "AD-DELEG-PROTOCOL-TRANSITION",
			Severity:    "high",
			Principal:   name,
			Target:      strings.Join(allowedToDelegate, ", "),
			Summary:     fmt.Sprintf("Principal %q has Constrained Delegation with Protocol Transition (TrustedToAuthForDelegation) to %s", name, strings.Join(allowedToDelegate, ", ")),
			Remediation: "Disable Protocol Transition (Require Kerberos only) unless strictly needed and mark sensitive accounts as 'Account is sensitive and cannot be delegated'.",
			SourceFile:  source,
		})
	}

	// Resource-Based Constrained Delegation (AllowedToAct).
	rbcdActors := extractPrincipalTargets(obj["AllowedToAct"])
	if len(rbcdActors) > 0 {
		out = append(out, adAuditFinding{
			Category:    "delegation",
			RuleID:      "AD-DELEG-RBCD",
			Severity:    "high",
			Principal:   strings.Join(rbcdActors, ", "),
			Target:      name,
			Summary:     fmt.Sprintf("Resource-Based Constrained Delegation (msDS-AllowedToActOnBehalfOfOtherIdentity) configured on %q for [%s]", name, strings.Join(rbcdActors, ", ")),
			Remediation: "Audit msDS-AllowedToActOnBehalfOfOtherIdentity entries on computer objects and clear unauthorized RBCD principals.",
			SourceFile:  source,
		})
	}

	// Kerberos AS-REP pre-authentication disabled.
	if asBool(props["dontreqpreauth"]) {
		out = append(out, adAuditFinding{
			Category:    "kerberos",
			RuleID:      "AD-KRB-NOPREAUTH",
			Severity:    "medium",
			Principal:   name,
			Summary:     fmt.Sprintf("Enabled account %q has Kerberos pre-authentication disabled (UF_DONT_REQUIRE_PREAUTH)", name),
			Remediation: "Clear 'Do not require Kerberos preauthentication' in userAccountControl and enforce strong password length.",
			SourceFile:  source,
		})
	}

	// Kerberoastable user service accounts (HasSPN on user object).
	if (metaType == "users" || props[" admincount"] != nil || !strings.HasSuffix(strings.Split(name, "@")[0], "$")) && asBool(props["hasspn"]) && !strings.HasPrefix(strings.ToLower(name), "krbtgt@") {
		spns := extractStringSlice(props["serviceprincipalnames"])
		out = append(out, adAuditFinding{
			Category:    "kerberos",
			RuleID:      "AD-KRB-USER-SPN",
			Severity:    "medium",
			Principal:   name,
			Target:      strings.Join(spns, ", "),
			Summary:     fmt.Sprintf("Enabled user account %q carries registered ServicePrincipalNames, exposing TGS tickets to offline password auditing", name),
			Remediation: "Migrate service accounts to Group Managed Service Accounts (gMSA) or enforce >=25-character random passwords with AES-only encryption.",
			SourceFile:  source,
		})
	}

	// AddKeyCredentialLink (Shadow Credentials ACL).
	if actors := inspectBloodHoundRight(obj["Aces"], "addkeycredentiallink"); len(actors) > 0 {
		out = append(out, adAuditFinding{
			Category:    "acl",
			RuleID:      "AD-ACL-KEYCREDENTIALLINK",
			Severity:    "high",
			Principal:   strings.Join(actors, ", "),
			Target:      name,
			Summary:     fmt.Sprintf("Principal(s) [%s] hold AddKeyCredentialLink permission over %q (msDS-KeyCredentialLink)", strings.Join(actors, ", "), name),
			Remediation: "Remove unauthorized AddKeyCredentialLink / GenericWrite ACEs on user and computer objects.",
			SourceFile:  source,
		})
	}

	return out
}

func inspectBloodHoundTemplateACES(acesRaw any) (lowPrivEnroll string, lowPrivWrite string) {
	aces, ok := acesRaw.([]any)
	if !ok {
		return "", ""
	}
	for _, item := range aces {
		ace, ok := item.(map[string]any)
		if !ok {
			continue
		}
		right := strings.ToLower(asString(ace["RightName"]))
		sid := firstNonEmptyAD(asString(ace["PrincipalSID"]), asString(ace["PrincipalName"]))
		if !isLowPrivADPrincipal(sid) {
			continue
		}
		switch right {
		case "enroll", "autoenroll", "alltextendedrights", "genericall":
			if lowPrivEnroll == "" {
				lowPrivEnroll = sid
			}
		}
		switch right {
		case "genericall", "genericwrite", "writedacl", "writeowner", "writeproperty":
			if lowPrivWrite == "" {
				lowPrivWrite = sid
			}
		}
	}
	return lowPrivEnroll, lowPrivWrite
}

func inspectBloodHoundRight(acesRaw any, targetRightLower string) []string {
	aces, ok := acesRaw.([]any)
	if !ok {
		return nil
	}
	var actors []string
	seen := map[string]bool{}
	for _, item := range aces {
		ace, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if strings.ToLower(asString(ace["RightName"])) == targetRightLower {
			who := firstNonEmptyAD(asString(ace["PrincipalName"]), asString(ace["PrincipalSID"]))
			if who != "" && !seen[who] {
				seen[who] = true
				actors = append(actors, who)
			}
		}
	}
	return actors
}

func extractPrincipalTargets(raw any) []string {
	arr, ok := raw.([]any)
	if !ok {
		return nil
	}
	var out []string
	for _, item := range arr {
		switch v := item.(type) {
		case string:
			if strings.TrimSpace(v) != "" {
				out = append(out, strings.TrimSpace(v))
			}
		case map[string]any:
			p := firstNonEmptyAD(asString(v["ObjectIdentifier"]), asString(v["PrincipalName"]), asString(v["MemberName"]))
			if p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

func isLowPrivADPrincipal(p string) bool {
	lower := strings.ToLower(strings.TrimSpace(p))
	if lower == "" {
		return false
	}
	for _, tok := range lowPrivPrincipalTokens {
		if strings.Contains(lower, strings.ToLower(tok)) {
			return true
		}
	}
	return false
}

func asString(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	default:
		return ""
	}
}

func asBool(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		l := strings.ToLower(strings.TrimSpace(x))
		return l == "true" || l == "enabled" || l == "yes" || l == "1"
	case float64:
		return x != 0
	default:
		return false
	}
}

func asInt(v any) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	default:
		return 0
	}
}

func extractStringSlice(raw any) []string {
	switch x := raw.(type) {
	case string:
		if strings.TrimSpace(x) != "" {
			return []string{strings.TrimSpace(x)}
		}
	case []string:
		return x
	case []any:
		out := make([]string, 0, len(x))
		for _, elem := range x {
			if s := asString(elem); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func firstNonEmptyAD(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
