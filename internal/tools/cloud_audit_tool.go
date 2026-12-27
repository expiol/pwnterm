package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/expiol/pwnterm/internal/types"
)

const (
	toolCloudAudit = "cloud_audit"

	cloudAuditMaxFiles     = 200
	cloudAuditMaxFileBytes = 16 * 1024 * 1024
)

type cloudAuditTool struct {
	*BaseTool
}

func newCloudAuditTool() *cloudAuditTool {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"path": map[string]any{
				"type":        "string",
				"description": "Local file or directory containing AWS IAM policy JSON, Kubernetes manifest YAML/JSON, or Terraform tfstate files.",
			},
			"max_findings": map[string]any{
				"type":        "integer",
				"description": "Maximum number of configuration findings returned (default 50, max 200).",
			},
		},
		"required":             []string{"path"},
		"additionalProperties": false,
	}
	return &cloudAuditTool{
		BaseTool: newReadOnlyPlatformBase(
			toolCloudAudit,
			"Offline read-only cloud & container configuration auditor. Statically inspects AWS IAM policy JSON (wildcard permissions, PassRole/AssumeRole escalation combinations), Kubernetes YAML/JSON manifests (privileged containers, host namespaces, runtime socket mounts, wildcard RBAC), and Terraform tfstate files (plaintext secret attributes with masked previews).",
			schema,
		),
	}
}

type cloudAuditFinding struct {
	Provider    string `json:"provider"`
	RuleID      string `json:"rule_id"`
	Severity    string `json:"severity"`
	Resource    string `json:"resource"`
	Summary     string `json:"summary"`
	Evidence    string `json:"evidence,omitempty"`
	Remediation string `json:"remediation"`
	SourceFile  string `json:"source_file"`
}

var (
	reYAMLKind         = regexp.MustCompile(`(?m)^\s*kind:\s*["']?([A-Za-z0-9_.-]+)["']?\s*$`)
	reYAMLName         = regexp.MustCompile(`(?m)^\s*name:\s*["']?([A-Za-z0-9_.:-]+)["']?\s*$`)
	reK8sPrivileged    = regexp.MustCompile(`(?m)^\s*privileged:\s*true\b`)
	reK8sHostPID       = regexp.MustCompile(`(?m)^\s*hostPID:\s*true\b`)
	reK8sHostNetwork   = regexp.MustCompile(`(?m)^\s*hostNetwork:\s*true\b`)
	reK8sHostIPC       = regexp.MustCompile(`(?m)^\s*hostIPC:\s*true\b`)
	reK8sRuntimeSock   = regexp.MustCompile(`(?m)^\s*path:\s*["']?(/var/run/docker\.sock|/run/containerd/containerd\.sock|/var/run/crio/crio\.sock|/etc/kubernetes|/root|/)["']?\s*$`)
	reK8sSysAdminCap   = regexp.MustCompile(`(?i)\b(SYS_ADMIN|SYS_PTRACE|SYS_MODULE|DAC_READ_SEARCH)\b`)
	reK8sWildcardVerbs = regexp.MustCompile(`(?m)^\s*verbs:\s*\[\s*["']\*["']\s*\]`)
	reK8sSecretsAccess = regexp.MustCompile(`(?m)^\s*resources:\s*\[[^\]]*["']secrets["'][^\]]*\]`)

	sensitiveTFStateKeys = []string{
		"password",
		"secret",
		"private_key",
		"access_key",
		"client_secret",
		"api_key",
		"auth_token",
		"connection_string",
		"master_password",
	}
)

func (t *cloudAuditTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var in struct {
		Path        string `json:"path"`
		MaxFindings int    `json:"max_findings"`
	}
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return nil, fmt.Errorf("invalid cloud_audit input: %w", err)
	}
	resolved, info, err := resolveSafeAuditPath(in.Path)
	if err != nil {
		return nil, err
	}
	maxFindings := in.MaxFindings
	if maxFindings <= 0 {
		maxFindings = 50
	}
	if maxFindings > 200 {
		maxFindings = 200
	}

	var findings []cloudAuditFinding
	scannedFiles := 0

	if info.IsDir() {
		_ = filepath.WalkDir(resolved, func(p string, d fs.DirEntry, werr error) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if werr != nil || d.IsDir() {
				return nil
			}
			if scannedFiles >= cloudAuditMaxFiles {
				return fs.SkipAll
			}
			base := strings.ToLower(filepath.Base(p))
			ext := strings.ToLower(filepath.Ext(p))
			switch {
			case ext == ".json" || ext == ".yaml" || ext == ".yml" || ext == ".tfstate" || strings.HasSuffix(base, ".tfstate.backup"):
				buf, rerr := readBoundedSafeAuditFile(p, cloudAuditMaxFileBytes)
				if rerr == nil {
					rel, _ := filepath.Rel(resolved, p)
					scannedFiles++
					findings = append(findings, auditCloudBlob(rel, buf)...)
				}
			}
			return nil
		})
	} else {
		buf, rerr := readBoundedSafeAuditFile(resolved, cloudAuditMaxFileBytes)
		if rerr != nil {
			return nil, rerr
		}
		scannedFiles++
		findings = append(findings, auditCloudBlob(filepath.Base(resolved), buf)...)
	}

	sort.SliceStable(findings, func(i, j int) bool {
		ri, rj := severityRank(findings[i].Severity), severityRank(findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if findings[i].RuleID != findings[j].RuleID {
			return findings[i].RuleID < findings[j].RuleID
		}
		return findings[i].Resource < findings[j].Resource
	})

	total := len(findings)
	if len(findings) > maxFindings {
		findings = findings[:maxFindings]
	}
	byProvider := map[string]int{}
	for _, f := range findings {
		byProvider[f.Provider]++
	}

	out := map[string]any{
		"scanned_files":      scannedFiles,
		"total_findings":     total,
		"provider_histogram": byProvider,
		"findings":           findings,
	}
	pretty, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, err
	}
	return &types.ToolResult{Output: string(pretty), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
}

func auditCloudBlob(source string, data []byte) []cloudAuditFinding {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil
	}
	var out []cloudAuditFinding
	if trimmed[0] == '{' {
		var obj map[string]any
		if err := json.Unmarshal(trimmed, &obj); err == nil {
			if _, ok := obj["Statement"]; ok {
				out = append(out, auditAWSIAMPolicy(source, "IAMPolicy", obj)...)
			}
			if doc, ok := obj["PolicyDocument"].(map[string]any); ok {
				name := firstNonEmptyAD(asString(obj["PolicyName"]), asString(obj["RoleName"]), "IAMPolicy")
				out = append(out, auditAWSIAMPolicy(source, name, doc)...)
			}
			if _, hasTFVer := obj["terraform_version"]; hasTFVer || obj["resources"] != nil {
				if resArr, rok := obj["resources"].([]any); rok {
					out = append(out, auditTerraformState(source, resArr)...)
				}
			}
			if asString(obj["apiVersion"]) != "" && asString(obj["kind"]) != "" {
				out = append(out, auditK8sJSONObject(source, obj)...)
			}
			return out
		}
	}
	// Multi-document YAML Kubernetes manifests.
	docs := strings.Split(string(data), "\n---")
	for _, doc := range docs {
		if strings.Contains(doc, "apiVersion:") && strings.Contains(doc, "kind:") {
			out = append(out, auditK8sYAMLDoc(source, doc)...)
		}
	}
	return out
}

func auditAWSIAMPolicy(source, policyName string, doc map[string]any) []cloudAuditFinding {
	var stmts []map[string]any
	switch raw := doc["Statement"].(type) {
	case map[string]any:
		stmts = append(stmts, raw)
	case []any:
		for _, item := range raw {
			if m, ok := item.(map[string]any); ok {
				stmts = append(stmts, m)
			}
		}
	}

	var out []cloudAuditFinding
	hasPassRoleWildcard := false
	var workloadActions []string

	for idx, st := range stmts {
		effect := strings.ToLower(asString(st["Effect"]))
		if effect != "allow" {
			continue
		}
		sid := firstNonEmptyAD(asString(st["Sid"]), fmt.Sprintf("%s#stmt-%d", policyName, idx+1))
		actions := extractStringSlice(st["Action"])
		resources := extractStringSlice(st["Resource"])
		hasWildcardRes := sliceHasWildcard(resources)
		hasCondition := st["Condition"] != nil

		for _, act := range actions {
			al := strings.ToLower(strings.TrimSpace(act))
			switch {
			case (al == "*" || al == "iam:*") && hasWildcardRes:
				out = append(out, cloudAuditFinding{
					Provider:    "aws_iam",
					RuleID:      "IAM-WILDCARD-ADMIN",
					Severity:    "critical",
					Resource:    sid,
					Summary:     fmt.Sprintf("Statement %q grants %q on wildcard resource '*'", sid, act),
					Evidence:    fmt.Sprintf("Action=%s Resource=*", act),
					Remediation: "Replace wildcard administrative permissions with least-privilege service actions and explicit resource ARNs.",
					SourceFile:  source,
				})
			case (al == "iam:createpolicyversion" || al == "iam:setdefaultpolicyversion" || al == "iam:attachuserpolicy" || al == "iam:attachrolepolicy" || al == "iam:putuserpolicy" || al == "iam:putrolepolicy") && hasWildcardRes:
				out = append(out, cloudAuditFinding{
					Provider:    "aws_iam",
					RuleID:      "IAM-SELF-ESCALATION",
					Severity:    "critical",
					Resource:    sid,
					Summary:     fmt.Sprintf("Statement %q grants IAM policy mutation %q on '*', enabling direct privilege escalation", sid, act),
					Evidence:    fmt.Sprintf("Action=%s Resource=*", act),
					Remediation: "Scope IAM policy administration to specific role ARNs and attach an IAM Permissions Boundary.",
					SourceFile:  source,
				})
			case al == "sts:assumerole" && hasWildcardRes && !hasCondition:
				out = append(out, cloudAuditFinding{
					Provider:    "aws_iam",
					RuleID:      "IAM-UNBOUNDED-ASSUMEROLE",
					Severity:    "high",
					Resource:    sid,
					Summary:     fmt.Sprintf("Statement %q allows sts:AssumeRole on '*' without IAM Conditions", sid),
					Evidence:    "Action=sts:AssumeRole Resource=* Condition=none",
					Remediation: "Constrain sts:AssumeRole to explicit target role ARNs or require MFA/PrincipalTag conditions.",
					SourceFile:  source,
				})
			case al == "iam:passrole" && hasWildcardRes:
				hasPassRoleWildcard = true
			case strings.HasPrefix(al, "ec2:runinstances") || strings.HasPrefix(al, "lambda:createfunction") || strings.HasPrefix(al, "lambda:updatefunctioncode") || strings.HasPrefix(al, "ecs:runtask") || strings.HasPrefix(al, "glue:createdevendpoint"):
				workloadActions = append(workloadActions, act)
			}
		}
	}

	if hasPassRoleWildcard && len(workloadActions) > 0 {
		out = append(out, cloudAuditFinding{
			Provider:    "aws_iam",
			RuleID:      "IAM-PASSROLE-ESCALATION",
			Severity:    "critical",
			Resource:    policyName,
			Summary:     fmt.Sprintf("Policy %q combines iam:PassRole on '*' with compute execution (%s), allowing attachment of privileged roles to new workloads", policyName, strings.Join(workloadActions, ", ")),
			Evidence:    "iam:PassRole(*) + " + strings.Join(workloadActions, ","),
			Remediation: "Restrict iam:PassRole Resource to explicit execution role ARNs and enforce iam:PassedToService condition.",
			SourceFile:  source,
		})
	}
	return out
}

func sliceHasWildcard(items []string) bool {
	for _, item := range items {
		trimmed := strings.TrimSpace(item)
		if trimmed == "*" || strings.HasSuffix(trimmed, ":*") || strings.HasSuffix(trimmed, "/*") {
			return true
		}
	}
	return false
}

func auditK8sJSONObject(source string, obj map[string]any) []cloudAuditFinding {
	rawYAMLApprox, _ := json.MarshalIndent(obj, "", "  ")
	kind := asString(obj["kind"])
	name := "unnamed"
	if meta, ok := obj["metadata"].(map[string]any); ok {
		name = firstNonEmptyAD(asString(meta["name"]), name)
	}
	res := kind + "/" + name
	var out []cloudAuditFinding
	text := string(rawYAMLApprox)
	if strings.Contains(text, `"privileged": true`) {
		out = append(out, cloudAuditFinding{
			Provider:    "kubernetes",
			RuleID:      "K8S-PRIVILEGED-CONTAINER",
			Severity:    "critical",
			Resource:    res,
			Summary:     fmt.Sprintf("%s runs a privileged container (`securityContext.privileged: true`)", res),
			Remediation: "Set `privileged: false`, `allowPrivilegeEscalation: false`, and drop all Linux capabilities (`drop: [\"ALL\"]`).",
			SourceFile:  source,
		})
	}
	if strings.Contains(text, `"/var/run/docker.sock"`) || strings.Contains(text, `"/run/containerd/containerd.sock"`) {
		out = append(out, cloudAuditFinding{
			Provider:    "kubernetes",
			RuleID:      "K8S-RUNTIME-SOCKET-MOUNT",
			Severity:    "critical",
			Resource:    res,
			Summary:     fmt.Sprintf("%s mounts the node container runtime socket into the pod", res),
			Remediation: "Remove hostPath container socket mounts and use rootless build/kaniko or Kubernetes API jobs instead.",
			SourceFile:  source,
		})
	}
	return out
}

func auditK8sYAMLDoc(source, doc string) []cloudAuditFinding {
	kind := "Manifest"
	if m := reYAMLKind.FindStringSubmatch(doc); len(m) == 2 {
		kind = m[1]
	}
	name := "default"
	if m := reYAMLName.FindStringSubmatch(doc); len(m) == 2 {
		name = m[1]
	}
	res := kind + "/" + name
	var out []cloudAuditFinding

	if reK8sPrivileged.MatchString(doc) {
		out = append(out, cloudAuditFinding{
			Provider:    "kubernetes",
			RuleID:      "K8S-PRIVILEGED-CONTAINER",
			Severity:    "critical",
			Resource:    res,
			Summary:     fmt.Sprintf("%s enables `privileged: true`, granting full host kernel and device capabilities", res),
			Remediation: "Disable `privileged`, set `allowPrivilegeEscalation: false`, and enforce Pod Security Standards (`restricted`).",
			SourceFile:  source,
		})
	}
	if reK8sHostPID.MatchString(doc) || reK8sHostNetwork.MatchString(doc) || reK8sHostIPC.MatchString(doc) {
		out = append(out, cloudAuditFinding{
			Provider:    "kubernetes",
			RuleID:      "K8S-HOST-NAMESPACE",
			Severity:    "high",
			Resource:    res,
			Summary:     fmt.Sprintf("%s shares host namespaces (hostPID / hostNetwork / hostIPC)", res),
			Remediation: "Isolate pod namespaces by removing hostPID, hostIPC, and hostNetwork unless required by a node-level CNI daemonset.",
			SourceFile:  source,
		})
	}
	if m := reK8sRuntimeSock.FindStringSubmatch(doc); len(m) == 2 {
		out = append(out, cloudAuditFinding{
			Provider:    "kubernetes",
			RuleID:      "K8S-SENSITIVE-HOSTPATH",
			Severity:    "critical",
			Resource:    res,
			Summary:     fmt.Sprintf("%s mounts sensitive node path %q via hostPath", res, m[1]),
			Evidence:    "hostPath.path=" + m[1],
			Remediation: "Eliminate hostPath mounts to container runtime sockets or root/etc directories and enforce read-only PersistentVolumeClaims.",
			SourceFile:  source,
		})
	}
	if m := reK8sSysAdminCap.FindStringSubmatch(doc); len(m) == 2 {
		out = append(out, cloudAuditFinding{
			Provider:    "kubernetes",
			RuleID:      "K8S-DANGEROUS-CAPABILITY",
			Severity:    "high",
			Resource:    res,
			Summary:     fmt.Sprintf("%s adds high-risk Linux capability %s", res, strings.ToUpper(m[1])),
			Remediation: "Drop ALL capabilities and grant only minimal non-breakout capabilities when strictly required.",
			SourceFile:  source,
		})
	}
	if (kind == "ClusterRole" || kind == "Role") && (reK8sWildcardVerbs.MatchString(doc) || reK8sSecretsAccess.MatchString(doc)) {
		sev := "high"
		if kind == "ClusterRole" && reK8sWildcardVerbs.MatchString(doc) {
			sev = "critical"
		}
		out = append(out, cloudAuditFinding{
			Provider:    "kubernetes",
			RuleID:      "K8S-RBAC-OVERPERMISSIVE",
			Severity:    sev,
			Resource:    res,
			Summary:     fmt.Sprintf("%s grants wildcard verbs or broad access to Kubernetes `secrets`", res),
			Remediation: "Scope RBAC roles to explicit resourceNames/namespaces and avoid cluster-wide `secrets` list/watch or wildcard verbs.",
			SourceFile:  source,
		})
	}
	return out
}

func auditTerraformState(source string, resources []any) []cloudAuditFinding {
	var out []cloudAuditFinding
	for _, item := range resources {
		res, ok := item.(map[string]any)
		if !ok {
			continue
		}
		resType := asString(res["type"])
		resName := asString(res["name"])
		addr := strings.Trim(resType+"."+resName, ".")
		if addr == "" {
			addr = "terraform_resource"
		}
		instances, _ := res["instances"].([]any)
		for idx, instRaw := range instances {
			inst, ok := instRaw.(map[string]any)
			if !ok {
				continue
			}
			attrs, _ := inst["attributes"].(map[string]any)
			if attrs == nil {
				attrs, _ = inst["attributes_flat"].(map[string]any)
			}
			if attrs == nil {
				continue
			}
			scanTFStateMap(source, fmt.Sprintf("%s[%d]", addr, idx), "", attrs, &out)
		}
	}
	return out
}

func scanTFStateMap(source, addr, prefix string, m map[string]any, out *[]cloudAuditFinding) {
	for k, v := range m {
		attrPath := k
		if prefix != "" {
			attrPath = prefix + "." + k
		}
		kl := strings.ToLower(k)
		switch val := v.(type) {
		case string:
			trimmed := strings.TrimSpace(val)
			if len(trimmed) < 6 {
				continue
			}
			for _, needle := range sensitiveTFStateKeys {
				if strings.Contains(kl, needle) && !strings.HasSuffix(kl, "_arn") && !strings.HasSuffix(kl, "_id") && !strings.HasSuffix(kl, "_name") {
					*out = append(*out, cloudAuditFinding{
						Provider:    "terraform",
						RuleID:      "TFSTATE-CLEARTEXT-SECRET",
						Severity:    "high",
						Resource:    addr,
						Summary:     fmt.Sprintf("Terraform state stores non-empty sensitive attribute %q in cleartext on %s", attrPath, addr),
						Evidence:    fmt.Sprintf("%s=%s", attrPath, maskSecretPreview(trimmed)),
						Remediation: "Store Terraform state in an encrypted remote backend with strict IAM access, rotate exposed credentials, and prefer ephemeral write-only secret references.",
						SourceFile:  source,
					})
					break
				}
			}
		case map[string]any:
			scanTFStateMap(source, addr, attrPath, val, out)
		case []any:
			for i, elem := range val {
				if sub, ok := elem.(map[string]any); ok {
					scanTFStateMap(source, addr, fmt.Sprintf("%s[%d]", attrPath, i), sub, out)
				}
			}
		}
	}
}
