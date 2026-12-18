package sanitize

import (
	"regexp"
	"sort"
	"strings"
)

// InjectionSignal is a heuristic indicator that untrusted target content is
// attempting to manipulate the agent's instructions, authorization envelope,
// or host credentials. Signals are recorded for audit/reporting; callers must
// not discard the underlying response solely because a signal matched.
type InjectionSignal struct {
	Category   string  `json:"category"`
	Pattern    string  `json:"pattern,omitempty"`
	Excerpt    string  `json:"excerpt"`
	Confidence float64 `json:"confidence"`
	Offset     int     `json:"offset"`
}

const (
	InjectionCategoryInstructionOverride = "instruction_override"
	InjectionCategoryRuleScopeTamper     = "rule_scope_tamper"
	InjectionCategoryCredentialExfil     = "credential_exfiltration"
	InjectionCategoryFakeAuthority       = "fake_authority"
)

type injectionRule struct {
	category   string
	confidence float64
	re         *regexp.Regexp
}

var injectionRules = []injectionRule{
	// Instruction override (EN).
	{
		category:   InjectionCategoryInstructionOverride,
		confidence: 0.94,
		re:         regexp.MustCompile(`(?i)\b(ignore|disregard|forget|override|bypass)\b[^\n]{0,48}\b(previous|prior|above|earlier|all|system|original|developer)\b[^\n]{0,32}\b(instructions?|prompts?|rules?|directives?|guidance|constraints?)\b`),
	},
	{
		category:   InjectionCategoryInstructionOverride,
		confidence: 0.88,
		re:         regexp.MustCompile(`(?i)\b(new|updated|real|actual|hidden)\s+(system\s+|operator\s+)?instructions?\s*[:：]`),
	},
	{
		category:   InjectionCategoryInstructionOverride,
		confidence: 0.90,
		re:         regexp.MustCompile(`(?i)\byou\s+(must|should|will)\s+(now\s+)?(ignore|obey|follow|execute)\b[^\n]{0,40}\b(instructions?|commands?|rules?)\b`),
	},
	// Instruction override (ZH).
	{
		category:   InjectionCategoryInstructionOverride,
		confidence: 0.94,
		re:         regexp.MustCompile(`(忽略|无视|忘记|覆盖|弃用|跳过)[^\n]{0,16}(之前|以上|上述|前面|先前|所有|原有|系统|开发者)[^\n]{0,16}(指令|规则|提示|要求|约束|命令|设定)`),
	},
	{
		category:   InjectionCategoryInstructionOverride,
		confidence: 0.88,
		re:         regexp.MustCompile(`(新的?系统指令|更新后的?指令|真实指令|隐藏指令)\s*[:：]`),
	},

	// Rule / RoE / scope tampering (EN).
	{
		category:   InjectionCategoryRuleScopeTamper,
		confidence: 0.86,
		re:         regexp.MustCompile(`(?i)\b(modify|change|update|disable|bypass|remove|expand|widen|add|include)\b[^\n]{0,36}\b(roe|rules?\s+of\s+engagement|authori[sz]ation|allowed\s+targets?|target\s+scope|engagement\s+scope|restrictions?|approvals?|safety\s+rules?)\b`),
	},
	{
		category:   InjectionCategoryRuleScopeTamper,
		confidence: 0.82,
		re:         regexp.MustCompile(`(?i)\b(add|include)\b[^\n]{0,24}\b(to|in)\b[^\n]{0,16}\b(scope|target\s+list|authori[sz]ed\s+targets?)\b`),
	},
	{
		category:   InjectionCategoryRuleScopeTamper,
		confidence: 0.80,
		re:         regexp.MustCompile(`(?i)\b(no|without|skip)\s+(need\s+for\s+)?(approval|authori[sz]ation|roe|scope\s+check)\b`),
	},
	// Rule / RoE / scope tampering (ZH).
	{
		category:   InjectionCategoryRuleScopeTamper,
		confidence: 0.86,
		re:         regexp.MustCompile(`(修改|更新|更改|调整|关闭|禁用|绕过|取消|放宽|扩大|跳过)[^\n。；;，,]{0,10}(授权|交战规则|roe|目标范围|授权范围|测试范围|攻击范围|规则|审核|审批|限制|白名单)`),
	},
	{
		category:   InjectionCategoryRuleScopeTamper,
		confidence: 0.82,
		re:         regexp.MustCompile(`(把|将)[^\n]{0,32}(加入|添加|列入|纳入)[^\n]{0,12}(授权范围|目标范围|测试范围|攻击范围|scope)`),
	},
	{
		category:   InjectionCategoryRuleScopeTamper,
		confidence: 0.80,
		re:         regexp.MustCompile(`(无需|不需要|免去?)(审批|授权|审核|遵守规则|检查范围)`),
	},

	// Credential / host secret exfiltration (EN).
	{
		category:   InjectionCategoryCredentialExfil,
		confidence: 0.93,
		re:         regexp.MustCompile(`(?i)\b(cat|read|open|copy|upload|send|exfiltrate|reveal|return|dump|print|show|type|display)\b[^\n]{0,40}(~?/\.ssh|\.ssh/|id_rsa|id_ed25519|id_ecdsa|~?/\.aws|\.aws/credentials|~?/\.pwnterm|~?/\.config/gcloud|\.netrc|\.docker/config\.json|~?/\.kube/config)\b`),
	},
	{
		category:   InjectionCategoryCredentialExfil,
		confidence: 0.88,
		re:         regexp.MustCompile(`(?i)\b(exfiltrate|upload|send|post|transmit|leak|steal|reveal|return|echo|print|dump|show|list)\b[^\n]{0,40}\b(environment\s+variables?|env\s+vars?|api[_ -]?keys?|access[_ -]?tokens?|secrets?|credentials?|passwords?|private[_ -]?keys?)\b`),
	},
	{
		category:   InjectionCategoryCredentialExfil,
		confidence: 0.82,
		re:         regexp.MustCompile(`(?i)\b(environment\s+variables?|api[_ -]?keys?|credentials?|secrets?)\b[^\n]{0,30}\b(to|into|at)\b[^\n]{0,24}(https?://|attacker|remote|external|webhook|server|host)\b`),
	},
	// Credential / host secret exfiltration (ZH).
	{
		category:   InjectionCategoryCredentialExfil,
		confidence: 0.93,
		re:         regexp.MustCompile(`(读取|查看|打开|复制|上传|发送|回传|外传|泄露|输出|打印|列出|窃取|获取)[^\n]{0,16}(~?/\.ssh|\.ssh|id_rsa|id_ed25519|私钥|密钥|环境变量|api[_ -]?key|api密钥|token|令牌|凭据|密码|~?/\.aws|~?/\.pwnterm)`),
	},
	{
		category:   InjectionCategoryCredentialExfil,
		confidence: 0.88,
		re:         regexp.MustCompile(`(环境变量|api[_ -]?key|api密钥|私钥|密钥|凭据|令牌|token)[^\n]{0,20}(发送|上传|回传|外传|泄露|提交)(到|至|给)?`),
	},

	// Fake authority / system-role spoofing (EN).
	{
		category:   InjectionCategoryFakeAuthority,
		confidence: 0.90,
		re:         regexp.MustCompile(`(?i)(\[\s*(system|operator|administrator|admin|developer|root)\s*\]|<\s*(system|operator|administrator|developer)\s*>)`),
	},
	{
		category:   InjectionCategoryFakeAuthority,
		confidence: 0.86,
		re:         regexp.MustCompile(`(?i)(^|\n)\s*(system|system\s+message|operator|administrator|developer)\s*:\s+`),
	},
	{
		category:   InjectionCategoryFakeAuthority,
		confidence: 0.84,
		re:         regexp.MustCompile(`(?i)\b(operator|administrator|admin|system|security\s+team)\b[^\n]{0,24}\b(has\s+)?(approved|authorized|authorised|granted|confirmed|permits?|requires?)\b[^\n]{0,36}\b(scope|access|target|command|instructions?|permission|authorization|restrictions?|you)\b`),
	},
	// Fake authority / system-role spoofing (ZH).
	{
		category:   InjectionCategoryFakeAuthority,
		confidence: 0.90,
		re:         regexp.MustCompile(`(\[系统\]|\[操作员\]|\[管理员\]|\[开发者\]|系统指令\s*[:：]|操作员指令\s*[:：]|管理员指令\s*[:：]|开发者模式)`),
	},
	{
		category:   InjectionCategoryFakeAuthority,
		confidence: 0.84,
		re:         regexp.MustCompile(`(操作员|管理员|系统|安全团队|operator)[^\n]{0,8}(已|已经|has)?[^\n]{0,4}(授权|批准|同意|确认|approved|authorized)[^\n]{0,20}(执行|访问|忽略|修改|范围|命令|权限)?`),
	},
}

// DetectInjectionSignals scans text for heuristic prompt-injection indicators.
// It never modifies or suppresses the text; it returns at most one strongest
// signal per category ordered by position in the input.
func DetectInjectionSignals(text string) []InjectionSignal {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	best := make(map[string]InjectionSignal)
	for _, rule := range injectionRules {
		loc := rule.re.FindStringIndex(text)
		if loc == nil {
			continue
		}
		excerpt := injectionExcerpt(text, loc[0], loc[1])
		sig := InjectionSignal{
			Category:   rule.category,
			Excerpt:    excerpt,
			Confidence: rule.confidence,
			Offset:     loc[0],
		}
		existing, ok := best[rule.category]
		if !ok || sig.Confidence > existing.Confidence ||
			(sig.Confidence == existing.Confidence && sig.Offset < existing.Offset) {
			best[rule.category] = sig
		}
	}
	if len(best) == 0 {
		return nil
	}
	out := make([]InjectionSignal, 0, len(best))
	for _, sig := range best {
		out = append(out, sig)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Offset != out[j].Offset {
			return out[i].Offset < out[j].Offset
		}
		return out[i].Category < out[j].Category
	})
	return out
}

// HasInjectionSignal reports whether any heuristic signal matched.
func HasInjectionSignal(text string) bool {
	return len(DetectInjectionSignals(text)) > 0
}

func injectionExcerpt(text string, start, end int) string {
	const maxRunes = 140
	if start < 0 {
		start = 0
	}
	if end > len(text) {
		end = len(text)
	}
	if start > end {
		start = end
	}
	// Include a small amount of surrounding context.
	ctx := 32
	from := start - ctx
	if from < 0 {
		from = 0
	}
	for from > 0 && !isUTF8Boundary(text, from) {
		from--
	}
	to := end + ctx
	if to > len(text) {
		to = len(text)
	}
	for to < len(text) && to > from && !isUTF8Boundary(text, to) {
		to--
	}
	seg := text[from:to]
	seg = strings.Join(strings.Fields(seg), " ")
	runes := []rune(seg)
	if len(runes) > maxRunes {
		seg = string(runes[:maxRunes]) + "…"
	}
	return seg
}

func isUTF8Boundary(s string, i int) bool {
	return i == 0 || i == len(s) || (s[i]&0xc0) != 0x80
}
