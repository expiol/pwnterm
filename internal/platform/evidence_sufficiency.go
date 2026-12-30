package platform

import "strings"

// Claim types used by the evidence-sufficiency gate. They are intentionally
// coarse: the goal is to identify claims that require a control request or a
// verbatim quote, not to build a full vulnerability taxonomy.
const (
	ClaimTypeAuthz          = "authz"
	ClaimTypeAuthn          = "authn"
	ClaimTypeInjection      = "injection"
	ClaimTypeFileRead       = "file_read"
	ClaimTypeRCE            = "rce"
	ClaimTypeSSRF           = "ssrf"
	ClaimTypeInfoDisclosure = "info_disclosure"
	ClaimTypeMisconfig      = "misconfig"
	ClaimTypeOther          = "other"
)

// Proof levels are derived from trusted verification, never from model text.
const (
	ProofLevelNone            = "none"
	ProofLevelSingleEvidence  = "single_evidence"
	ProofLevelQuoteBound      = "quote_bound"
	ProofLevelControlBound    = "control_bound"
	ProofLevelQuoteAndControl = "quote_and_control"
)

// Operator adjudication verdicts used for evidence-quality metrics.
const (
	AdjudicationTruePositive      = "true_positive"
	AdjudicationTruePositiveExtra = "true_positive_extra"
	AdjudicationWeak              = "weak"
	AdjudicationDebatable         = "debatable"
	AdjudicationFalsePositive     = "false_positive"
	AdjudicationUnsupported       = "unsupported"
)

// Adjudications returns all operator adjudication verdicts in display order.
func Adjudications() []string {
	return []string{
		AdjudicationTruePositive,
		AdjudicationTruePositiveExtra,
		AdjudicationWeak,
		AdjudicationDebatable,
		AdjudicationFalsePositive,
		AdjudicationUnsupported,
	}
}

// NormalizeAdjudication maps common aliases onto canonical verdicts.
func NormalizeAdjudication(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true_positive", "tp", "true-positive", "valid":
		return AdjudicationTruePositive, true
	case "true_positive_extra", "tp_extra", "tp-extra", "extra":
		return AdjudicationTruePositiveExtra, true
	case "weak", "weak_evidence", "weak-evidence":
		return AdjudicationWeak, true
	case "debatable", "disputed":
		return AdjudicationDebatable, true
	case "false_positive", "fp", "false-positive", "invalid":
		return AdjudicationFalsePositive, true
	case "unsupported", "not_supported", "unsupported_but_quoted":
		return AdjudicationUnsupported, true
	default:
		return "", false
	}
}

// NormalizeClaimType maps common aliases onto the coarse claim taxonomy and
// reports whether the input was recognized. An empty value defaults to other.
func NormalizeClaimType(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "other", "generic", "unknown":
		return ClaimTypeOther, true
	case "authz", "authorization", "access_control", "bola", "idor", "bfla", "broken_access_control":
		return ClaimTypeAuthz, true
	case "authn", "authentication", "login", "session", "credential":
		return ClaimTypeAuthn, true
	case "injection", "xss", "sqli", "sql_injection", "command_injection", "prompt_injection":
		return ClaimTypeInjection, true
	case "file_read", "lfi", "path_traversal", "arbitrary_file_read", "file_disclosure":
		return ClaimTypeFileRead, true
	case "rce", "remote_code_execution", "code_execution":
		return ClaimTypeRCE, true
	case "ssrf", "server_side_request_forgery":
		return ClaimTypeSSRF, true
	case "info_disclosure", "information_disclosure", "info", "information_leak", "version_disclosure":
		return ClaimTypeInfoDisclosure, true
	case "misconfig", "misconfiguration", "configuration", "hardening":
		return ClaimTypeMisconfig, true
	default:
		return "", false
	}
}

// IsAuthzClaim reports whether the claim asserts an authorization boundary
// bypass (including BOLA/IDOR/BFLA). These claims need a control request and,
// for high/critical findings, bound control evidence.
func IsAuthzClaim(claimType string) bool {
	return claimType == ClaimTypeAuthz || claimType == ClaimTypeAuthn
}

// FindingRequiresQuote reports whether a finding must carry a verbatim quote
// from its bound evidence. All high/critical findings with an explicit claim
// type require one; a caller-supplied quote is always checked when present.
// Deterministic-oracle verification is a stronger proof and is exempted in
// findingTruth; legacy findings without a claim type keep the old behavior.
func FindingRequiresQuote(f Finding) bool {
	return strings.TrimSpace(f.ClaimType) != "" && (f.Severity == SeverityHigh || f.Severity == SeverityCritical)
}

// FindingRequiresControlEvidence reports whether a high/critical authorization
// claim must bind real control evidence (a baseline/negative/other-role
// request), not just a narrative control_request string.
func FindingRequiresControlEvidence(f Finding) bool {
	return IsAuthzClaim(f.ClaimType) && (f.Severity == SeverityHigh || f.Severity == SeverityCritical)
}
