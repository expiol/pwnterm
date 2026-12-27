package verify

import (
	"fmt"
	"math"
	"strings"
)

var (
	cvssAVWeights = map[string]float64{
		"N": 0.85,
		"A": 0.62,
		"L": 0.55,
		"P": 0.20,
	}
	cvssACWeights = map[string]float64{
		"L": 0.77,
		"H": 0.44,
	}
	cvssUIWeights = map[string]float64{
		"N": 0.85,
		"R": 0.62,
	}
	cvssPRUnchangedWeights = map[string]float64{
		"N": 0.85,
		"L": 0.62,
		"H": 0.27,
	}
	cvssPRChangedWeights = map[string]float64{
		"N": 0.85,
		"L": 0.68,
		"H": 0.50,
	}
	cvssCIAWeights = map[string]float64{
		"N": 0.00,
		"L": 0.22,
		"H": 0.56,
	}
	cvssBaseMetricOrder = []string{"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
)

// ParseCVSS31 parses and evaluates an 8-metric CVSS v3.1 (or v3.0-prefixed) Base
// vector according to the FIRST CVSS v3.1 specification (including Appendix A
// integer-scaled RoundUp), returning the numeric score (0.0..10.0), PwnTerm's
// canonical lowercase severity ("info", "low", "medium", "high", "critical"),
// and the canonicalized "CVSS:3.1/AV:.../A:..." vector string.
func ParseCVSS31(vector string) (score float64, severity string, normalized string, err error) {
	raw := strings.TrimSpace(vector)
	if raw == "" {
		return 0, "", "", fmt.Errorf("cvss vector is empty")
	}
	upper := strings.ToUpper(raw)
	switch {
	case strings.HasPrefix(upper, "CVSS:3.1/"):
		upper = strings.TrimPrefix(upper, "CVSS:3.1/")
	case strings.HasPrefix(upper, "CVSS:3.0/"):
		upper = strings.TrimPrefix(upper, "CVSS:3.0/")
	case strings.HasPrefix(upper, "CVSS:"):
		return 0, "", "", fmt.Errorf("unsupported CVSS version prefix in %q (expected CVSS:3.1/)", vector)
	}

	parts := strings.Split(upper, "/")
	metrics := make(map[string]string, 8)
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return 0, "", "", fmt.Errorf("malformed empty segment in CVSS vector %q", vector)
		}
		k, v, ok := strings.Cut(part, ":")
		if !ok || k == "" || v == "" {
			return 0, "", "", fmt.Errorf("malformed metric %q in CVSS vector %q", part, vector)
		}
		if _, dup := metrics[k]; dup {
			return 0, "", "", fmt.Errorf("duplicate metric %q in CVSS vector %q", k, vector)
		}
		switch k {
		case "AV", "AC", "PR", "UI", "S", "C", "I", "A":
			metrics[k] = v
		default:
			return 0, "", "", fmt.Errorf("unsupported or non-base CVSS metric %q in %q", k, vector)
		}
	}

	for _, req := range cvssBaseMetricOrder {
		if _, ok := metrics[req]; !ok {
			return 0, "", "", fmt.Errorf("missing required base metric %q in CVSS vector %q", req, vector)
		}
	}

	av, ok := cvssAVWeights[metrics["AV"]]
	if !ok {
		return 0, "", "", fmt.Errorf("invalid AV value %q", metrics["AV"])
	}
	ac, ok := cvssACWeights[metrics["AC"]]
	if !ok {
		return 0, "", "", fmt.Errorf("invalid AC value %q", metrics["AC"])
	}
	ui, ok := cvssUIWeights[metrics["UI"]]
	if !ok {
		return 0, "", "", fmt.Errorf("invalid UI value %q", metrics["UI"])
	}
	scopeVal := metrics["S"]
	if scopeVal != "U" && scopeVal != "C" {
		return 0, "", "", fmt.Errorf("invalid S value %q", scopeVal)
	}
	var pr float64
	if scopeVal == "C" {
		pr, ok = cvssPRChangedWeights[metrics["PR"]]
	} else {
		pr, ok = cvssPRUnchangedWeights[metrics["PR"]]
	}
	if !ok {
		return 0, "", "", fmt.Errorf("invalid PR value %q", metrics["PR"])
	}
	cWeight, ok := cvssCIAWeights[metrics["C"]]
	if !ok {
		return 0, "", "", fmt.Errorf("invalid C value %q", metrics["C"])
	}
	iWeight, ok := cvssCIAWeights[metrics["I"]]
	if !ok {
		return 0, "", "", fmt.Errorf("invalid I value %q", metrics["I"])
	}
	aWeight, ok := cvssCIAWeights[metrics["A"]]
	if !ok {
		return 0, "", "", fmt.Errorf("invalid A value %q", metrics["A"])
	}

	iss := 1.0 - ((1.0 - cWeight) * (1.0 - iWeight) * (1.0 - aWeight))
	var impact float64
	if scopeVal == "U" {
		impact = 6.42 * iss
	} else {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	exploitability := 8.22 * av * ac * pr * ui

	if impact <= 0 {
		score = 0.0
	} else if scopeVal == "U" {
		score = cvssRoundUp(math.Min(impact+exploitability, 10.0))
	} else {
		score = cvssRoundUp(math.Min(1.08*(impact+exploitability), 10.0))
	}

	severity = CVSS31Severity(score)
	var b strings.Builder
	b.WriteString("CVSS:3.1")
	for _, k := range cvssBaseMetricOrder {
		b.WriteByte('/')
		b.WriteString(k)
		b.WriteByte(':')
		b.WriteString(metrics[k])
	}
	return score, severity, b.String(), nil
}

// CVSS31Severity maps a CVSS v3.1 Base score (0.0..10.0) to PwnTerm's canonical
// lowercase severity bucket ("info" for 0.0, "low", "medium", "high", "critical").
func CVSS31Severity(score float64) string {
	switch {
	case score >= 9.0:
		return "critical"
	case score >= 7.0:
		return "high"
	case score >= 4.0:
		return "medium"
	case score > 0.0:
		return "low"
	default:
		return "info"
	}
}

// cvssRoundUp implements FIRST CVSS v3.1 Appendix A RoundUp using integer
// scaling by 100,000 to avoid IEEE-754 binary floating-point rounding drift.
func cvssRoundUp(input float64) float64 {
	intInput := int64(math.Round(input * 100000.0))
	if intInput%10000 == 0 {
		return float64(intInput) / 100000.0
	}
	return (math.Floor(float64(intInput)/10000.0) + 1.0) / 10.0
}
