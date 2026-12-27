package verify

import (
	"math"
	"testing"
)

func TestParseCVSS31OfficialVectors(t *testing.T) {
	cases := []struct {
		name     string
		vector   string
		want     float64
		severity string
		norm     string
	}{
		{
			name:     "critical_unauth_rce",
			vector:   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			want:     9.8,
			severity: "critical",
			norm:     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		},
		{
			name:     "critical_scope_changed_max",
			vector:   "av:n/ac:l/pr:n/ui:n/s:c/c:h/i:h/a:h",
			want:     10.0,
			severity: "critical",
			norm:     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
		},
		{
			name:     "medium_bola_read",
			vector:   "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
			want:     6.5,
			severity: "medium",
			norm:     "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
		},
		{
			name:     "medium_stored_xss_scope_changed",
			vector:   "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
			want:     5.4,
			severity: "medium",
			norm:     "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
		},
		{
			name:     "high_scope_changed_high_ac_ui",
			vector:   "CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:H/A:H",
			want:     8.3,
			severity: "high",
			norm:     "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:H/A:H",
		},
		{
			name:     "low_local_info_leak",
			vector:   "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N",
			want:     1.8,
			severity: "low",
			norm:     "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N",
		},
		{
			name:     "zero_impact_maps_to_info",
			vector:   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
			want:     0.0,
			severity: "info",
			norm:     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			score, sev, norm, err := ParseCVSS31(tc.vector)
			if err != nil {
				t.Fatalf("ParseCVSS31(%q) error = %v", tc.vector, err)
			}
			if math.Abs(score-tc.want) > 1e-9 {
				t.Fatalf("score = %.2f, want %.2f", score, tc.want)
			}
			if sev != tc.severity {
				t.Fatalf("severity = %q, want %q", sev, tc.severity)
			}
			if norm != tc.norm {
				t.Fatalf("normalized = %q, want %q", norm, tc.norm)
			}
		})
	}
}

func TestParseCVSS31RejectsMalformedVectors(t *testing.T) {
	bad := []string{
		"",
		"CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",          // missing A
		"CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", // duplicate AV
		"CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",      // invalid AV
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P",  // non-base metric
		"CVSS:3.1/AV:N//AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",     // empty segment
	}
	for _, vec := range bad {
		if _, _, _, err := ParseCVSS31(vec); err == nil {
			t.Errorf("ParseCVSS31(%q) succeeded, expected error", vec)
		}
	}
}

func TestReviewFindingCVSSAndEpistemics(t *testing.T) {
	in := completeFinding()
	in.Severity = "critical"
	in.CVSSVector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N" // 6.5 medium
	in.RequireEpistemics = true

	res := ReviewFinding(in)
	if res.Verdict != ReviewNeedsEvidence {
		t.Fatalf("verdict = %s, want needs_evidence; issues=%+v", res.Verdict, res.Issues)
	}
	if !hasRule(res, "cvss_severity_mismatch") {
		t.Fatalf("expected cvss_severity_mismatch, got %+v", res.Issues)
	}
	if !hasRule(res, "missing_counterevidence") {
		t.Fatalf("expected missing_counterevidence, got %+v", res.Issues)
	}

	in.Severity = "medium"
	in.Counterevidence = []string{"Nonexistent order id 999999 returned 404 Not Found with user_b token"}
	in.Assumptions = []string{"user_a and user_b belong to distinct tenants"}
	res2 := ReviewFinding(in)
	if res2.Verdict != ReviewUpheld {
		t.Fatalf("verdict = %s, want upheld; issues=%+v", res2.Verdict, res2.Issues)
	}

	in.CVSSVector = "CVSS:3.1/AV:INVALID"
	res3 := ReviewFinding(in)
	if !hasRule(res3, "invalid_cvss_vector") {
		t.Fatalf("expected invalid_cvss_vector, got %+v", res3.Issues)
	}
}
