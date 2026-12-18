package contextbudget

import "testing"

func TestParseTokens(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want int
	}{
		{"300000", 300000},
		{"300k", 300000},
		{"300K", 300000},
		{"1m", 1000000},
		{"1.5m", 1500000},
		{"1,048,576", 1048576},
		{" 64k ", 64000},
	} {
		got, err := ParseTokens(tc.raw)
		if err != nil || got != tc.want {
			t.Fatalf("ParseTokens(%q) = %d, %v; want %d", tc.raw, got, err, tc.want)
		}
	}
	for _, bad := range []string{"", "0", "-1", "abc", "1.2.3m", "300x"} {
		if _, err := ParseTokens(bad); err == nil {
			t.Fatalf("ParseTokens(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestResolveScalesSmallAndKeepsLargeWindows(t *testing.T) {
	large := Resolve(300000, 0, 0)
	if large.Window != 300000 || large.Reserve != DefaultReserveTokens || large.KeepRecent != DefaultKeepRecentTokens || large.Limit != 300000-DefaultReserveTokens {
		t.Fatalf("large budget = %+v", large)
	}
	million := Resolve(1048576, 16384, 20000)
	if million.Limit != 1048576-16384 {
		t.Fatalf("million budget = %+v", million)
	}
	local := Resolve(32768, DefaultReserveTokens, DefaultKeepRecentTokens)
	if local.Reserve >= 16384 || local.KeepRecent > (local.Window-local.Reserve)/2 {
		t.Fatalf("small-window clamps not applied: %+v", local)
	}
	tiny := Resolve(2048, 16384, 20000)
	if tiny.Reserve >= tiny.Window || tiny.Limit <= 0 || tiny.KeepRecent <= 0 {
		t.Fatalf("tiny window not normalized: %+v", tiny)
	}
}

func TestFormatTokens(t *testing.T) {
	if got := FormatTokens(1048576); got != "1,048,576" {
		t.Fatalf("FormatTokens = %q", got)
	}
	if got := FormatTokens(999); got != "999" {
		t.Fatalf("FormatTokens = %q", got)
	}
}
