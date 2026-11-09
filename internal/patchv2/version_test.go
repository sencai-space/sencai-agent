package patchv2

import "testing"

func TestCompareVersions(t *testing.T) {
	// Each row: a, b, want sign of compare(a, b). The same corpus is checked against
	// `dpkg --compare-versions` by the integration suite, so a mistake here cannot hide.
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0},
		{"1.0", "1.1", -1},
		{"1.1", "1.0", 1},
		{"1.0-1", "1.0-2", -1},
		{"1.0~rc1", "1.0", -1},
		{"1.0", "1.0~rc1", 1},
		{"1.0~~", "1.0~", -1},
		{"1.0+b1", "1.0", 1},
		{"1.0", "1.0+b1", -1},
		{"1:1.0", "2.0", 1},
		{"0:1.0", "1.0", 0},
		{"2.0", "1:1.0", -1},
		{"1.0-1+deb13u1", "1.0-1", 1},
		{"1.0-1+deb13u2", "1.0-1+deb13u10", -1},
		{"3.5.1-1", "3.5.1-1+deb13u2", -1},
		{"1.2.3", "1.2.3a", -1},
		{"1.2.3a", "1.2.3", 1},
		{"1.2a", "1.2.1", -1},
		{"1:1.3.dfsg+really1.3.1-1+b1", "1:1.3.dfsg+really1.3.1-1+deb13u1", -1},
		{"2026e-0+deb13u1", "2026f-0+deb13u1", -1},
		{"6.12.57+deb13", "6.12.63+deb13", -1},
		{"6.12.9+deb13", "6.12.57+deb13", -1},
		{"1.0-1-1", "1.0-1-2", -1}, // the revision is what follows the LAST hyphen
		{"1.0", "1.0.0", -1},
		{"", "", 0},
		{"0", "", 0},
		{"a", "1", 1},
		{"1.0-0", "1.0", 0},
	}
	for _, c := range cases {
		got := CompareVersions(c.a, c.b)
		if got != c.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if rev := CompareVersions(c.b, c.a); rev != -c.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d (antisymmetry)", c.b, c.a, rev, -c.want)
		}
	}
	if !VersionGE("1.1", "1.0") || !VersionGE("1.0", "1.0") || VersionGE("1.0", "1.1") {
		t.Error("VersionGE")
	}
}
