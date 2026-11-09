package patchv2

import "strings"

// CompareVersions compares two Debian package versions the way dpkg does
// (`dpkg --compare-versions`, Debian Policy 5.6.12): epoch, then upstream version, then
// Debian revision, each compared with the alternating non-digit/digit rule where '~'
// sorts before everything including the end of the string. It returns -1, 0 or 1.
//
// It is implemented in Go so the verdict logic is unit-testable on a machine without dpkg
// (the toolchain container is Alpine) and does not fork a process per comparison. The
// integration suite runs a corpus through the real `dpkg --compare-versions` in a
// Debian 13 container and fails on any difference.
func CompareVersions(a, b string) int {
	ea, ua, ra := splitVersion(a)
	eb, ub, rb := splitVersion(b)
	if c := compareNumeric(ea, eb); c != 0 {
		return c
	}
	if c := compareFragment(ua, ub); c != 0 {
		return c
	}
	return compareFragment(ra, rb)
}

// VersionGE reports a >= b.
func VersionGE(a, b string) bool { return CompareVersions(a, b) >= 0 }

func splitVersion(v string) (epoch, upstream, revision string) {
	v = strings.TrimSpace(v)
	if i := strings.IndexByte(v, ':'); i >= 0 {
		epoch, v = v[:i], v[i+1:]
	}
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		upstream, revision = v[:i], v[i+1:]
	} else {
		upstream = v
	}
	if epoch == "" {
		epoch = "0"
	}
	return
}

func compareNumeric(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	switch {
	case len(a) != len(b):
		if len(a) < len(b) {
			return -1
		}
		return 1
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlpha(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }

// order is dpkg's character weight (verrevcmp in dpkg's lib/dpkg/version.c): a digit and the
// end of the string weigh 0, '~' sorts before everything, letters sort before every other
// character.
func order(c byte) int {
	switch {
	case c == 0 || isDigit(c):
		return 0
	case isAlpha(c):
		return int(c)
	case c == '~':
		return -1
	}
	return int(c) + 256
}

func at(s string, i int) byte {
	if i < len(s) {
		return s[i]
	}
	return 0
}

// compareFragment is dpkg's verrevcmp: alternating non-digit and digit runs.
func compareFragment(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for (i < len(a) && !isDigit(a[i])) || (j < len(b) && !isDigit(b[j])) {
			ac, bc := order(at(a, i)), order(at(b, j))
			if ac != bc {
				if ac < bc {
					return -1
				}
				return 1
			}
			i++
			j++
		}
		for at(a, i) == '0' {
			i++
		}
		for at(b, j) == '0' {
			j++
		}
		firstDiff := 0
		for isDigit(at(a, i)) && isDigit(at(b, j)) {
			if firstDiff == 0 {
				firstDiff = int(a[i]) - int(b[j])
			}
			i++
			j++
		}
		if isDigit(at(a, i)) {
			return 1
		}
		if isDigit(at(b, j)) {
			return -1
		}
		if firstDiff != 0 {
			if firstDiff < 0 {
				return -1
			}
			return 1
		}
	}
	return 0
}
