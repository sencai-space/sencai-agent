package update

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// maxVersionLen bounds a target version string. Real versions are a few
// characters long; the cap only exists so a hostile value cannot be large.
const maxVersionLen = 64

// versionPattern is the ONLY shape of target version the updater accepts:
// vMAJOR.MINOR.PATCH with an optional prerelease, the "v" being optional
// (the admin UI hints at "0.2.0"). It is the same expression agent-gateway
// applies before it pushes update_available and release.yml applies to a
// tag.
//
// This is a path-safety rule before it is a format rule: targetVersion is
// concatenated into the download URL (<mirror>/<version>/<artifact>), so
// anything containing "/", "?", "#" or a ".." segment would let whoever
// controls the update_available frame (a compromised gateway, or a message
// injected on that channel) point the root-privileged updater at another
// object in the mirror, or at another host's path, before any signature is
// even looked at.
var versionPattern = regexp.MustCompile(`^v?([0-9]+)\.([0-9]+)\.([0-9]+)(?:-([0-9A-Za-z.]+))?$`)

// semver is a parsed release version. Build metadata ("+...") is not part of
// the accepted shape, so it is not represented.
type semver struct {
	major, minor, patch uint64
	pre                 []string // prerelease identifiers; nil = a normal release
}

// parseSemver parses v (with or without the leading "v"). ok is false for
// anything outside versionPattern, for numbers that overflow uint64 and for
// an empty prerelease identifier ("1.2.3-rc..1", "1.2.3-.x"), which a
// semantic-version ordering cannot place.
func parseSemver(v string) (semver, bool) {
	if len(v) > maxVersionLen {
		return semver{}, false
	}
	m := versionPattern.FindStringSubmatch(v)
	if m == nil {
		return semver{}, false
	}
	var out semver
	for i, dst := range []*uint64{&out.major, &out.minor, &out.patch} {
		n, err := strconv.ParseUint(m[i+1], 10, 64)
		if err != nil {
			return semver{}, false
		}
		*dst = n
	}
	if m[4] != "" {
		out.pre = strings.Split(m[4], ".")
		for _, id := range out.pre {
			if id == "" {
				return semver{}, false
			}
		}
	}
	return out, true
}

// ValidateTargetVersion returns nil when v may be used as the update target
// (see versionPattern). Every caller that feeds a version to the updater
// goes through CheckAndApply, which calls this before any network I/O.
func ValidateTargetVersion(v string) error {
	if _, ok := parseSemver(v); !ok {
		return fmt.Errorf("invalid target version %q: expected vMAJOR.MINOR.PATCH[-prerelease] (at most %d characters)", truncateForLog(v), maxVersionLen)
	}
	return nil
}

// truncateForLog keeps a hostile, possibly huge version string from flooding
// the log or the update_result frame.
func truncateForLog(s string) string {
	const max = 80
	if len(s) > max {
		return s[:max] + "..."
	}
	return s
}

// compareSemver orders a and b per semver.org section 11: -1 if a < b, 0 if
// equal, 1 if a > b. A prerelease sorts below the release it precedes.
func compareSemver(a, b semver) int {
	for _, p := range [][2]uint64{{a.major, b.major}, {a.minor, b.minor}, {a.patch, b.patch}} {
		if p[0] != p[1] {
			if p[0] < p[1] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(a.pre) == 0 && len(b.pre) == 0:
		return 0
	case len(a.pre) == 0:
		return 1
	case len(b.pre) == 0:
		return -1
	}
	for i := 0; i < len(a.pre) && i < len(b.pre); i++ {
		if c := comparePreIdentifier(a.pre[i], b.pre[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(a.pre) < len(b.pre):
		return -1
	case len(a.pre) > len(b.pre):
		return 1
	}
	return 0
}

func isNumeric(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

// comparePreIdentifier compares two prerelease identifiers: numeric ones
// numerically, alphanumeric ones lexically, numeric below alphanumeric.
func comparePreIdentifier(a, b string) int {
	an, bn := isNumeric(a), isNumeric(b)
	switch {
	case an && bn:
		// Compare by length after trimming leading zeros, then lexically:
		// correct for arbitrarily long digit strings without overflow.
		a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
		if len(a) != len(b) {
			if len(a) < len(b) {
				return -1
			}
			return 1
		}
		return strings.Compare(a, b)
	case an:
		return -1
	case bn:
		return 1
	}
	return strings.Compare(a, b)
}

// CompareVersions orders two release versions (-1, 0, 1). ok is false when either
// is not a valid release version (a development build such as "0.1.0-dev" is
// a valid prerelease; an arbitrary string is not).
func CompareVersions(a, b string) (cmp int, ok bool) {
	sa, oka := parseSemver(a)
	sb, okb := parseSemver(b)
	if !oka || !okb {
		return 0, false
	}
	return compareSemver(sa, sb), true
}
