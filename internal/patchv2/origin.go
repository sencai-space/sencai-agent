package patchv2

import "strings"

// IsSecurity reports whether any of the origin tokens of an `Inst` line names a security
// archive. The token has the form `Label:Version/Archive` (`Debian-Security:13/stable-security`,
// `Ubuntu:24.04/noble-security`; captured in testdata/): the archive is what follows the last
// '/', or what follows the ':' when there is no '/' (a flat repository). It is security when
// it is `security` or `updates` (the two exact names fix-design 8.4 lists) or ends in
// `-security`. A suffix match on `-updates` is NOT accepted: `Debian:13-updates/stable-updates`
// and `Ubuntu:24.04/noble-updates` are ordinary update archives with no security claim, and
// origin=security_only exists to keep exactly those out.
func IsSecurity(origins []string) bool {
	for _, o := range origins {
		if a := archiveOf(o); a == "security" || a == "updates" || strings.HasSuffix(a, "-security") {
			return true
		}
	}
	return false
}

func archiveOf(origin string) string {
	if i := strings.LastIndexByte(origin, '/'); i >= 0 {
		return origin[i+1:]
	}
	if i := strings.IndexByte(origin, ':'); i >= 0 {
		return origin[i+1:]
	}
	return origin
}
