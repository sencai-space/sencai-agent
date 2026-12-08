package patch

import "testing"

func TestAptSeverity(t *testing.T) {
	for field, want := range map[string]string{
		"libpam0g/oldstable-security":               "security",
		"krb5-locales/oldstable,oldstable-security": "security",
		"openssl/jammy-updates,jammy-security":      "security",
		"libfoo/jammy-infra-security":               "security",
		"libfoo/stretch/updates":                    "security",
		"curl/oldstable":                            "unknown",
		"libsecurity0/stable":                       "unknown",
		"security-tools/jammy-updates":              "unknown",
		"noslash":                                   "unknown",
	} {
		if got := aptSeverity(field); got != want {
			t.Errorf("%s: %s, want %s", field, got, want)
		}
	}
}
