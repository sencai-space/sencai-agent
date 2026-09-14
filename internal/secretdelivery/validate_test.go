package secretdelivery

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"
)

// TestHostListHashes pins every §3.3 list to the canonical hash the
// contract gives, and to its entry count. sencai-backend and the frontend
// pin the same hashes; an edit here that is not made there too fails this
// test on purpose.
func TestHostListHashes(t *testing.T) {
	cases := []struct {
		name  string
		list  []string
		count int
		hash  string
	}{
		{"file path hard denylist", filePathDenylist, 42, "dae1f3ecdb1844eaf8a3f86ef99609a5964a898112b6e63c6f875f77fcee1302"},
		{"unit denied exact", unitDeniedExact, 11, "aef2ba646373967339c8973868a561424cbab6c8312fb3ef09a2ecb8cc75107c"},
		{"unit denied prefixes", unitDeniedPrefixes, 4, "4434f204710b9e12bd292907b8579e31668496ca3eb7418b2efd413a99ec96de"},
		{"env name denied exact", envNameDeniedExact, 63, "b1144a3d9607fd5fba8a9f7ca46626f28828b5cb2b3fdace5170eed84d463845"},
		{"env name denied prefixes", envNameDeniedPrefixes, 8, "70612b7f3af13a1252de46b25a243f08bc2b2d3e7bc3055342a6b2542c4a7940"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if len(tc.list) != tc.count {
				t.Errorf("%d entries, want %d", len(tc.list), tc.count)
			}
			sorted := slices.Clone(tc.list)
			slices.Sort(sorted)
			if len(slices.Compact(sorted)) != len(tc.list) {
				t.Error("the list contains a duplicate entry (the canonical hash would hide it)")
			}
			if got := CanonicalListHash(tc.list); got != tc.hash {
				t.Errorf("canonical hash = %s, want %s", got, tc.hash)
			}
		})
	}

	// The contract states that no exact env entry is covered by a prefix
	// (v2 folded the PERL*/PYTHON*/RUBY* names into prefixes).
	for _, exact := range envNameDeniedExact {
		for _, p := range envNameDeniedPrefixes {
			if strings.HasPrefix(exact, p) {
				t.Errorf("exact env entry %s is already covered by prefix %s", exact, p)
			}
		}
	}
}

func TestCanonicalListHashDefinition(t *testing.T) {
	want := sha256.Sum256([]byte("a\nb"))
	if got := CanonicalListHash([]string{"b", "a", "b"}); got != hex.EncodeToString(want[:]) {
		t.Errorf("CanonicalListHash([b a b]) = %s, want sha256(\"a\\nb\")", got)
	}
	empty := sha256.Sum256(nil)
	if got := CanonicalListHash(nil); got != hex.EncodeToString(empty[:]) {
		t.Errorf("CanonicalListHash(nil) = %s, want sha256 of no bytes", got)
	}
	in := []string{"b", "a"}
	CanonicalListHash(in)
	if in[0] != "b" {
		t.Error("CanonicalListHash reordered its caller's slice")
	}
}

func TestValidDocumentID(t *testing.T) {
	for s, want := range map[string]bool{
		strings.Repeat("a", 24):          true,
		strings.Repeat("0", 32):          true,
		"k2x9" + strings.Repeat("a", 20): true,
		strings.Repeat("a", 23):          false,
		strings.Repeat("a", 33):          false,
		"A" + strings.Repeat("a", 23):    false,
		"a-" + strings.Repeat("a", 22):   false,
		"":                               false,
	} {
		if got := ValidDocumentID(s); got != want {
			t.Errorf("ValidDocumentID(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestValidateFilePath(t *testing.T) {
	sixteen := strings.Repeat("/a", 16)
	valid := []string{
		goldenFilePath,
		"/srv/my-app/config.json",
		"/a",
		"/var/lib/myapp/x@y+z=w,v:u_1.2",
		"/" + strings.Repeat("a", 254), // 255 bytes
		sixteen,
		"/x/.hidden",
		"/x/..y",
	}
	for _, p := range valid {
		if err := ValidateFilePath(p); err != nil {
			t.Errorf("ValidateFilePath(%q) = %v, want nil", p, err)
		}
	}
	invalid := map[string]string{
		"empty":                        "",
		"relative":                     "run/x",
		"root":                         "/",
		"dotdot traversal":             "/run/sencai-secrets/../etc/x",
		"double slash at start":        "//x",
		"double slash inside":          "/x//y",
		"trailing slash":               "/x/",
		"dot component":                "/x/./y",
		"trailing dot component":       "/x/.",
		"trailing dotdot component":    "/x/..",
		"only dotdot":                  "/..",
		"only dot":                     "/.",
		"trailing space":               "/x ",
		"inner space":                  "/x y",
		"NUL byte":                     "/x\x00y",
		"newline":                      "/x\n",
		"non-ASCII":                    "/café",
		"backslash":                    "/x\\y",
		"256 bytes":                    "/" + strings.Repeat("a", 255),
		"17 components":                strings.Repeat("/a", 17),
		"glob star":                    "/x/*",
		"shell substitution character": "/x/$y",
	}
	for name, p := range invalid {
		if err := ValidateFilePath(p); !errors.Is(err, ErrInvalidFilePath) {
			t.Errorf("%s: ValidateFilePath(%q) = %v, want ErrInvalidFilePath", name, p, err)
		}
	}
	if strings.Contains(ErrInvalidFilePath.Error(), "%") {
		t.Error("the path error text looks like a format string")
	}
}

func TestFilePathDenied(t *testing.T) {
	for _, e := range filePathDenylist {
		if strings.HasSuffix(e, "/") {
			dir := strings.TrimSuffix(e, "/")
			if got, denied := FilePathDenied(dir); !denied || got != e {
				t.Errorf("FilePathDenied(%q) = %q, %v; want %q, true (an entry ending in / denies itself)", dir, got, denied, e)
			}
			child := e + "child/file"
			if got, denied := FilePathDenied(child); !denied || got != e {
				t.Errorf("FilePathDenied(%q) = %q, %v; want %q, true (and everything below)", child, got, denied, e)
			}
			continue
		}
		if got, denied := FilePathDenied(e); !denied || got != e {
			t.Errorf("FilePathDenied(%q) = %q, %v; want %q, true", e, got, denied, e)
		}
		if _, denied := FilePathDenied(e + "x"); denied {
			t.Errorf("FilePathDenied(%q) denied a sibling of the exact entry %q", e+"x", e)
		}
	}
	for _, p := range []string{
		goldenFilePath,
		"/usrx/y",
		"/etc/sshd_config_backup",
		"/var/lib/sencai-agent2/x",
		"/var/lib/myapp/secret",
		"/srv/app/token",
		"/etc/myapp/secret",
		"/run/sencai-secrets/x",
	} {
		if entry, denied := FilePathDenied(p); denied {
			t.Errorf("FilePathDenied(%q) matched %q, want not denied", p, entry)
		}
	}
}

func TestPathStrictlyUnder(t *testing.T) {
	cases := []struct {
		path, prefix string
		want         bool
	}{
		{"/run/sencai-secrets/x", "/run/sencai-secrets/", true},
		{"/run/sencai-secrets/app/db-password", "/run/sencai-secrets/", true},
		{"/run/sencai-secrets", "/run/sencai-secrets/", false}, // the prefix itself is never a target
		{"/run/sencai-secrets2/x", "/run/sencai-secrets/", false},
		{"/run/x", "/run/sencai-secrets/", false},
		{"/run/sencai-secrets/x", "/run/sencai-secrets", false}, // a prefix without its trailing / is not a prefix
	}
	for _, tc := range cases {
		if got := PathStrictlyUnder(tc.path, tc.prefix); got != tc.want {
			t.Errorf("PathStrictlyUnder(%q, %q) = %v, want %v", tc.path, tc.prefix, got, tc.want)
		}
	}
}

func TestValidatePrefix(t *testing.T) {
	for _, p := range []string{
		"/run/sencai-secrets/",
		"/var/lib/myapp/",
		"/srv/myapp/",
		"/opt/app/secrets/",
		// Passes the §3.3 rules; the read-only mount check of the policy
		// parser (§5.2) is what refuses it under ProtectSystem=full.
		"/etc/myapp/",
	} {
		if err := ValidatePrefix(p); err != nil {
			t.Errorf("ValidatePrefix(%q) = %v, want nil", p, err)
		}
	}

	refused := map[string]string{
		"/":                    "",
		"no trailing slash":    "/run/x",
		"relative":             "run/x/",
		"double slash":         "/run//x/",
		"dot component":        "/run/./x/",
		"dotdot component":     "/run/x/../y/",
		"space":                "/run/x y/",
		"NUL":                  "/run/x\x00/",
		"parent of /etc/ssh/":  "/etc/",
		"parent of /run/...":   "/run/",
		"parent of /var/lib/…": "/var/lib/",
		"parent of everything": "/var/",
		"inside /usr/":         "/usr/local/",
		"equal to /etc/ssh/":   "/etc/ssh/",
		"inside /etc/ssh/":     "/etc/ssh/keys/",
		"exact entry as dir":   "/etc/passwd/",
		"inside exact entry":   "/etc/passwd/x/",
		"inside /root/":        "/root/app/",
		"equal to /proc/":      "/proc/",
		"agent's own state":    "/var/lib/sencai-agent/",
		"agent's own runtime":  "/run/sencai-agent/x/",
	}
	for name, p := range refused {
		if err := ValidatePrefix(p); err == nil {
			t.Errorf("%s: ValidatePrefix(%q) accepted it", name, p)
		}
	}

	// Every hard denylist entry conflicts, and a /-entry's parent does too.
	for _, e := range filePathDenylist {
		asPrefix := e
		if !strings.HasSuffix(e, "/") {
			asPrefix = e + "/"
		}
		if got, conflict := PrefixDenylistConflict(asPrefix); !conflict || got != e {
			t.Errorf("PrefixDenylistConflict(%q) = %q, %v; want %q, true", asPrefix, got, conflict, e)
		}
		parent := e[:strings.LastIndex(strings.TrimSuffix(e, "/"), "/")+1]
		if parent != "/" {
			if _, conflict := PrefixDenylistConflict(parent); !conflict {
				t.Errorf("PrefixDenylistConflict(%q) = false, but it is a parent of %q", parent, e)
			}
		}
	}

	err := ValidatePrefix("/etc/ssh/keys/")
	if err == nil || !strings.Contains(err.Error(), "/etc/ssh/") {
		t.Errorf("ValidatePrefix(/etc/ssh/keys/) = %v, want an error naming the /etc/ssh/ entry", err)
	}
	long := "/" + strings.Repeat("\x01", 200) + "/"
	if err := ValidatePrefix(long); err == nil || strings.Contains(err.Error(), "\x01") || len(err.Error()) > 255 {
		t.Errorf("ValidatePrefix(control characters) = %q, want a bounded error without raw control characters", err)
	}
}

func TestFileModeBits(t *testing.T) {
	for mode, bits := range map[string]uint32{"0400": 0o400, "0440": 0o440, "0600": 0o600, "0640": 0o640} {
		if got, ok := FileModeBits(mode); !ok || got != bits {
			t.Errorf("FileModeBits(%q) = %o, %v; want %o, true", mode, got, ok, bits)
		}
	}
	for _, mode := range []string{"", "600", "0644", "0700", "0444", "0400 ", "0o600", "1600", "384"} {
		if _, ok := FileModeBits(mode); ok {
			t.Errorf("FileModeBits(%q) accepted it", mode)
		}
	}
}

func TestValidOwnerOrGroup(t *testing.T) {
	for s, want := range map[string]bool{
		"root":                        true,
		"_svc":                        true,
		"www-data":                    true,
		"app_1":                       true,
		"a" + strings.Repeat("b", 31): true, // 32 characters
		"0":                           true,
		"65534":                       true,
		"4294967294":                  true,
		"a" + strings.Repeat("b", 32): false, // 33 characters
		"4294967295":                  false, // (uid_t)-1
		"9999999999":                  false,
		"12345678901":                 false,
		"Root":                        false,
		"1abc":                        false,
		"-x":                          false,
		"user.name":                   false,
		"a b":                         false,
		"":                            false,
		"root\n":                      false,
		"+1":                          false,
	} {
		if got := ValidOwnerOrGroup(s); got != want {
			t.Errorf("ValidOwnerOrGroup(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestUnitRules(t *testing.T) {
	for u, want := range map[string]bool{
		"app.service":      true,
		"a.service":        true,
		"my-app@1.service": true,
		"foo@.service":     true, // template form
		"x:y_z.service":    true,
		"A1.service":       true,
		"a" + strings.Repeat("b", 231) + ".service": true, // 240 bytes
		"a" + strings.Repeat("b", 232) + ".service": false,
		"app":                 false,
		"app.socket":          false,
		".service":            false,
		"-app.service":        false,
		"@app.service":        false,
		"app service.service": false,
		"app.service\n":       false,
		"app/x.service":       false,
		"app.service.d":       false,
	} {
		if got := ValidUnitName(u); got != want {
			t.Errorf("ValidUnitName(%q) = %v, want %v", u, got, want)
		}
	}

	for _, u := range unitDeniedExact {
		if !UnitDenied(u) {
			t.Errorf("UnitDenied(%q) = false", u)
		}
	}
	for _, u := range []string{"getty@tty1.service", "serial-getty@ttyS0.service", "systemd-journald.service", "user@1000.service", "getty@.service", "systemd-.service"} {
		if !UnitDenied(u) {
			t.Errorf("UnitDenied(%q) = false, want true (denied prefix)", u)
		}
	}
	for _, u := range []string{"app.service", "gettyx.service", "mysystemd-x.service", "sshd2.service", "ssh-agent.service", "users.service", "Sshd.service"} {
		if UnitDenied(u) {
			t.Errorf("UnitDenied(%q) = true, want false", u)
		}
	}
}

func TestUnitListMatches(t *testing.T) {
	cases := []struct {
		entry, unit string
		want        bool
	}{
		{"app.service", "app.service", true},
		{"app.service", "app2.service", false},
		{"foo@.service", "foo@bar.service", true},
		{"foo@.service", "foo@a.b-c.service", true},
		{"foo@.service", "foo@.service", true}, // equal
		{"foo@.service", "foobar.service", false},
		{"foo@.service", "foo@bar.socket", false},
		{"foo@.service", "xfoo@bar.service", false},
		{"foo@bar.service", "foo@baz.service", false}, // an instance entry is not a template
		{"foo.service", "foo@bar.service", false},
		{"foo@.service", "foo@", false},
	}
	for _, tc := range cases {
		if got := UnitListMatches(tc.entry, tc.unit); got != tc.want {
			t.Errorf("UnitListMatches(%q, %q) = %v, want %v", tc.entry, tc.unit, got, tc.want)
		}
	}
	if !UnitListContains([]string{"a.service", "foo@.service"}, "foo@x.service") {
		t.Error("UnitListContains missed a template match")
	}
	if UnitListContains(nil, "a.service") {
		t.Error("an empty list matched")
	}
}

func TestEnvNameRules(t *testing.T) {
	for n, want := range map[string]bool{
		"DB_PASSWORD":                  true,
		"_x":                           true,
		"a":                            true,
		"api_token2":                   true,
		"A" + strings.Repeat("B", 127): true, // 128 characters
		"A" + strings.Repeat("B", 128): false,
		"":                             false,
		"1A":                           false,
		"A-B":                          false,
		"A B":                          false,
		"A=B":                          false,
		"A\nB":                         false,
		"É":                            false,
	} {
		if got := ValidEnvName(n); got != want {
			t.Errorf("ValidEnvName(%q) = %v, want %v", n, got, want)
		}
	}

	for _, n := range envNameDeniedExact {
		if !EnvNameDenied(n) {
			t.Errorf("EnvNameDenied(%q) = false", n)
		}
	}
	for _, n := range []string{"LD_PRELOAD", "LD_LIBRARY_PATH", "PYTHONWARNINGS", "PYTHONPATH", "PERL5LIB", "PERL5OPT", "RUBYOPT", "RUBYLIB",
		"GIT_CONFIG_GLOBAL", "GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_PARAMETERS", "SYSTEMD_LOG_LEVEL", "DYLD_INSERT_LIBRARIES", "MALLOC_CHECK_"} {
		if !EnvNameDenied(n) {
			t.Errorf("EnvNameDenied(%q) = false, want true (denied prefix)", n)
		}
	}
	// Case-sensitive, exact names, and prefixes only at the start.
	for _, n := range []string{"DB_PASSWORD", "path", "Home", "HOMEPAGE_TOKEN", "GIT_TOKEN", "LDAP_PASSWORD", "MY_LD_PRELOAD", "PYTH", "ld_preload", "API_KEY"} {
		if EnvNameDenied(n) {
			t.Errorf("EnvNameDenied(%q) = true, want false", n)
		}
	}
}

func TestValidRestartPolicy(t *testing.T) {
	for s, want := range map[string]bool{"none": true, "try-restart": true, "": false, "restart": false, "TRY-RESTART": false, "try_restart": false} {
		if got := ValidRestartPolicy(s); got != want {
			t.Errorf("ValidRestartPolicy(%q) = %v, want %v", s, got, want)
		}
	}
}
