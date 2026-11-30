package shell

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const subA = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"

func TestParsePolicyGood(t *testing.T) {
	p, err := ParsePolicy([]byte(`
enabled: true
users:
  "jan.pajic@sencai.space": jpajic
  "` + subA + `": jpajic
  bob@example.com: bob
allow_root: false
max_sessions: 3
max_session_seconds: 3600
idle_seconds: 600
`))
	if err != nil {
		t.Fatal(err)
	}
	if !p.Enabled || p.AllowRoot || p.MaxSessions != 3 || p.MaxSessionSeconds != 3600 || p.IdleSeconds != 600 || len(p.Users) != 3 {
		t.Fatalf("%+v", p)
	}
}

func TestParsePolicyDefaultsAndEmpty(t *testing.T) {
	for _, in := range []string{"", "# only a comment\n", "---\n", "enabled: false\n"} {
		p, err := ParsePolicy([]byte(in))
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if p.Enabled || p.MaxSessions != DefaultMaxSessions || p.MaxSessionSeconds != DefaultMaxSessionSeconds || p.IdleSeconds != DefaultIdleSeconds || p.Users == nil {
			t.Fatalf("%q: %+v", in, p)
		}
	}
	// The skeleton shapes install.sh writes.
	for _, in := range []string{"enabled: true\nusers:\n", "enabled: true\nusers: {}\n", "enabled: true\nusers: ~\n"} {
		p, err := ParsePolicy([]byte(in))
		if err != nil || !p.Enabled || len(p.Users) != 0 {
			t.Fatalf("%q: %+v %v", in, p, err)
		}
	}
}

// Everything that is not exactly the documented language fails closed: the file counts as disabled.
func TestParsePolicyRefuses(t *testing.T) {
	cases := map[string]string{
		"unknown key":               "enabled: true\nuser: x\n",
		"duplicate key":             "enabled: true\nenabled: false\n",
		"duplicate users key":       "users:\n  a@b.cz: x\n  a@b.cz: y\n",
		"bool as yes":               "enabled: yes\n",
		"bool as on":                "enabled: on\n",
		"bool as string":            "enabled: \"true\"\n",
		"bool as int":               "enabled: 1\n",
		"allow_root as string":      "allow_root: \"false\"\n",
		"int as string":             "max_sessions: \"2\"\n",
		"int as float":              "max_sessions: 2.0\n",
		"int hex":                   "max_sessions: 0x2\n",
		"int leading zero":          "max_sessions: 02\n",
		"int negative":              "max_sessions: -1\n",
		"sessions zero":             "max_sessions: 0\n",
		"sessions too many":         "max_sessions: 9\n",
		"seconds too short":         "max_session_seconds: 59\n",
		"seconds too long":          "max_session_seconds: 28801\n",
		"idle too short":            "idle_seconds: 59\n",
		"idle too long":             "idle_seconds: 3601\n",
		"users as list":             "users:\n  - a@b.cz\n",
		"users as string":           "users: root\n",
		"upper case email":          "users:\n  Alice@Example.com: alice\n",
		"key is not an address":     "users:\n  alice: alice\n",
		"key is an upper case uuid": "users:\n  0A1B2C3D-4E5F-4A6B-8C7D-9E0F1A2B3C4D: a\n",
		"account with a slash":      "users:\n  a@b.cz: ../x\n",
		"account upper case":        "users:\n  a@b.cz: Alice\n",
		"account empty":             "users:\n  a@b.cz: \"\"\n",
		"account is a number":       "users:\n  a@b.cz: 1000\n",
		"account null":              "users:\n  a@b.cz: ~\n",
		"account list":              "users:\n  a@b.cz: [a]\n",
		"alias":                     "x: &a true\nenabled: *a\n",
		"anchor":                    "enabled: &a true\n",
		"two documents":             "enabled: true\n---\nenabled: false\n",
		"root is a list":            "- enabled\n",
		"root is a scalar":          "enabled\n",
		"not yaml":                  "enabled: [\n",
		"non string key":            "1: true\n",
		"null enabled":              "enabled: ~\n",
		"too large":                 "# " + strings.Repeat("x", MaxPolicyFileBytes) + "\n",
		"tab in the wrong place":    "enabled:\ttrue\nusers:\n\ta@b.cz: x\n",
		"merge key":                 "<<: {enabled: true}\n",
		"email with a quoted local": "users:\n  '\"a b\"@c.cz': x\n",
		"non ASCII e-mail":          "users:\n  jiří@example.cz: jiri\n",
	}
	for name, in := range cases {
		if p, err := ParsePolicy([]byte(in)); err == nil {
			t.Errorf("%s: accepted: %+v", name, p)
		} else if strings.Contains(err.Error(), "a@b.cz") || strings.Contains(err.Error(), "Alice@Example.com") {
			// the error must be short and must not echo an address of the file more than a clipped key
			t.Logf("%s: %v", name, err)
		}
	}
}

func TestResolve(t *testing.T) {
	p, err := ParsePolicy([]byte("enabled: true\nusers:\n  a@b.cz: alice\n  " + subA + ": alice\n  c@d.cz: carol\n  e@f.cz: eve\n  " +
		"1a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d: other\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, email, sub, want string
		err                    error
	}{
		{"both keys agree", "a@b.cz", subA, "alice", nil},
		{"only the address", "c@d.cz", "ffffffff-ffff-4fff-8fff-ffffffffffff", "carol", nil},
		{"only the subject", "zzz@d.cz", subA, "alice", nil},
		{"the keys disagree", "e@f.cz", "1a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d", "", ErrNotMapped},
		{"the keys disagree 2", "a@b.cz", "1a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d", "", ErrNotMapped},
		{"neither", "x@y.cz", "ffffffff-ffff-4fff-8fff-ffffffffffff", "", ErrNotMapped},
	} {
		got, err := p.Resolve(c.email, c.sub)
		if got != c.want || err != c.err {
			t.Errorf("%s: got %q %v, want %q %v", c.name, got, err, c.want, c.err)
		}
	}
	p.Enabled = false
	if _, err := p.Resolve("a@b.cz", subA); err != ErrShellDisabled {
		t.Fatalf("disabled: %v", err)
	}
}

// The skeleton install.sh --enable-shell writes is a valid policy that enables the terminal and maps nobody.
func TestInstallSkeletonIsAValidPolicyWithoutUsers(t *testing.T) {
	b, err := os.ReadFile("../../install.sh")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)<<'SHELLEOF'\n(.*?)\nSHELLEOF\n`).FindSubmatch(b)
	if m == nil {
		t.Fatal("the skeleton heredoc is not in install.sh")
	}
	p, err := ParsePolicy(m[1])
	if err != nil {
		t.Fatalf("the skeleton does not parse: %v", err)
	}
	if !p.Enabled || len(p.Users) != 0 || p.AllowRoot {
		t.Fatalf("the skeleton must enable the file, map nobody and not allow root: %+v", p)
	}
	if !strings.Contains(string(b), `chmod 0600 "${SHELL_POLICY}"`) || !strings.Contains(string(b), "umask 077") {
		t.Fatal("the skeleton must be written 0600")
	}
	if strings.Contains(string(b), "useradd") || strings.Contains(string(b), "adduser") {
		t.Fatal("the installer must never create an account")
	}
}

func TestSummaryCarriesNoNames(t *testing.T) {
	p, _ := ParsePolicy([]byte("enabled: true\nusers:\n  a@b.cz: alice\n  c@d.cz: carol\nmax_sessions: 4\n"))
	st := Snapshot{Policy: p}.Summary(1)
	if !st.Enabled || st.MappedUsers != 2 || st.MaxSessions != 4 || st.ActiveSessions != 1 || st.Error != "" {
		t.Fatalf("%+v", st)
	}
	bad := Snapshot{Err: "policy file is larger than 16 KiB"}.Summary(0)
	if bad.Enabled || bad.Error == "" {
		t.Fatalf("%+v", bad)
	}
}

func TestPolicyLoader(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "shell.yaml")
	uid := uint32(os.Geteuid())
	l := &PolicyLoader{Path: path, TrustedUID: uid}

	if s := l.Load(); s.Err != "" || s.Policy.Enabled {
		t.Fatalf("absent file: %+v", s)
	}
	write := func(mode os.FileMode, body string) {
		t.Helper()
		_ = os.Remove(path)
		if err := os.WriteFile(path, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(path, mode)
	}
	write(0o600, "enabled: true\nusers:\n  a@b.cz: alice\n")
	if s := l.Load(); !s.Usable() || len(s.Policy.Users) != 1 {
		t.Fatalf("good file: %+v", s)
	}
	// every read looks at the file again
	write(0o600, "enabled: false\n")
	if s := l.Load(); s.Usable() {
		t.Fatalf("re-read: %+v", s)
	}
	for _, mode := range []os.FileMode{0o620, 0o602, 0o666} {
		write(mode, "enabled: true\n")
		if s := l.Load(); s.Usable() || !strings.Contains(s.Err, "writable") {
			t.Errorf("mode %o: %+v", mode, s)
		}
	}
	write(0o644, "enabled: true\n") // readable by others is allowed: the file holds no secret
	if s := l.Load(); !s.Usable() {
		t.Errorf("0644: %+v", s)
	}
	// owned by someone else than the trusted uid
	other := &PolicyLoader{Path: path, TrustedUID: uid + 1}
	if s := other.Load(); s.Usable() || !strings.Contains(s.Err, "owned by root") {
		t.Errorf("foreign owner: %+v", s)
	}
	// a symbolic link
	real := filepath.Join(dir, "real.yaml")
	if err := os.WriteFile(real, []byte("enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(path)
	if err := os.Symlink(real, path); err != nil {
		t.Fatal(err)
	}
	if s := l.Load(); s.Usable() || !strings.Contains(s.Err, "symbolic link") {
		t.Errorf("symlink: %+v", s)
	}
	// a directory and a file that does not parse
	_ = os.Remove(path)
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if s := l.Load(); s.Usable() || s.Err == "" {
		t.Errorf("directory: %+v", s)
	}
	_ = os.Remove(path)
	write(0o600, "enabled: true\nbogus: 1\n")
	if s := l.Load(); s.Usable() || s.Err == "" || s.Policy.Enabled {
		t.Errorf("unknown key: %+v", s)
	}
	write(0o600, "# "+strings.Repeat("x", MaxPolicyFileBytes+10)+"\nenabled: true\n")
	if s := l.Load(); s.Usable() || !strings.Contains(s.Err, "larger") {
		t.Errorf("large: %+v", s)
	}
}
