package secretdelivery

import (
	"errors"
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"
)

func noReadOnlyMounts(string) (bool, error) { return false, nil }

// contractPolicyExample is the §5.2 example file, byte for byte.
const contractPolicyExample = `# /etc/sencai-agent/secret-delivery.yaml — read by sencai-agent, never written by it
enabled: false                          # default false
file_path_prefixes:                     # omitted → ["/run/sencai-secrets/"]; [] → no file delivery
  - /run/sencai-secrets/
env_units: []                           # default [] → no env_var delivery
try_restart_units: []                   # default []; every entry must also match env_units
cleanup_on_revoke: true                 # omitted → true
`

func TestParseConfigDefaults(t *testing.T) {
	defaults := Policy{FilePathPrefixes: []string{DefaultFilePathPrefix}, EnvUnits: []string{}, TryRestartUnits: []string{}, CleanupOnRevoke: true}
	with := func(f func(p *Policy)) Policy {
		p := defaults
		p.FilePathPrefixes = append([]string{}, defaults.FilePathPrefixes...)
		f(&p)
		return p
	}
	cases := []struct {
		name string
		yaml string
		want Policy
	}{
		{"empty file", "", defaults},
		{"contract example", contractPolicyExample, defaults},
		{"enabled only", "enabled: true\n", with(func(p *Policy) { p.Enabled = true })},
		{"explicit empty prefix list", "file_path_prefixes: []\n", with(func(p *Policy) { p.FilePathPrefixes = []string{} })},
		{"null prefix list means the default", "file_path_prefixes:\n", defaults},
		{"cleanup switched off", "cleanup_on_revoke: false\n", with(func(p *Policy) { p.CleanupOnRevoke = false })},
		{"a full policy", "enabled: true\nfile_path_prefixes:\n  - /run/sencai-secrets/\n  - /var/lib/myapp/\nenv_units: [app.service, worker@.service]\ntry_restart_units: [app.service, worker@7.service]\n",
			with(func(p *Policy) {
				p.Enabled = true
				p.FilePathPrefixes = []string{"/run/sencai-secrets/", "/var/lib/myapp/"}
				p.EnvUnits = []string{"app.service", "worker@.service"}
				p.TryRestartUnits = []string{"app.service", "worker@7.service"}
			})},
		{"a staged policy (enabled: false with other keys) is not an error", "enabled: false\nenv_units: [app.service]\ntry_restart_units: [app.service]\n",
			with(func(p *Policy) { p.EnvUnits = []string{"app.service"}; p.TryRestartUnits = []string{"app.service"} })},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := ParseConfig([]byte(c.yaml), noReadOnlyMounts)
			if err != nil {
				t.Fatalf("ParseConfig: %v", err)
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("got %#v\nwant %#v", got, c.want)
			}
		})
	}
}

func TestParseConfigRefusals(t *testing.T) {
	lines := func(n int, format string) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, format, i)
		}
		return b.String()
	}
	cases := []struct {
		name, yaml, want string
	}{
		{"unknown key", "enabled: true\nsurprise: 1\n", "field surprise not found"},
		{"enabled that is not a boolean", "enabled: maybe\n", "policy file is not valid"},
		{"two documents", "enabled: false\n---\nenabled: true\n", "exactly one YAML document"},
		{"duplicate key", "enabled: true\nenabled: false\n", "already defined"},
		{"a list at the top", "- enabled\n", "policy file is not valid"},
		{"prefix without a trailing slash", "file_path_prefixes: [/srv/app]\n", "must be an absolute directory path ending in /"},
		{"prefix /", "file_path_prefixes: [/]\n", "must be an absolute directory path ending in /"},
		{"relative prefix", "file_path_prefixes: [srv/app/]\n", "must be an absolute directory path ending in /"},
		{"unclean prefix", "file_path_prefixes: [/srv//app/]\n", "must be a normalised path"},
		{"prefix with a space", "file_path_prefixes: [\"/srv/my app/\"]\n", "must be a normalised path"},
		{"/etc/ is a parent of denied entries", "file_path_prefixes: [/etc/]\n", "overlaps /etc/apt/"},
		{"inside a denied directory", "file_path_prefixes: [/etc/ssh/keys/]\n", "overlaps /etc/ssh/"},
		{"parent of the agent's own state", "file_path_prefixes: [/var/lib/]\n", "overlaps /var/lib/sencai-agent/"},
		{"a denied file used as a directory", "file_path_prefixes: [/etc/passwd/]\n", "overlaps /etc/passwd"},
		{"inside the agent's env directory", "file_path_prefixes: [/run/sencai-agent/env/]\n", "overlaps /run/sencai-agent/"},
		{"21 prefixes", "file_path_prefixes:\n" + lines(21, "  - /srv/app%d/\n"), "at most 20"},
		{"duplicate prefix", "file_path_prefixes: [/srv/app/, /srv/app/]\n", "is listed twice"},
		{"nested prefixes", "file_path_prefixes: [/srv/app/, /srv/app/cache/]\n", "prefix /srv/app/cache/ is inside prefix /srv/app/"},
		{"env unit that is not a service", "env_units: [app]\n", "is not a .service unit name"},
		{"denied env unit", "env_units: [sshd.service]\n", "never delivers to"},
		{"denied env unit prefix", "env_units: [systemd-journald.service]\n", "never delivers to"},
		{"denied getty template", "env_units: [getty@.service]\n", "never delivers to"},
		{"duplicate env unit", "env_units: [app.service, app.service]\n", "is listed twice"},
		{"51 env units", "env_units:\n" + lines(51, "  - app%d.service\n"), "at most 50"},
		{"try-restart unit outside env_units", "env_units: [app.service]\ntry_restart_units: [other.service]\n", "try_restart_units entry other.service is not matched by env_units"},
		{"template try-restart without the template in env_units", "env_units: [worker@1.service]\ntry_restart_units: [worker@.service]\n", "is not matched by env_units"},
		{"invalid try-restart unit", "env_units: [app.service]\ntry_restart_units: [app]\n", "is not a .service unit name"},
		{"51 try-restart units", "env_units: [app.service]\ntry_restart_units:\n" + lines(51, "  - app%d.service\n"), "at most 50"},
		{"a staged policy is still validated", "enabled: false\nfile_path_prefixes: [/etc/]\n", "overlaps"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			pol, err := ParseConfig([]byte(c.yaml), noReadOnlyMounts)
			if err == nil {
				t.Fatalf("accepted as %#v", pol)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("error %q, want it to contain %q", err, c.want)
			}
			if !reflect.DeepEqual(pol, Policy{}) {
				t.Errorf("a refused policy returned %#v", pol)
			}
		})
	}
}

func TestParseConfigReadOnlyMounts(t *testing.T) {
	var asked []string
	ro := func(dir string) (bool, error) {
		asked = append(asked, dir)
		return dir == "/srv/app", nil
	}
	_, err := ParseConfig([]byte("file_path_prefixes: [/run/sencai-secrets/, /srv/app/]\n"), ro)
	const want = "prefix /srv/app/ is on a read-only mount for the agent (the systemd unit's ProtectSystem=full keeps /etc, /usr and /boot read-only)"
	if err == nil || err.Error() != want {
		t.Fatalf("error = %v, want %q", err, want)
	}
	if !reflect.DeepEqual(asked, []string{"/run/sencai-secrets", "/srv/app"}) {
		t.Errorf("checked %v", asked)
	}

	_, err = ParseConfig([]byte("enabled: true\n"), func(string) (bool, error) { return false, errors.New("EACCES") })
	if err == nil || err.Error() != "prefix /run/sencai-secrets/ could not be checked for a read-only mount" {
		t.Errorf("statfs failure: %v", err)
	}

	// Nothing touches the filesystem for a policy that is invalid on paper.
	_, err = ParseConfig([]byte("file_path_prefixes: [/srv/app/, /etc/]\n"), func(dir string) (bool, error) {
		t.Errorf("the mount check ran (%s) for a policy that was already invalid", dir)
		return false, nil
	})
	if err == nil {
		t.Fatal("an invalid prefix was accepted")
	}
}

func TestParseConfigNeverPanics(t *testing.T) {
	inputs := []string{
		"a: &a [*a, *a]\nb: *a\n",
		strings.Repeat("[", 5000),
		strings.Repeat("- ", 5000),
		"enabled: !!binary AAAA\n",
		"{",
		"\x00\x01\x02",
		"enabled: true\n" + strings.Repeat(" ", 1<<14),
		"file_path_prefixes: !!map {a: b}\n",
		"cleanup_on_revoke: [true]\n",
	}
	r := rand.New(rand.NewSource(1))
	for i := 0; i < 2000; i++ {
		b := make([]byte, r.Intn(96))
		r.Read(b)
		inputs = append(inputs, string(b))
	}
	for _, in := range inputs {
		func() {
			defer func() {
				if rec := recover(); rec != nil {
					t.Fatalf("ParseConfig panicked on %q: %v", in, rec)
				}
			}()
			_, _ = ParseConfig([]byte(in), noReadOnlyMounts)
		}()
	}
}

func TestConfigErrorTextIsBoundedAndOneLine(t *testing.T) {
	_, err := ParseConfig([]byte("enabled: maybe\nenv_units: 5\n"), noReadOnlyMounts)
	if err == nil {
		t.Fatal("accepted")
	}
	if text := configErrorText(err); strings.ContainsAny(text, "\n\r") || len(text) > MaxConfigErrorBytes {
		t.Errorf("config_error %q is not one bounded line", text)
	}

	long := "/srv/" + strings.Repeat("a", 240) + "/"
	_, err = ParseConfig([]byte("file_path_prefixes: ["+long+"]\n"), func(string) (bool, error) { return true, nil })
	if err == nil {
		t.Fatal("accepted")
	}
	if text := configErrorText(err); len(text) > MaxConfigErrorBytes || len(err.Error()) <= MaxConfigErrorBytes {
		t.Errorf("config_error %d bytes (raw %d); the fixture must exceed the bound and the text must not", len(text), len(err.Error()))
	}
}
