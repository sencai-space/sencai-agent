package secretdelivery

import (
	"bytes"
	"strings"
	"testing"
)

// TestEnvFileBytesGolden pins the exact EnvironmentFile bytes of §5.8: header,
// one line per variable sorted by name, exactly four escapes, "\n" after the
// last line.
func TestEnvFileBytesGolden(t *testing.T) {
	vars := []envVar{
		{name: "DB_PASSWORD", value: []byte("pa\"ss$w\\or`d")},
		{name: "API_TOKEN", value: []byte("héllo wörld\t✓ #not-a-comment 'x' %i")},
		{name: "EMPTY", value: []byte("")},
	}
	got := buildEnvFile("app.service", vars)
	want := "# Managed by sencai-agent for app.service. Do not edit; changes are overwritten.\n" +
		"API_TOKEN=\"héllo wörld\t✓ #not-a-comment 'x' %i\"\n" +
		"DB_PASSWORD=\"pa\\\"ss\\$w\\\\or\\`d\"\n" +
		"EMPTY=\"\"\n"
	if string(got) != want {
		t.Errorf("env file =\n%q\nwant\n%q", got, want)
	}
	if cap(got) != len(got) {
		t.Errorf("buffer capacity %d != length %d: a regrowth would leave an unzeroed copy of a value", cap(got), len(got))
	}
}

func TestDropInBytesGolden(t *testing.T) {
	want := "# Managed by sencai-agent. Removed when the last Sencai-delivered variable for this unit is revoked.\n" +
		"[Service]\n" +
		"EnvironmentFile=/run/sencai-agent/env/app.service.env\n"
	if got := string(dropInBytes("app.service")); got != want {
		t.Errorf("drop-in =\n%q\nwant\n%q", got, want)
	}
	if got := dropInPath("worker@1.service"); got != "/run/systemd/system/worker@1.service.d/50-sencai-agent-secrets.conf" {
		t.Errorf("dropInPath = %s", got)
	}
}

func TestEnvEscapeTable(t *testing.T) {
	cases := []struct{ in, quoted string }{
		{`\`, `\\`},
		{`"`, `\"`},
		{`$`, `\$`},
		{"`", "\\`"},
		{`${HOME}`, `\${HOME}`},
		{"ü€😀", "ü€😀"},
		{"a b\tc", "a b\tc"},
		{"'", "'"},
		{"%", "%"},
		{"#", "#"},
		{`\n`, `\\n`},
		{`\"`, `\\\"`},
	}
	header := envFileHeader("u.service")
	for _, c := range cases {
		got := string(buildEnvFile("u.service", []envVar{{name: "X", value: []byte(c.in)}}))
		if want := header + `X="` + c.quoted + "\"\n"; got != want {
			t.Errorf("value %q rendered %q, want %q", c.in, got, want)
			continue
		}
		vars, err := parseEnvFile("u.service", []byte(got))
		if err != nil || len(vars) != 1 || vars[0].name != "X" || string(vars[0].value) != c.in {
			t.Errorf("value %q did not round-trip: %v %+v", c.in, err, vars)
		}
	}
}

func TestEnvValueSafe(t *testing.T) {
	cases := []struct {
		name string
		v    []byte
		want bool
	}{
		{"empty", []byte{}, true},
		{"unicode text", []byte("héllo ✓ $x `y` \"z\""), true},
		{"65536 bytes", bytes.Repeat([]byte("a"), 65536), true},
		{"65537 bytes", bytes.Repeat([]byte("a"), 65537), false},
		{"NUL", []byte("a\x00b"), false},
		{"LF", []byte("a\nb"), false},
		{"CR", []byte("a\rb"), false},
		{"invalid UTF-8", []byte{'a', 0xff, 0xfe}, false},
		{"truncated UTF-8", []byte("\xe2\x9c"), false},
	}
	for _, c := range cases {
		if got := EnvValueSafe(c.v); got != c.want {
			t.Errorf("%s: EnvValueSafe = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestParseEnvFileAcceptsWhatItWrites(t *testing.T) {
	vars := []envVar{{name: "B", value: []byte("two")}, {name: "A", value: []byte("o\"n$e")}}
	got, err := parseEnvFile("app.service", buildEnvFile("app.service", vars))
	if err != nil || len(got) != 2 || got[0].name != "A" || string(got[0].value) != "o\"n$e" || got[1].name != "B" {
		t.Fatalf("parse = %v %+v", err, got)
	}
	if got, err := parseEnvFile("app.service", []byte(envFileHeader("app.service"))); err != nil || len(got) != 0 {
		t.Errorf("a header-only file: %v %+v", err, got)
	}
}

func TestParseEnvFileRefusesForeignContent(t *testing.T) {
	h := envFileHeader("app.service")
	cases := map[string]string{
		"no header":                     `A="x"` + "\n",
		"header of another unit":        envFileHeader("other.service") + `A="x"` + "\n",
		"header without its newline":    strings.TrimSuffix(h, "\n"),
		"a comment line":                h + "# note\n",
		"a blank line":                  h + "\n",
		"export prefix":                 h + `export A="x"` + "\n",
		"unquoted":                      h + "A=x\n",
		"single quotes":                 h + "A='x'\n",
		"missing closing quote":         h + `A="x` + "\n",
		"text after the closing quote":  h + `A="x" # c` + "\n",
		"unescaped quote":               h + `A="x"y"` + "\n",
		"unescaped dollar":              h + `A="$x"` + "\n",
		"unescaped backtick":            h + "A=\"`x`\"\n",
		"escape systemd would not undo": h + `A="\n"` + "\n",
		"trailing backslash":            h + `A="x\"` + "\n",
		"duplicate name":                h + `A="1"` + "\n" + `A="2"` + "\n",
		"invalid name":                  h + `1A="x"` + "\n",
		"space before equals":           h + `A ="x"` + "\n",
		"no trailing newline":           h + `A="x"`,
		"carriage return":               h + "A=\"x\r\"\n",
		"NUL":                           h + "A=\"x\x00\"\n",
		"invalid UTF-8":                 h + "A=\"\xff\"\n",
	}
	for name, raw := range cases {
		vars, err := parseEnvFile("app.service", []byte(raw))
		if err == nil {
			t.Errorf("%s: accepted as %+v", name, vars)
		}
		if vars != nil {
			t.Errorf("%s: a refused file returned values", name)
		}
	}
}
