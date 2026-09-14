package secretdelivery

import (
	"encoding/base64"
	"encoding/hex"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// The §5.12 table, written out here independently of result.go so the test
// does not compare the production lists with themselves.
var (
	contractCompletedCodes = strings.Fields("applied_created applied_updated applied_restart_failed already_current superseded_noop deleted key_removed already_absent not_owned_left_untouched")
	contractFailedCodes    = strings.Fields("refused_disabled refused_invalid_payload refused_path_not_allowed refused_path_reserved refused_symlink refused_not_regular_file refused_hardlink refused_parent_insecure refused_not_owned refused_owner_unknown refused_unit_not_allowed refused_env_name_denied refused_value_not_env_safe refused_restart_not_allowed refused_systemd_unavailable material_refused material_error fs_error systemd_error timeout")
	contractSynthCodes     = strings.Fields("superseded expired_uncollected expired_unconfirmed target_disconnected dispatch_refused trust_void unknown")
)

const contractResultCodeSetHash = "799df7cfc876d966fe86892d97a686be9397624c2d32aa645d0ead65688455b0"

// TestHostResultCodeSetHash pins the whole shared code set (36 codes) by
// its canonical hash, and each agent code to the status the table gives it.
func TestHostResultCodeSetHash(t *testing.T) {
	contract := slices.Concat(contractCompletedCodes, contractFailedCodes, contractSynthCodes)
	if len(contract) != 36 {
		t.Fatalf("the test's own table has %d codes, want 36", len(contract))
	}
	if got := CanonicalListHash(contract); got != contractResultCodeSetHash {
		t.Fatalf("the test's own table hashes to %s, want %s — the table was mistyped", got, contractResultCodeSetHash)
	}

	set := HostResultCodeSet()
	if len(set) != 36 {
		t.Errorf("HostResultCodeSet has %d codes, want 36", len(set))
	}
	if got := CanonicalListHash(set); got != contractResultCodeSetHash {
		t.Errorf("HostResultCodeSet hashes to %s, want %s", got, contractResultCodeSetHash)
	}
	sortedContract := slices.Clone(contract)
	slices.Sort(sortedContract)
	if !slices.Equal(set, sortedContract) {
		t.Errorf("HostResultCodeSet = %v, want %v", set, sortedContract)
	}

	shape := regexp.MustCompile(`^[a-z_]{3,40}$`)
	for _, c := range set {
		if !shape.MatchString(c) {
			t.Errorf("code %q does not match ^[a-z_]{3,40}$", c)
		}
	}
	for _, c := range contractCompletedCodes {
		if status, ok := Code(c).Status(); !ok || status != StatusCompleted {
			t.Errorf("Code(%q).Status() = %q, %v; want completed", c, status, ok)
		}
	}
	for _, c := range contractFailedCodes {
		if status, ok := Code(c).Status(); !ok || status != StatusFailed {
			t.Errorf("Code(%q).Status() = %q, %v; want failed", c, status, ok)
		}
	}
	for _, c := range contractSynthCodes {
		if status, ok := Code(c).Status(); ok {
			t.Errorf("Code(%q).Status() = %q, true — the agent must never emit a backend-synthesized code", c, status)
		}
	}
}

// TestEveryDeclaredCodeIsInTheContractSet parses this package's non-test
// source and finds every constant of type Code and every Code("…")
// conversion. Each must be a code the agent may emit, and together the
// constants must cover exactly the agent's half of the table — so a code a
// later handler invents fails here before the backend stores it as
// "unknown".
func TestEveryDeclaredCodeIsInTheContractSet(t *testing.T) {
	agentCodes := slices.Concat(contractCompletedCodes, contractFailedCodes)
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	declared := map[string]bool{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.ValueSpec:
				ident, ok := n.Type.(*ast.Ident)
				if !ok || ident.Name != "Code" {
					return true
				}
				for _, v := range n.Values {
					lit, ok := v.(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						t.Errorf("%s: a Code constant is not a string literal", fset.Position(v.Pos()))
						continue
					}
					s, _ := strconv.Unquote(lit.Value)
					declared[s] = true
					if !slices.Contains(agentCodes, s) {
						t.Errorf("%s: Code %q is not a code the agent may emit (§5.12)", fset.Position(v.Pos()), s)
					}
				}
			case *ast.CallExpr:
				fn, ok := n.Fun.(*ast.Ident)
				if !ok || fn.Name != "Code" || len(n.Args) != 1 {
					return true
				}
				lit, ok := n.Args[0].(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					t.Errorf("%s: Code(…) converts a non-literal; every emitted code must be a declared constant", fset.Position(n.Pos()))
					return true
				}
				s, _ := strconv.Unquote(lit.Value)
				if !slices.Contains(agentCodes, s) {
					t.Errorf("%s: Code(%q) is not a code the agent may emit (§5.12)", fset.Position(n.Pos()), s)
				}
			}
			return true
		})
	}
	for _, c := range agentCodes {
		if !declared[c] {
			t.Errorf("agent code %q has no Code constant", c)
		}
	}
}

func TestFormatResultMessage(t *testing.T) {
	t.Run("plain", func(t *testing.T) {
		got := FormatResultMessage(CodeAppliedCreated, "wrote /run/sencai-secrets/app/db-password (mode 0600, owner root:root)")
		if got != goldenResultMessage {
			t.Fatalf("got %q, want %q", got, goldenResultMessage)
		}
	})
	t.Run("empty text", func(t *testing.T) {
		if got := FormatResultMessage(CodeTimeout, "  "); got != "timeout: (no detail)" {
			t.Fatalf("got %q", got)
		}
	})
	t.Run("control characters", func(t *testing.T) {
		got := FormatResultMessage(CodeFSError, "a\nb\r\n\tc\x00d\x1be\u2028f\u2029gh\x7fi")
		if got != "fs_error: a b cdefghi" {
			t.Fatalf("got %q", got)
		}
	})
	t.Run("invalid UTF-8", func(t *testing.T) {
		got := FormatResultMessage(CodeFSError, "bad \xff byte")
		if !utf8.ValidString(got) || got != "fs_error: bad \uFFFD byte" {
			t.Fatalf("got %q", got)
		}
	})
	t.Run("truncated to 500 bytes on a rune boundary", func(t *testing.T) {
		got := FormatResultMessage(CodeFSError, strings.Repeat("a", 499)+"étail")
		text := strings.TrimPrefix(got, "fs_error: ")
		if len(text) > MaxResultTextBytes || !utf8.ValidString(got) {
			t.Fatalf("text is %d bytes, valid UTF-8 %v", len(text), utf8.ValidString(got))
		}
		if text != strings.Repeat("a", 499) {
			t.Fatalf("got %q", text)
		}
	})
}

// TestFormatResultMessageRedactsEveryFormOfTheValue — a result message is
// logged by the gateway's peers, stored by the backend and shown to
// operators. It must never carry the value in any encoding a program is
// likely to print it in.
func TestFormatResultMessageRedactsEveryFormOfTheValue(t *testing.T) {
	value := []byte("canary-S3cr3t/+?value\x00\xfe")
	forms := map[string]string{
		"raw":               string(value),
		"std base64":        base64.StdEncoding.EncodeToString(value),
		"raw std base64":    base64.RawStdEncoding.EncodeToString(value),
		"url base64":        base64.URLEncoding.EncodeToString(value),
		"raw url base64":    base64.RawURLEncoding.EncodeToString(value),
		"lowercase hex":     hex.EncodeToString(value),
		"uppercase hex":     strings.ToUpper(hex.EncodeToString(value)),
		"value with prefix": "xx" + string(value) + "yy",
	}
	for name, form := range forms {
		t.Run(name, func(t *testing.T) {
			got := FormatResultMessage(CodeFSError, "write failed near "+form+" end", value)
			for fname, f := range forms {
				if fname == "value with prefix" {
					continue
				}
				if strings.Contains(got, f) {
					t.Errorf("message contains the %s form: %q", fname, got)
				}
			}
			if !strings.Contains(got, "[redacted]") {
				t.Errorf("message has no [redacted] marker: %q", got)
			}
		})
	}

	t.Run("redaction happens before truncation", func(t *testing.T) {
		got := FormatResultMessage(CodeFSError, strings.Repeat("x", 495)+string(value), value)
		if strings.Contains(got, "canary") {
			t.Fatalf("a prefix of the value survived truncation: %q", got)
		}
	})
	t.Run("redaction happens before control-character flattening", func(t *testing.T) {
		multi := []byte("line1\nline2-secret")
		got := FormatResultMessage(CodeFSError, "saw "+string(multi), multi)
		if strings.Contains(got, "line2-secret") || strings.Contains(got, "line1") {
			t.Fatalf("a multi-line value survived: %q", got)
		}
	})
	t.Run("code is never redacted", func(t *testing.T) {
		got := FormatResultMessage(CodeAppliedCreated, "wrote it", []byte("applied"))
		if !strings.HasPrefix(got, "applied_created: ") {
			t.Fatalf("got %q", got)
		}
	})
	t.Run("empty values are ignored", func(t *testing.T) {
		if got := FormatResultMessage(CodeDeleted, "removed /x", nil, []byte{}); got != "deleted: removed /x" {
			t.Fatalf("got %q", got)
		}
	})
	t.Run("several values, one contained in another", func(t *testing.T) {
		long := []byte("outer-secret-with-inner-part")
		short := []byte("inner-part")
		got := FormatResultMessage(CodeFSError, string(long)+" and "+string(short), short, long)
		if strings.Contains(got, "outer-secret") || strings.Contains(got, "inner-part") {
			t.Fatalf("got %q", got)
		}
	})
	t.Run("the caller's value is left intact", func(t *testing.T) {
		v := []byte("keep-me-intact")
		FormatResultMessage(CodeFSError, "x keep-me-intact", v)
		if string(v) != "keep-me-intact" {
			t.Fatalf("FormatResultMessage modified the caller's value: %q", v)
		}
	})
}
