package secretdelivery

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPoPFixtureOnlyInTestFiles enforces the contract's rule for the
// Appendix A key: it exists only to test proof verification and must never
// reach any config, image, chart or non-test source. It walks this whole
// repository and fails if any file outside a testdata/ directory, other
// than a _test.go file, contains the fixture's RSA modulus — as raw bytes,
// hex, or base64 — or a chunk of the fixture key PEM or certificate
// encoding.
func TestPoPFixtureOnlyInTestFiles(t *testing.T) {
	fx := loadPoPFixture(t)
	modulus := fx.key.N.Bytes()

	pemLines := strings.Split(strings.TrimSpace(string(fx.keyPEM)), "\n")
	if len(pemLines) < 4 {
		t.Fatal("fixture key PEM is shorter than expected")
	}
	keyChunk := pemLines[2][4:52] // inside one 64-character line: present wrapped or unwrapped
	certB64 := base64.RawURLEncoding.EncodeToString(fx.certDER)
	certChunk := certB64[320:360] // 320 is a multiple of 64: inside one line of a PEM copy too
	toStd := strings.NewReplacer("-", "+", "_", "/")
	toURL := strings.NewReplacer("+", "-", "/", "_")

	needles := map[string][]byte{
		"modulus (raw)":                []byte(string(modulus)),
		"modulus (hex)":                []byte(hex.EncodeToString(modulus)),
		"modulus (HEX)":                []byte(strings.ToUpper(hex.EncodeToString(modulus))),
		"modulus (base64url, as JWK)":  []byte(base64.RawURLEncoding.EncodeToString(modulus)),
		"modulus (std base64)":         []byte(base64.StdEncoding.EncodeToString(modulus)),
		"key PEM chunk":                []byte(keyChunk),
		"key PEM chunk (url alphabet)": []byte(toURL.Replace(keyChunk)),
		"cert chunk (base64url)":       []byte(certChunk),
		"cert chunk (std base64)":      []byte(toStd.Replace(certChunk)),
	}

	// The needles must actually be in the fixture files, or the scan below
	// proves nothing.
	certFile, _ := os.ReadFile(filepath.Join("testdata", "pop_fixture_cert.der.b64url"))
	if !bytes.Contains(fx.keyPEM, needles["key PEM chunk"]) || !bytes.Contains(certFile, needles["cert chunk (base64url)"]) {
		t.Fatal("the needles are not found in the fixture files themselves")
	}

	root := repoRoot(t)
	scanned := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(d.Name(), "_test.go") || !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > 64<<20 {
			return err
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		scanned++
		for name, needle := range needles {
			if bytes.Contains(content, needle) {
				rel, _ := filepath.Rel(root, path)
				t.Errorf("%s contains the TEST ONLY proof fixture (%s); it may live only in testdata/ and _test.go files", rel, name)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	if scanned < 20 {
		t.Fatalf("scanned only %d files under %s — the walk did not cover the repository", scanned, root)
	}
}

// repoRoot finds the directory holding go.mod, starting from the package
// directory the test runs in.
func repoRoot(t testing.TB) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found above the test directory")
		}
		dir = parent
	}
}
