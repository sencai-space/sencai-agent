package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sencai/sencai-agent/internal/fleetsig"
)

// tNow is the fixed clock of every test (2026-10-... in unix seconds).
var tNow = time.Unix(1790000000, 0)

// testKey is a throwaway key pair, generated per test and written below t.TempDir().
type testKey struct {
	priv    *ecdsa.PrivateKey
	pubPath string
	keyPath string
	kid     string
	derB64  string
}

func newTestKey(t *testing.T, dir, name string) *testKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	k := &testKey{priv: priv, pubPath: filepath.Join(dir, name+".pub"), keyPath: filepath.Join(dir, name+".key"), kid: fleetsig.KIDOf(der)}
	if err := os.WriteFile(k.pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(k.keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
		t.Fatal(err)
	}
	k.derB64 = base64.StdEncoding.EncodeToString(der)
	return k
}

// rootsFile writes a PEM bundle of the public halves into a file.
func rootsFile(t *testing.T, dir, name string, ks ...*testKey) string {
	t.Helper()
	var b bytes.Buffer
	for _, k := range ks {
		data, err := os.ReadFile(k.pubPath)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(data)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// fixture is two roots, a command key and the roots bundle.
type fixture struct {
	dir       string
	a, b, cmd *testKey
	rootsPath string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	d := t.TempDir()
	f := &fixture{dir: d}
	f.a, f.b, f.cmd = newTestKey(t, d, "root-a"), newTestKey(t, d, "root-b"), newTestKey(t, d, "cmd")
	f.rootsPath = rootsFile(t, d, "roots.pem", f.a, f.b)
	return f
}

func (f *fixture) path(name string) string { return filepath.Join(f.dir, name) }

type result struct {
	code        int
	stdout, err string
}

// run executes the tool with the fixed clock.
func run(t *testing.T, stdin string, args ...string) result {
	t.Helper()
	var out, errb bytes.Buffer
	code := runWith(args, &env{stdin: strings.NewReader(stdin), stdout: &out, stderr: &errb, now: func() time.Time { return tNow }})
	return result{code, out.String(), errb.String()}
}

func (r result) mustOK(t *testing.T) result {
	t.Helper()
	if r.code != 0 {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", r.code, r.stdout, r.err)
	}
	return r
}

func (r result) mustFail(t *testing.T, want ...string) result {
	t.Helper()
	if r.code == 0 {
		t.Fatalf("expected a failure, got exit 0\nstdout: %s\nstderr: %s", r.stdout, r.err)
	}
	for _, w := range want {
		if !strings.Contains(r.stdout+r.err, w) {
			t.Fatalf("output lacks %q\nstdout: %s\nstderr: %s", w, r.stdout, r.err)
		}
	}
	return r
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func hexOf(b []byte) string { return hex.EncodeToString(b) }
