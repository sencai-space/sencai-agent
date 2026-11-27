package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"testing"

	"github.com/sencai/sencai-agent/internal/fleetsig"
)

// SEC-83: a dedicated fix key is an ordinary scoped command key; the operator tool must be able to name the three
// controlled-fix kinds in a scope (it could not before: scopeKinds stopped at `scan`).
func TestAScopeMayNameTheControlledFixKinds(t *testing.T) {
	pk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&pk.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	k := &pubKey{KID: fleetsig.KIDOf(der), DER: der}
	scope := []string{fleetsig.KindGateCheck, fleetsig.KindPatchApply, fleetsig.KindPatchPreview}
	ak, err := makeAddKey(k, "command", scope, 0, 0)
	if err != nil {
		t.Fatalf("scope of the three fix kinds refused: %v", err)
	}
	if len(ak.Scope) != 3 || ak.Scope[0] != fleetsig.KindGateCheck {
		t.Fatalf("scope %v: want the three kinds, sorted", ak.Scope)
	}
}
