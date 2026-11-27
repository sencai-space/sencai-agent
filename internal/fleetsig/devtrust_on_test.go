//go:build devtrust

package fleetsig

import "testing"

// A DEV REFERENCE BUILD carries the production roots, the bootstrap command key AND the
// pinned dev key, as a command key (never a root), and it is not a test-key build.
func TestDevReferenceBuildTrustsPinnedDevKey(t *testing.T) {
	if !DevReference {
		t.Fatal("DevReference must be true under -tags devtrust")
	}
	ks, err := EmbeddedKeySet()
	if err != nil {
		t.Fatalf("EmbeddedKeySet: %v", err)
	}
	k := ks.Get(DevReferenceKID())
	if k == nil || k.Role != RoleCommand {
		t.Fatalf("pinned dev kid %q is not a compiled-in command key (%v)", DevReferenceKID(), k)
	}
	base, _ := ParseKeySet(embeddedRootsPEM, embeddedCommandPEM)
	// one extra command key and the two dev roots (VULN-61)
	if len(ks.keys) != len(base.keys)+3 || len(ks.Roots()) != len(base.Roots())+2 {
		t.Fatalf("expected one extra command key and two dev roots, got %d keys vs %d, roots %d vs %d",
			len(ks.keys), len(base.keys), len(ks.Roots()), len(base.Roots()))
	}
	for _, kid := range DevRootKIDs() {
		if k := ks.Get(kid); k == nil || k.Role != RoleRoot {
			t.Fatalf("pinned dev root %q is not a compiled-in root", kid)
		}
	}
	if EmbeddedHasTestKeys() {
		t.Fatal("a dev reference build must not be a test-key build")
	}
}

// A mismatching pin fails closed.
func TestDevReferenceBuildRejectsWrongPin(t *testing.T) {
	old := devTrustKID
	defer func() { devTrustKID = old }()
	devTrustKID = "00" + old[2:]
	if _, err := EmbeddedKeySet(); err == nil {
		t.Fatal("a PEM that does not hash to the pinned kid must make the key set unusable")
	}
	devTrustKID = ""
	if _, err := EmbeddedKeySet(); err == nil {
		t.Fatal("a build without a pinned kid must make the key set unusable")
	}
}

// A mismatching dev root pin fails closed.
func TestDevReferenceBuildRejectsWrongDevRootPin(t *testing.T) {
	old := devRootKIDs
	defer func() { devRootKIDs = old }()
	kids := DevRootKIDs()
	devRootKIDs = "00" + kids[0][2:] + "," + kids[1]
	if _, err := EmbeddedKeySet(); err == nil {
		t.Fatal("a dev root that does not hash to a pinned kid must make the key set unusable")
	}
	devRootKIDs = ""
	if _, err := EmbeddedKeySet(); err == nil {
		t.Fatal("a build without pinned dev root kids must make the key set unusable")
	}
}
