package fleetsig

import "testing"

// Outside a DEV REFERENCE BUILD the embedded key set is exactly the two compiled-in files and
// nothing marks the build as a dev build.
func TestDevReferenceOffByDefault(t *testing.T) {
	if DevReference || DevReferenceKID() != "" {
		t.Skip("built with -tags devtrust")
	}
	dev, err := devCommandPEM()
	if err != nil || len(dev) != 0 {
		t.Fatalf("devCommandPEM() = %q, %v; want nothing in a normal build", dev, err)
	}
	if roots, err := devRootPEM(); err != nil || len(roots) != 0 || len(DevRootKIDs()) != 0 {
		t.Fatalf("devRootPEM() = %q, %v, %v; want no dev roots in a normal build", roots, err, DevRootKIDs())
	}
	ks, err := EmbeddedKeySet()
	if err != nil {
		t.Fatal(err)
	}
	want, err := ParseKeySet(embeddedRootsPEM, embeddedCommandPEM)
	if err != nil {
		t.Fatal(err)
	}
	if len(ks.keys) != len(want.keys) {
		t.Fatalf("EmbeddedKeySet has %d keys, the compiled-in files have %d", len(ks.keys), len(want.keys))
	}
}
