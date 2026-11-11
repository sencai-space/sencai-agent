//go:build devtrust

package update

import (
	"context"
	"errors"
	"testing"
)

// A DEV REFERENCE BUILD refuses every self-update, plain and commanded, before any network I/O:
// it must neither be replaced by a released binary (dropping the dev key silently) nor turn a
// released host into one.
func TestDevReferenceBuildRefusesEveryUpdate(t *testing.T) {
	u := New("0.3.3-devref.abcdef0", "agent-1")
	if ok, ver, err := u.CheckAndApply(context.Background(), "0.4.0", 100); ok || !errors.Is(err, ErrDevReferenceBuild) || ver != "0.3.3-devref.abcdef0" {
		t.Fatalf("CheckAndApply = %v, %q, %v; want refusal with ErrDevReferenceBuild", ok, ver, err)
	}
	if ok, _, err := u.CheckAndApplyPinned(context.Background(), "0.4.0", 100, PinnedRelease{}); ok || !errors.Is(err, ErrDevReferenceBuild) {
		t.Fatalf("CheckAndApplyPinned = %v, %v; want refusal with ErrDevReferenceBuild", ok, err)
	}
}
