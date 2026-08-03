package inventory

import (
	"context"
	"testing"
)

// TestCollectKubernetesNodeVersion_NoKubeletIsNotAnError exercises the
// common case: a host with no kubelet binary and no /etc/kubernetes marker
// (true for the test container) must report "" with no error, not a
// failure — the same honest-degradation principle as CollectDocker.
func TestCollectKubernetesNodeVersion_NoKubeletIsNotAnError(t *testing.T) {
	v, err := CollectKubernetesNodeVersion(context.Background())
	if err != nil {
		t.Fatalf("CollectKubernetesNodeVersion() error = %v, want nil", err)
	}
	if v != "" {
		t.Errorf("CollectKubernetesNodeVersion() = %q, want empty (no kubelet on this host)", v)
	}
}
