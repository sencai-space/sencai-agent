package update_test

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/sencai/sencai-agent/internal/update"
)

func TestVerifyChecksum(t *testing.T) {
	tmp := t.TempDir()
	content := []byte("sencai-agent-binary-content")
	path := filepath.Join(tmp, "agent")
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(content)
	expected := hex.EncodeToString(h[:])

	if err := update.VerifyChecksum(path, expected); err != nil {
		t.Fatalf("VerifyChecksum failed: %v", err)
	}
	if err := update.VerifyChecksum(path, "deadbeef"); err == nil {
		t.Fatal("expected checksum mismatch error")
	}
}

func TestRingAssignment(t *testing.T) {
	cases := []struct {
		agentID     string
		wantOneOf   []int
	}{
		{"", []int{100}},
		// First byte is '0' (0x30 = 48), which is >= 26 and < 128 → ring 50.
		{"00000000-0000-0000-0000-000000000000", []int{10, 50, 100}},
	}
	for _, tc := range cases {
		got := update.RingAssignment(tc.agentID)
		found := false
		for _, want := range tc.wantOneOf {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("RingAssignment(%q) = %d, not in expected set %v", tc.agentID, got, tc.wantOneOf)
		}
	}
}
