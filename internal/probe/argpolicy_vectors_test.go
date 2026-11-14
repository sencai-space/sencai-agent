package probe

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// vectorsSHA256 pins testdata/probe-arg-cases.json. The same file is kept
// byte-identical in sencai-backend (internal/probepolicy/testdata), whose copy of
// this policy rejects a probe definition when it is saved instead of letting the
// agent drop it later. Change both copies and both pinned hashes together.
const vectorsSHA256 = "c53781da3f978fbffd3e1815bde9756bbb2879918a6b9e79fe9d6ccd53a64df7"

func TestSharedProbeVectorsAreUnchanged(t *testing.T) {
	raw, err := os.ReadFile("testdata/probe-arg-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); got != vectorsSHA256 {
		t.Fatalf("testdata/probe-arg-cases.json changed (sha256 %s): keep it byte-identical with sencai-backend internal/probepolicy/testdata and update vectorsSHA256 in both tests", got)
	}
}

// TestValidateDefinitionMatchesTheSharedVectors is the agent half of the
// contract: the backend copy of the policy is tested against the same vectors.
func TestValidateDefinitionMatchesTheSharedVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/probe-arg-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var vf struct {
		Cases []struct {
			Binary string   `json:"binary"`
			Args   []string `json:"args"`
			OK     bool     `json:"ok"`
			Why    string   `json:"why"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatal(err)
	}
	if len(vf.Cases) < 40 {
		t.Fatalf("only %d vectors; the file was truncated", len(vf.Cases))
	}
	for _, c := range vf.Cases {
		err := ValidateDefinition(ProbeDefinition{ID: "vector", Binary: c.Binary, Args: c.Args})
		if c.OK && err != nil {
			t.Errorf("%s %v: want accepted (%s), got %v", c.Binary, c.Args, c.Why, err)
		}
		if !c.OK && err == nil {
			t.Errorf("%s %v: want refused (%s), was accepted", c.Binary, c.Args, c.Why)
		}
	}
}
