package fleetsig

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

//go:embed selftest_kat.json
var selftestKAT []byte

// SelfTestResult lists what `sencai-agent signing selftest` checked.
type SelfTestResult struct {
	Checks []string
}

// SelfTest checks that this build can verify a signed command at all: the compiled-in
// key files parse and have the roots a production build needs, the verifier accepts a
// known-answer envelope under an explicit test key, the state directory is writable
// and the clock is plausible. It is what an update should run on the downloaded
// binary before trusting it. The known-answer key is never added to the keys the
// agent trusts.
func SelfTest(stateDir string) (SelfTestResult, error) {
	var res SelfTestResult
	pass := func(s string) { res.Checks = append(res.Checks, "ok   "+s) }

	ks, err := EmbeddedKeySet()
	if err != nil {
		return res, fmt.Errorf("compiled-in fleet keys: %w", err)
	}
	if len(ks.Roots()) < 1 || len(ks.CommandKeys()) < 1 {
		return res, errors.New("compiled-in fleet keys: need at least one root and one command key")
	}
	pass(fmt.Sprintf("compiled-in keys parse (%d roots, %d command keys)", len(ks.Roots()), len(ks.CommandKeys())))

	var kat struct {
		AgentID    string `json:"agent_id"`
		Now        int64  `json:"now"`
		CommandPEM string `json:"command_pem"`
		Frame      string `json:"frame"`
	}
	if err := json.Unmarshal(selftestKAT, &kat); err != nil {
		return res, fmt.Errorf("known-answer data: %w", err)
	}
	key, err := ParsePublicKeyPEM(kat.CommandPEM, RoleCommand)
	if err != nil {
		return res, fmt.Errorf("known-answer key: %w", err)
	}
	tks, err := NewKeySetFromKeys(key)
	if err != nil {
		return res, err
	}
	v := New(Options{AgentID: kat.AgentID, Mode: ModeRequired, Keys: tks, Store: &MemStore{},
		Now: func() time.Time { return time.Unix(kat.Now, 0) }})
	if r := v.Process([]byte(kat.Frame)); !r.Accepted {
		return res, fmt.Errorf("known-answer envelope was refused (%s): this build cannot verify signed commands", r.Reason)
	}
	pass("the verifier accepts the known-answer envelope")

	if stateDir != "" {
		f, err := os.CreateTemp(stateDir, ".selftest-*")
		if err != nil {
			return res, fmt.Errorf("state directory %s is not writable: %w", stateDir, err)
		}
		name := f.Name()
		_ = f.Close()
		_ = os.Remove(name)
		pass("state directory " + filepath.Clean(stateDir) + " is writable")
	}
	if time.Now().Year() < 2024 {
		return res, fmt.Errorf("the system clock (%s) is implausible: envelopes would be refused", time.Now().Format(time.RFC3339))
	}
	pass("the system clock is plausible")
	return res, nil
}
