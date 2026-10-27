package ws

import (
	"testing"

	"github.com/sencai/sencai-agent/internal/fleetsig"
)

// legacyAutoFleet returns a verifier in "auto" mode over a memory store with no
// keys: unsigned frames still flow through the legacy handlers (nothing has
// latched), which is the behaviour of an agent upgraded from a build without
// signing. The tests that exercise the legacy handlers through readLoop use it;
// a Client without any verifier refuses every privileged frame.
func legacyAutoFleet(t testing.TB) *fleetsig.Verifier {
	t.Helper()
	return fleetsig.New(fleetsig.Options{
		AgentID: wsAgentID,
		Mode:    fleetsig.ModeAuto,
		Keys:    fleetsig.EmptyKeySet(),
		Store:   &fleetsig.MemStore{},
	})
}
