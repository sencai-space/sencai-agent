package ws

import (
	"testing"

	"github.com/sencai/sencai-agent/internal/cis"
	"github.com/sencai/sencai-agent/internal/inventory"
	"github.com/sencai/sencai-agent/internal/patch"
)

// The Send*Result methods tell the caller whether the result needs to be offered again:
// only when the upload was refused for want of the capability that gates it, which can
// arrive a moment after the connection (cmd/start.go retries the first result of a
// process then). Everything else is settled: written, kept for the next connection, or
// dropped for a reason waiting does not cure.
func TestSendResultsSayWhetherTheCapabilityIsStillMissing(t *testing.T) {
	for name, tc := range map[string]struct {
		cap  string
		send func(c *Client) ReportResult
	}{
		"inventory": {"inventory:scan", func(c *Client) ReportResult { return c.SendInventoryResult(inventory.ScanResult{Error: "x"}) }},
		"patches":   {"patch_management:scan", func(c *Client) ReportResult { return c.SendPatchScanResult(patch.ScanResult{PackageMgr: "apt"}) }},
		"cis":       {"cis:scan", func(c *Client) ReportResult { return c.SendCISScanResult(cis.ScanResult{HardeningScore: 5}) }},
	} {
		t.Run(name, func(t *testing.T) {
			c := newSpoolClient(t, "monitor") // connected to nobody, holds no scan capability
			if got := tc.send(c); got != ReportCapabilityMissing {
				t.Fatalf("without %s: %v, want ReportCapabilityMissing", tc.cap, got)
			}
			if k := spooled(t, c); len(k) != 0 {
				t.Fatalf("a result refused for want of %s was kept: %v", tc.cap, k)
			}
			// The lease arrives. No connection: the result is kept for the next one, and
			// that is settled (nothing to offer again).
			c.cfg.Capabilities = []string{"monitor", tc.cap}
			if got := tc.send(c); got != ReportSettled {
				t.Fatalf("with %s and no connection: %v, want ReportSettled (kept in the spool)", tc.cap, got)
			}
			if k := spooled(t, c); len(k) != 1 {
				t.Fatalf("spooled kinds %v, want exactly one", k)
			}
		})
	}
}

// The path the retry exists for: the first offer is refused (no lease yet), the lease
// arrives, the SAME result is offered again and goes out once.
func TestAResultRefusedForWantOfTheLeaseGoesOutOnceWhenOfferedAgain(t *testing.T) {
	c, readNext := newTestClient(t, nil)
	res := patch.ScanResult{PackageMgr: "dnf"}
	if got := c.SendPatchScanResult(res); got != ReportCapabilityMissing {
		t.Fatalf("first offer: %v, want ReportCapabilityMissing", got)
	}
	c.cfg.Capabilities = []string{"patch_management:scan"}
	if got := c.SendPatchScanResult(res); got != ReportSettled {
		t.Fatalf("second offer: %v, want ReportSettled", got)
	}
	got := readNext(t)
	if got["type"] != "patch_scan_result" || got["package_mgr"] != "dnf" {
		t.Fatalf("frame %v, want the patch_scan_result of the offered result", got)
	}
}

// A result that cannot be encoded within the gateway's limit is dropped: settled,
// because waiting does not make it smaller.
func TestAResultThatIsTooBigIsSettledNotOfferedAgain(t *testing.T) {
	c := newSpoolClient(t)
	big := inventory.ScanResult{Error: string(make([]byte, maxResultFrameBytes+1))}
	if got := c.SendInventoryResult(big); got != ReportSettled {
		t.Fatalf("an oversized result: %v, want ReportSettled (dropped, a retry cannot cure it)", got)
	}
}
