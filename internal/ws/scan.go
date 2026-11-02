package ws

import (
	"log"
	"sync"

	"github.com/sencai/sencai-agent/internal/fleetsig"
	"github.com/sencai/sencai-agent/internal/scanrun"
)

// On-demand scans (VM-204). A verified "scan" command (internal/fleetsig, kind
// "scan") asks the agent to run its inventory scan and/or its patch scan now, so an
// operator who just installed a fix can see the result without waiting for the next
// daily scan.
//
// There is no unsigned form: the legacy decoder knows no such frame type, so an
// unsigned "scan" is ignored like any unknown type (a test pins it). The command only
// ever starts the scans the agent already runs on a timer, through the same
// scanrun.Runner, and the result travels the same way as a scheduled one (the
// inventory_result / patch_scan_result frame, spooled while offline). Nothing about
// the host is decided by the command's content beyond WHICH of the two scans to run.
//
// What the platform learns: nothing, directly. There is no acknowledgement frame in
// this change; the agent only logs what it did with each request. The platform must
// not claim a fresh scan until an inventory with a later collected_at arrives.

// scanCapability is the capability a scan needs locally, the same one that gates
// sending its result (SendInventoryResult / SendPatchScanResult). Checked against the
// effective capability set, so a lapsed lease or a revoked grant stops it.
var scanCapability = map[string]string{
	fleetsig.ScanInventory: "inventory:scan",
	fleetsig.ScanPatches:   "patch_management:scan",
}

type scanRunners struct {
	mu sync.RWMutex
	m  map[string]*scanrun.Runner
}

func (s *scanRunners) set(name string, r *scanrun.Runner) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]*scanrun.Runner{}
	}
	s.m[name] = r
}

func (s *scanRunners) get(name string) *scanrun.Runner {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.m[name]
}

// SetScanRunner registers the runner that performs the named on-demand scan
// (fleetsig.ScanInventory or fleetsig.ScanPatches). cmd/start registers the same
// runners the daily timer uses, which is what keeps the two from running side by side.
func (c *Client) SetScanRunner(name string, r *scanrun.Runner) { c.scans.set(name, r) }

// handleScanRequest runs the scans a verified scan command named. The args were
// validated by the verifier (a closed set, ascending, no duplicates); this still
// checks each name against the local capability gate and the registered runners.
func (c *Client) handleScanRequest(cid string, scans []string) {
	caps := c.effectiveCaps()
	for _, name := range scans {
		need, known := scanCapability[name]
		if !known {
			log.Printf("ws: scan_request: cid=%s scan=%q refused — not a scan this agent can run", trimLog(cid), trimLog(name))
			continue
		}
		if !hasCapability(caps, need) {
			log.Printf("ws: scan_request: cid=%s scan=%s refused — agent lacks %s capability", trimLog(cid), name, need)
			continue
		}
		r := c.scans.get(name)
		if r == nil {
			log.Printf("ws: scan_request: cid=%s scan=%s not run — no runner is registered for it in this build", trimLog(cid), name)
			continue
		}
		switch r.Request() {
		case scanrun.Started:
			log.Printf("ws: scan_request: cid=%s scan=%s started", trimLog(cid), name)
		case scanrun.Coalesced:
			log.Printf("ws: scan_request: cid=%s scan=%s coalesced — a scan is already running; one more run is queued and starts when it ends, so the result is collected after this request", trimLog(cid), name)
		}
	}
}
