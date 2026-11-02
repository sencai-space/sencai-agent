package fleetsig

import (
	"strings"
	"testing"
)

// VM-204: the "scan" command kind. It asks the agent to run an inventory scan and/or a
// patch scan now. These tests pin the envelope rules; the golden vectors of
// fleet-vectors-v1.json are untouched and keep proving the older kinds.

func TestScanIsAcceptedWithAnInventoryAndOrAPatchScan(t *testing.T) {
	for _, args := range []string{
		`{"scans":["inventory"]}`,
		`{"scans":["patches"]}`,
		`{"scans":["inventory","patches"]}`,
	} {
		e := newTestEnv(t, ModeRequired)
		r := e.mustAccept(spec{kind: KindScan, args: args, cid: "scan-1"})
		if r.Cmd == nil || r.Cmd.Kind != KindScan || r.Cmd.CID != "scan-1" || string(r.Cmd.Args) != args {
			t.Fatalf("%s: unexpected command %+v", args, r.Cmd)
		}
	}
}

func TestScanArgsAreExact(t *testing.T) {
	for name, args := range map[string]string{
		"empty list":                `{"scans":[]}`,
		"no scans member":           `{}`,
		"unknown member":            `{"scans":["inventory"],"extra":1}`,
		"null member":               `{"scans":null}`,
		"not an array":              `{"scans":"inventory"}`,
		"an unknown scan":           `{"scans":["cis"]}`,
		"a shell command":           `{"scans":["inventory; id"]}`,
		"upper case":                `{"scans":["Inventory"]}`,
		"duplicate":                 `{"scans":["inventory","inventory"]}`,
		"not in ascending order":    `{"scans":["patches","inventory"]}`,
		"more than the two scans":   `{"scans":["inventory","patches","patches"]}`,
		"a number in the list":      `{"scans":[1]}`,
		"a null in the list":        `{"scans":["inventory",null]}`,
		"a member in another case":  `{"Scans":["inventory"]}`,
		"a duplicate member":        `{"scans":["inventory"],"scans":["patches"]}`,
		"patch_management:scan cap": `{"scans":["patch_management:scan"]}`,
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t, ModeRequired)
			e.mustReject(spec{kind: KindScan, args: args}, BadPayload)
		})
	}
}

// A scan is not privileged work, so its envelope is short-lived: a late one is refused.
func TestScanLivesAtMostFiveMinutes(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	e.mustAccept(spec{kind: KindScan, iat: tT0, exp: tT0 + 300})
	e.mustReject(spec{kind: KindScan, iat: tT0, exp: tT0 + 301}, TTLTooLong)
}

// The command id is single use: a lost request is re-issued under a new id, never
// re-sent, so a replayed or re-signed copy cannot trigger a second scan.
func TestScanCommandIDIsSingleUseAndSoIsTheEnvelope(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	e.mustAccept(spec{kind: KindScan, jti: "00000000000000000000000000000001", cid: "scan-9"})
	e.mustReject(spec{kind: KindScan, jti: "00000000000000000000000000000001", cid: "scan-10"}, Replay)
	e.mustReject(spec{kind: KindScan, jti: "00000000000000000000000000000002", cid: "scan-9"}, Replay)
	e.restart()
	e.mustReject(spec{kind: KindScan, jti: "00000000000000000000000000000003", cid: "scan-9"}, Replay)
	e.mustAccept(spec{kind: KindScan, jti: "00000000000000000000000000000004", cid: "scan-11"})
}

func TestScanIsBoundToThisAgentAndOrganisation(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	e.mustReject(spec{kind: KindScan, aid: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}, WrongAgent)
	e.mustAccept(spec{kind: KindScan})
	e.mustReject(spec{kind: KindScan, oid: "ffffffffffffffffffffffffffffffff"}, WrongOrg)
}

// While an update drains, no new work starts; a refused scan leaves no trace, so the
// same envelope can be accepted afterwards.
func TestScanIsRefusedDuringAnUpdateDrainAndLeavesNoTrace(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	draining := true
	e.opts.KindGate = func(kind string) Reason {
		if draining && kind == KindScan {
			return AgentUpdating
		}
		return ""
	}
	e.restart()
	s := spec{kind: KindScan, jti: "00000000000000000000000000000007", cid: "scan-7"}
	e.mustReject(s, AgentUpdating)
	draining = false
	e.mustAccept(s)
}

func TestScanNeedsACommandClassKeyWithTheKindInItsScope(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	// A frame signed by a ROOT key is not a command (roots sign trust updates only).
	e.mustReject(spec{kind: KindScan, signer: e.auth.root, kid: e.auth.rootKID}, BadSignature)
}

// An unsigned frame of any name that could mean "scan" is not a privileged legacy
// type: it is ignored, so there is no unsigned path to a scan at all.
func TestThereIsNoUnsignedFormOfScan(t *testing.T) {
	for _, mode := range []string{ModeAuto, ModeRequired} {
		e := newTestEnv(t, mode)
		for _, typ := range []string{"scan", "scan_now", "run_scan", "inventory_scan", "request_scan"} {
			if got := e.v.Gate(typ); got != GateIgnore {
				t.Errorf("mode %s: Gate(%q) = %v, want GateIgnore", mode, typ, got)
			}
		}
	}
}

func TestStatusReportsProtocolLevelTwoBecauseThisBuildVerifiesScan(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	if got := e.v.Status("v").Proto; got != 2 {
		t.Fatalf("proto %d, want 2: the backend sends a scan command only to agents that report 2 or more", got)
	}
}

func TestTheScanNamesAreTheClosedSetTheAgentCanRun(t *testing.T) {
	if strings.Join(ScanNames(), ",") != "inventory,patches" {
		t.Fatalf("scan names %v", ScanNames())
	}
}
