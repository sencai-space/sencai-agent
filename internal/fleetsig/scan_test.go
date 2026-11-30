package fleetsig

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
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

// Levels are cumulative: 3 verifies the scan kind (level 2) and the patch v2 kinds (level 3), 4 also the gateway_ca frame (VULN-61).
func TestStatusReportsProtocolLevelFourBecauseThisBuildVerifiesPatchV2AndGatewayCA(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	if got := e.v.Status("v").Proto; got != 5 {
		t.Fatalf("proto %d, want 5: the backend sends the patch v2 kinds only to agents that report 3 or more, the gateway sends gateway_ca only to 4 or more and the shell kinds only to 5 or more", got)
	}
}

func TestTheScanNamesAreTheClosedSetTheAgentCanRun(t *testing.T) {
	if strings.Join(ScanNames(), ",") != "inventory,patches" {
		t.Fatalf("scan names %v", ScanNames())
	}
}

// A scan command sealed by the real backend code (sencai-backend internal/fleetsign,
// Sealer.Seal with ScanArgs, a throwaway key) must be accepted by this verifier. The
// fixture is the exact frame the backend produced (regenerate it from sencai-backend's
// fleetsign.Sealer if the wire shape of the scan kind ever changes); the two repositories
// share the wire shape only through such a fixture.
func TestAScanFrameSealedByTheBackendIsAccepted(t *testing.T) {
	raw, err := os.ReadFile("testdata/scan-backend-frame.json")
	if err != nil {
		t.Fatal(err)
	}
	var fx struct {
		Now     int64    `json:"now"`
		AgentID string   `json:"agent_id"`
		CID     string   `json:"cid"`
		Scans   []string `json:"scans"`
		PubPEM  string   `json:"pub_pem"`
		Frame   string   `json:"frame"`
	}
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	key, err := ParsePublicKeyPEM(fx.PubPEM, RoleCommand)
	if err != nil {
		t.Fatal(err)
	}
	ks, err := NewKeySetFromKeys(key)
	if err != nil {
		t.Fatal(err)
	}
	now := fx.Now
	mk := func(agent string) *Verifier {
		return New(Options{AgentID: agent, Mode: ModeRequired, Keys: ks, Store: &MemStore{}, Now: func() time.Time { return time.Unix(now+5, 0) }})
	}

	res := mk(fx.AgentID).Process([]byte(fx.Frame))
	if !res.Accepted || res.Cmd == nil || res.Cmd.Kind != KindScan || res.Cmd.CID != fx.CID {
		t.Fatalf("the backend's scan frame was refused: %v", res)
	}
	var args struct {
		Scans []string `json:"scans"`
	}
	if err := json.Unmarshal(res.Cmd.Args, &args); err != nil || strings.Join(args.Scans, ",") != strings.Join(fx.Scans, ",") {
		t.Fatalf("args %s (%v), want %v", res.Cmd.Args, err, fx.Scans)
	}

	// the same bytes for another agent, or after the lifetime ended, are refused
	if r := mk("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").Process([]byte(fx.Frame)); r.Accepted || r.Reason != WrongAgent {
		t.Fatalf("another agent: %v", r)
	}
	now += 3600
	if r := mk(fx.AgentID).Process([]byte(fx.Frame)); r.Accepted || r.Reason != Expired {
		t.Fatalf("an hour later: %v", r)
	}
}
