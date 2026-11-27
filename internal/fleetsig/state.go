package fleetsig

import (
	"encoding/json"
	"sort"
)

// Limits and clock tolerances (seconds unless noted).
const (
	maxFrame     = 192 * 1024
	maxPayload   = 128 * 1024
	maxSigBytes  = 72
	minSigBytes  = 8
	skewFuture   = 300 // iat may be at most this far ahead of the effective clock
	skewPast     = 120 // an envelope stays valid this long after exp
	maxSeen      = 2048
	seenReserve  = 256 // seen-set slots kept for revoke, quarantine, quarantine_release
	leaseMax     = 604800
	verAhead     = 3600 // ver (ms since epoch) may exceed the signed iat by at most this many seconds
	maxCosigs    = 3
	jitMaxLife   = 3600 // naf of a JIT key (restrictive trust_update) is at most iat + 1 h
	maxRejKept   = 8
	statusSchema = 1
)

// Lease is a verified capability set with its expiry.
type Lease struct {
	List []string `json:"list"`
	Exp  int64    `json:"exp"`
}

// ProbeLease is a verified probe definition set (the raw JSON array of the
// signed args, decoded by the caller) with its expiry.
type ProbeLease struct {
	Defs json.RawMessage `json:"defs"`
	Exp  int64           `json:"exp"`
}

// ExtraKey is a key added by trust_update.
type ExtraKey struct {
	Kid   string   `json:"kid"`
	Role  string   `json:"role"`
	Pub   string   `json:"pub"` // base64 (std) SPKI DER
	Nbf   int64    `json:"nbf"`
	Naf   int64    `json:"naf"`
	Scope []string `json:"scope"`
}

// Trust is the persisted result of the accepted trust_updates. Revocations are
// cumulative (never undone); added keys replace the previous added set.
type Trust struct {
	Epoch   int64      `json:"epoch"`
	Hash    string     `json:"hash"`
	Revoked []string   `json:"revoked"`
	Extra   []ExtraKey `json:"extra"`
}

// State is everything a decision needs, i.e. the content of command-state.json.
// The one-way latch is NOT in here: it is a separate lock file so that a damaged
// state file can never reopen the way back to unsigned frames.
type State struct {
	V          int               `json:"v"`
	AgentID    string            `json:"agent_id"`
	OID        string            `json:"oid"`
	MaxIAT     int64             `json:"max_iat"`
	Fence      int64             `json:"fence"`
	LastQ      int64             `json:"last_q_iat"`
	Seen       map[string]int64  `json:"seen"`
	HW         map[string]int64  `json:"hw"`
	HWKid      map[string]string `json:"hw_kid"`
	Hash       map[string]string `json:"hash"`
	Caps       *Lease            `json:"caps"`
	Probes     *ProbeLease       `json:"probes"`
	Trust      Trust             `json:"trust"`
	GatewayCA  GatewayCAState    `json:"gateway_ca"`
	MinVersion string            `json:"min_version"`
}

func newState(agentID string) *State {
	return &State{V: 1, AgentID: agentID, Seen: map[string]int64{}, HW: map[string]int64{},
		HWKid: map[string]string{}, Hash: map[string]string{}}
}

// normalise makes the maps non-nil after a decode.
func (s *State) normalise() {
	if s.Seen == nil {
		s.Seen = map[string]int64{}
	}
	if s.HW == nil {
		s.HW = map[string]int64{}
	}
	if s.HWKid == nil {
		s.HWKid = map[string]string{}
	}
	if s.Hash == nil {
		s.Hash = map[string]string{}
	}
}

func (s *State) clone() *State {
	c := *s
	c.Seen = make(map[string]int64, len(s.Seen)+2)
	for k, v := range s.Seen {
		c.Seen[k] = v
	}
	c.HW = make(map[string]int64, len(s.HW))
	for k, v := range s.HW {
		c.HW[k] = v
	}
	c.HWKid = make(map[string]string, len(s.HWKid))
	for k, v := range s.HWKid {
		c.HWKid[k] = v
	}
	c.Hash = make(map[string]string, len(s.Hash))
	for k, v := range s.Hash {
		c.Hash[k] = v
	}
	if s.Caps != nil {
		l := *s.Caps
		l.List = append([]string(nil), s.Caps.List...)
		c.Caps = &l
	}
	if s.Probes != nil {
		p := *s.Probes
		p.Defs = append(json.RawMessage(nil), s.Probes.Defs...)
		c.Probes = &p
	}
	c.Trust.Revoked = append([]string(nil), s.Trust.Revoked...)
	c.Trust.Extra = make([]ExtraKey, len(s.Trust.Extra))
	for i, e := range s.Trust.Extra {
		e.Scope = append([]string(nil), e.Scope...)
		c.Trust.Extra[i] = e
	}
	c.GatewayCA = s.GatewayCA.clone()
	return &c
}

// resetPerAgent clears everything that belongs to one agent identity. trust and
// min_version are not per agent and stay.
func (s *State) resetPerAgent(agentID string) {
	s.AgentID = agentID
	s.OID, s.MaxIAT, s.LastQ = "", 0, 0
	s.Seen, s.HW, s.HWKid, s.Hash = map[string]int64{}, map[string]int64{}, map[string]string{}, map[string]string{}
	s.Caps, s.Probes = nil, nil
}

// retained are the capabilities an agent keeps after a lease ran out: read-only
// and protective ones only. Dangerous ones (exec, runbook:execute,
// patch_management:apply, agent:update, secret:deliver) lapse with the lease.
// They only ever come from the last VERIFIED set, so consent is never bypassed.
var retained = map[string]bool{
	"monitor": true, "agent:status": true, "cis:scan": true, "inventory:scan": true,
	"log_shipping:app": true, "log_shipping:system": true, "patch_management:scan": true,
	"probe": true, "quarantine:isolate": true, "quarantine:release": true,
}

// effectiveCaps computes the capability set at nowEff: the stored list while the
// lease holds, otherwise "monitor" plus the retained part of the last verified list.
func (s *State) effectiveCaps(nowEff int64) []string {
	c := s.Caps
	if c != nil && nowEff <= c.Exp+skewPast {
		return append([]string(nil), c.List...)
	}
	out := []string{"monitor"}
	if c != nil {
		for _, name := range c.List {
			if retained[name] && name != "monitor" {
				out = append(out, name)
			}
		}
	}
	sort.Strings(out)
	return out
}
