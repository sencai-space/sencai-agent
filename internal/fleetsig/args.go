package fleetsig

import "encoding/json"

// Command kinds.
const (
	KindExec              = "exec"
	KindRunbook           = "runbook"
	KindPatches           = "patches"
	KindQuarantine        = "quarantine"
	KindQuarantineRelease = "quarantine_release"
	KindUpdate            = "update"
	KindSecretDelivery    = "secret_delivery"
	KindSecretMaterial    = "secret_material"
	KindRevoke            = "revoke"
	KindCaps              = "caps"
	KindProbes            = "probes"
	KindTrustUpdate       = "trust_update"
	// KindScan (VM-204, command_proto 2): run an inventory scan and/or a patch scan now.
	KindScan = "scan"
	// The patch v2 kinds of the controlled-fix module (VM-A02, command_proto 3). They exist only in
	// signed form: there is no legacy frame for any of them (the unsigned apply_patches stays a
	// refusal-only type).
	KindPatchPreview = "patch_preview" // simulate an approved package list, install nothing
	KindPatchApply   = "patch_apply"   // install exactly the approved package list
	KindGateCheck    = "gate_check"    // run the checks of a post-fix gate
)

// The kinds of the in-cluster Kubernetes agent (CLOUD-36). They belong to a separate profile
// (Options.Profile = ProfileK8s): a host agent refuses them as an unknown kind and a k8s agent
// refuses every host kind, so a command signed for one cannot be accepted by the other even if
// the agent id and organisation matched.
const (
	KindK8sTrafficSwitch   = "k8s_traffic_switch"   // set the green weight of one allowlisted traffic object
	KindK8sTrafficRollback = "k8s_traffic_rollback" // restore the state recorded before the last switch
)

// Verifier profiles.
const (
	ProfileHost = ""
	ProfileK8s  = "k8s"
)

var k8sKinds = map[string]bool{KindK8sTrafficSwitch: true, KindK8sTrafficRollback: true}

// The scans a KindScan command may name. A closed set: a name outside it is a bad
// payload, so a signed envelope can never make the agent run anything else.
const (
	ScanInventory = "inventory"
	ScanPatches   = "patches"
)

// ScanNames returns the scans a KindScan command may name, in the ascending order the
// args must list them.
func ScanNames() []string { return []string{ScanInventory, ScanPatches} }

var stateKinds = map[string]bool{KindCaps: true, KindProbes: true}

var commandKinds = map[string]bool{
	KindExec: true, KindRunbook: true, KindPatches: true, KindQuarantine: true,
	KindQuarantineRelease: true, KindUpdate: true, KindSecretDelivery: true,
	KindSecretMaterial: true, KindRevoke: true, KindCaps: true, KindProbes: true, KindScan: true,
	KindPatchPreview: true, KindPatchApply: true, KindGateCheck: true,
	KindShellOpen: true, KindShellClose: true,
	KindK8sTrafficSwitch: true, KindK8sTrafficRollback: true,
}

// ttlMax is the longest allowed exp-iat per kind, seconds.
var ttlMax = map[string]int64{
	KindExec: 900, KindRunbook: 900, KindPatches: 900, KindQuarantine: 900,
	KindQuarantineRelease: 900, KindUpdate: 3600, KindRevoke: 3600, KindSecretDelivery: 3600,
	KindSecretMaterial: 300, KindCaps: leaseMax, KindProbes: leaseMax,
	KindScan: 300,
	// patch v2: the envelope life is a ceiling; the backend uses 300 s (preview, gate) and 600 s (apply).
	KindPatchPreview: 900, KindPatchApply: 900, KindGateCheck: 900,
	// interactive shell (OPS-125): an open is for the person who is waiting for it, a close is a stop order
	KindShellOpen: 60, KindShellClose: 300,
	// k8s traffic: the agent sees the command on its next heartbeat, so five minutes is the ceiling.
	KindK8sTrafficSwitch: 300, KindK8sTrafficRollback: 300,
}

var actorTypes = map[string]bool{"user": true, "service": true, "policy": true, "apikey": true, "system": true}

// argsInfo is what validateArgs extracts besides pass/fail.
type argsInfo struct {
	caps         []string
	probesRaw    json.RawMessage
	allClearDisk bool // runbook whose every action is clear_disk_space
	// windowEnd is the patch_apply window_end; verify checks it against the envelope iat
	// (a window that is already over when it was signed is a bad payload).
	windowEnd int64
	// shellSID is the shell_open session id; verify requires the envelope's cid to equal it.
	shellSID string
}

// validateArgs checks args against the exact shape of a kind. Unknown members
// are a failure.
func validateArgs(kind string, a map[string]json.RawMessage) (argsInfo, bool) {
	var info argsInfo
	switch kind {
	case KindExec:
		if !exactKeys(a, []string{"command", "timeout_seconds"}) {
			return info, false
		}
		c, ok1 := gStr(a["command"])
		t, ok2 := gInt(a["timeout_seconds"])
		return info, ok1 && ok2 && len(c) >= 1 && len(c) <= 16384 && !containsNUL(c) && t >= 1 && t <= 900
	case KindRunbook:
		if !exactKeys(a, []string{"actions", "dry_run"}) {
			return info, false
		}
		if _, ok := gBool(a["dry_run"]); !ok {
			return info, false
		}
		var acts []json.RawMessage
		if len(a["actions"]) == 0 || a["actions"][0] != '[' || json.Unmarshal(a["actions"], &acts) != nil ||
			len(acts) < 1 || len(acts) > 32 {
			return info, false
		}
		info.allClearDisk = true
		for _, ar := range acts {
			am, err := parseObject(ar)
			if err != nil || !exactKeys(am, []string{"type", "params"}) {
				return info, false
			}
			t, ok := gStr(am["type"])
			p, ok2 := gStrMap(am["params"])
			if !ok || !ok2 || t == "" || len(t) > 64 || len(p) > 32 {
				return info, false
			}
			for pk, pv := range p {
				if len(pk) > 64 || len(pv) > 4096 {
					return info, false
				}
			}
			if t != "clear_disk_space" {
				info.allClearDisk = false
			}
		}
		return info, true
	case KindPatches:
		if !exactKeys(a, []string{"maintenance_windows"}) {
			return info, false
		}
		w, ok := gStrArray(a["maintenance_windows"])
		return info, ok && len(w) <= 8
	case KindScan:
		if !exactKeys(a, []string{"scans"}) {
			return info, false
		}
		// ascending and without duplicates, from the closed set: one canonical form
		sc, ok := gStrArray(a["scans"])
		if !ok || len(sc) < 1 || len(sc) > len(ScanNames()) {
			return info, false
		}
		for i, name := range sc {
			if name != ScanInventory && name != ScanPatches {
				return info, false
			}
			if i > 0 && sc[i-1] >= name {
				return info, false
			}
		}
		return info, true
	case KindK8sTrafficSwitch:
		return validateK8sTraffic(a, true)
	case KindK8sTrafficRollback:
		return validateK8sTraffic(a, false)
	case KindPatchPreview:
		return validatePatchPreview(a)
	case KindPatchApply:
		return validatePatchApply(a)
	case KindGateCheck:
		return validateGateCheck(a)
	case KindShellOpen:
		return validateShellOpen(a)
	case KindShellClose:
		return validateShellClose(a)
	case KindQuarantine, KindQuarantineRelease, KindRevoke:
		if !exactKeys(a, []string{"reason"}) {
			return info, false
		}
		r, ok := gStr(a["reason"])
		return info, ok && len(r) <= 256 && noCtl(r)
	case KindUpdate:
		if !exactKeys(a, []string{"version", "ring", "sha256"}) {
			return info, false
		}
		ver, ok1 := gStr(a["version"])
		ring, ok2 := gInt(a["ring"])
		sm, err := parseObject(a["sha256"])
		if err != nil || !exactKeys(sm, []string{"linux-amd64", "linux-arm64"}) {
			return info, false
		}
		s1, ok3 := gStr(sm["linux-amd64"])
		s2, ok4 := gStr(sm["linux-arm64"])
		return info, ok1 && ok2 && ok3 && ok4 && len(ver) <= 64 && reVer.MatchString(ver) && ring <= 100 &&
			reHex64.MatchString(s1) && reHex64.MatchString(s2)
	case KindSecretDelivery:
		if !exactKeys(a, []string{"command_type", "payload"}) {
			return info, false
		}
		ct, ok := gStr(a["command_type"])
		pl := a["payload"]
		if !ok || (ct != "secret_delivery.apply" && ct != "secret_delivery.delete") ||
			len(pl) <= 1 || len(pl) > 2048 || pl[0] != '{' {
			return info, false
		}
		_, err := parseObject(pl)
		return info, err == nil
	case KindSecretMaterial:
		if !exactKeys(a, []string{"alg", "epk", "nonce", "ct", "value_version", "rpk_sha256"}) {
			return info, false
		}
		s1, o1 := gStr(a["alg"])
		s2, o2 := gStr(a["epk"])
		s3, o3 := gStr(a["nonce"])
		s4, o4 := gStr(a["ct"])
		vv, o5 := gInt(a["value_version"])
		s6, o6 := gStr(a["rpk_sha256"])
		// value_version must fit the uint32 the secret delivery frame carries.
		return info, o1 && o2 && o3 && o4 && o5 && o6 && s1 != "" && s2 != "" && s3 != "" && s4 != "" &&
			vv <= 1<<32-1 && reHex64.MatchString(s6)
	case KindCaps:
		if !exactKeys(a, []string{"capabilities"}) {
			return info, false
		}
		c, ok := gStrArray(a["capabilities"])
		if !ok || len(c) > 64 {
			return info, false
		}
		for i, s := range c {
			// ascending, no duplicates, and the regexp excludes every wildcard
			if !reCap.MatchString(s) || (i > 0 && c[i-1] >= s) {
				return info, false
			}
		}
		info.caps = c
		return info, true
	case KindProbes:
		if !exactKeys(a, []string{"probes"}) {
			return info, false
		}
		var ps []json.RawMessage
		if len(a["probes"]) == 0 || a["probes"][0] != '[' || json.Unmarshal(a["probes"], &ps) != nil || len(ps) > 100 {
			return info, false
		}
		prev := ""
		for i, pr := range ps {
			pm, err := parseObject(pr)
			if err != nil || !exactKeys(pm, []string{"id", "name", "binary", "args", "timeout_seconds", "interval_minutes"}) {
				return info, false
			}
			id, o1 := gStr(pm["id"])
			_, o2 := gStr(pm["name"])
			_, o3 := gStr(pm["binary"])
			_, o4 := gStrArray(pm["args"])
			_, o5 := gInt(pm["timeout_seconds"])
			_, o6 := gInt(pm["interval_minutes"])
			if !o1 || !o2 || !o3 || !o4 || !o5 || !o6 || id == "" || (i > 0 && prev >= id) {
				return info, false
			}
			prev = id
		}
		info.probesRaw = append(json.RawMessage(nil), a["probes"]...)
		return info, true
	}
	return info, false
}

func containsNUL(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == 0 {
			return true
		}
	}
	return false
}

// validateK8sTraffic checks the args of the two k8s traffic kinds. Identifiers only: the objects an
// agent may touch are decided by its own allowlist, so the envelope can name one but never widen it.
func validateK8sTraffic(a map[string]json.RawMessage, sw bool) (argsInfo, bool) {
	var info argsInfo
	keys := []string{"deployment", "namespace", "object_kind", "object_name"}
	if sw {
		keys = append(keys, "green_weight")
	}
	if !exactKeys(a, keys) {
		return info, false
	}
	dep, ok1 := gStr(a["deployment"])
	ns, ok2 := gStr(a["namespace"])
	kind, ok3 := gStr(a["object_kind"])
	name, ok4 := gStr(a["object_name"])
	if !ok1 || !ok2 || !ok3 || !ok4 || !reDocID.MatchString(dep) || !reK8sName.MatchString(ns) ||
		!reK8sName.MatchString(name) || (kind != "TraefikService" && kind != "Service") {
		return info, false
	}
	if sw {
		w, ok := gInt(a["green_weight"])
		if !ok || w < 0 || w > 100 {
			return info, false
		}
	}
	return info, true
}
