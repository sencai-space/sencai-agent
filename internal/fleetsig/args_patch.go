package fleetsig

import (
	"encoding/json"
	"errors"
	"regexp"
)

// The patch v2 kinds (VM-A02, command_proto 3): patch_preview, patch_apply, gate_check.
// Their args are exact member sets like every other kind: an unknown member, a null, a
// duplicate member, a wrong type or a value outside its range is a bad_payload. The
// cross-field rules of the contract (window span, no duplicate item, allow_deps disjoint
// from the items) are enforced here too, after the signature, so an envelope the
// backend should never have produced cannot reach a handler.

// Vocabulary shared with the handlers.
const (
	PkgMgrApt = "apt"

	OriginSecurityOnly = "security_only"
	OriginAny          = "any"

	ServiceRestartsDefer = "defer"
	ServiceRestartsAllow = "allow"

	PhasePreSnapshot = "pre_snapshot"
	PhasePre         = "pre"
	PhasePost        = "post"

	CheckScript        = "script"
	CheckProbe         = "probe"
	CheckServiceActive = "service_active"
	CheckDockerPS      = "docker_ps"
	CheckHTTPAgent     = "http_agent"
)

// Bounds of the contract (fix-design 7.2).
const (
	MaxPatchItems     = 200
	MaxAllowDeps      = 400
	MaxExclude        = 64
	MaxGateChecks     = 16
	MaxCheckArgs      = 16
	minWindowSpan     = 60
	maxWindowSpan     = 86400
	minMinRemaining   = 60
	maxMinRemaining   = 3600
	minMaxRun         = 300
	maxMaxRun         = 14400
	maxGateTotal      = 1800
	maxGateCheckTO    = 600
	maxCheckTarget    = 1024
	maxCheckArg       = 256
	maxCheckExpect    = 64
	maxCheckContains  = 256
	patchTargetNameRe = `^[a-z0-9][a-z0-9+.-]{0,127}$`
)

var (
	rePkgName   = regexp.MustCompile(patchTargetNameRe)
	rePkgArch   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,15}$`)
	rePkgVer    = regexp.MustCompile(`^[0-9A-Za-z.+~:-]{1,128}$`)
	reExclude   = regexp.MustCompile(`^[a-z0-9*+.?-]{1,128}$`)
	reCheckID   = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)
	errBadArgs  = errors.New("fleetsig: the args are not valid for this kind")
	checkTypes  = map[string]bool{CheckScript: true, CheckProbe: true, CheckServiceActive: true, CheckDockerPS: true, CheckHTTPAgent: true}
	gatePhases  = map[string]bool{PhasePreSnapshot: true, PhasePre: true, PhasePost: true}
	patchOrigin = map[string]bool{OriginSecurityOnly: true, OriginAny: true}
)

// validPkgName is the package-name rule of fix-design 7.2 plus the apt-modifier rule: apt
// reads a trailing '-' on a package argument as REMOVE and a single trailing '+' as the
// install modifier (a second spelling of the same package, which would also slip past the
// duplicate and allow_deps-disjoint checks), and `--` does not switch either off
// (measured in a Debian 13 container: `apt-get -s install -- dash-` removes dash). Real
// packages such as g++ and libstdc++6 stay valid: only the last character decides.
func validPkgName(s string) bool {
	if !rePkgName.MatchString(s) {
		return false
	}
	switch s[len(s)-1] {
	case '-':
		return false
	case '+':
		return len(s) >= 2 && s[len(s)-2] == '+'
	}
	return true
}

// validPkgArch: the same trailing-'-' hazard exists after a colon (`dash:amd64-` removes).
func validPkgArch(s string) bool {
	return rePkgArch.MatchString(s) && s[len(s)-1] != '-'
}

// PatchItem is one package of an approved list.
type PatchItem struct {
	Name       string `json:"name"`
	Arch       string `json:"arch"`
	MinVersion string `json:"min_version"`
	PinVersion string `json:"pin_version"`
}

// PatchPreviewArgs are the verified args of a patch_preview command.
type PatchPreviewArgs struct {
	PkgMgr  string      `json:"pkg_mgr"`
	Items   []PatchItem `json:"items"`
	Origin  string      `json:"origin"`
	Exclude []string    `json:"exclude"`
	Refresh bool        `json:"refresh"`
}

// PatchApplyArgs are the verified args of a patch_apply command. WindowStart and
// WindowEnd are unix seconds (the real opening clipped to at most 24 h); MaxRunS is a
// detection ceiling, never a deadline Sencai enforces by signalling apt (D11).
type PatchApplyArgs struct {
	PkgMgr          string      `json:"pkg_mgr"`
	Items           []PatchItem `json:"items"`
	AllowDeps       []string    `json:"allow_deps"`
	Origin          string      `json:"origin"`
	Exclude         []string    `json:"exclude"`
	ServiceRestarts string      `json:"service_restarts"`
	WindowStart     int64       `json:"window_start"`
	WindowEnd       int64       `json:"window_end"`
	MinRemainingS   int64       `json:"min_remaining_s"`
	MaxRunS         int64       `json:"max_run_s"`
	RestorePoint    string      `json:"restore_point"`
	PostScan        bool        `json:"post_scan"`
}

// GateCheckSpec is one check of a gate_check command.
type GateCheckSpec struct {
	ID       string   `json:"id"`
	Type     string   `json:"type"`
	TimeoutS int64    `json:"timeout_s"`
	Target   string   `json:"target"`
	Args     []string `json:"args"`
	Expect   string   `json:"expect"`
	Contains string   `json:"contains"`
}

// GateCheckArgs are the verified args of a gate_check command.
type GateCheckArgs struct {
	Phase         string          `json:"phase"`
	TotalTimeoutS int64           `json:"total_timeout_s"`
	Checks        []GateCheckSpec `json:"checks"`
}

// DecodePatchPreviewArgs validates raw (the signed args bytes of a verified command) a
// second time and decodes it. The verifier already did; this is the handler's own check.
func DecodePatchPreviewArgs(raw json.RawMessage) (PatchPreviewArgs, error) {
	var a PatchPreviewArgs
	if !validArgsBytes(KindPatchPreview, raw) || json.Unmarshal(raw, &a) != nil {
		return a, errBadArgs
	}
	return a, nil
}

// DecodePatchApplyArgs: see DecodePatchPreviewArgs.
func DecodePatchApplyArgs(raw json.RawMessage) (PatchApplyArgs, error) {
	var a PatchApplyArgs
	if !validArgsBytes(KindPatchApply, raw) || json.Unmarshal(raw, &a) != nil {
		return a, errBadArgs
	}
	return a, nil
}

// DecodeGateCheckArgs: see DecodePatchPreviewArgs.
func DecodeGateCheckArgs(raw json.RawMessage) (GateCheckArgs, error) {
	var a GateCheckArgs
	if !validArgsBytes(KindGateCheck, raw) || json.Unmarshal(raw, &a) != nil {
		return a, errBadArgs
	}
	return a, nil
}

func validArgsBytes(kind string, raw json.RawMessage) bool {
	m, err := parseObject(raw)
	if err != nil {
		return false
	}
	_, ok := validateArgs(kind, m)
	return ok
}

// parseObjArray reads a JSON array of objects, min..max elements.
func parseObjArray(raw json.RawMessage, min, max int) ([]map[string]json.RawMessage, bool) {
	if len(raw) == 0 || raw[0] != '[' {
		return nil, false
	}
	var els []json.RawMessage
	if json.Unmarshal(raw, &els) != nil || len(els) < min || len(els) > max {
		return nil, false
	}
	out := make([]map[string]json.RawMessage, 0, len(els))
	for _, e := range els {
		m, err := parseObject(e)
		if err != nil {
			return nil, false
		}
		out = append(out, m)
	}
	return out, true
}

// validPkgNames reads an array of 0..max package-name strings (regex of an item name).
func validPkgNames(raw json.RawMessage, max int) ([]string, bool) {
	l, ok := gStrArray(raw)
	if !ok || len(l) > max {
		return nil, false
	}
	for _, s := range l {
		if !validPkgName(s) {
			return nil, false
		}
	}
	return l, true
}

func validExclude(raw json.RawMessage) bool {
	l, ok := gStrArray(raw)
	if !ok || len(l) > MaxExclude {
		return false
	}
	for _, s := range l {
		if !reExclude.MatchString(s) {
			return false
		}
	}
	return true
}

// validItems checks 1..MaxPatchItems item objects and rejects a duplicate name:arch.
// It returns the set of item names.
func validItems(raw json.RawMessage) (map[string]bool, bool) {
	objs, ok := parseObjArray(raw, 1, MaxPatchItems)
	if !ok {
		return nil, false
	}
	names := map[string]bool{}
	seen := map[string]bool{}
	for _, it := range objs {
		if !exactKeys(it, []string{"name", "arch", "min_version", "pin_version"}) {
			return nil, false
		}
		name, o1 := gStr(it["name"])
		arch, o2 := gStr(it["arch"])
		minV, o3 := gStr(it["min_version"])
		pinV, o4 := gStr(it["pin_version"])
		if !o1 || !o2 || !o3 || !o4 || !validPkgName(name) ||
			(arch != "" && !validPkgArch(arch)) ||
			!rePkgVer.MatchString(minV) || (pinV != "" && !rePkgVer.MatchString(pinV)) {
			return nil, false
		}
		k := name + ":" + arch
		if seen[k] {
			return nil, false
		}
		seen[k] = true
		names[name] = true
	}
	return names, true
}

func validateEnum(raw json.RawMessage, set map[string]bool) bool {
	s, ok := gStr(raw)
	return ok && set[s]
}

func validatePatchPreview(a map[string]json.RawMessage) (argsInfo, bool) {
	var info argsInfo
	if !exactKeys(a, []string{"pkg_mgr", "items", "origin", "exclude", "refresh"}) {
		return info, false
	}
	if !validateEnum(a["pkg_mgr"], map[string]bool{PkgMgrApt: true}) || !validateEnum(a["origin"], patchOrigin) ||
		!validExclude(a["exclude"]) {
		return info, false
	}
	if _, ok := gBool(a["refresh"]); !ok {
		return info, false
	}
	_, ok := validItems(a["items"])
	return info, ok
}

func validatePatchApply(a map[string]json.RawMessage) (argsInfo, bool) {
	var info argsInfo
	if !exactKeys(a, []string{"pkg_mgr", "items", "allow_deps", "origin", "exclude", "service_restarts",
		"window_start", "window_end", "min_remaining_s", "max_run_s", "restore_point", "post_scan"}) {
		return info, false
	}
	if !validateEnum(a["pkg_mgr"], map[string]bool{PkgMgrApt: true}) || !validateEnum(a["origin"], patchOrigin) ||
		!validateEnum(a["service_restarts"], map[string]bool{ServiceRestartsDefer: true, ServiceRestartsAllow: true}) ||
		!validExclude(a["exclude"]) {
		return info, false
	}
	items, ok := validItems(a["items"])
	if !ok {
		return info, false
	}
	deps, ok := validPkgNames(a["allow_deps"], MaxAllowDeps)
	if !ok {
		return info, false
	}
	seenDep := map[string]bool{}
	for _, d := range deps {
		if seenDep[d] || items[d] {
			return info, false // distinct, and never an item name
		}
		seenDep[d] = true
	}
	ws, o1 := gInt(a["window_start"])
	we, o2 := gInt(a["window_end"])
	minRem, o3 := gInt(a["min_remaining_s"])
	maxRun, o4 := gInt(a["max_run_s"])
	rp, o5 := gStr(a["restore_point"])
	post, o6 := gBool(a["post_scan"])
	if !o1 || !o2 || !o3 || !o4 || !o5 || !o6 {
		return info, false
	}
	span := we - ws
	if span < minWindowSpan || span > maxWindowSpan || minRem < minMinRemaining || minRem > maxMinRemaining ||
		minRem > span || maxRun < minMaxRun || maxRun > maxMaxRun {
		return info, false
	}
	if rp != "" && !reDocID.MatchString(rp) {
		return info, false
	}
	if !post { // post_scan MUST be true in v2: the rescan is how a fix becomes visible
		return info, false
	}
	info.windowEnd = we
	return info, true
}

func validateGateCheck(a map[string]json.RawMessage) (argsInfo, bool) {
	var info argsInfo
	if !exactKeys(a, []string{"phase", "total_timeout_s", "checks"}) {
		return info, false
	}
	total, ok := gInt(a["total_timeout_s"])
	if !validateEnum(a["phase"], gatePhases) || !ok || total < 1 || total > maxGateTotal {
		return info, false
	}
	objs, ok := parseObjArray(a["checks"], 1, MaxGateChecks)
	if !ok {
		return info, false
	}
	ids := map[string]bool{}
	for _, c := range objs {
		if !exactKeys(c, []string{"id", "type", "timeout_s", "target", "args", "expect", "contains"}) {
			return info, false
		}
		id, o1 := gStr(c["id"])
		typ, o2 := gStr(c["type"])
		to, o3 := gInt(c["timeout_s"])
		target, o4 := gStr(c["target"])
		args, o5 := gStrArray(c["args"])
		expect, o6 := gStr(c["expect"])
		contains, o7 := gStr(c["contains"])
		if !o1 || !o2 || !o3 || !o4 || !o5 || !o6 || !o7 || !reCheckID.MatchString(id) || ids[id] ||
			!checkTypes[typ] || to < 1 || to > maxGateCheckTO ||
			len(target) < 1 || len(target) > maxCheckTarget || !noCtl(target) ||
			len(args) > MaxCheckArgs || len(expect) > maxCheckExpect || !noCtl(expect) ||
			len(contains) > maxCheckContains || !noCtl(contains) {
			return info, false
		}
		ids[id] = true
		// args belong to the probe type only; every other type carries an empty list
		if typ != CheckProbe && len(args) != 0 {
			return info, false
		}
		for _, s := range args {
			if len(s) > maxCheckArg || !noCtl(s) {
				return info, false
			}
		}
	}
	return info, true
}
