// Package wirecontract is a self-contained copy, for the tests of this repository, of what the
// sencai-backend ingest accepts from the messages this agent sends for the controlled fix:
// patch_preview_result, patch_apply_progress, patch_apply_result and the refusal of
// gate_check_result.
//
// Source of every set below: sencai-backend, package internal/fixattempt, files sanitize.go
// (sanitizeProgress, sanitizePreview, sanitizeApply, sanitizeGate, validName/validArch) and
// types.go (the regular expressions rePkgName, rePkgArch, rePkgVer, reOrigin, reUnit, reLib,
// reKernelRel, reTxnHash, reReason), as of the branch task/S7-A03 reviewed on 2026-11-09.
// The backend answers 400 to a message whose enumeration is outside these sets, and the agent
// then resends a final for seven days without it ever being acknowledged; it silently DROPS an
// item, dependency, unit or library whose text is outside the patterns, which can turn a
// succeeded apply into a failed one. Both are bugs of this agent, so the test helper reports
// both as problems.
//
// This package is not used by the agent itself, only by *_test.go files. When the backend
// vocabulary changes, change it here too; a drift is caught by the tests of the agent that
// build every message it can emit and run them through Validate.
package wirecontract

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Patterns of sencai-backend internal/fixattempt/types.go.
var (
	rePkgName   = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{0,127}$`)
	rePkgArch   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,15}$`)
	rePkgVer    = regexp.MustCompile(`^[0-9A-Za-z.+~:-]{1,128}$`)
	reOrigin    = regexp.MustCompile(`^[A-Za-z0-9 :/._+,=-]{0,255}$`)
	reUnit      = regexp.MustCompile(`^[A-Za-z0-9@_.:\\-]{1,128}$`)
	reLib       = regexp.MustCompile(`^[A-Za-z0-9+._-]{1,128}$`)
	reKernelRel = regexp.MustCompile(`^[0-9A-Za-z.+~:_-]{0,128}$`)
	reTxnHash   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reReason    = regexp.MustCompile(`^[a-z0-9_:]{1,48}$`)
)

// Enumerations of sanitize.go.
var (
	progressPhases = []string{"accepted", "helper_started", "refreshing", "simulating", "installing", "verifying"}
	applyStatuses  = []string{"succeeded", "failed", "refused", "interrupted"}
	applyItemStat  = []string{"installed", "already_current", "failed", "not_attempted"}
	previewStat    = []string{"completed", "refused", "failed"}
	previewItemSt  = []string{"ok", "not_installed", "version_unavailable", "version_below_minimum", "origin_not_security", "held", "excluded", "removal"}
	depChanges     = []string{"upgrade", "install", "remove"}
	gateStatuses   = []string{"passed", "failed", "refused", "error"}
	gatePhases     = []string{"pre_snapshot", "pre", "post"}
	pkgMgrs        = []string{"", "apt"}
	serviceRestart = []string{"", "defer", "allow"}
	helperModes    = []string{"", "systemd", "setsid"}
	postScans      = []string{"", "scheduled", "skipped"}
)

// List and text caps of sencai-backend internal/fixattempt/types.go (maxItems, maxDeps, maxUnits,
// maxLibs, maxRebootPackages, maxHeld, maxExcludedHits, maxOutputExcerpt, maxDpkgAudit). The
// backend keeps the first N and counts the rest as dropped; the agent is expected to cut there
// itself, so that nothing it sends is silently lost.
const (
	MaxItems          = 200
	MaxDeps           = 400
	MaxUnits          = 50
	MaxLibs           = 5
	MaxRebootPackages = 50
	MaxHeld           = 400
	MaxExcludedHits   = 400
	MaxOutputExcerpt  = 65536
	MaxDpkgAudit      = 8192
)

// Members the backend reads (everything else it drops), plus the members this agent adds that
// the backend ignores on purpose. A member in neither list is a rename or a typo.
var (
	// jti is the id of the signed envelope the result answers (VULN-38): the gateway lifts it out of the frame into the top
	// level of the report (internal/fixattempt Report.JTI), it never reaches the payload the backend validates.
	envelope = []string{"type", "agent_id", "cid", "result_seq", "final", "jti"}

	progressMembers = []string{"phase", "done", "total", "ts", "overrun"}

	applyMembers = []string{"status", "reason", "started_at", "finished_at", "finished_after_window", "overran_max_run", "window", "pkg_mgr",
		"service_restarts", "helper", "items", "deps_changed", "restart", "dpkg_audit", "output_excerpt", "output_truncated", "exit_code", "post_scan"}
	applyIgnored      = []string{"applied_count", "service_restarts_effective"} // computed by the backend / informational
	applyItemMembers  = []string{"name", "arch", "before", "after", "status", "reason"}
	depMembers        = []string{"name", "before", "candidate", "after", "change"}
	restartMembers    = []string{"kernel_reboot_pending", "installed_kernel_release", "reboot_required_file", "reboot_required_packages", "units"}
	restartIgnored    = []string{"unreadable"}
	unitMembers       = []string{"unit", "processes", "libs"}
	windowMembers     = []string{"start", "end"}
	previewMembers    = []string{"status", "reason", "pkg_mgr", "generated_at", "refreshed", "items", "deps", "installs", "upgrades", "removals", "held", "download_bytes", "install_delta_bytes", "estimated_seconds", "kernel_in_transaction", "excluded_hits", "txn_hash"}
	previewItemMember = []string{"name", "arch", "before", "candidate", "origin", "security", "status", "reason"}
	gateMembers       = []string{"phase", "status", "reason", "started_at", "finished_at", "checks"}
)

// Options bind a result to the request it answers, as the backend does (a result may only name
// the packages the request named or allowed). Nil sets are not checked.
type Options struct {
	ItemNames []string
	AllowDeps []string
}

var jtiShape = regexp.MustCompile(`^[0-9a-f]{32}$`)

type checker struct {
	problems []string
}

func (c *checker) addf(format string, args ...any) {
	c.problems = append(c.problems, fmt.Sprintf(format, args...))
}

// Validate runs one message (the JSON frame as it goes on the websocket) through the contract
// and returns every problem found; none means the backend would accept it without dropping
// anything.
func Validate(msg []byte, opt Options) []string {
	c := &checker{}
	top, ok := c.object("message", msg)
	if !ok {
		return c.problems
	}
	var typ string
	c.str(top, "type", &typ, "message")
	c.members("message", top, append(append([]string{}, envelope...), membersOf(typ)...), ignoredOf(typ))
	if cid := c.rawString(top, "cid"); cid == "" {
		c.addf("message: cid is missing")
	}
	if _, has := top["jti"]; has && !jtiShape.MatchString(c.rawString(top, "jti")) {
		c.addf("message: jti must be 32 lower-case hex characters")
	}
	var seq int64
	if raw, has := top["result_seq"]; !has || json.Unmarshal(raw, &seq) != nil || seq < 1 || seq > 1<<31 {
		c.addf("message: result_seq is missing or out of range")
	}
	switch typ {
	case "patch_apply_progress":
		c.progress(top)
	case "patch_preview_result":
		c.final(top)
		c.preview(top, opt)
	case "patch_apply_result":
		c.final(top)
		c.apply(top, opt)
	case "gate_check_result":
		c.final(top)
		c.gate(top)
	default:
		c.addf("message: unknown type %q", typ)
	}
	return c.problems
}

func membersOf(typ string) []string {
	switch typ {
	case "patch_apply_progress":
		return progressMembers
	case "patch_preview_result":
		return previewMembers
	case "patch_apply_result":
		return applyMembers
	case "gate_check_result":
		return gateMembers
	}
	return nil
}

func ignoredOf(typ string) []string {
	if typ == "patch_apply_result" {
		return applyIgnored
	}
	return nil
}

func (c *checker) final(top map[string]json.RawMessage) {
	var f bool
	if raw, has := top["final"]; !has || json.Unmarshal(raw, &f) != nil || !f {
		c.addf("message: a result must say final:true")
	}
}

func (c *checker) object(where string, raw []byte) (map[string]json.RawMessage, bool) {
	var m map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&m); err != nil || m == nil {
		c.addf("%s: not a JSON object", where)
		return nil, false
	}
	return m, true
}

func (c *checker) members(where string, m map[string]json.RawMessage, known, ignored []string) {
	allowed := map[string]bool{}
	for _, k := range known {
		allowed[k] = true
	}
	for _, k := range ignored {
		allowed[k] = true
	}
	var names []string
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		if !allowed[k] {
			c.addf("%s: member %q is not part of the contract", where, k)
		}
	}
}

func (c *checker) rawString(m map[string]json.RawMessage, key string) string {
	var s string
	if raw, ok := m[key]; ok {
		_ = json.Unmarshal(raw, &s)
	}
	return s
}

// str reads a string member; a missing member reads as "". A wrong type is a problem.
func (c *checker) str(m map[string]json.RawMessage, key string, out *string, where string) {
	raw, ok := m[key]
	if !ok {
		return
	}
	if err := json.Unmarshal(raw, out); err != nil {
		c.addf("%s: %s is not a string", where, key)
	}
}

func (c *checker) boolean(m map[string]json.RawMessage, key, where string) {
	if raw, ok := m[key]; ok {
		var b bool
		if json.Unmarshal(raw, &b) != nil {
			c.addf("%s: %s is not a boolean", where, key)
		}
	}
}

func (c *checker) integer(m map[string]json.RawMessage, key, where string) {
	if raw, ok := m[key]; ok {
		var n int64
		if json.Unmarshal(raw, &n) != nil {
			c.addf("%s: %s is not an integer", where, key)
		}
	}
}

// capped is array followed by a cap check.
func (c *checker) capped(m map[string]json.RawMessage, key, where string, max int) []json.RawMessage {
	a := c.array(m, key, where)
	if len(a) > max {
		c.addf("%s: %s has %d entries, the backend keeps %d and drops the rest", where, key, len(a), max)
	}
	return a
}

func (c *checker) array(m map[string]json.RawMessage, key, where string) []json.RawMessage {
	raw, ok := m[key]
	if !ok {
		return nil
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		c.addf("%s: %s is null, not an array", where, key)
		return nil
	}
	var a []json.RawMessage
	if json.Unmarshal(raw, &a) != nil {
		c.addf("%s: %s is not an array", where, key)
		return nil
	}
	return a
}

func inSet(s string, set []string) bool {
	for _, v := range set {
		if s == v {
			return true
		}
	}
	return false
}

func (c *checker) enum(where, key, v string, set []string) {
	if !inSet(v, set) {
		c.addf("%s: %s %q is outside the vocabulary %v (the backend answers 400)", where, key, v, set)
	}
}

func (c *checker) reason(where, v string) {
	if v != "" && !reReason.MatchString(v) {
		c.addf("%s: reason %q does not match %s", where, v, reReason)
	}
}

func (c *checker) timeOK(where, key, v string) {
	if v == "" {
		return
	}
	if _, err := time.Parse(time.RFC3339Nano, v); err != nil {
		c.addf("%s: %s %q is not RFC 3339", where, key, v)
	}
}

// validName is the backend's validName: the pattern, and no trailing '-' or single trailing '+'
// (apt reads those as modifiers).
func validName(s string) bool {
	if !rePkgName.MatchString(s) {
		return false
	}
	last := s[len(s)-1]
	if last == '-' || (last == '+' && (len(s) < 2 || s[len(s)-2] != '+')) {
		return false
	}
	return true
}

func validArch(s string) bool { return s == "" || (rePkgArch.MatchString(s) && s[len(s)-1] != '-') }
func validVer(s string) bool  { return s == "" || rePkgVer.MatchString(s) }

func (c *checker) name(where, v string) {
	if !validName(v) {
		c.addf("%s: name %q would be dropped by the backend", where, v)
	}
}

func (c *checker) version(where, key, v string) {
	if !validVer(v) {
		c.addf("%s: %s %q would be dropped by the backend", where, key, v)
	}
}

// ---- progress ---------------------------------------------------------------------------

func (c *checker) progress(top map[string]json.RawMessage) {
	var phase, ts string
	c.str(top, "phase", &phase, "progress")
	c.enum("progress", "phase", phase, progressPhases)
	c.str(top, "ts", &ts, "progress")
	c.timeOK("progress", "ts", ts)
	c.integer(top, "done", "progress")
	c.integer(top, "total", "progress")
	c.boolean(top, "overrun", "progress")
}

// ---- preview ----------------------------------------------------------------------------

func (c *checker) preview(top map[string]json.RawMessage, opt Options) {
	var status, reason, mgr, gen, hash string
	c.str(top, "status", &status, "preview")
	c.enum("preview", "status", status, previewStat)
	c.str(top, "reason", &reason, "preview")
	c.reason("preview", reason)
	c.str(top, "pkg_mgr", &mgr, "preview")
	c.enum("preview", "pkg_mgr", mgr, pkgMgrs)
	c.str(top, "generated_at", &gen, "preview")
	c.timeOK("preview", "generated_at", gen)
	c.str(top, "txn_hash", &hash, "preview")
	if hash != "" && !reTxnHash.MatchString(hash) {
		c.addf("preview: txn_hash %q is not 64 hex digits", hash)
	}
	for _, k := range []string{"refreshed", "kernel_in_transaction"} {
		c.boolean(top, k, "preview")
	}
	for _, k := range []string{"installs", "upgrades", "removals", "download_bytes", "install_delta_bytes", "estimated_seconds"} {
		c.integer(top, k, "preview")
	}
	for i, raw := range c.capped(top, "items", "preview", MaxItems) {
		w := fmt.Sprintf("preview item %d", i)
		it, ok := c.object(w, raw)
		if !ok {
			continue
		}
		c.members(w, it, previewItemMember, nil)
		var name, arch, before, cand, origin, st, rs string
		c.str(it, "name", &name, w)
		c.str(it, "arch", &arch, w)
		c.str(it, "before", &before, w)
		c.str(it, "candidate", &cand, w)
		c.str(it, "origin", &origin, w)
		c.str(it, "status", &st, w)
		c.str(it, "reason", &rs, w)
		c.boolean(it, "security", w)
		c.name(w, name)
		if !validArch(arch) {
			c.addf("%s: arch %q would be dropped by the backend", w, arch)
		}
		c.version(w, "before", before)
		c.version(w, "candidate", cand)
		if !reOrigin.MatchString(origin) {
			c.addf("%s: origin %q does not match %s, the backend drops the item", w, origin, reOrigin)
		}
		c.reason(w, rs)
		c.enum(w, "status", st, previewItemSt)
		if opt.ItemNames != nil && !inSet(name, opt.ItemNames) {
			c.addf("%s: %q is not a package of the request", w, name)
		}
	}
	for i, raw := range c.capped(top, "deps", "preview", MaxDeps) {
		c.dep(fmt.Sprintf("preview dep %d", i), raw)
	}
	for k, max := range map[string]int{"held": MaxHeld, "excluded_hits": MaxExcludedHits} {
		for i, raw := range c.capped(top, k, "preview", max) {
			var n string
			if json.Unmarshal(raw, &n) != nil || !validName(n) {
				c.addf("preview: %s[%d] %s would be dropped by the backend", k, i, string(raw))
			}
		}
	}
}

func (c *checker) dep(w string, raw json.RawMessage) {
	d, ok := c.object(w, raw)
	if !ok {
		return
	}
	c.members(w, d, depMembers, nil)
	var name, before, cand, after, change string
	c.str(d, "name", &name, w)
	c.str(d, "before", &before, w)
	c.str(d, "candidate", &cand, w)
	c.str(d, "after", &after, w)
	c.str(d, "change", &change, w)
	c.name(w, name)
	c.version(w, "before", before)
	c.version(w, "candidate", cand)
	c.version(w, "after", after)
	if !inSet(change, depChanges) {
		c.addf("%s: change %q is not one of %v (the backend drops the dependency)", w, change, depChanges)
	}
}

// ---- apply ------------------------------------------------------------------------------

func (c *checker) apply(top map[string]json.RawMessage, opt Options) {
	const w = "apply result"
	var status, reason, started, finished, mgr, restarts, helper, postScan string
	c.str(top, "status", &status, w)
	c.enum(w, "status", status, applyStatuses)
	c.str(top, "reason", &reason, w)
	c.reason(w, reason)
	c.str(top, "started_at", &started, w)
	c.timeOK(w, "started_at", started)
	c.str(top, "finished_at", &finished, w)
	c.timeOK(w, "finished_at", finished)
	c.str(top, "pkg_mgr", &mgr, w)
	c.enum(w, "pkg_mgr", mgr, pkgMgrs)
	c.str(top, "service_restarts", &restarts, w)
	c.enum(w, "service_restarts", restarts, serviceRestart)
	c.str(top, "helper", &helper, w)
	c.enum(w, "helper", helper, helperModes)
	c.str(top, "post_scan", &postScan, w)
	c.enum(w, "post_scan", postScan, postScans)
	for _, k := range []string{"finished_after_window", "overran_max_run", "output_truncated"} {
		c.boolean(top, k, w)
	}
	c.integer(top, "exit_code", w)
	for k, max := range map[string]int{"dpkg_audit": MaxDpkgAudit, "output_excerpt": MaxOutputExcerpt} {
		var s string
		c.str(top, k, &s, w)
		if len(s) > max {
			c.addf("%s: %s is %d bytes, the backend keeps %d", w, k, len(s), max)
		}
	}
	if raw, ok := top["window"]; ok {
		if win, ok := c.object(w+" window", raw); ok {
			c.members(w+" window", win, windowMembers, nil)
			c.integer(win, "start", w+" window")
			c.integer(win, "end", w+" window")
		}
	}

	reported := 0
	for i, raw := range c.capped(top, "items", w, MaxItems) {
		iw := fmt.Sprintf("apply item %d", i)
		it, ok := c.object(iw, raw)
		if !ok {
			continue
		}
		c.members(iw, it, applyItemMembers, nil)
		var name, arch, before, after, st, rs string
		c.str(it, "name", &name, iw)
		c.str(it, "arch", &arch, iw)
		c.str(it, "before", &before, iw)
		c.str(it, "after", &after, iw)
		c.str(it, "status", &st, iw)
		c.str(it, "reason", &rs, iw)
		c.name(iw, name)
		if !validArch(arch) {
			c.addf("%s: arch %q would be dropped by the backend", iw, arch)
		}
		c.version(iw, "before", before)
		c.version(iw, "after", after)
		c.reason(iw, rs)
		c.enum(iw, "status", st, applyItemStat)
		if opt.ItemNames != nil && !inSet(name, opt.ItemNames) {
			c.addf("%s: %q is not a package of the request, the backend drops it", iw, name)
			continue
		}
		reported++
	}
	if status == "succeeded" && opt.ItemNames != nil && reported == 0 {
		c.addf("%s: succeeded with no item of the request: the backend records it as failed (apply_items_missing)", w)
	}
	allowed := append(append([]string{}, opt.ItemNames...), opt.AllowDeps...)
	for i, raw := range c.capped(top, "deps_changed", w, MaxDeps) {
		dw := fmt.Sprintf("apply dep %d", i)
		c.dep(dw, raw)
		if opt.ItemNames != nil {
			var d struct {
				Name string `json:"name"`
			}
			_ = json.Unmarshal(raw, &d)
			if !inSet(d.Name, allowed) {
				c.addf("%s: %q was not allowed by the request, the backend drops it", dw, d.Name)
			}
		}
	}

	if raw, ok := top["restart"]; ok {
		rw := w + " restart"
		if r, ok := c.object(rw, raw); ok {
			c.members(rw, r, restartMembers, restartIgnored)
			var rel string
			c.str(r, "installed_kernel_release", &rel, rw)
			if !reKernelRel.MatchString(rel) {
				c.addf("%s: installed_kernel_release %q is rejected by the backend (400)", rw, rel)
			}
			c.boolean(r, "kernel_reboot_pending", rw)
			c.boolean(r, "reboot_required_file", rw)
			for i, p := range c.capped(r, "reboot_required_packages", rw, MaxRebootPackages) {
				var n string
				if json.Unmarshal(p, &n) != nil || !validName(n) {
					c.addf("%s: reboot_required_packages[%d] %s would be dropped by the backend", rw, i, string(p))
				}
			}
			for i, ur := range c.capped(r, "units", rw, MaxUnits) {
				uw := fmt.Sprintf("%s unit %d", rw, i)
				u, ok := c.object(uw, ur)
				if !ok {
					continue
				}
				c.members(uw, u, unitMembers, nil)
				var unit string
				c.str(u, "unit", &unit, uw)
				if !reUnit.MatchString(unit) {
					c.addf("%s: unit %q does not match %s, the backend drops it", uw, unit, reUnit)
				}
				c.integer(u, "processes", uw)
				for j, lr := range c.capped(u, "libs", uw, MaxLibs) {
					var l string
					if json.Unmarshal(lr, &l) != nil || !reLib.MatchString(l) {
						c.addf("%s: libs[%d] %s does not match %s, the backend drops it", uw, j, string(lr), reLib)
					}
				}
			}
		}
	}
}

// ---- gate -------------------------------------------------------------------------------

func (c *checker) gate(top map[string]json.RawMessage) {
	const w = "gate result"
	var phase, status, reason string
	c.str(top, "phase", &phase, w)
	c.enum(w, "phase", phase, gatePhases)
	c.str(top, "status", &status, w)
	c.enum(w, "status", status, gateStatuses)
	c.str(top, "reason", &reason, w)
	c.reason(w, reason)
	for _, k := range []string{"started_at", "finished_at"} {
		var s string
		c.str(top, k, &s, w)
		c.timeOK(w, k, s)
	}
	for i, raw := range c.array(top, "checks", w) {
		var ck struct {
			Reason string `json:"reason"`
		}
		_ = json.Unmarshal(raw, &ck)
		c.reason(fmt.Sprintf("gate result check %d", i), ck.Reason)
	}
}

// Describe joins the problems for a test failure message.
func Describe(problems []string) string { return "- " + strings.Join(problems, "\n- ") }
