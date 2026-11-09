package wirecontract

import (
	"encoding/json"
	"strings"
	"testing"
)

func valid() map[string]any {
	return map[string]any{"type": "patch_apply_result", "agent_id": "a", "cid": "c", "result_seq": 2, "final": true, "status": "refused", "reason": "outside_window",
		"started_at": "2026-11-09T10:00:00Z", "finished_at": "2026-11-09T10:00:01Z", "pkg_mgr": "apt", "service_restarts": "defer", "helper": "",
		"items": []any{}, "deps_changed": []any{}, "post_scan": "skipped",
		"restart": map[string]any{"installed_kernel_release": "", "units": []any{}, "reboot_required_packages": []any{}}}
}

func problems(t *testing.T, m map[string]any) []string {
	t.Helper()
	b, _ := json.Marshal(m)
	return Validate(b, Options{})
}

func TestAValidMessagePasses(t *testing.T) {
	if p := problems(t, valid()); len(p) != 0 {
		t.Fatal(p)
	}
}

func TestEnumerationsAndPatternsAreChecked(t *testing.T) {
	m := valid()
	m["helper"] = "none"
	if p := problems(t, m); len(p) != 1 || !strings.Contains(p[0], "helper") {
		t.Fatal(p)
	}
	m = valid()
	m["restart"] = map[string]any{"installed_kernel_release": "", "reboot_required_packages": []any{},
		"units": []any{map[string]any{"unit": "Web Content", "processes": 1, "libs": []any{"lib x.so"}}}}
	if p := problems(t, m); len(p) != 2 {
		t.Fatal(p)
	}
}

func TestTheBackendCapsAreEnforced(t *testing.T) {
	item := map[string]any{"name": "a", "arch": "", "before": "1", "after": "2", "status": "installed", "reason": ""}
	many := func(n int, v any) []any {
		out := make([]any, n)
		for i := range out {
			out[i] = v
		}
		return out
	}
	cases := map[string]func(m map[string]any){
		"items": func(m map[string]any) { m["items"] = many(MaxItems+1, item) },
		"deps": func(m map[string]any) {
			m["deps_changed"] = many(MaxDeps+1, map[string]any{"name": "a", "before": "1", "after": "2", "change": "upgrade"})
		},
		"excerpt": func(m map[string]any) { m["output_excerpt"] = strings.Repeat("x", MaxOutputExcerpt+1) },
		"audit":   func(m map[string]any) { m["dpkg_audit"] = strings.Repeat("x", MaxDpkgAudit+1) },
		"units": func(m map[string]any) {
			m["restart"].(map[string]any)["units"] = many(MaxUnits+1, map[string]any{"unit": "a", "processes": 1, "libs": []any{}})
		},
		"libs": func(m map[string]any) {
			m["restart"].(map[string]any)["units"] = []any{map[string]any{"unit": "a", "processes": 1, "libs": many(MaxLibs+1, "liba.so")}}
		},
		"reboot": func(m map[string]any) {
			m["restart"].(map[string]any)["reboot_required_packages"] = many(MaxRebootPackages+1, "a")
		},
	}
	for name, mut := range cases {
		m := valid()
		mut(m)
		p := problems(t, m)
		found := false
		for _, s := range p {
			if strings.Contains(s, "keeps") {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: over the cap was not reported: %v", name, p)
		}
	}
}
