package k8s

// Inventory configuration (cluster-inventory-design.md §4.2). Six environment variables, all optional; the feature is
// off unless SENCAI_INVENTORY_ENABLED is exactly a true boolean, and a bad value NEVER crashes the agent: inventory
// stays off, the reason goes to the heartbeat report's configError, monitoring continues (same discipline as
// parseSecretInjectionConfig). The k8s-agent chart mirrors this grammar at render time.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/util/validation"
)

const (
	defaultInventoryInterval = 900 * time.Second
	minInventoryIntervalSec  = 60
	maxInventoryIntervalSec  = 86400
	maxInventoryNamespaces   = 50

	dryRunOff     = "off"
	dryRunSummary = "summary"
	dryRunPrint   = "print"

	filterModeAll       = "all"
	filterModeAllow     = "allow"
	filterModeDeny      = "deny"
	filterModeAllowDeny = "allowDeny"
)

// InventoryConfig is the parsed inventory opt-in.
type InventoryConfig struct {
	// Enabled is true only when SENCAI_INVENTORY_ENABLED parsed as true AND every other variable was valid. Any
	// ConfigError forces false.
	Enabled bool
	// Interval is the time between two snapshots (SENCAI_INVENTORY_INTERVAL, seconds 60..86400, default 900).
	Interval time.Duration
	// Sections are the enabled wire sections, canonical order, no duplicates.
	Sections []string
	// Filter is the namespace allow/deny scope.
	Filter nsFilter
	// DryRun is off | summary | print: anything but off logs the payload and sends nothing.
	DryRun string
	// ConfigError explains why the feature is off when the operator evidently meant to configure it (<= 255 chars).
	ConfigError string
}

// sectionEnabled reports whether the named section is collected.
func (c InventoryConfig) sectionEnabled(name string) bool {
	for _, s := range c.Sections {
		if s == name {
			return true
		}
	}
	return false
}

// inventoryEnv is the lookup parseInventoryConfig reads from; LoadConfig passes os.LookupEnv.
type inventoryEnv func(key string) (string, bool)

// parseInventoryConfig never returns an error: an invalid value turns the feature off and records why.
func parseInventoryConfig(env inventoryEnv) InventoryConfig {
	get := func(key string) (string, bool) {
		v, ok := env(key)
		return strings.TrimSpace(v), ok
	}
	cfg := InventoryConfig{
		Interval: defaultInventoryInterval,
		Sections: append([]string(nil), defaultInventorySections...),
		DryRun:   dryRunOff,
	}
	fail := func(format string, args ...any) InventoryConfig {
		bad := InventoryConfig{
			Interval: cfg.Interval, Sections: cfg.Sections, DryRun: cfg.DryRun, Filter: cfg.Filter,
			ConfigError: truncateText(fmt.Sprintf(format, args...), maxConfigErrorLen),
		}
		return bad
	}

	enabled := false
	if v, _ := get("SENCAI_INVENTORY_ENABLED"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fail("SENCAI_INVENTORY_ENABLED=%q is not a boolean (use \"true\" or \"false\")", v)
		}
		enabled = b
	}

	if v, ok := get("SENCAI_INVENTORY_INTERVAL"); ok && v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < minInventoryIntervalSec || n > maxInventoryIntervalSec {
			return fail("SENCAI_INVENTORY_INTERVAL=%q must be an integer number of seconds between %d and %d", v, minInventoryIntervalSec, maxInventoryIntervalSec)
		}
		cfg.Interval = time.Duration(n) * time.Second
	}

	if v, ok := get("SENCAI_INVENTORY_SECTIONS"); ok {
		sections, err := parseInventorySections(v)
		if err != nil {
			return fail("SENCAI_INVENTORY_SECTIONS: %v", err)
		}
		cfg.Sections = sections
	}

	if v, ok := get("SENCAI_INVENTORY_DRY_RUN"); ok && v != "" {
		switch v {
		case dryRunOff, dryRunSummary, dryRunPrint:
			cfg.DryRun = v
		default:
			return fail("SENCAI_INVENTORY_DRY_RUN=%q must be off, summary or print", v)
		}
	}

	allowRaw, _ := get("SENCAI_INVENTORY_NAMESPACES_ALLOW")
	denyRaw, _ := get("SENCAI_INVENTORY_NAMESPACES_DENY")
	filter, err := parseNsFilter(allowRaw, denyRaw)
	if err != nil {
		return fail("%v", err)
	}
	cfg.Filter = filter

	cfg.Enabled = enabled
	return cfg
}

// parseInventorySections validates a comma list of the seven wire names and returns them in canonical order.
func parseInventorySections(raw string) ([]string, error) {
	want := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		name := strings.TrimSpace(part)
		if name == "" {
			continue
		}
		known := false
		for _, s := range inventorySectionOrder {
			if s == name {
				known = true
				break
			}
		}
		if !known {
			return nil, fmt.Errorf("unknown section %q (known: %s)", name, strings.Join(inventorySectionOrder, ", "))
		}
		want[name] = true
	}
	if len(want) == 0 {
		return nil, fmt.Errorf("is set but names no section — inventory would collect nothing")
	}
	out := make([]string, 0, len(want))
	for _, s := range inventorySectionOrder {
		if want[s] {
			out = append(out, s)
		}
	}
	return out, nil
}

// ---------------------------------------------------------------------------------------------------------------------
// Namespace filter (decision D-12)
// ---------------------------------------------------------------------------------------------------------------------

// nsEntry is one allow/deny entry: an exact namespace name, or a prefix with one final `*`.
type nsEntry struct {
	Raw    string // exactly as configured (it goes into the filter hash)
	Prefix string // for a glob: the text before the `*`
	Glob   bool
}

func (e nsEntry) matches(ns string) bool {
	if e.Glob {
		return strings.HasPrefix(ns, e.Prefix)
	}
	return ns == e.Raw
}

// nsFilter is the namespace scope. Deny always wins over allow. The zero value allows everything.
type nsFilter struct {
	Allow []nsEntry
	Deny  []nsEntry
	hash  string
}

// parseNsEntry validates one entry: an exact DNS-1123 label, or a prefix of [a-z0-9-] (starting with [a-z0-9])
// followed by one final `*`.
func parseNsEntry(raw string) (nsEntry, error) {
	if strings.HasSuffix(raw, "*") {
		prefix := strings.TrimSuffix(raw, "*")
		if prefix == "" || len(prefix) > 62 || strings.Contains(prefix, "*") {
			return nsEntry{}, fmt.Errorf("entry %q is not a valid namespace prefix glob", raw)
		}
		for i := 0; i < len(prefix); i++ {
			c := prefix[i]
			okChar := c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || (c == '-' && i > 0)
			if !okChar {
				return nsEntry{}, fmt.Errorf("entry %q is not a valid namespace prefix glob", raw)
			}
		}
		return nsEntry{Raw: raw, Prefix: prefix, Glob: true}, nil
	}
	if errs := validation.IsDNS1123Label(raw); len(errs) > 0 {
		return nsEntry{}, fmt.Errorf("entry %q is not a valid namespace name: %s", raw, strings.Join(errs, "; "))
	}
	return nsEntry{Raw: raw}, nil
}

func parseNsList(varName, raw string) ([]nsEntry, error) {
	var out []nsEntry
	seen := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		e := strings.TrimSpace(part)
		if e == "" {
			continue // a trailing comma carries no intent
		}
		entry, err := parseNsEntry(e)
		if err != nil {
			return nil, fmt.Errorf("%s %v", varName, err)
		}
		if seen[entry.Raw] {
			continue // a repeated entry changes nothing
		}
		seen[entry.Raw] = true
		out = append(out, entry)
		if len(out) > maxInventoryNamespaces {
			return nil, fmt.Errorf("%s lists more than %d entries", varName, maxInventoryNamespaces)
		}
	}
	return out, nil
}

func parseNsFilter(allowRaw, denyRaw string) (nsFilter, error) {
	allow, err := parseNsList("SENCAI_INVENTORY_NAMESPACES_ALLOW", allowRaw)
	if err != nil {
		return nsFilter{}, err
	}
	deny, err := parseNsList("SENCAI_INVENTORY_NAMESPACES_DENY", denyRaw)
	if err != nil {
		return nsFilter{}, err
	}
	f := nsFilter{Allow: allow, Deny: deny}
	f.hash = f.computeHash()
	return f, nil
}

// Mode is the filter mode for the wire.
func (f nsFilter) Mode() string {
	switch {
	case len(f.Allow) > 0 && len(f.Deny) > 0:
		return filterModeAllowDeny
	case len(f.Allow) > 0:
		return filterModeAllow
	case len(f.Deny) > 0:
		return filterModeDeny
	}
	return filterModeAll
}

// Hash is SHA-256 of the UTF-8 text "allow=" + the allow entries sorted bytewise and joined by "," + ";deny=" + the
// deny entries likewise (§4.6.1). The names themselves are never sent; a swap `deny:[a]` to `deny:[b]` changes the
// hash even though mode and counts stay equal, which is the only way the backend can notice the scope moved.
func (f nsFilter) Hash() string {
	if f.hash != "" {
		return f.hash
	}
	return f.computeHash()
}

func (f nsFilter) computeHash() string {
	join := func(es []nsEntry) string {
		raws := make([]string, 0, len(es))
		for _, e := range es {
			raws = append(raws, e.Raw)
		}
		sort.Strings(raws)
		return strings.Join(raws, ",")
	}
	sum := sha256.Sum256([]byte("allow=" + join(f.Allow) + ";deny=" + join(f.Deny)))
	return hex.EncodeToString(sum[:])
}

// Allowed applies the filter to a namespace name: deny wins, then the allow list (when there is one) must match.
func (f nsFilter) Allowed(ns string) bool {
	for _, e := range f.Deny {
		if e.matches(ns) {
			return false
		}
	}
	if len(f.Allow) == 0 {
		return true
	}
	for _, e := range f.Allow {
		if e.matches(ns) {
			return true
		}
	}
	return false
}

// ExactAllow returns the allow list as plain names when there is one and every entry is exact (no glob); only then can
// a pod list be made per namespace so that denied pods never enter the agent's memory.
func (f nsFilter) ExactAllow() ([]string, bool) {
	if len(f.Allow) == 0 {
		return nil, false
	}
	out := make([]string, 0, len(f.Allow))
	for _, e := range f.Allow {
		if e.Glob {
			return nil, false
		}
		out = append(out, e.Raw)
	}
	sort.Strings(out)
	return out, true
}

// ExactDeny returns the deny entries that are plain names: they become `metadata.namespace!=x` field selectors.
func (f nsFilter) ExactDeny() []string {
	var out []string
	for _, e := range f.Deny {
		if !e.Glob {
			out = append(out, e.Raw)
		}
	}
	sort.Strings(out)
	return out
}

// scopedNamespaces is the namespace-by-namespace listing plan for a namespaced section: when the allow list is made
// of exact names, one list per allowed namespace (minus anything denied); otherwise a single cluster-wide list
// (namespace "") narrowed by the exact deny names.
func (f nsFilter) scopedNamespaces() (perNamespace []string, perNS bool) {
	allow, ok := f.ExactAllow()
	if !ok {
		return nil, false
	}
	for _, ns := range allow {
		if f.Allowed(ns) {
			perNamespace = append(perNamespace, ns)
		}
	}
	return perNamespace, true
}
