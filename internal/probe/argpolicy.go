package probe

import (
	"fmt"
	"regexp"
	"strings"
)

// Argument policy for allowlisted probe binaries.
//
// Allowing a BINARY is not enough: `docker`, `kubectl`, `systemctl`, `rpm`
// and `journalctl` all have subcommands and flags that run arbitrary code or
// change the host as root:
//
//	docker run -v /:/host --privileged IMAGE sh -c ...   (root shell on the host)
//	docker -H tcp://attacker:2375 ...                     (talk to another daemon)
//	kubectl exec / cp / apply / delete ...
//	kubectl get -o go-template-file=/etc/shadow ...       (read any file)
//	systemctl restart|stop|disable|... ; systemctl -H host
//	rpm --eval '%(any shell command)' ; rpm -i / -e / -U
//	journalctl --vacuum-size=1M ; journalctl -D /any/dir
//
// A probe definition is operator-supplied data, so every argument is checked
// here against a per-binary allowlist: the first argument must be one of the
// permitted (read-only) subcommands, every flag must be on that binary's list
// (global options that redirect the tool — -H, --host, --config, --context,
// --kubeconfig, --server, --root, -D ... — are simply not on any list), flag
// values and positional arguments must be plain tokens, and "--" is refused.
// Anything not recognised is refused: the list only ever grows by a new
// agent release.

const (
	maxProbeArgs      = 32
	maxProbeArgLength = 512
)

var (
	// positionalRe: container/image/unit/package/resource names and absolute
	// paths (rpm -qf). No whitespace, no quotes, no shell metacharacters, never
	// a leading "-" (so a positional can not be mistaken for a flag).
	positionalRe = regexp.MustCompile(`^[A-Za-z0-9_/][A-Za-z0-9_.:@/+,=*-]{0,255}$`)
	// intRe: a bounded non-negative integer (--last, --lines).
	intRe = regexp.MustCompile(`^[0-9]{1,6}$`)
	// identRe: a short list of identifiers (--property, --type, --output).
	identRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.,:-]{0,127}$`)
)

// flagSpec describes one permitted flag. takesValue flags consume a value,
// either as "--flag=value" or as the next argument; check validates it (nil =
// anyTextValue).
type flagSpec struct {
	takesValue bool
	check      func(string) bool
}

// binaryPolicy is the argument policy of one allowlisted binary.
type binaryPolicy struct {
	// subcommands, when non-nil, lists the only permitted first arguments.
	subcommands map[string]bool
	// flags are the permitted flags, keyed by their literal spelling ("-a",
	// "--all"). A cluster of single-letter boolean flags ("-aq") is accepted when
	// every letter is a registered boolean "-x" flag.
	flags map[string]flagSpec
	// requireAny, when non-nil, demands at least one of these flags (cluster
	// letters count) — rpm must be in query mode.
	requireAny []string
	// aloneFlags may only be used as the sole argument ("rpm --version").
	aloneFlags []string
}

// anyTextValue accepts a printable value that is not another flag: templates
// ({{.Names}}, ${Package}), label selectors, regexes. Nothing here is shell
// interpreted — probes are exec'd directly — so the only things refused are
// control characters, an over-long value and a leading "-".
func anyTextValue(v string) bool {
	if v == "" || len(v) > maxProbeArgLength || strings.HasPrefix(v, "-") {
		return false
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func intValue(v string) bool   { return intRe.MatchString(v) }
func identValue(v string) bool { return identRe.MatchString(v) }
func nameValue(v string) bool  { return positionalRe.MatchString(v) }

// kubectlOutput permits only the built-in formats and inline templates. The
// "...-file=" forms read a template from an arbitrary path and print it, which
// is a file read as root.
func kubectlOutput(v string) bool {
	switch v {
	case "wide", "name", "json", "yaml":
		return true
	}
	for _, p := range []string{"jsonpath=", "jsonpath-as-json=", "custom-columns=", "go-template="} {
		if strings.HasPrefix(v, p) {
			return anyTextValue(v)
		}
	}
	return false
}

// rpmQueryFormat refuses everything that could make rpm run a command: the
// "%(...)" shell macro and the usual shell metacharacters. Plain tags
// (%{NAME}, %{VERSION}) and array brackets stay available.
func rpmQueryFormat(v string) bool {
	return anyTextValue(v) && !strings.ContainsAny(v, "()`$;|&<>")
}

func bools(names ...string) map[string]flagSpec {
	m := make(map[string]flagSpec, len(names))
	for _, n := range names {
		m[n] = flagSpec{}
	}
	return m
}

func merge(maps ...map[string]flagSpec) map[string]flagSpec {
	out := map[string]flagSpec{}
	for _, m := range maps {
		for k, v := range m {
			out[k] = v
		}
	}
	return out
}

func set(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

// policies holds the argument policy of every allowlisted binary except "cat",
// which has its own exact-path rule (AllowedCatPaths).
var policies = map[string]*binaryPolicy{
	"docker": {
		subcommands: set("ps", "inspect", "images", "version", "info"),
		flags: merge(
			bools("-a", "--all", "-q", "--quiet", "--no-trunc", "-s", "--size", "-l", "--latest", "--digests"),
			map[string]flagSpec{
				"--format": {takesValue: true}, "-f": {takesValue: true},
				"--filter": {takesValue: true},
				"-n":       {takesValue: true, check: intValue}, "--last": {takesValue: true, check: intValue},
				"--type": {takesValue: true, check: identValue},
			},
		),
	},
	"kubectl": {
		subcommands: set("get", "describe", "version"),
		flags: merge(
			bools("-A", "--all-namespaces", "--no-headers", "--show-labels", "--show-kind", "--ignore-not-found", "--show-events", "--client"),
			map[string]flagSpec{
				"-n": {takesValue: true, check: nameValue}, "--namespace": {takesValue: true, check: nameValue},
				"-l": {takesValue: true}, "--selector": {takesValue: true},
				"--field-selector": {takesValue: true},
				"-L":               {takesValue: true}, "--label-columns": {takesValue: true},
				"--sort-by": {takesValue: true},
				"-o":        {takesValue: true, check: kubectlOutput}, "--output": {takesValue: true, check: kubectlOutput},
			},
		),
	},
	"systemctl": {
		subcommands: set("is-active", "is-enabled", "is-failed", "status", "show"),
		flags: merge(
			bools("--no-pager", "--full", "-l", "--value", "-q", "--quiet", "--no-legend", "-a", "--all"),
			map[string]flagSpec{
				"-n": {takesValue: true, check: intValue}, "--lines": {takesValue: true, check: intValue},
				"-p": {takesValue: true, check: identValue}, "--property": {takesValue: true, check: identValue},
				"-o": {takesValue: true, check: identValue}, "--output": {takesValue: true, check: identValue},
				"-t": {takesValue: true, check: identValue}, "--type": {takesValue: true, check: identValue},
			},
		),
	},
	"journalctl": {
		flags: merge(
			bools("--no-pager", "-r", "--reverse", "-k", "--dmesg", "-q", "--quiet", "-b", "--boot", "--utc", "--system", "--no-hostname", "--case-sensitive"),
			map[string]flagSpec{
				"-u": {takesValue: true, check: nameValue}, "--unit": {takesValue: true, check: nameValue},
				"-t": {takesValue: true, check: nameValue}, "--identifier": {takesValue: true, check: nameValue},
				"-n": {takesValue: true, check: intValue}, "--lines": {takesValue: true, check: intValue},
				"-p": {takesValue: true, check: identValue}, "--priority": {takesValue: true, check: identValue},
				"-o": {takesValue: true, check: identValue}, "--output": {takesValue: true, check: identValue},
				"--since": {takesValue: true}, "--until": {takesValue: true},
				"-g": {takesValue: true}, "--grep": {takesValue: true},
			},
		),
	},
	"dpkg-query": {
		flags: merge(
			bools("-W", "--show", "-l", "--list", "-s", "--status", "-L", "--listfiles", "-S", "--search", "--version"),
			map[string]flagSpec{"-f": {takesValue: true}, "--showformat": {takesValue: true}},
		),
		aloneFlags: []string{"--version"},
	},
	"rpm": {
		flags: merge(
			bools("-q", "--query", "-a", "--all", "-i", "--info", "-l", "--list", "-f", "--file",
				"-c", "--configfiles", "-d", "--docfiles", "-R", "--requires", "--provides", "--last", "--version"),
			map[string]flagSpec{"--queryformat": {takesValue: true, check: rpmQueryFormat}, "--qf": {takesValue: true, check: rpmQueryFormat}},
		),
		// Query mode only. Without this "rpm -i pkg.rpm" (install) would pass,
		// since -i is a legitimate flag of "rpm -qi".
		requireAny: []string{"-q", "--query", "--version"},
		aloneFlags: []string{"--version"},
	},
}

// validateArgs applies the argument policy of binary to args.
func validateArgs(binary string, args []string) error {
	if len(args) > maxProbeArgs {
		return fmt.Errorf("at most %d arguments are allowed, got %d", maxProbeArgs, len(args))
	}
	for _, a := range args {
		if len(a) > maxProbeArgLength {
			return fmt.Errorf("an argument is longer than %d bytes", maxProbeArgLength)
		}
		if strings.ContainsRune(a, 0) {
			return fmt.Errorf("an argument contains a NUL byte")
		}
	}

	p, ok := policies[binary]
	if !ok {
		return fmt.Errorf("binary %q has no argument policy", binary)
	}

	i := 0
	if p.subcommands != nil {
		if len(args) == 0 {
			return fmt.Errorf("%s needs one of the subcommands %s", binary, sortedKeys(p.subcommands))
		}
		if !p.subcommands[args[0]] {
			return fmt.Errorf("%s subcommand %q is not allowed (allowed: %s)", binary, args[0], sortedKeys(p.subcommands))
		}
		i = 1
	}

	seen := map[string]bool{}
	for ; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return fmt.Errorf("%s: \"--\" is not allowed", binary)

		case strings.HasPrefix(a, "--"):
			name, val, hasVal := strings.Cut(a, "=")
			spec, ok := p.flags[name]
			if !ok {
				return fmt.Errorf("%s flag %q is not allowed", binary, name)
			}
			seen[name] = true
			if err := checkFlagValue(binary, name, spec, hasVal, val, args, &i); err != nil {
				return err
			}

		case strings.HasPrefix(a, "-") && len(a) > 1:
			if spec, ok := p.flags[a]; ok { // "-n", "-a", ...
				seen[a] = true
				if err := checkFlagValue(binary, a, spec, false, "", args, &i); err != nil {
					return err
				}
				continue
			}
			// A cluster of boolean short flags: -aq, -qa, -qi.
			if len(a) < 3 || strings.Contains(a, "=") {
				return fmt.Errorf("%s flag %q is not allowed", binary, a)
			}
			for _, c := range a[1:] {
				f := "-" + string(c)
				spec, ok := p.flags[f]
				if !ok || spec.takesValue {
					return fmt.Errorf("%s flag %q is not allowed (in %q)", binary, f, a)
				}
				seen[f] = true
			}

		default:
			if !positionalRe.MatchString(a) {
				return fmt.Errorf("%s argument %q is not a plain name", binary, truncateArg(a))
			}
		}
	}

	for _, f := range p.aloneFlags {
		if seen[f] && len(args) != 1 {
			return fmt.Errorf("%s %s must be the only argument", binary, f)
		}
	}
	if len(p.requireAny) > 0 {
		ok := false
		for _, f := range p.requireAny {
			if seen[f] {
				ok = true
			}
		}
		if !ok {
			return fmt.Errorf("%s must be used in one of these modes: %s", binary, strings.Join(p.requireAny, ", "))
		}
	}
	return nil
}

func checkFlagValue(binary, name string, spec flagSpec, hasVal bool, val string, args []string, i *int) error {
	if !spec.takesValue {
		if hasVal {
			return fmt.Errorf("%s flag %s does not take a value", binary, name)
		}
		return nil
	}
	if !hasVal {
		*i++
		if *i >= len(args) {
			return fmt.Errorf("%s flag %s needs a value", binary, name)
		}
		val = args[*i]
	}
	check := spec.check
	if check == nil {
		check = anyTextValue
	}
	if !check(val) {
		return fmt.Errorf("%s flag %s: value %q is not allowed", binary, name, truncateArg(val))
	}
	return nil
}

func truncateArg(s string) string {
	if len(s) > 60 {
		return s[:60] + "..."
	}
	return s
}

func sortedKeys(m map[string]bool) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	// tiny sets; insertion sort keeps the error message stable
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	return strings.Join(keys, ", ")
}
