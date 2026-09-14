package secretdelivery

import (
	"errors"
	"slices"
	"strings"
	"unicode/utf8"
)

// The Sencai-owned EnvironmentFile and systemd drop-in (contract §5.8).
//
// Env file /run/sencai-agent/env/<unit>.env, exact bytes:
//
//	# Managed by sencai-agent for <unit>. Do not edit; changes are overwritten.
//	NAME_A="<escaped>"
//	NAME_B="<escaped>"
//
// one line per variable, sorted byte-wise by name, "\n" endings including the
// last line. Inside the double quotes exactly four characters are escaped with
// a backslash — \ " $ and ` — and nothing else, which is what systemd's
// EnvironmentFile parser undoes inside double quotes. Values are text: valid
// UTF-8 without NUL, CR or LF, at most 65536 bytes (a binary or multi-line
// value must be delivered as a file).
//
// Drop-in /run/systemd/system/<unit>.d/50-sencai-agent-secrets.conf, exact
// bytes:
//
//	# Managed by sencai-agent. Removed when the last Sencai-delivered variable for this unit is revoked.
//	[Service]
//	EnvironmentFile=/run/sencai-agent/env/<unit>.env
//
// A unit name cannot contain a space, '%' (a systemd specifier) or a
// backslash (§3.3 unit rule), so it is safe inside both files verbatim.

const (
	// EnvDir holds one EnvironmentFile per unit.
	EnvDir = "/run/sencai-agent/env"
	// SystemdRuntimeUnitDir is where runtime drop-ins live. Its absence means
	// systemd is not the init system (refused_systemd_unavailable).
	SystemdRuntimeUnitDir = "/run/systemd/system"
	// DropInName is the drop-in file inside <unit>.d.
	DropInName = "50-sencai-agent-secrets.conf"

	maxEnvValueBytes = 65536
	// maxEnvFileBytes bounds what the agent reads back from its own env file.
	maxEnvFileBytes = 16 << 20
	maxDropInBytes  = 4 << 10
)

// errEnvFileForm is returned for an env file with any line the agent would
// not have written. It never quotes the file.
var errEnvFileForm = errors.New("the environment file has a line this agent did not write")

// envVar is one variable of an env file. value is secret and must be zeroed
// by whoever holds it last.
type envVar struct {
	name  string
	value []byte
}

func envFileName(unit string) string { return unit + ".env" }

func envFilePath(unit string) string { return EnvDir + "/" + envFileName(unit) }

func dropInDirName(unit string) string { return unit + ".d" }

func dropInPath(unit string) string {
	return SystemdRuntimeUnitDir + "/" + dropInDirName(unit) + "/" + DropInName
}

func envFileHeader(unit string) string {
	return "# Managed by sencai-agent for " + unit + ". Do not edit; changes are overwritten.\n"
}

// dropInBytes returns the exact drop-in content for unit.
func dropInBytes(unit string) []byte {
	return []byte("# Managed by sencai-agent. Removed when the last Sencai-delivered variable for this unit is revoked.\n" +
		"[Service]\n" +
		"EnvironmentFile=" + envFilePath(unit) + "\n")
}

// EnvValueSafe reports whether a value may go into an EnvironmentFile.
func EnvValueSafe(v []byte) bool {
	if len(v) > maxEnvValueBytes || !utf8.Valid(v) {
		return false
	}
	for _, b := range v {
		if b == 0 || b == '\n' || b == '\r' {
			return false
		}
	}
	return true
}

func envEscaped(c byte) bool { return c == '\\' || c == '"' || c == '$' || c == '`' }

// buildEnvFile renders an env file. The buffer is sized exactly up front so
// no growth leaves an unzeroed copy of a value behind; the caller zeroes the
// result after writing it. vars is sorted in place.
func buildEnvFile(unit string, vars []envVar) []byte {
	slices.SortFunc(vars, func(a, b envVar) int { return strings.Compare(a.name, b.name) })
	header := envFileHeader(unit)
	size := len(header)
	for _, v := range vars {
		size += len(v.name) + len(`=""`) + 1 + len(v.value)
		for _, c := range v.value {
			if envEscaped(c) {
				size++
			}
		}
	}
	out := make([]byte, 0, size)
	out = append(out, header...)
	for _, v := range vars {
		out = append(out, v.name...)
		out = append(out, '=', '"')
		for _, c := range v.value {
			if envEscaped(c) {
				out = append(out, '\\')
			}
			out = append(out, c)
		}
		out = append(out, '"', '\n')
	}
	return out
}

// parseEnvFile parses an env file the agent wrote for unit. Every line must
// have the exact form buildEnvFile produces; anything else is errEnvFileForm
// and nothing parsed so far survives (the values already copied are zeroed).
// The returned values are the caller's to zero.
func parseEnvFile(unit string, data []byte) (vars []envVar, err error) {
	defer func() {
		if err != nil {
			zeroEnvVars(vars)
			vars = nil
		}
	}()
	header := envFileHeader(unit)
	if len(data) < len(header) || string(data[:len(header)]) != header {
		return nil, errEnvFileForm
	}
	rest := data[len(header):]
	seen := map[string]bool{}
	for len(rest) > 0 {
		nl := -1
		for i, c := range rest {
			if c == '\n' {
				nl = i
				break
			}
		}
		if nl < 0 {
			return vars, errEnvFileForm
		}
		line := rest[:nl]
		rest = rest[nl+1:]

		eq := -1
		for i, c := range line {
			if c == '=' {
				eq = i
				break
			}
		}
		if eq <= 0 {
			return vars, errEnvFileForm
		}
		name := string(line[:eq])
		if !ValidEnvName(name) || seen[name] {
			return vars, errEnvFileForm
		}
		seen[name] = true
		quoted := line[eq+1:]
		if len(quoted) < 2 || quoted[0] != '"' || quoted[len(quoted)-1] != '"' {
			return vars, errEnvFileForm
		}
		inner := quoted[1 : len(quoted)-1]
		value := make([]byte, 0, len(inner))
		vars = append(vars, envVar{name: name, value: value})
		for i := 0; i < len(inner); i++ {
			c := inner[i]
			switch {
			case c == '\\':
				if i+1 >= len(inner) || !envEscaped(inner[i+1]) {
					return vars, errEnvFileForm
				}
				i++
				value = append(value, inner[i])
			case c == '"' || c == '$' || c == '`' || c == 0 || c == '\r':
				return vars, errEnvFileForm
			default:
				value = append(value, c)
			}
			vars[len(vars)-1].value = value
		}
		if !utf8.Valid(value) {
			return vars, errEnvFileForm
		}
	}
	return vars, nil
}

func zeroEnvVars(vars []envVar) {
	for _, v := range vars {
		clear(v.value[:cap(v.value)])
	}
}
