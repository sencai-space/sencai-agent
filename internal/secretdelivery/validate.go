package secretdelivery

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Shared validation rules (contract §3.3). sencai-backend and the frontend
// implement the same rules; every list below is pinned to the other sides
// by its canonical hash (TestHostListHashes). Changing a list here without
// changing the other repositories breaks that test on purpose.

// CanonicalListHash is the contract's list fingerprint: the entries sorted
// byte-wise, de-duplicated, joined by "\n" with no trailing newline, then
// the lowercase hex SHA-256 of those UTF-8 bytes.
func CanonicalListHash(entries []string) string {
	sorted := slices.Clone(entries)
	slices.Sort(sorted)
	sorted = slices.Compact(sorted)
	sum := sha256.Sum256([]byte(strings.Join(sorted, "\n")))
	return hex.EncodeToString(sum[:])
}

// ---------------------------------------------------------------------------
// Document ids
// ---------------------------------------------------------------------------

var documentIDPattern = regexp.MustCompile(`^[a-z0-9]{24,32}$`)

// ValidDocumentID reports whether s has the shape of a platform document id.
func ValidDocumentID(s string) bool { return documentIDPattern.MatchString(s) }

// ---------------------------------------------------------------------------
// File paths
// ---------------------------------------------------------------------------

const (
	maxFilePathBytes      = 255
	maxFilePathComponents = 16
)

var filePathPattern = regexp.MustCompile(`^(/[A-Za-z0-9._@+=,:-]+)+$`)

// ErrInvalidFilePath is returned by ValidateFilePath. It never quotes the
// path: callers that want to name it do so themselves, after validation.
var ErrInvalidFilePath = errors.New("file path must be an absolute, normalised path made of letters, digits and . _ - @ + = , : separated by /, at most 255 bytes and 16 components, with no empty, . or .. components")

// ValidateFilePath applies the §3.3 path rule: the character set and shape,
// at most 255 bytes, at most 16 components, already clean, and no "." or
// ".." component. It says nothing about WHERE the path is (see
// FilePathDenied and PathStrictlyUnder).
//
// path.Clean is used instead of filepath.Clean so the rule is identical on
// every GOOS the tests run on; on Linux the two are the same function.
func ValidateFilePath(p string) error {
	if len(p) == 0 || len(p) > maxFilePathBytes {
		return ErrInvalidFilePath
	}
	if !filePathPattern.MatchString(p) {
		return ErrInvalidFilePath
	}
	if path.Clean(p) != p {
		return ErrInvalidFilePath
	}
	components := strings.Split(p[1:], "/")
	if len(components) > maxFilePathComponents {
		return ErrInvalidFilePath
	}
	for _, c := range components {
		if c == "" || c == "." || c == ".." {
			return ErrInvalidFilePath
		}
	}
	return nil
}

// filePathDenylist is the compiled-in hard denylist (42 entries). An entry
// ending in "/" denies itself and everything below it; any other entry
// denies exactly that path. No configuration can lift it.
var filePathDenylist = []string{
	"/bin/", "/boot/", "/dev/", "/etc/apt/", "/etc/cron.d/", "/etc/cron.daily/", "/etc/cron.hourly/", "/etc/cron.monthly/",
	"/etc/cron.weekly/", "/etc/crontab", "/etc/environment", "/etc/group", "/etc/gshadow", "/etc/init.d/", "/etc/ld.so.conf.d/",
	"/etc/ld.so.preload", "/etc/logrotate.d/", "/etc/modprobe.d/", "/etc/pam.d/", "/etc/passwd", "/etc/profile.d/",
	"/etc/security/", "/etc/sencai-agent/", "/etc/shadow", "/etc/ssh/", "/etc/sudoers", "/etc/sudoers.d/", "/etc/systemd/",
	"/etc/udev/", "/etc/yum.repos.d/", "/lib/", "/lib32/", "/lib64/", "/proc/", "/root/", "/run/sencai-agent/", "/run/systemd/",
	"/sbin/", "/sys/", "/usr/", "/var/lib/sencai-agent/", "/var/spool/cron/",
}

// FilePathDenied reports whether a (valid) file path is on the hard
// denylist, and which entry matched. The entry is a compiled-in constant,
// safe to show to an operator.
func FilePathDenied(p string) (entry string, denied bool) {
	for _, e := range filePathDenylist {
		if strings.HasSuffix(e, "/") {
			if p == strings.TrimSuffix(e, "/") || strings.HasPrefix(p, e) {
				return e, true
			}
			continue
		}
		if p == e {
			return e, true
		}
	}
	return "", false
}

// PathStrictlyUnder reports whether a valid file path lies strictly below a
// prefix that ends in "/": at least one path component after the prefix.
// The prefix itself is never a target.
func PathStrictlyUnder(p, prefix string) bool {
	if !strings.HasSuffix(prefix, "/") {
		return false
	}
	return len(p) > len(prefix) && strings.HasPrefix(p, prefix)
}

// PrefixDenylistConflict reports whether a configured prefix (ending in
// "/") is equal to, inside, or a parent of any hard denylist entry, and
// which entry it collides with. A parent counts because allowing it would
// allow the denied location below it: "/etc/" can never be allowlisted
// because "/etc/ssh/" is inside it.
func PrefixDenylistConflict(prefix string) (entry string, conflict bool) {
	for _, e := range filePathDenylist {
		if strings.HasSuffix(e, "/") {
			if prefix == e || strings.HasPrefix(prefix, e) || strings.HasPrefix(e, prefix) {
				return e, true
			}
			continue
		}
		// An exact entry names a file. A prefix "equal to" it is that path
		// used as a directory, "inside" it is anything below that, and a
		// "parent" is any prefix the file lives under.
		if prefix == e+"/" || strings.HasPrefix(prefix, e+"/") || strings.HasPrefix(e, prefix) {
			return e, true
		}
	}
	return "", false
}

// ValidatePrefix applies the per-entry rules for one file_path_prefixes
// entry of the local policy file (§5.2) that follow from §3.3: absolute,
// ending in "/", not "/" itself, already clean, the §3.3 path character set,
// and no collision with the hard denylist. List-level rules (count,
// duplicates, nesting) and the read-only mount check belong to the policy
// parser, not here.
func ValidatePrefix(prefix string) error {
	if !strings.HasPrefix(prefix, "/") || !strings.HasSuffix(prefix, "/") || prefix == "/" {
		return fmt.Errorf("prefix %s must be an absolute directory path ending in / and must not be /", quoteForConfigError(prefix))
	}
	trimmed := strings.TrimSuffix(prefix, "/")
	if path.Clean(prefix)+"/" != prefix || !filePathPattern.MatchString(trimmed) {
		return fmt.Errorf("prefix %s must be a normalised path made of letters, digits and . _ - @ + = , : separated by /", quoteForConfigError(prefix))
	}
	if entry, conflict := PrefixDenylistConflict(prefix); conflict {
		return fmt.Errorf("prefix %s overlaps %s, a location Sencai never writes to", prefix, entry)
	}
	return nil
}

// quoteForConfigError renders an operator-supplied string for an error
// message: Go-quoted (so control characters cannot break a log line) and
// bounded AFTER quoting — quoting can quadruple a control character, so a
// cut before quoting does not bound the result. At most
// maxQuotedConfigValue bytes plus "...". Policy file contents are
// configuration, not secrets.
func quoteForConfigError(s string) string {
	if len(s) > maxQuotedConfigValue {
		s = s[:maxQuotedConfigValue]
	}
	q := strconv.Quote(s)
	if len(q) <= maxQuotedConfigValue {
		return q
	}
	for len(s) > 0 {
		_, size := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-size]
		if q = strconv.Quote(s); len(q) <= maxQuotedConfigValue {
			return q + "..."
		}
	}
	return `""...`
}

const maxQuotedConfigValue = 64

// ---------------------------------------------------------------------------
// File mode, owner, group
// ---------------------------------------------------------------------------

var fileModes = map[string]uint32{
	"0400": 0o400,
	"0440": 0o440,
	"0600": 0o600,
	"0640": 0o640,
}

// FileModeBits maps one of the four allowed 4-character mode strings to its
// permission bits. Anything else is refused.
func FileModeBits(mode string) (uint32, bool) {
	bits, ok := fileModes[mode]
	return bits, ok
}

var ownerPattern = regexp.MustCompile(`^([a-z_][a-z0-9_-]{0,31}|[0-9]{1,10})$`)

// maxNumericOwnerID is the largest numeric uid/gid the contract accepts;
// 4294967295 is (uid_t)-1, which chown treats as "leave unchanged".
const maxNumericOwnerID = 4294967294

// ValidOwnerOrGroup applies the §3.3 owner/group rule: a lowercase account
// name or a numeric id no larger than 4294967294. The literal name root
// means id 0 and is resolved without a lookup by the writer (§5.7).
func ValidOwnerOrGroup(s string) bool {
	if !ownerPattern.MatchString(s) {
		return false
	}
	if s[0] >= '0' && s[0] <= '9' {
		n, err := strconv.ParseUint(s, 10, 64)
		return err == nil && n <= maxNumericOwnerID
	}
	return true
}

// ---------------------------------------------------------------------------
// systemd units
// ---------------------------------------------------------------------------

var unitPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:_.@-]{0,231}\.service$`)

// unitDeniedExact (11) and unitDeniedPrefixes (4) are never delivery
// targets, whatever a host's own env_units says.
var unitDeniedExact = []string{
	"auditd.service", "cron.service", "crond.service", "dbus-broker.service", "dbus.service", "emergency.service",
	"polkit.service", "rescue.service", "sencai-agent.service", "ssh.service", "sshd.service",
}

var unitDeniedPrefixes = []string{"getty@", "serial-getty@", "systemd-", "user@"}

// ValidUnitName applies the §3.3 unit rule (a .service unit of at most 240
// bytes). The template form "<name>@.service" passes it too; whether a
// template is acceptable is the caller's decision.
func ValidUnitName(unit string) bool { return unitPattern.MatchString(unit) }

// UnitDenied reports whether a unit is on the compiled-in unit denylist.
func UnitDenied(unit string) bool {
	if slices.Contains(unitDeniedExact, unit) {
		return true
	}
	for _, p := range unitDeniedPrefixes {
		if strings.HasPrefix(unit, p) {
			return true
		}
	}
	return false
}

const templateUnitSuffix = "@.service"

// UnitListMatches reports whether one env_units / try_restart_units entry
// matches a unit: equal, or the entry is a template "<prefix>@.service" and
// the unit is "<prefix>@<instance>.service" with a non-empty instance.
func UnitListMatches(entry, unit string) bool {
	if entry == unit {
		return true
	}
	if !strings.HasSuffix(entry, templateUnitSuffix) {
		return false
	}
	head := strings.TrimSuffix(entry, templateUnitSuffix) + "@"
	if !strings.HasPrefix(unit, head) || !strings.HasSuffix(unit, ".service") {
		return false
	}
	return len(unit) > len(head)+len(".service")
}

// UnitListContains reports whether any entry of list matches unit.
func UnitListContains(list []string, unit string) bool {
	for _, e := range list {
		if UnitListMatches(e, unit) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Environment variable names
// ---------------------------------------------------------------------------

var envNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

// envNameDeniedExact (63) and envNameDeniedPrefixes (8): a name is denied
// when a common program or library, on reading it, (a) loads code or a
// shared library, (b) executes a program the value names, (c) reads
// configuration or code from a path the value names, or (d) changes how
// systemd or the dynamic linker treats the process. Every future addition
// must meet that criterion. The list is defence in depth; the boundary is
// the host's own env_units allowlist. Matching is case-sensitive.
var envNameDeniedExact = []string{
	"BASHOPTS", "BASH_ENV", "BASH_XTRACEFD", "BROWSER", "CDPATH", "CLASSPATH", "CURL_HOME", "EDITOR", "ENV", "FPATH", "GCONV_PATH",
	"GIT_ASKPASS", "GIT_CONFIG", "GIT_EDITOR", "GIT_EXEC_PATH", "GIT_EXTERNAL_DIFF", "GIT_PAGER", "GIT_PROXY_COMMAND",
	"GIT_SSH", "GIT_SSH_COMMAND", "GIT_TEMPLATE_DIR", "GLIBC_TUNABLES", "HOME", "HOSTALIASES", "IFS", "JAVA_TOOL_OPTIONS",
	"JDK_JAVA_OPTIONS", "KRB5_CONFIG", "KRB5_KTNAME", "LESSCLOSE", "LESSOPEN", "LISTEN_FDNAMES", "LISTEN_FDS", "LISTEN_PID",
	"LOCALDOMAIN", "MANPAGER", "NODE_OPTIONS", "NODE_PATH", "NOTIFY_SOCKET", "OPENSSL_CONF", "OPENSSL_ENGINES", "PAGER", "PATH",
	"PROMPT_COMMAND", "PS4", "RES_OPTIONS", "SHELL", "SHELLOPTS", "SSH_ASKPASS", "SSH_ASKPASS_REQUIRE", "SSLKEYLOGFILE",
	"SUDO_ASKPASS", "TERMCAP", "TERMINFO", "TERMINFO_DIRS", "TERMPATH", "TMPDIR", "VISUAL", "WGETRC", "XDG_CONFIG_DIRS",
	"XDG_CONFIG_HOME", "ZDOTDIR", "_JAVA_OPTIONS",
}

var envNameDeniedPrefixes = []string{"DYLD_", "GIT_CONFIG_", "LD_", "MALLOC_", "PERL", "PYTHON", "RUBY", "SYSTEMD_"}

// ValidEnvName applies the §3.3 environment variable name rule.
func ValidEnvName(name string) bool { return envNamePattern.MatchString(name) }

// EnvNameDenied reports whether a name equals a denied name or starts with
// a denied prefix.
func EnvNameDenied(name string) bool {
	if slices.Contains(envNameDeniedExact, name) {
		return true
	}
	for _, p := range envNameDeniedPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Restart policy
// ---------------------------------------------------------------------------

const (
	RestartNone       = "none"
	RestartTryRestart = "try-restart"
)

// ValidRestartPolicy reports whether s is one of the two restart policies.
func ValidRestartPolicy(s string) bool { return s == RestartNone || s == RestartTryRestart }
