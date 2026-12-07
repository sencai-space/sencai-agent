// Package gatecheck executes the checks of a signed gate_check command (fix-design 8.7): script, probe,
// service_active, docker_ps and http_agent. The caller (internal/ws) has verified the signature and the capability;
// this package enforces what only the host can enforce:
//
//   - a script must already exist under the root-owned /etc/sencai-agent/scripts/ (no "..", no symlink that leaves
//     the directory, owner root, regular file, not group/world writable, executable). Sencai never writes there;
//   - a probe passes probe.ValidateDefinition (binary allow list and argument policy);
//   - an http_agent URL has an IP LITERAL as host (no name is ever resolved, so a DNS rebind cannot move the target
//     after validation) that is loopback, an address of this host, or inside http_allow_cidrs of the optional
//     root-owned /etc/sencai-agent/gate-policy.yaml; GET only, no redirects, no request headers, the body is read for
//     the substring test and thrown away: the detail of an http_agent check is only "status <code>, match <bool>".
//   - 60 executions per hour per check type (D19), in memory.
//
// What a check prints is host-originated text: it is cut to 2 KiB here and treated as untrusted by the backend.
package gatecheck

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/sencai/sencai-agent/internal/probe"
	"github.com/sencai/sencai-agent/internal/trustedbin"
)

// Check types and statuses (the wire vocabulary of fix-design 7.2 and 7.5).
const (
	TypeScript        = "script"
	TypeProbe         = "probe"
	TypeServiceActive = "service_active"
	TypeDockerPS      = "docker_ps"
	TypeHTTPAgent     = "http_agent"

	StatusOK      = "ok"
	StatusFailed  = "failed"
	StatusError   = "error"
	StatusTimeout = "timeout"
	StatusSkipped = "skipped"
)

// Reasons of a check that did not pass (VULN-77). The vocabulary is a closed set of `^[a-z0-9_]{1,48}$` words; the
// backend keeps a reason that matches the pattern and shows it with the exit code, so a gate that failed because
// `k3s` is not on the gate PATH says "command_not_found" and "exit 127" instead of a bare "failed". Script refusals
// (script_missing, script_not_executable, ...) and the other precheck codes are reasons as they stand.
const (
	ReasonExitNonzero        = "exit_nonzero"           // the command ran and exited non-zero
	ReasonCommandNotFound    = "command_not_found"      // exit 127 (the shell's convention), or no such program in the fixed directories
	ReasonCommandNotExec     = "command_not_executable" // exit 126
	ReasonKilledBySignal     = "killed_by_signal"       // exit above 128 (a signal; the exit code says which)
	ReasonTimeout            = "timeout"                // the time limit of the check
	ReasonTotalTimeout       = "total_time_limit"       // the total budget of the command was used up before this check
	ReasonStartFailed        = "start_failed"           // the program could not be started for another reason
	ReasonPermissionDenied   = "permission_denied"      // the start was refused by the system
	ReasonExecFormat         = "exec_format_error"      // not an executable format (a script without #! for example)
	ReasonUnitNotActive      = "unit_not_active"        // service_active: the unit is not active
	ReasonContainerNotUp     = "container_not_running"  // docker_ps: no such running container
	ReasonContainerUnhealthy = "container_not_healthy"  // docker_ps: running but not healthy
	ReasonOutputMismatch     = "output_mismatch"        // probe: the command succeeded but its output lacks the expected text
	ReasonHTTPMismatch       = "http_status_or_body"    // http_agent: the answer has another status or lacks the text
	ReasonRequestFailed      = "request_failed"         // http_agent: no answer
	ReasonRefused            = "refused"                // a refusal whose code is not one of the plain codes
	ReasonRateLimited        = "rate_limited"           // 60 runs an hour of this type
	ReasonUnknownType        = "unknown_check_type"
)

var rePlainReason = regexp.MustCompile(`^[a-z0-9_]{1,48}$`)

// Defaults and limits.
const (
	DefaultScriptDir  = "/etc/sencai-agent/scripts"
	DefaultPolicyPath = "/etc/sencai-agent/gate-policy.yaml"
	MaxOutput         = 64 * 1024
	MaxDetail         = 2048
	RatePerHour       = 60
	safePath          = "/usr/sbin:/usr/bin:/sbin:/bin"
)

// Check is one check of the command.
type Check struct {
	ID, Type, Target, Expect, Contains string
	Args                               []string
	TimeoutS                           int
}

// Result is the outcome of one check.
type Result struct {
	ID, Type, Status, Detail string
	// Reason is a short code that says WHY a check did not pass (see the Reason* constants). It is built only from
	// facts the agent knows itself (the exit code, a signal, a time limit, the rule that refused a script), never from
	// anything the check printed, so the platform may show it to everybody who can see the result. Empty for ok and
	// for a check that was skipped.
	Reason     string
	ExitCode   *int
	DurationMS int64
}

// Runner runs checks. The zero value is not usable, use New.
type Runner struct {
	ScriptDir  string
	PolicyPath string
	// OwnerOK says whether a file or directory is owned by root (tests replace it).
	OwnerOK func(os.FileInfo) bool
	// LocalAddrs lists the addresses assigned to this host (tests replace it).
	LocalAddrs func() []netip.Addr
	// Client returns the HTTP client of an http_agent check (tests replace it).
	Client func(skipVerify bool, timeout time.Duration) *http.Client
	Now    func() time.Time
	// HasCap says whether the agent holds a LOCAL capability (the handler wires the effective set). A probe gate check
	// needs "probe", exactly as a scheduled probe does: patch_management:gate alone must not read what a probe can
	// (docker inspect, systemctl show, kubectl get). nil means no capability is held.
	HasCap func(string) bool

	// test seams around the open of a script (nil in production): they let a test swap the file at the exact moment the
	// race would be
	beforeOpen, afterOpen func(path string)

	mu   sync.Mutex
	hits map[string][]time.Time
}

// New returns a Runner with the production defaults.
func New() *Runner {
	return &Runner{ScriptDir: DefaultScriptDir, PolicyPath: DefaultPolicyPath, OwnerOK: ownedByRoot, LocalAddrs: localAddrs,
		Client: defaultClient, Now: time.Now, hits: map[string][]time.Time{}}
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// allow applies the per-type limiter.
func (r *Runner) allow(typ string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.hits == nil {
		r.hits = map[string][]time.Time{}
	}
	now := r.now()
	kept := r.hits[typ][:0]
	for _, t := range r.hits[typ] {
		if now.Sub(t) < time.Hour {
			kept = append(kept, t)
		}
	}
	if len(kept) >= RatePerHour {
		r.hits[typ] = kept
		return false
	}
	r.hits[typ] = append(kept, now)
	return true
}

// Run runs the checks strictly in order inside the total budget. A failed check does not stop the later ones (the
// backend wants the full picture). Checks that no longer fit in the budget are reported as timeout. phase and cid are
// handed to a script as SENCAI_GATE_PHASE and SENCAI_GATE_CID.
func (r *Runner) Run(ctx context.Context, phase, cid string, total time.Duration, checks []Check) []Result {
	deadline := r.now().Add(total)
	out := make([]Result, 0, len(checks))
	for _, c := range checks {
		res := Result{ID: c.ID, Type: c.Type}
		remaining := deadline.Sub(r.now())
		if remaining <= 0 || ctx.Err() != nil {
			res.Status, res.Detail, res.Reason = StatusTimeout, "total time limit of the command reached", ReasonTotalTimeout
			out = append(out, res)
			continue
		}
		if d := r.precheck(c); d != "" {
			// refused by a rule that needs no execution: it must not use up the allowance of the type
			res.Status, res.Detail, res.Reason = StatusError, d, plainReason(d)
			out = append(out, res)
			continue
		}
		if !r.allow(c.Type) {
			res.Status, res.Detail, res.Reason = StatusError, "rate_limited", ReasonRateLimited
			out = append(out, res)
			continue
		}
		timeout := time.Duration(c.TimeoutS) * time.Second
		if timeout <= 0 || timeout > remaining {
			timeout = remaining
		}
		started := r.now()
		cctx, cancel := context.WithTimeout(ctx, timeout)
		switch c.Type {
		case TypeScript:
			res = r.script(cctx, c, phase, cid)
		case TypeProbe:
			res = r.probe(cctx, c)
		case TypeServiceActive:
			res = r.serviceActive(cctx, c)
		case TypeDockerPS:
			res = r.dockerPS(cctx, c)
		case TypeHTTPAgent:
			res = r.httpAgent(cctx, c, timeout)
		default:
			res.Status, res.Detail, res.Reason = StatusError, "unknown check type", ReasonUnknownType
		}
		cancel()
		res.ID, res.Type = c.ID, c.Type
		res.DurationMS = r.now().Sub(started).Milliseconds()
		res.Detail = cleanDetail(res.Detail)
		if res.Status == StatusOK || res.Status == StatusSkipped {
			res.Reason = ""
		} else if res.Reason == "" {
			res.Reason = ReasonRefused
		}
		out = append(out, res)
	}
	return out
}

// precheck returns the refusal code of a check that cannot run at all (bad path, name or address), or "".
func (r *Runner) precheck(c Check) string {
	switch c.Type {
	case TypeScript:
		if _, err := r.safeScript(c.Target); err != nil {
			return err.Error()
		}
	case TypeServiceActive:
		if !reUnit.MatchString(c.Target) {
			return "unit_name_not_allowed"
		}
	case TypeDockerPS:
		if !reContainer.MatchString(c.Target) {
			return "container_name_not_allowed"
		}
	case TypeProbe:
		if r.HasCap == nil || !r.HasCap("probe") {
			return "probe_capability_missing"
		}
	case TypeHTTPAgent:
		if _, _, d := r.httpTarget(c); d != "" {
			return d
		}
	}
	return ""
}

// Passed says whether every result is ok.
func Passed(rs []Result) bool {
	for _, r := range rs {
		if r.Status != StatusOK {
			return false
		}
	}
	return len(rs) > 0
}

// ---- helpers ---------------------------------------------------------------------------------------------------

// cleanDetail cuts text to MaxDetail bytes on a character boundary and replaces control characters (a script may print
// anything; the backend stores the result as untrusted text).
func cleanDetail(s string) string {
	s = strings.ToValidUTF8(s, "?")
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, strings.TrimSpace(s))
	if len(s) <= MaxDetail {
		return s
	}
	i := MaxDetail
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i]
}

type cappedBuf struct {
	buf bytes.Buffer
}

func (w *cappedBuf) Write(p []byte) (int, error) {
	if room := MaxOutput - w.buf.Len(); room > 0 {
		if len(p) > room {
			w.buf.Write(p[:room])
		} else {
			w.buf.Write(p)
		}
	}
	return len(p), nil
}

type cmdResult struct {
	Out      string
	Exit     int
	TimedOut bool
	StartErr error
}

// run starts name directly (never through a shell) with the given environment. When exe is not nil it is the OPEN file
// that is executed (through /proc/self/fd/3 of the child, the way fexecve does it) and name is only what the program
// sees as its own name: the file that was checked is the file that runs, whatever happens to the path meanwhile.
func run(ctx context.Context, exe *os.File, name string, args, env []string) cmdResult {
	var cmd *exec.Cmd
	if exe != nil && procFDUsable() {
		cmd = exec.CommandContext(ctx, "/proc/self/fd/3", args...)
		cmd.Args[0] = name
		cmd.ExtraFiles = []*os.File{exe}
	} else {
		// SEC-89 N4: a bare name is resolved in the fixed directories of safePath, to a file only root can change, never through
		// the PATH of the agent's own process (which is what os/exec would use whatever cmd.Env says).
		path := name
		if !strings.ContainsRune(name, '/') {
			p, err := trustedbin.Lookup(name, strings.Split(safePath, ":"))
			if err != nil {
				return cmdResult{Exit: -1, StartErr: err}
			}
			path = p
		}
		cmd = exec.CommandContext(ctx, path, args...)
		cmd.Args[0] = name
	}
	cmd.Env = env
	// own process group: on timeout the whole group is killed, not just the shell a script started
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 2 * time.Second
	w := &cappedBuf{}
	cmd.Stdout, cmd.Stderr = w, w
	err := cmd.Run()
	res := cmdResult{Out: w.buf.String()}
	if err == nil {
		return res
	}
	var ee *exec.ExitError
	switch {
	case errors.Is(err, exec.ErrWaitDelay) && cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == 0:
		// the command exited 0 but a background child kept the output pipe open: the exit code is the answer
		return res
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		res.TimedOut, res.Exit = true, -1
	case errors.As(err, &ee):
		res.Exit = ee.ExitCode()
	default:
		res.StartErr, res.Exit = err, -1
	}
	return res
}

// procFDUsable says whether /proc/self/fd can be used to execute an open file (the agent's systemd sandbox keeps /proc).
func procFDUsable() bool {
	fi, err := os.Stat("/proc/self/fd")
	return err == nil && fi.IsDir()
}

func intp(n int) *int { return &n }

// plainReason says a refusal code as a reason when it is already a plain code (script_missing, port_not_allowed, ...)
// and as the generic "refused" when it is free text.
func plainReason(code string) string {
	if rePlainReason.MatchString(code) {
		return code
	}
	return ReasonRefused
}

// startReason names why a program could not be started, from the error alone (the text of the error is never kept).
func startReason(err error) string {
	switch {
	case errors.Is(err, trustedbin.ErrNotFound), errors.Is(err, exec.ErrNotFound), errors.Is(err, fs.ErrNotExist):
		return ReasonCommandNotFound
	case errors.Is(err, fs.ErrPermission), errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		return ReasonPermissionDenied
	case errors.Is(err, syscall.ENOEXEC):
		return ReasonExecFormat
	}
	return ReasonStartFailed
}

// exitReason names why a command that ran did not pass, from its exit code alone: 127 and 126 are the conventions of
// the shell for "command not found" and "found but not executable", above 128 is a signal.
func exitReason(exit int) string {
	switch {
	case exit == 127:
		return ReasonCommandNotFound
	case exit == 126:
		return ReasonCommandNotExec
	case exit < 0, exit > 128 && exit < 256: // -1 is what os/exec reports for a process a signal ended
		return ReasonKilledBySignal
	}
	return ReasonExitNonzero
}

func outcome(c cmdResult, ok bool, okDetail string) Result {
	switch {
	case c.StartErr != nil:
		return Result{Status: StatusError, Detail: "the command could not be started", Reason: startReason(c.StartErr)}
	case c.TimedOut:
		return Result{Status: StatusTimeout, Detail: "time limit reached", Reason: ReasonTimeout}
	case ok:
		return Result{Status: StatusOK, Detail: okDetail, ExitCode: intp(c.Exit)}
	}
	reason := ReasonOutputMismatch // the command exited 0 and the check wanted more (an expected text, a state)
	if c.Exit != 0 {
		reason = exitReason(c.Exit)
	}
	return Result{Status: StatusFailed, Detail: okDetail, ExitCode: intp(c.Exit), Reason: reason}
}

// ---- script -----------------------------------------------------------------------------------------------------

func (r *Runner) script(ctx context.Context, c Check, phase, cid string) Result {
	f, path, err := r.openScript(c.Target)
	if err != nil {
		return Result{Status: StatusError, Detail: err.Error(), Reason: plainReason(err.Error())}
	}
	defer f.Close()
	env := []string{"PATH=" + safePath, "SENCAI_GATE_PHASE=" + phase, "SENCAI_GATE_CID=" + cid}
	res := run(ctx, f, path, nil, env)
	detail := strings.TrimSpace(res.Out)
	if detail == "" {
		detail = "exit " + strconv.Itoa(res.Exit)
	}
	return outcome(res, res.Exit == 0, detail)
}

// safeScript says whether target may be run as a gate script (the same checks as openScript, nothing is executed).
func (r *Runner) safeScript(target string) (string, error) {
	f, resolved, err := r.openScript(target)
	if err != nil {
		return "", err
	}
	_ = f.Close()
	return resolved, nil
}

// openScript resolves target and returns the OPEN script and its resolved path, or an error naming the rule that was
// broken. Every directory from / down to the script's parent must be a real directory owned by root and not writable
// by group or others (a sticky directory such as /tmp excepted), the script is opened once with O_NOFOLLOW, and the
// checks are made on the open descriptor (regular file, owner root, not writable by others, executable, a single
// name: a hard link has a second name in a directory somebody else may own). The caller executes the descriptor.
func (r *Runner) openScript(target string) (*os.File, string, error) {
	dir := r.ScriptDir
	if dir == "" {
		dir = DefaultScriptDir
	}
	if !strings.HasPrefix(target, dir+"/") || strings.Contains(target, "..") || filepath.Clean(target) != target {
		return nil, "", errors.New("script_path_not_allowed")
	}
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, "", errors.New("script_dir_missing")
	}
	dfi, err := os.Stat(realDir)
	if err != nil || !dfi.IsDir() || !r.ownerOK(dfi) || dfi.Mode().Perm()&0o022 != 0 {
		return nil, "", errors.New("script_dir_not_root_only")
	}
	resolved, err := filepath.EvalSymlinks(target)
	if err != nil {
		return nil, "", errors.New("script_missing")
	}
	if !strings.HasPrefix(resolved, realDir+string(filepath.Separator)) {
		return nil, "", errors.New("script_path_not_allowed")
	}
	if err := r.checkDirChain(filepath.Dir(resolved)); err != nil {
		return nil, "", err
	}
	if r.beforeOpen != nil {
		r.beforeOpen(resolved)
	}
	f, err := os.OpenFile(resolved, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, "", errors.New("script_missing")
	}
	if r.afterOpen != nil {
		r.afterOpen(resolved)
	}
	fi, err := f.Stat()
	fail := func(code string) (*os.File, string, error) {
		_ = f.Close()
		return nil, "", errors.New(code)
	}
	switch {
	case err != nil:
		return fail("script_missing")
	case !fi.Mode().IsRegular():
		return fail("script_not_regular_file")
	case !r.ownerOK(fi):
		return fail("script_not_owned_by_root")
	case fi.Mode().Perm()&0o022 != 0:
		return fail("script_writable_by_others")
	case fi.Mode().Perm()&0o100 == 0:
		return fail("script_not_executable")
	case linkCount(fi) > 1:
		return fail("script_hard_linked")
	}
	// the descriptor must be the file the path names now (nothing was swapped between resolving and opening)
	if lfi, lerr := os.Lstat(resolved); lerr != nil || !os.SameFile(fi, lfi) {
		return fail("script_changed")
	}
	return f, resolved, nil
}

// checkDirChain checks every directory from / down to dir: a real directory (no symlink), owned by root, not writable
// by group or others unless sticky (then only the owner of an entry can rename or remove it).
func (r *Runner) checkDirChain(dir string) error {
	parts := []string{string(filepath.Separator)}
	cur := string(filepath.Separator)
	for _, p := range strings.Split(strings.TrimPrefix(filepath.Clean(dir), string(filepath.Separator)), string(filepath.Separator)) {
		if p == "" {
			continue
		}
		cur = filepath.Join(cur, p)
		parts = append(parts, cur)
	}
	for _, d := range parts {
		fi, err := os.Lstat(d)
		if err != nil || !fi.IsDir() || !r.ownerOK(fi) {
			return errors.New("script_dir_not_root_only")
		}
		if fi.Mode().Perm()&0o022 != 0 && fi.Mode()&os.ModeSticky == 0 {
			return errors.New("script_dir_not_root_only")
		}
	}
	return nil
}

func (r *Runner) ownerOK(fi os.FileInfo) bool {
	if r.OwnerOK == nil {
		return ownedByRoot(fi)
	}
	return r.OwnerOK(fi)
}

// ---- probe, service_active, docker_ps ----------------------------------------------------------------------------

var safeEnv = []string{"PATH=" + safePath, "LC_ALL=C"}

func (r *Runner) probe(ctx context.Context, c Check) Result {
	if r.HasCap == nil || !r.HasCap("probe") {
		return Result{Status: StatusError, Detail: "probe_capability_missing", Reason: "probe_capability_missing"}
	}
	def := probe.ProbeDefinition{ID: "gate-" + c.ID, Binary: c.Target, Args: c.Args}
	if err := probe.ValidateDefinition(def); err != nil {
		return Result{Status: StatusError, Detail: "probe_not_allowed", Reason: "probe_not_allowed"}
	}
	res := run(ctx, nil, c.Target, c.Args, safeEnv)
	ok := res.Exit == 0 && (c.Contains == "" || strings.Contains(res.Out, c.Contains))
	detail := strings.TrimSpace(res.Out)
	if detail == "" {
		detail = "exit " + strconv.Itoa(res.Exit)
	}
	return outcome(res, ok, detail)
}

var (
	reUnit      = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,127}$`)
	reContainer = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
)

func (r *Runner) serviceActive(ctx context.Context, c Check) Result {
	if !reUnit.MatchString(c.Target) {
		return Result{Status: StatusError, Detail: "unit_name_not_allowed", Reason: "unit_name_not_allowed"}
	}
	res := run(ctx, nil, "systemctl", []string{"is-active", "--", c.Target}, safeEnv)
	state := strings.TrimSpace(res.Out)
	out := outcome(res, state == "active", firstLine(state, "exit "+strconv.Itoa(res.Exit)))
	if out.Status == StatusFailed && res.Exit != 127 && res.Exit != 126 {
		out.Reason = ReasonUnitNotActive // systemctl is-active exits 3 for anything but active; the state word is host text and stays in the detail
	}
	return out
}

func (r *Runner) dockerPS(ctx context.Context, c Check) Result {
	if !reContainer.MatchString(c.Target) {
		return Result{Status: StatusError, Detail: "container_name_not_allowed", Reason: "container_name_not_allowed"}
	}
	res := run(ctx, nil, "docker", []string{"ps", "--filter", "name=^/" + c.Target + "$", "--format", "{{.Status}}"}, safeEnv)
	status := strings.TrimSpace(res.Out)
	ok := false
	switch c.Expect {
	case "healthy":
		ok = strings.Contains(status, "(healthy)")
	default: // running
		ok = res.Exit == 0 && status != ""
	}
	if status == "" && res.Exit == 0 {
		status = "not running"
	}
	out := outcome(res, ok && res.Exit == 0, firstLine(status, "exit "+strconv.Itoa(res.Exit)))
	if out.Status == StatusFailed && res.Exit == 0 {
		out.Reason = ReasonContainerNotUp
		if c.Expect == "healthy" && status != "" {
			out.Reason = ReasonContainerUnhealthy
		}
	}
	return out
}

func firstLine(s, fallback string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return fallback
	}
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// ---- http_agent --------------------------------------------------------------------------------------------------

type policyFile struct {
	HTTPAllowCIDRs []string `yaml:"http_allow_cidrs"`
	HTTPAllowPorts []int    `yaml:"http_allow_ports"`
}

// allowedCIDRs reads the optional host policy. A missing file is no policy; a file that is not root-owned, is writable
// by others or does not parse is ignored (fail closed: it widens nothing).
func (r *Runner) allowedCIDRs() []netip.Prefix {
	p, ok := r.policy()
	if !ok {
		return nil
	}
	var out []netip.Prefix
	for _, s := range p.HTTPAllowCIDRs {
		if pf, err := netip.ParsePrefix(strings.TrimSpace(s)); err == nil {
			out = append(out, pf.Masked())
		}
	}
	return out
}

// standardPorts are the ports an http_agent URL may name without the host's own say-so; the default port of the scheme
// is one of them. Anything else (a database, an admin port, a metrics port) needs http_allow_ports in the root-owned
// gate-policy.yaml, so a gate cannot be used to probe the loopback port by port.
var standardPorts = map[int]bool{80: true, 443: true, 3000: true, 8000: true, 8080: true, 8443: true}

// neverTargets and neverPrefixes are addresses an http_agent check does not reach whatever the policy says: the cloud
// metadata and wire servers (AWS/GCP/Azure/Alibaba/Oracle/OpenStack-style link-local ones), every link-local address
// and the NAT64 ranges (64:ff9b::/96 and 64:ff9b:1::/48 embed an IPv4 address, so 64:ff9b::a9fe:a9fe is 169.254.169.254).
var neverTargets = []netip.Addr{
	netip.MustParseAddr("169.254.169.254"), netip.MustParseAddr("169.254.170.2"), netip.MustParseAddr("fd00:ec2::254"),
	netip.MustParseAddr("100.100.100.200"), netip.MustParseAddr("168.63.129.16"), netip.MustParseAddr("192.0.0.192"),
}

var neverPrefixes = []netip.Prefix{
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("64:ff9b:1::/48"),
}

func neverTarget(a netip.Addr) bool {
	for _, n := range neverTargets {
		if a == n {
			return true
		}
	}
	for _, p := range neverPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// httpTarget validates the target of an http_agent check without any I/O towards it and returns the parsed URL and
// address, or the refusal code. Refusals use up none of the allowance.
func (r *Runner) httpTarget(c Check) (*url.URL, netip.Addr, string) {
	u, err := url.Parse(c.Target)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Fragment != "" {
		return nil, netip.Addr{}, "url_not_allowed"
	}
	host := u.Hostname()
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" {
		return nil, netip.Addr{}, "host_must_be_an_ip_address"
	}
	addr = addr.Unmap()
	if neverTarget(addr) {
		return nil, addr, "address_not_allowed"
	}
	if !r.addrAllowed(addr) {
		return nil, addr, "address_not_allowed"
	}
	port := 80
	if u.Scheme == "https" {
		port = 443
	}
	if ps := u.Port(); ps != "" {
		n, err := strconv.Atoi(ps)
		if err != nil || n < 1 || n > 65535 {
			return nil, addr, "url_not_allowed"
		}
		port = n
	}
	if !standardPorts[port] && !r.portAllowed(port) {
		return nil, addr, "port_not_allowed"
	}
	return u, addr, ""
}

// policy reads the optional host policy; a file that is not root-owned, is writable by others or does not parse is
// ignored (fail closed: it widens nothing).
func (r *Runner) policy() (policyFile, bool) {
	path := r.PolicyPath
	if path == "" {
		path = DefaultPolicyPath
	}
	// the policy widens what a gate may reach, so it is held to the rules of a script: the whole directory chain is
	// root-only, the file itself is not a symlink, is owned by root and is not writable by others
	if r.checkDirChain(filepath.Dir(path)) != nil {
		return policyFile{}, false
	}
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || !r.ownerOK(fi) || fi.Mode().Perm()&0o022 != 0 {
		return policyFile{}, false
	}
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) > 64*1024 {
		return policyFile{}, false
	}
	var p policyFile
	if yaml.Unmarshal(raw, &p) != nil {
		return policyFile{}, false
	}
	return p, true
}

func (r *Runner) portAllowed(port int) bool {
	p, ok := r.policy()
	if !ok {
		return false
	}
	for _, n := range p.HTTPAllowPorts {
		if n == port {
			return true
		}
	}
	return false
}

func (r *Runner) httpAgent(ctx context.Context, c Check, timeout time.Duration) Result {
	u, addr, detail := r.httpTarget(c)
	if detail != "" {
		return Result{Status: StatusError, Detail: detail, Reason: plainReason(detail)}
	}
	expect, err := parseExpect(c.Expect)
	if err != nil {
		return Result{Status: StatusError, Detail: "expect_not_valid", Reason: "expect_not_valid"}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Target, nil)
	if err != nil {
		return Result{Status: StatusError, Detail: "url_not_allowed", Reason: "url_not_allowed"}
	}
	req.Header = http.Header{}
	mk := r.Client
	if mk == nil {
		mk = defaultClient
	}
	resp, err := mk(u.Scheme == "https" && addr.IsLoopback(), timeout).Do(req)
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return Result{Status: StatusTimeout, Detail: "time limit reached", Reason: ReasonTimeout}
		}
		return Result{Status: StatusFailed, Detail: "the request failed", Reason: ReasonRequestFailed}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, MaxOutput))
	match := c.Contains == "" || strings.Contains(string(body), c.Contains)
	detail = fmt.Sprintf("status %d, match %t", resp.StatusCode, match)
	if expect[resp.StatusCode] && match {
		return Result{Status: StatusOK, Detail: detail}
	}
	return Result{Status: StatusFailed, Detail: detail, Reason: ReasonHTTPMismatch}
}

func parseExpect(s string) (map[int]bool, error) {
	if strings.TrimSpace(s) == "" {
		return map[int]bool{200: true}, nil
	}
	out := map[int]bool{}
	for _, p := range strings.Split(s, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil || n < 100 || n > 599 {
			return nil, errors.New("bad status")
		}
		out[n] = true
	}
	return out, nil
}

func (r *Runner) addrAllowed(a netip.Addr) bool {
	if a.IsLoopback() {
		return true
	}
	la := r.LocalAddrs
	if la == nil {
		la = localAddrs
	}
	for _, l := range la() {
		if l.Unmap() == a {
			return true
		}
	}
	for _, p := range r.allowedCIDRs() {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func localAddrs() []netip.Addr {
	var out []netip.Addr
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			if ad, ok := netip.AddrFromSlice(ipn.IP); ok {
				out = append(out, ad.Unmap())
			}
		}
	}
	return out
}

// defaultClient never follows a redirect, never uses a proxy and never resolves a name (the host is an IP literal).
// https to loopback skips certificate verification (a self-signed service on the host itself); any other https
// verifies.
func defaultClient(skipVerify bool, timeout time.Duration) *http.Client {
	tr := &http.Transport{
		Proxy:                 nil,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: skipVerify}, // #nosec G402 -- loopback only, see above
		DisableCompression:    true,
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: timeout,
	}
	return &http.Client{
		Transport:     tr,
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}
