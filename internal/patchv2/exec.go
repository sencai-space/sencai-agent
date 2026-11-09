package patchv2

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// fixedPath is the PATH every tool runs with, and the only place tools are looked up: the
// helper runs as root and must not resolve apt-get through the PATH of whoever started it.
const fixedPath = "/usr/sbin:/usr/bin:/sbin:/bin"

// maxCaptured bounds what is kept of the output of one read-only command.
const maxCaptured = 8 << 20

// Cmd is one command to run. Name is a bare tool name resolved in the fixed PATH.
type Cmd struct {
	Name string
	Args []string
	Env  []string // extra variables; the environment is otherwise empty apart from PATH and LC_ALL
}

// Out is the outcome of a command that ran: its output and exit code. A non-zero exit code
// is not an error of Run.
type Out struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// Runner runs read-only and short commands (dpkg-query, apt-mark, apt-get -s, apt-get update).
// It returns an error only when the command could not be run at all (not found, killed by the
// context). The long install is not run through it: it must outlive every context.
type Runner interface {
	Run(ctx context.Context, c Cmd) (Out, error)
}

// OSRunner runs commands on the host.
type OSRunner struct{}

// Env is the environment of every package-manager command: no prompts, no pagers, no
// restarts requested by needrestart, old config files kept.
func Env() []string {
	return []string{
		"DEBIAN_FRONTEND=noninteractive", "APT_LISTCHANGES_FRONTEND=none", "NEEDRESTART_SUSPEND=1", "UCF_FORCE_CONFOLD=1",
		"LC_ALL=C", "PATH=" + fixedPath,
	}
}

// LookTool resolves a tool name in the fixed PATH.
func LookTool(name string) (string, error) {
	if strings.ContainsRune(name, '/') {
		return "", fmt.Errorf("patchv2: %q is not a bare tool name", name)
	}
	for _, d := range strings.Split(fixedPath, ":") {
		p := filepath.Join(d, name)
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0 {
			return p, nil
		}
	}
	return "", fmt.Errorf("patchv2: %s not found in %s", name, fixedPath)
}

type capBuffer struct {
	bytes.Buffer
	truncated bool
}

func (b *capBuffer) Write(p []byte) (int, error) {
	if room := maxCaptured - b.Len(); room < len(p) {
		b.truncated = true
		if room > 0 {
			b.Buffer.Write(p[:room])
		}
		return len(p), nil
	}
	return b.Buffer.Write(p)
}

// Run implements Runner.
func (OSRunner) Run(ctx context.Context, c Cmd) (Out, error) {
	path, err := LookTool(c.Name)
	if err != nil {
		return Out{}, err
	}
	cmd := exec.CommandContext(ctx, path, c.Args...)
	cmd.Env = append(Env(), c.Env...)
	var so, se capBuffer
	cmd.Stdout, cmd.Stderr = &so, &se
	err = cmd.Run()
	out := Out{Stdout: so.String(), Stderr: se.String()}
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		out.ExitCode = ee.ExitCode()
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
	default:
		return out, err
	}
	return out, nil
}
