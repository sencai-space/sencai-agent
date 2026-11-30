package shell

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// UserInfo is the part of a passwd entry the shell needs.
type UserInfo struct {
	Name  string
	UID   uint32
	GID   uint32
	Home  string
	Shell string
}

// ErrNoUser means the account does not exist on the host.
var ErrNoUser = errors.New("shell: no such local account")

// UserLookup finds a local account by name.
type UserLookup func(name string) (UserInfo, error)

// fixedPath is the PATH of everything the agent starts for the shell and the directories it looks for
// tools in: never the agent's own PATH (it runs as root).
const fixedPath = "/usr/sbin:/usr/bin:/sbin:/bin"

// LookPath finds name in the fixed system directories.
func LookPath(name string) (string, error) {
	for _, d := range strings.Split(fixedPath, ":") {
		p := filepath.Join(d, name)
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0 {
			return p, nil
		}
	}
	return "", errors.New("shell: " + name + " not found in " + fixedPath)
}

// HostUserLookup resolves an account the way the host does: getent passwd (every NSS source: files,
// sssd, ldap), and the plain /etc/passwd when getent is not installed. A name that does not match the
// local account pattern is never looked up.
func HostUserLookup(name string) (UserInfo, error) {
	if !ValidLocalUser(name) {
		return UserInfo{}, ErrNoUser
	}
	if g, err := LookPath("getent"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, g, "passwd", name)
		cmd.Env = []string{"PATH=" + fixedPath, "LC_ALL=C"}
		out, err := cmd.Output()
		if err == nil {
			if u, ok := parsePasswdLine(strings.TrimSpace(string(out)), name); ok {
				return u, nil
			}
			return UserInfo{}, ErrNoUser
		}
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == 2 {
			return UserInfo{}, ErrNoUser // getent: the key was not found
		}
		// getent failed for another reason (an NSS source is down): fall back to the local file.
	}
	return lookupPasswdFile("/etc/passwd", name)
}

func lookupPasswdFile(path, name string) (UserInfo, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return UserInfo{}, err
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		if u, ok := parsePasswdLine(sc.Text(), name); ok {
			return u, nil
		}
	}
	return UserInfo{}, ErrNoUser
}

// parsePasswdLine reads one passwd line and returns it when it is the entry of name.
func parsePasswdLine(line, name string) (UserInfo, bool) {
	f := strings.Split(line, ":")
	if len(f) != 7 || f[0] != name {
		return UserInfo{}, false
	}
	uid, err1 := strconv.ParseUint(f[2], 10, 32)
	gid, err2 := strconv.ParseUint(f[3], 10, 32)
	if err1 != nil || err2 != nil {
		return UserInfo{}, false
	}
	return UserInfo{Name: name, UID: uint32(uid), GID: uint32(gid), Home: f[5], Shell: f[6]}, true
}

// LoginShellOK reports whether the shell is one the host lists in /etc/shells (a path, not
// nologin or false). etcShells is the file content.
func LoginShellOK(shell string, etcShells []byte) bool {
	if shell == "" || !filepath.IsAbs(shell) || filepath.Clean(shell) != shell {
		return false
	}
	switch filepath.Base(shell) {
	case "nologin", "false", "true":
		return false
	}
	sc := bufio.NewScanner(bytes.NewReader(etcShells))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == shell {
			return true
		}
	}
	return false
}

// HostLoginShellOK reads /etc/shells (a missing file refuses: fail closed) and checks the shell is
// listed and is an executable regular file.
func HostLoginShellOK(shell string) bool {
	b, err := os.ReadFile("/etc/shells")
	if err != nil || !LoginShellOK(shell, b) {
		return false
	}
	st, err := os.Stat(shell)
	return err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0
}
