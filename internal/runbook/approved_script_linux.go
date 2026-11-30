package runbook

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/sencai/sencai-agent/internal/outcap"
)

// VULN-72: run_approved_script used to check only that the NAME started with /etc/sencai-agent/scripts/ and held no "..". A symlink
// inside that directory (or a symlinked directory) therefore ran any file on the host as root, and a script that somebody other than
// root could write ran as root too. The checks now follow the file the name really points to:
//
//   - the script's path is resolved (symlinks included) and the RESOLVED path must lie inside the resolved script directory;
//   - the script directory and every directory down to the script must be a real directory owned by root and not writable by group or
//     others (a sticky directory excepted);
//   - the script is opened once with O_NOFOLLOW and the checks are made on the open descriptor: a regular file, owned by root, not
//     writable by group or others, executable, with a single name (a hard link has a second name in a directory somebody else may own);
//   - what runs is that descriptor (through /proc/self/fd/3), so nothing swapped after the check can be the thing that runs.
//
// Scripts therefore see `$0` as /dev/fd/3 (or /proc/self/fd/3) and must not look for sibling files through it, the same rule as gate scripts.

var (
	// scriptDirPath is a variable only so a test can point it at a temporary directory.
	scriptDirPath = strings.TrimSuffix(approvedScriptDir, "/")
	// scriptOwnerOK says whether a file or directory belongs to the superuser; replaceable only by a test (a test cannot chown to root).
	scriptOwnerOK = ownedByRoot
)

func ownedByRoot(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0
}

func linkCount(fi os.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Nlink)
	}
	return 1
}

// openApprovedScript resolves target and returns the OPEN script and its resolved path, or an error naming the rule that was broken.
func openApprovedScript(target string) (*os.File, string, error) {
	dir := scriptDirPath
	if !strings.HasPrefix(target, dir+"/") || strings.Contains(target, "..") || filepath.Clean(target) != target {
		return nil, "", errors.New("script_path_not_allowed")
	}
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, "", errors.New("script_dir_missing")
	}
	resolved, err := filepath.EvalSymlinks(target)
	if err != nil {
		return nil, "", errors.New("script_missing")
	}
	if !strings.HasPrefix(resolved, realDir+string(filepath.Separator)) {
		return nil, "", errors.New("script_path_not_allowed")
	}
	if err := checkDirChain(filepath.Dir(resolved)); err != nil {
		return nil, "", err
	}
	f, err := os.OpenFile(resolved, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, "", errors.New("script_missing")
	}
	fail := func(code string) (*os.File, string, error) {
		_ = f.Close()
		return nil, "", errors.New(code)
	}
	fi, err := f.Stat()
	switch {
	case err != nil:
		return fail("script_missing")
	case !fi.Mode().IsRegular():
		return fail("script_not_regular_file")
	case !scriptOwnerOK(fi):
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

// checkDirChain checks every directory from / down to dir: a real directory, owned by root, not writable by group or others unless sticky.
func checkDirChain(dir string) error {
	cur := string(filepath.Separator)
	parts := []string{cur}
	for _, p := range strings.Split(strings.TrimPrefix(filepath.Clean(dir), cur), cur) {
		if p == "" {
			continue
		}
		cur = filepath.Join(cur, p)
		parts = append(parts, cur)
	}
	for _, d := range parts {
		fi, err := os.Lstat(d)
		if err != nil || !fi.IsDir() || !scriptOwnerOK(fi) {
			return errors.New("script_dir_not_root_only")
		}
		if fi.Mode().Perm()&0o022 != 0 && fi.Mode()&os.ModeSticky == 0 {
			return errors.New("script_dir_not_root_only")
		}
	}
	return nil
}

// runScriptFile executes the open script through its descriptor, output capped like every other runbook action.
func runScriptFile(ctx context.Context, f *os.File, name string) (string, error) {
	out := &outcap.Buffer{Limit: maxActionOutputBytes}
	cmd := exec.CommandContext(ctx, "/proc/self/fd/3")
	cmd.Args[0] = name
	cmd.ExtraFiles = []*os.File{f}
	cmd.Stdout = out
	cmd.Stderr = out
	err := cmd.Run()
	return out.String(), err
}
