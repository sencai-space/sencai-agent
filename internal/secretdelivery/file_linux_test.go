package secretdelivery

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestFileApplyCreatesThenUpdates(t *testing.T) {
	th := newTestHost(t)
	target := th.p(hsdFilePath)

	out := th.deliver(t, fileApply(hsdInjA, hsdFilePath, 3, 7), "first-value")
	wantCode(t, out, CodeAppliedCreated)
	if want := fmt.Sprintf("applied_created: wrote %s (mode 0600, owner %s:%s)", hsdFilePath, testOwner(), testGroup()); out.Message != want {
		t.Errorf("message = %q, want %q", out.Message, want)
	}
	if os.Getuid() == 0 && out.Message != "applied_created: wrote /run/sencai-secrets/app/db-password (mode 0600, owner root:root)" {
		t.Errorf("message = %q, want the contract's §5.6 example message", out.Message)
	}
	if got := readFileT(t, target); got != "first-value" {
		t.Errorf("content = %q", got)
	}
	st := lstatT(t, target)
	if st.Mode&0o7777 != 0o600 || st.Uid != uint32(os.Getuid()) || st.Gid != uint32(os.Getgid()) || st.Nlink != 1 {
		t.Errorf("target mode %o uid %d gid %d nlink %d", st.Mode&0o7777, st.Uid, st.Gid, st.Nlink)
	}
	for _, dir := range []string{"/run/sencai-secrets", "/run/sencai-secrets/app"} {
		if ds := lstatT(t, th.p(dir)); ds.Mode&0o7777 != 0o711 || ds.Uid != uint32(os.Getuid()) {
			t.Errorf("%s: mode %o uid %d, want a 0711 directory of the trusted uid", dir, ds.Mode&0o7777, ds.Uid)
		}
	}
	noTempFiles(t, filepath.Dir(target))
	e := th.entry(t, hsdInjA)
	if e == nil || e.State != EntryApplied || e.Generation != 7 || e.ValueVersion != 3 || e.Path != hsdFilePath ||
		e.Dev != uint64(st.Dev) || e.Ino != st.Ino || e.CtimeNs != st.Ctim.Nano() {
		t.Fatalf("manifest entry = %+v (file dev %d ino %d ctime %d)", e, st.Dev, st.Ino, st.Ctim.Nano())
	}

	update := fileApply(hsdInjA, hsdFilePath, 4, 8)
	update.Mode = "0640"
	out = th.deliver(t, update, "second-value")
	wantCode(t, out, CodeAppliedUpdated)
	if strings.Contains(out.Message, "replaced") {
		t.Errorf("an unmodified file was reported as locally modified: %q", out.Message)
	}
	if got := readFileT(t, target); got != "second-value" {
		t.Errorf("content = %q", got)
	}
	if st := lstatT(t, target); st.Mode&0o7777 != 0o640 {
		t.Errorf("mode after update = %o", st.Mode&0o7777)
	}
	noTempFiles(t, filepath.Dir(target))
}

func TestFileApplyEveryMode(t *testing.T) {
	th := newTestHost(t)
	for i, mode := range []string{"0400", "0440", "0600", "0640"} {
		p := fileApply(docID(i+1), "/run/sencai-secrets/modes/m"+mode, 1, 1)
		p.Mode = mode
		wantCode(t, th.deliver(t, p, "x"), CodeAppliedCreated)
		bits, _ := FileModeBits(mode)
		if st := lstatT(t, th.p(p.Path)); st.Mode&0o7777 != bits {
			t.Errorf("mode %s wrote %o", mode, st.Mode&0o7777)
		}
	}
}

func TestOwnerRootResolvesWithoutAnyLookup(t *testing.T) {
	calls := 0
	fs := hostFS{
		lookupUser: func(string) (*user.User, error) {
			calls++
			return nil, errors.New("open /etc/passwd: no such file or directory")
		},
		lookupGroup: func(string) (*user.Group, error) {
			calls++
			return nil, errors.New("open /etc/group: no such file or directory")
		},
	}
	if id, ok := fs.resolveUser("root"); !ok || id != 0 {
		t.Errorf("resolveUser(root) = %d %v", id, ok)
	}
	if id, ok := fs.resolveGroup("root"); !ok || id != 0 {
		t.Errorf("resolveGroup(root) = %d %v", id, ok)
	}
	if id, ok := fs.resolveUser("1234"); !ok || id != 1234 {
		t.Errorf("resolveUser(1234) = %d %v", id, ok)
	}
	if id, ok := fs.resolveGroup("0"); !ok || id != 0 {
		t.Errorf("resolveGroup(0) = %d %v", id, ok)
	}
	if calls != 0 {
		t.Fatalf("root and numeric ids made %d account lookups", calls)
	}
	if _, ok := fs.resolveUser("postgres"); ok {
		t.Error("a name the account database cannot resolve was accepted")
	}
	if _, ok := fs.resolveUser("4294967295"); ok {
		t.Error("(uid_t)-1 was accepted")
	}
	if _, ok := fs.resolveGroup("99999999999"); ok {
		t.Error("an 11-digit gid was accepted")
	}
	if calls != 1 {
		t.Errorf("%d lookups, want exactly the one for postgres (an out-of-range number is never looked up as a name)", calls)
	}
}

func TestFileApplyOwnerMappingAsRoot(t *testing.T) {
	requireRoot(t)
	t.Run("numeric ids", func(t *testing.T) {
		th := newTestHost(t)
		p := fileApply(hsdInjA, hsdFilePath, 1, 1)
		p.Owner, p.Group = "1234", "5678"
		wantCode(t, th.deliver(t, p, "v"), CodeAppliedCreated)
		if st := lstatT(t, th.p(hsdFilePath)); st.Uid != 1234 || st.Gid != 5678 {
			t.Errorf("owner %d:%d", st.Uid, st.Gid)
		}
	})
	t.Run("root:root with no account database at all", func(t *testing.T) {
		th := newTestHost(t)
		calls := 0
		th.fs.lookupUser = func(string) (*user.User, error) {
			calls++
			return nil, errors.New("open /etc/passwd: no such file or directory")
		}
		th.fs.lookupGroup = func(string) (*user.Group, error) {
			calls++
			return nil, errors.New("open /etc/group: no such file or directory")
		}
		p := fileApply(hsdInjA, hsdFilePath, 1, 1)
		p.Owner, p.Group = "root", "root"
		wantCode(t, th.deliver(t, p, "v"), CodeAppliedCreated)
		if st := lstatT(t, th.p(hsdFilePath)); st.Uid != 0 || st.Gid != 0 {
			t.Errorf("owner %d:%d, want 0:0", st.Uid, st.Gid)
		}
		if calls != 0 {
			t.Errorf("%d account lookups for root:root", calls)
		}
	})
	t.Run("an account name goes through the lookup", func(t *testing.T) {
		u, err := user.Lookup("nobody")
		if err != nil {
			t.Skipf("no nobody account in this image: %v", err)
		}
		th := newTestHost(t)
		p := fileApply(hsdInjA, hsdFilePath, 1, 1)
		p.Owner, p.Group = "nobody", u.Gid
		wantCode(t, th.deliver(t, p, "v"), CodeAppliedCreated)
		if st := lstatT(t, th.p(hsdFilePath)); fmt.Sprint(st.Uid) != u.Uid {
			t.Errorf("uid %d, want %s", st.Uid, u.Uid)
		}
	})
}

func TestFileApplyUnknownOwnerTouchesNothing(t *testing.T) {
	for _, c := range []struct{ owner, group string }{{"sencai-no-such-user", testGroup()}, {testOwner(), "sencai-no-such-group"}} {
		th := newTestHost(t)
		p := fileApply(hsdInjA, hsdFilePath, 1, 1)
		p.Owner, p.Group = c.owner, c.group
		out, done := th.PrepareApply(th.snap, p)
		if !done {
			t.Fatal("PrepareApply did not refuse")
		}
		wantCode(t, out, CodeRefusedOwnerUnknown)
		wantCode(t, th.Apply(context.Background(), th.snap, p, []byte("v")), CodeRefusedOwnerUnknown)
		mustNotExist(t, th.p("/run/sencai-secrets"))
	}
}

func TestFileApplyRefusesSymlinks(t *testing.T) {
	for _, fallback := range []bool{false, true} {
		t.Run(fmt.Sprintf("openat fallback %v", fallback), func(t *testing.T) {
			cases := []struct {
				name  string
				setup func(t *testing.T, th *testHost, outside string)
				text  string
			}{
				{"the prefix", func(t *testing.T, th *testHost, outside string) {
					symlinkT(t, outside, th.p("/run/sencai-secrets"))
				}, "/run/sencai-secrets is a symbolic link"},
				{"a directory below the prefix", func(t *testing.T, th *testHost, outside string) {
					mkdirT(t, th.p("/run/sencai-secrets"), 0o711)
					symlinkT(t, outside, th.p("/run/sencai-secrets/app"))
				}, "/run/sencai-secrets/app is a symbolic link"},
				{"the target", func(t *testing.T, th *testHost, outside string) {
					mkdirT(t, th.p("/run/sencai-secrets"), 0o711)
					mkdirT(t, th.p("/run/sencai-secrets/app"), 0o711)
					writeFileT(t, filepath.Join(outside, "victim"), "keep", 0o600)
					symlinkT(t, filepath.Join(outside, "victim"), th.p(hsdFilePath))
				}, hsdFilePath + " is a symbolic link"},
			}
			for _, c := range cases {
				t.Run(c.name, func(t *testing.T) {
					th := newTestHost(t)
					th.fs.forceOpenatFallback = fallback
					outside := t.TempDir()
					c.setup(t, th, outside)
					p := fileApply(hsdInjA, hsdFilePath, 1, 1)
					out, done := th.PrepareApply(th.snap, p)
					if !done {
						t.Fatal("PrepareApply did not refuse")
					}
					wantCode(t, out, CodeRefusedSymlink)
					if !strings.Contains(out.Message, c.text) {
						t.Errorf("message %q does not name %q", out.Message, c.text)
					}
					// The writer's own creating walk refuses too.
					wantCode(t, th.applyFile(context.Background(), th.snap.Policy, p, []byte("v")), CodeRefusedSymlink)
					for _, n := range dirNames(t, outside) {
						if n != "victim" {
							t.Errorf("something was written through the symlink: %s", n)
						}
					}
					if c.name == "the target" && readFileT(t, filepath.Join(outside, "victim")) != "keep" {
						t.Error("the symlink's target was overwritten")
					}
				})
			}
		})
	}
}

func TestFileApplySymlinkSwapBetweenWalkSteps(t *testing.T) {
	for _, fallback := range []bool{false, true} {
		t.Run(fmt.Sprintf("openat fallback %v", fallback), func(t *testing.T) {
			t.Run("a directory not yet opened is swapped for a symlink", func(t *testing.T) {
				th := newTestHost(t)
				th.fs.forceOpenatFallback = fallback
				outside := t.TempDir()
				mkdirT(t, th.p("/run/sencai-secrets"), 0o711)
				mkdirT(t, th.p("/run/sencai-secrets/app"), 0o711)
				swapped := false
				th.fs.afterDirOpen = func(rel string) {
					if rel == "/run/sencai-secrets" && !swapped {
						swapped = true
						if err := os.Rename(th.p("/run/sencai-secrets/app"), th.p("/run/sencai-secrets/app.moved")); err != nil {
							t.Error(err)
						}
						symlinkT(t, outside, th.p("/run/sencai-secrets/app"))
					}
				}
				out := th.applyFile(context.Background(), th.snap.Policy, fileApply(hsdInjA, hsdFilePath, 1, 1), []byte("v"))
				if !swapped {
					t.Fatal("the swap hook never ran")
				}
				wantCode(t, out, CodeRefusedSymlink)
				if n := dirNames(t, outside); len(n) != 0 {
					t.Errorf("written through the swapped-in symlink: %v", n)
				}
				if n := dirNames(t, th.p("/run/sencai-secrets/app.moved")); len(n) != 0 {
					t.Errorf("written into the moved directory: %v", n)
				}
			})
			t.Run("a directory already opened is swapped for a symlink", func(t *testing.T) {
				th := newTestHost(t)
				th.fs.forceOpenatFallback = fallback
				outside := t.TempDir()
				mkdirT(t, th.p("/run/sencai-secrets"), 0o711)
				mkdirT(t, th.p("/run/sencai-secrets/app"), 0o711)
				swapped := false
				th.fs.afterDirOpen = func(rel string) {
					if rel == "/run/sencai-secrets/app" && !swapped {
						swapped = true
						if err := os.Rename(th.p("/run/sencai-secrets/app"), th.p("/run/sencai-secrets/app.moved")); err != nil {
							t.Error(err)
						}
						symlinkT(t, outside, th.p("/run/sencai-secrets/app"))
					}
				}
				out := th.applyFile(context.Background(), th.snap.Policy, fileApply(hsdInjA, hsdFilePath, 1, 1), []byte("v"))
				if !swapped {
					t.Fatal("the swap hook never ran")
				}
				wantCode(t, out, CodeAppliedCreated)
				if n := dirNames(t, outside); len(n) != 0 {
					t.Errorf("written through the swapped-in symlink: %v", n)
				}
				if got := readFileT(t, th.p("/run/sencai-secrets/app.moved/db-password")); got != "v" {
					t.Errorf("the write did not stay in the directory that was opened and checked: %q", got)
				}
			})
		})
	}
}

func TestFileApplyRefusesAHardlinkedTarget(t *testing.T) {
	th := newTestHost(t)
	wantCode(t, th.deliver(t, fileApply(hsdInjA, hsdFilePath, 1, 1), "orig"), CodeAppliedCreated)
	if err := os.Link(th.p(hsdFilePath), th.p("/run/sencai-secrets/app/second-name")); err != nil {
		t.Fatal(err)
	}
	out := th.deliver(t, fileApply(hsdInjA, hsdFilePath, 2, 2), "new")
	wantCode(t, out, CodeRefusedHardlink)
	wantCode(t, th.applyFile(context.Background(), th.snap.Policy, fileApply(hsdInjA, hsdFilePath, 2, 2), []byte("new")), CodeRefusedHardlink)
	if got := readFileT(t, th.p(hsdFilePath)); got != "orig" {
		t.Errorf("content = %q", got)
	}
}

func TestFileApplyRefusesInsecureDirectories(t *testing.T) {
	cases := []struct {
		name  string
		root  bool
		setup func(t *testing.T, th *testHost)
	}{
		{"world-writable prefix", false, func(t *testing.T, th *testHost) { mkdirT(t, th.p("/run/sencai-secrets"), 0o777) }},
		{"sticky world-writable prefix", false, func(t *testing.T, th *testHost) { mkdirT(t, th.p("/run/sencai-secrets"), 0o1777) }},
		{"group-writable directory below the prefix", false, func(t *testing.T, th *testHost) {
			mkdirT(t, th.p("/run/sencai-secrets"), 0o711)
			mkdirT(t, th.p("/run/sencai-secrets/app"), 0o775)
		}},
		{"directory below the prefix owned by someone else", true, func(t *testing.T, th *testHost) {
			mkdirT(t, th.p("/run/sencai-secrets"), 0o711)
			mkdirT(t, th.p("/run/sencai-secrets/app"), 0o711)
			if err := os.Chown(th.p("/run/sencai-secrets/app"), 1234, 1234); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.root {
				requireRoot(t)
			}
			th := newTestHost(t)
			c.setup(t, th)
			p := fileApply(hsdInjA, hsdFilePath, 1, 1)
			wantCode(t, th.deliver(t, p, "v"), CodeRefusedParentInsecure)
			wantCode(t, th.applyFile(context.Background(), th.snap.Policy, p, []byte("v")), CodeRefusedParentInsecure)
			mustNotExist(t, th.p(hsdFilePath))
		})
	}
}

func TestFileApplyRefusesTargetsItDidNotWrite(t *testing.T) {
	prepare := func(t *testing.T, th *testHost) {
		mkdirT(t, th.p("/run/sencai-secrets"), 0o711)
		mkdirT(t, th.p("/run/sencai-secrets/app"), 0o711)
	}
	t.Run("an existing file", func(t *testing.T) {
		th := newTestHost(t)
		prepare(t, th)
		writeFileT(t, th.p(hsdFilePath), "foreign", 0o600)
		out := th.deliver(t, fileApply(hsdInjA, hsdFilePath, 1, 1), "mine")
		wantCode(t, out, CodeRefusedNotOwned)
		if readFileT(t, th.p(hsdFilePath)) != "foreign" {
			t.Error("a file this agent did not write was overwritten")
		}
	})
	t.Run("a file another injection delivered", func(t *testing.T) {
		th := newTestHost(t)
		wantCode(t, th.deliver(t, fileApply(hsdInjB, hsdFilePath, 1, 1), "b"), CodeAppliedCreated)
		wantCode(t, th.deliver(t, fileApply(hsdInjA, hsdFilePath, 1, 1), "a"), CodeRefusedNotOwned)
		if readFileT(t, th.p(hsdFilePath)) != "b" {
			t.Error("another injection's file was overwritten")
		}
	})
	t.Run("a directory", func(t *testing.T) {
		th := newTestHost(t)
		prepare(t, th)
		mkdirT(t, th.p(hsdFilePath), 0o700)
		wantCode(t, th.deliver(t, fileApply(hsdInjA, hsdFilePath, 1, 1), "v"), CodeRefusedNotRegularFile)
	})
	t.Run("a fifo", func(t *testing.T) {
		th := newTestHost(t)
		prepare(t, th)
		if err := unix.Mkfifo(th.p(hsdFilePath), 0o600); err != nil {
			t.Fatal(err)
		}
		wantCode(t, th.deliver(t, fileApply(hsdInjA, hsdFilePath, 1, 1), "v"), CodeRefusedNotRegularFile)
	})
}

func TestFileApplyReplacesALocallyModifiedFile(t *testing.T) {
	th := newTestHost(t)
	wantCode(t, th.deliver(t, fileApply(hsdInjA, hsdFilePath, 1, 1), "orig"), CodeAppliedCreated)

	replaceWithNewInode(t, th.p(hsdFilePath), "edited locally")
	out := th.deliver(t, fileApply(hsdInjA, hsdFilePath, 2, 2), "second")
	wantCode(t, out, CodeAppliedUpdated)
	if !strings.HasSuffix(out.Message, "; replaced a locally modified file") {
		t.Errorf("message %q does not say it replaced a local modification", out.Message)
	}
	if readFileT(t, th.p(hsdFilePath)) != "second" {
		t.Error("content not replaced")
	}

	changeCtime(t, th.p(hsdFilePath), th.entry(t, hsdInjA).CtimeNs)
	out = th.deliver(t, fileApply(hsdInjA, hsdFilePath, 3, 3), "third")
	wantCode(t, out, CodeAppliedUpdated)
	if !strings.HasSuffix(out.Message, "; replaced a locally modified file") {
		t.Errorf("a chmod since delivery was not noticed: %q", out.Message)
	}
}

func TestFileApplyPathGates(t *testing.T) {
	t.Run("not below any prefix", func(t *testing.T) {
		th := newTestHost(t)
		out := th.deliver(t, fileApply(hsdInjA, "/srv/app/secret", 1, 1), "v")
		wantCode(t, out, CodeRefusedPathNotAllowed)
		if !strings.Contains(out.Message, "/srv/app/secret is not below any file_path_prefixes entry in "+PolicyPath) {
			t.Errorf("message %q", out.Message)
		}
	})
	t.Run("the prefix itself", func(t *testing.T) {
		th := newTestHost(t)
		wantCode(t, th.deliver(t, fileApply(hsdInjA, "/run/sencai-secrets", 1, 1), "v"), CodeRefusedPathNotAllowed)
	})
	t.Run("reserved even when the policy allows its directory", func(t *testing.T) {
		th := newTestHost(t)
		th.snap.Policy.FilePathPrefixes = []string{"/etc/"}
		mkdirT(t, th.p("/etc"), 0o755)
		p := fileApply(hsdInjA, "/etc/shadow", 1, 1)
		out := th.deliver(t, p, "v")
		wantCode(t, out, CodeRefusedPathReserved)
		if out.Message != "refused_path_reserved: /etc/shadow is a location Sencai never writes to" {
			t.Errorf("message %q", out.Message)
		}
		wantCode(t, th.Apply(context.Background(), th.snap, p, []byte("v")), CodeRefusedPathReserved)
		mustNotExist(t, th.p("/etc/shadow"))
	})
	t.Run("the prefix's parent must exist", func(t *testing.T) {
		th := newTestHost(t)
		th.snap.Policy.FilePathPrefixes = []string{"/srv/app/"}
		p := fileApply(hsdInjA, "/srv/app/key", 1, 1)
		// Refused before any material is requested: the apply creates only the
		// prefix's last component and what lies below it, so a missing /srv
		// would otherwise fail only after the value had been released.
		out, done := th.PrepareApply(th.snap, p)
		if !done {
			t.Fatal("a missing directory above the prefix was not refused before material")
		}
		wantCode(t, out, CodeFSError)
		if out.Message != "fs_error: /srv does not exist (ENOENT)" {
			t.Errorf("message %q", out.Message)
		}
		wantCode(t, th.Apply(context.Background(), th.snap, p, []byte("gate-value-one")), CodeFSError)
		mustNotExist(t, th.p("/srv"))

		// A missing prefix and directories below it are the apply's to create.
		th.snap.Policy.FilePathPrefixes = []string{DefaultFilePathPrefix}
		if _, done := th.PrepareApply(th.snap, fileApply(hsdInjA, "/run/sencai-secrets/new/dir/key", 1, 1)); done {
			t.Error("a missing prefix was refused before the apply could create it")
		}
	})
	t.Run("the longest prefix decides which directories are checked", func(t *testing.T) {
		th := newTestHost(t)
		th.snap.Policy.FilePathPrefixes = []string{"/srv/", "/srv/app/"}
		// /srv is above the longest prefix, so its mode is not the agent's
		// business; under the shorter prefix it would be refused.
		mkdirT(t, th.p("/srv"), 0o777)
		wantCode(t, th.deliver(t, fileApply(hsdInjA, "/srv/app/key", 1, 1), "v"), CodeAppliedCreated)
		if st := lstatT(t, th.p("/srv/app")); st.Mode&0o7777 != 0o711 {
			t.Errorf("created prefix mode %o", st.Mode&0o7777)
		}
		wantCode(t, th.deliver(t, fileApply(hsdInjB, "/srv/other/key", 1, 1), "v"), CodeRefusedParentInsecure)
	})
}

func TestFileApplyRenameNoReplaceRace(t *testing.T) {
	th := newTestHost(t)
	th.fs.beforeRename = func() {
		if err := os.WriteFile(th.p(hsdFilePath), []byte("raced"), 0o600); err != nil {
			t.Error(err)
		}
	}
	out := th.deliver(t, fileApply(hsdInjA, hsdFilePath, 1, 1), "mine")
	wantCode(t, out, CodeRefusedNotOwned)
	if !strings.Contains(out.Message, "appeared while it was being written") {
		t.Errorf("message %q", out.Message)
	}
	if readFileT(t, th.p(hsdFilePath)) != "raced" {
		t.Error("the file that appeared was overwritten")
	}
	noTempFiles(t, th.p("/run/sencai-secrets/app"))
	if e := th.entry(t, hsdInjA); e != nil {
		t.Errorf("manifest recorded %+v", e)
	}
}

func TestFileApplyRemovesTheTemporaryFileWhenTheRenameFails(t *testing.T) {
	th := newTestHost(t)
	wantCode(t, th.deliver(t, fileApply(hsdInjA, hsdFilePath, 1, 1), "orig"), CodeAppliedCreated)
	th.fs.beforeRename = func() {
		_ = os.Remove(th.p(hsdFilePath))
		if err := os.Mkdir(th.p(hsdFilePath), 0o700); err != nil {
			t.Error(err)
		}
		writeFileT(t, filepath.Join(th.p(hsdFilePath), "child"), "x", 0o600)
	}
	out := th.deliver(t, fileApply(hsdInjA, hsdFilePath, 2, 2), "new")
	wantCode(t, out, CodeFSError)
	if out.Message != "fs_error: moving /run/sencai-secrets/app/db-password into place failed (EISDIR)" {
		t.Errorf("message %q", out.Message)
	}
	noTempFiles(t, th.p("/run/sencai-secrets/app"))
	if e := th.entry(t, hsdInjA); e == nil || e.ValueVersion != 1 {
		t.Errorf("manifest entry changed on a failed write: %+v", e)
	}
}

func TestFileDelete(t *testing.T) {
	t.Run("nothing recorded", func(t *testing.T) {
		th := newTestHost(t)
		wantCode(t, th.remove(t, fileDelete(hsdInjA, hsdFilePath, 5)), CodeAlreadyAbsent)
		if e := th.entry(t, hsdInjA); e != nil {
			t.Errorf("a removal of an injection this host never recorded left an entry: %+v", e)
		}
	})
	t.Run("a removal far ahead of the recorded generation changes nothing", func(t *testing.T) {
		th := newTestHost(t)
		wantCode(t, th.deliver(t, fileApply(hsdInjA, hsdFilePath, 1, 1), "v"), CodeAppliedCreated)
		out := th.remove(t, fileDelete(hsdInjA, hsdFilePath, math.MaxUint32))
		wantCode(t, out, CodeRefusedInvalidPayload)
		if out.Status() != StatusFailed {
			t.Errorf("status %s", out.Status())
		}
		if out.Message != "refused_invalid_payload: generation 4294967295 is more than 1024 ahead of generation 1, the newest this host recorded for this injection; the host does not remove a value for a command that far out of sequence, so nothing was changed" {
			t.Errorf("message %q", out.Message)
		}
		mustExist(t, th.p(hsdFilePath))
		if e := th.entry(t, hsdInjA); e == nil || e.State != EntryApplied || e.Generation != 1 {
			t.Errorf("entry = %+v, want it unchanged", e)
		}
		// 1024 ahead is still in sequence.
		wantCode(t, th.remove(t, fileDelete(hsdInjA, hsdFilePath, 1025)), CodeDeleted)
		mustNotExist(t, th.p(hsdFilePath))
	})
	t.Run("an accepted removal ahead of the recorded generation blocks no later delivery", func(t *testing.T) {
		th := newTestHost(t)
		wantCode(t, th.deliver(t, fileApply(hsdInjA, hsdFilePath, 1, 1), "v"), CodeAppliedCreated)
		wantCode(t, th.remove(t, fileDelete(hsdInjA, hsdFilePath, 1000)), CodeDeleted)
		if e := th.entry(t, hsdInjA); e == nil || e.State != EntryDeleted || e.Generation != 2 {
			t.Errorf("tombstone = %+v, want generation 2, one above what this host recorded", e)
		}
		// A removal the platform never sent leaves the platform's generation
		// where it was, so its next delivery is generation 2. It must be
		// written, not end as superseded_noop.
		wantCode(t, th.deliver(t, fileApply(hsdInjA, hsdFilePath, 2, 2), "v2"), CodeAppliedCreated)
		if got := readFileT(t, th.p(hsdFilePath)); got != "v2" {
			t.Errorf("content = %q", got)
		}
	})
	t.Run("the recorded file is removed and its directories stay", func(t *testing.T) {
		th := newTestHost(t)
		wantCode(t, th.deliver(t, fileApply(hsdInjA, hsdFilePath, 1, 1), "v"), CodeAppliedCreated)
		out := th.remove(t, fileDelete(hsdInjA, hsdFilePath, 2))
		wantCode(t, out, CodeDeleted)
		if out.Message != "deleted: removed /run/sencai-secrets/app/db-password" {
			t.Errorf("message %q", out.Message)
		}
		mustNotExist(t, th.p(hsdFilePath))
		mustExist(t, th.p("/run/sencai-secrets/app"))
		if e := th.entry(t, hsdInjA); e.State != EntryDeleted || e.Generation != 2 {
			t.Errorf("tombstone = %+v", e)
		}
	})
	t.Run("the file is already gone", func(t *testing.T) {
		th := newTestHost(t)
		wantCode(t, th.deliver(t, fileApply(hsdInjA, hsdFilePath, 1, 1), "v"), CodeAppliedCreated)
		if err := os.Remove(th.p(hsdFilePath)); err != nil {
			t.Fatal(err)
		}
		wantCode(t, th.remove(t, fileDelete(hsdInjA, hsdFilePath, 2)), CodeAlreadyAbsent)
	})
	t.Run("the directory is already gone", func(t *testing.T) {
		th := newTestHost(t)
		wantCode(t, th.deliver(t, fileApply(hsdInjA, hsdFilePath, 1, 1), "v"), CodeAppliedCreated)
		if err := os.RemoveAll(th.p("/run/sencai-secrets/app")); err != nil {
			t.Fatal(err)
		}
		out := th.remove(t, fileDelete(hsdInjA, hsdFilePath, 2))
		wantCode(t, out, CodeAlreadyAbsent)
		if !strings.Contains(out.Message, "the directory of") {
			t.Errorf("message %q", out.Message)
		}
	})
	t.Run("a different file now has the path", func(t *testing.T) {
		th := newTestHost(t)
		wantCode(t, th.deliver(t, fileApply(hsdInjA, hsdFilePath, 1, 1), "v"), CodeAppliedCreated)
		replaceWithNewInode(t, th.p(hsdFilePath), "someone else's")
		wantCode(t, th.remove(t, fileDelete(hsdInjA, hsdFilePath, 2)), CodeNotOwnedLeftUntouched)
		if readFileT(t, th.p(hsdFilePath)) != "someone else's" {
			t.Error("a file this agent did not write was removed")
		}
		if e := th.entry(t, hsdInjA); e.State != EntryDeleted {
			t.Errorf("entry = %+v, want a tombstone", e)
		}
	})
	t.Run("superseded", func(t *testing.T) {
		th := newTestHost(t)
		wantCode(t, th.deliver(t, fileApply(hsdInjA, hsdFilePath, 1, 9), "v"), CodeAppliedCreated)
		wantCode(t, th.remove(t, fileDelete(hsdInjA, hsdFilePath, 8)), CodeSupersededNoop)
		mustExist(t, th.p(hsdFilePath))
		if e := th.entry(t, hsdInjA); e.State != EntryApplied || e.Generation != 9 {
			t.Errorf("entry = %+v", e)
		}
	})
	t.Run("repeated delete", func(t *testing.T) {
		th := newTestHost(t)
		wantCode(t, th.deliver(t, fileApply(hsdInjA, hsdFilePath, 1, 1), "v"), CodeAppliedCreated)
		wantCode(t, th.remove(t, fileDelete(hsdInjA, hsdFilePath, 2)), CodeDeleted)
		wantCode(t, th.remove(t, fileDelete(hsdInjA, hsdFilePath, 2)), CodeAlreadyAbsent)
	})
	t.Run("a stale apply after the delete is a no-op", func(t *testing.T) {
		th := newTestHost(t)
		wantCode(t, th.deliver(t, fileApply(hsdInjA, hsdFilePath, 1, 1), "v"), CodeAppliedCreated)
		wantCode(t, th.remove(t, fileDelete(hsdInjA, hsdFilePath, 2)), CodeDeleted)
		wantCode(t, th.deliver(t, fileApply(hsdInjA, hsdFilePath, 1, 1), "v"), CodeSupersededNoop)
		mustNotExist(t, th.p(hsdFilePath))
	})
	t.Run("recorded for a different target", func(t *testing.T) {
		th := newTestHost(t)
		wantCode(t, th.deliver(t, fileApply(hsdInjA, hsdFilePath, 1, 1), "v"), CodeAppliedCreated)
		wantCode(t, th.remove(t, fileDelete(hsdInjA, "/run/sencai-secrets/other", 2)), CodeAlreadyAbsent)
		mustExist(t, th.p(hsdFilePath))
		if e := th.entry(t, hsdInjA); e.State != EntryApplied {
			t.Errorf("entry = %+v", e)
		}
	})
	t.Run("the prefix is no longer allowed", func(t *testing.T) {
		th := newTestHost(t)
		wantCode(t, th.deliver(t, fileApply(hsdInjA, hsdFilePath, 1, 1), "v"), CodeAppliedCreated)
		th.snap.Policy.FilePathPrefixes = []string{"/srv/"}
		wantCode(t, th.remove(t, fileDelete(hsdInjA, hsdFilePath, 2)), CodeRefusedPathNotAllowed)
		mustExist(t, th.p(hsdFilePath))
	})
}

func TestFileAlreadyCurrentAndSuperseded(t *testing.T) {
	th := newTestHost(t)
	wantCode(t, th.deliver(t, fileApply(hsdInjA, hsdFilePath, 3, 7), "v"), CodeAppliedCreated)

	out, done := th.PrepareApply(th.snap, fileApply(hsdInjA, hsdFilePath, 3, 9))
	if !done {
		t.Fatal("an unchanged value would be fetched again")
	}
	wantCode(t, out, CodeAlreadyCurrent)
	if out.Message != "already_current: /run/sencai-secrets/app/db-password already holds value version 3 on this host; nothing was fetched or written" {
		t.Errorf("message %q", out.Message)
	}
	if e := th.entry(t, hsdInjA); e.Generation != 9 {
		t.Errorf("generation %d, want it raised to 9", e.Generation)
	}

	out, done = th.PrepareApply(th.snap, fileApply(hsdInjA, hsdFilePath, 3, 8))
	if !done {
		t.Fatal("an older command would fetch material")
	}
	wantCode(t, out, CodeSupersededNoop)

	if _, done = th.PrepareApply(th.snap, fileApply(hsdInjA, hsdFilePath, 4, 10)); done {
		t.Error("a new value version did not proceed")
	}
	if err := os.Remove(th.p(hsdFilePath)); err != nil {
		t.Fatal(err)
	}
	if _, done = th.PrepareApply(th.snap, fileApply(hsdInjA, hsdFilePath, 3, 10)); done {
		t.Error("a missing target was treated as current")
	}
	wantCode(t, th.Apply(context.Background(), th.snap, fileApply(hsdInjA, hsdFilePath, 3, 10), []byte("v")), CodeAppliedCreated)
}

// TestFileAlreadyCurrentIsNotTakenForAFarGenerationJump: an apply more than
// 1024 generations ahead of what this host recorded fetches material instead
// of raising the recorded generation on its word; the platform releases
// material only for its current command.
func TestFileAlreadyCurrentIsNotTakenForAFarGenerationJump(t *testing.T) {
	th := newTestHost(t)
	wantCode(t, th.deliver(t, fileApply(hsdInjA, hsdFilePath, 3, 7), "v"), CodeAppliedCreated)
	if _, done := th.PrepareApply(th.snap, fileApply(hsdInjA, hsdFilePath, 3, 7+1025)); done {
		t.Fatal("an apply 1025 generations ahead was answered without fetching material")
	}
	if e := th.entry(t, hsdInjA); e.Generation != 7 {
		t.Errorf("generation %d, want 7", e.Generation)
	}
	out, done := th.PrepareApply(th.snap, fileApply(hsdInjA, hsdFilePath, 3, 7+1024))
	if !done {
		t.Fatal("an apply 1024 generations ahead fetched material")
	}
	wantCode(t, out, CodeAlreadyCurrent)
}

func TestFileReportStates(t *testing.T) {
	th := newTestHost(t)
	const other = "/run/sencai-secrets/other/key"
	wantCode(t, th.deliver(t, fileApply(hsdInjA, hsdFilePath, 1, 3), "a"), CodeAppliedCreated)
	wantCode(t, th.deliver(t, fileApply(hsdInjB, other, 1, 4), "b"), CodeAppliedCreated)
	targets, err := th.ReportTargets()
	if err != nil {
		t.Fatal(err)
	}
	want := []ReportTarget{{hsdInjA, 3, TargetPresent}, {hsdInjB, 4, TargetPresent}}
	if fmt.Sprint(targets) != fmt.Sprint(want) {
		t.Fatalf("targets = %v, want %v", targets, want)
	}

	changeCtime(t, th.p(hsdFilePath), th.entry(t, hsdInjA).CtimeNs)
	if err := os.Remove(th.p(other)); err != nil {
		t.Fatal(err)
	}
	targets, _ = th.ReportTargets()
	want = []ReportTarget{{hsdInjA, 3, TargetModified}, {hsdInjB, 4, TargetMissing}}
	if fmt.Sprint(targets) != fmt.Sprint(want) {
		t.Errorf("targets = %v, want %v", targets, want)
	}

	if err := th.manifest.update(func(m *Manifest) error { m.Entries[hsdInjB].State = entryIncomplete; return nil }); err != nil {
		t.Fatal(err)
	}
	if targets, _ = th.ReportTargets(); len(targets) != 1 || targets[0].SecretInjectionID != hsdInjA {
		t.Errorf("an incomplete entry was reported: %v", targets)
	}
}
