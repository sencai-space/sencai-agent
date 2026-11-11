package restartneeded

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// cmp is a tiny stand-in for the dpkg comparison (the real one is patchv2.CompareVersions,
// injected by the caller): numeric dotted compare is enough for the kernel fixtures.
func cmp(a, b string) int {
	pa, pb := strings.FieldsFunc(a, func(r rune) bool { return r == '.' || r == '+' || r == '-' }), strings.FieldsFunc(b, func(r rune) bool { return r == '.' || r == '+' || r == '-' })
	for i := 0; i < len(pa) && i < len(pb); i++ {
		var x, y int
		_, _ = fmt.Sscanf(pa[i], "%d", &x)
		_, _ = fmt.Sscanf(pb[i], "%d", &y)
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(pa) < len(pb):
		return -1
	case len(pa) > len(pb):
		return 1
	}
	return 0
}

func detector(t *testing.T, running string, dpkgOut string) (Detector, string, string) {
	t.Helper()
	proc, run := t.TempDir(), t.TempDir()
	return Detector{
		ProcRoot: proc, RunDir: run, Compare: cmp,
		Uname: func() (string, error) { return running, nil },
		Query: func(context.Context) (string, error) { return dpkgOut, nil },
	}, proc, run
}

func TestKernelPendingWhenANewerSameFlavourImageIsInstalled(t *testing.T) {
	d, _, _ := detector(t, "6.12.57+deb13-cloud-amd64", "linux-image-6.12.57+deb13-cloud-amd64\tii \nlinux-image-6.12.63+deb13-cloud-amd64\tii \n")
	r := d.Detect(context.Background())
	if !r.KernelRebootPending || r.InstalledKernelRelease != "6.12.63+deb13-cloud-amd64" {
		t.Fatalf("%+v", r)
	}
	if len(r.Unreadable) != 0 {
		t.Fatalf("unreadable = %v", r.Unreadable)
	}
}

func TestKernelNotPendingCases(t *testing.T) {
	cases := []struct {
		name, running, dpkg, wantInstalled string
	}{
		{"another flavour is newer", "6.12.57+deb13-cloud-amd64", "linux-image-6.12.57+deb13-cloud-amd64\tii \nlinux-image-6.12.63+deb13-amd64\tii \n", "6.12.57+deb13-cloud-amd64"},
		{"equal", "6.12.57+deb13-amd64", "linux-image-6.12.57+deb13-amd64\tii \n", "6.12.57+deb13-amd64"},
		{"running is newer than everything installed", "6.12.63+deb13-amd64", "linux-image-6.12.57+deb13-amd64\tii \n", "6.12.63+deb13-amd64"},
		{"no versioned image at all (metapackage-only cloud image)", "6.12.57+deb13-cloud-amd64", "", "6.12.57+deb13-cloud-amd64"},
		{"a removed image does not count", "6.12.57+deb13-amd64", "linux-image-6.12.57+deb13-amd64\tii \nlinux-image-6.12.99+deb13-amd64\trc \n", "6.12.57+deb13-amd64"},
	}
	for _, c := range cases {
		d, _, _ := detector(t, c.running, c.dpkg)
		r := d.Detect(context.Background())
		if r.KernelRebootPending || r.InstalledKernelRelease != c.wantInstalled {
			t.Errorf("%s: %+v", c.name, r)
		}
	}
}

func TestKernelUbuntuFlavourSplit(t *testing.T) {
	d, _, _ := detector(t, "6.8.0-45-generic", "linux-image-6.8.0-45-generic\tii \nlinux-image-6.8.0-47-generic\tii \nlinux-image-6.8.0-51-lowlatency\tii \n")
	r := d.Detect(context.Background())
	if !r.KernelRebootPending || r.InstalledKernelRelease != "6.8.0-47-generic" {
		t.Fatalf("%+v", r)
	}
}

func TestFlavourOf(t *testing.T) {
	for in, want := range map[string][2]string{
		"6.12.57+deb13-cloud-amd64": {"6.12.57+deb13", "cloud-amd64"},
		"6.8.0-45-generic":          {"6.8.0-45", "generic"},
		"5.10.0-28-amd64":           {"5.10.0-28", "amd64"},
		"6.1.0":                     {"6.1.0", ""},
	} {
		v, f := splitRelease(in)
		if v != want[0] || f != want[1] {
			t.Errorf("splitRelease(%q) = %q, %q; want %q, %q", in, v, f, want[0], want[1])
		}
	}
}

func TestKernelFactsThatCannotBeReadAreSaidSo(t *testing.T) {
	d, _, _ := detector(t, "", "")
	d.Uname = func() (string, error) { return "", errors.New("no uname") }
	d.Query = func(context.Context) (string, error) { return "", errors.New("dpkg-query missing") }
	r := d.Detect(context.Background())
	if r.KernelRebootPending {
		t.Fatal("an unreadable kernel is not a pending kernel")
	}
	if !reflect.DeepEqual(r.Unreadable, []string{"kernel"}) {
		t.Fatalf("unreadable = %v", r.Unreadable)
	}
}

func TestRebootRequiredFile(t *testing.T) {
	d, _, run := detector(t, "6.12.57-amd64", "")
	if r := d.Detect(context.Background()); r.RebootRequiredFile || len(r.RebootRequiredPackages) != 0 {
		t.Fatalf("%+v", r)
	}
	var pkgs strings.Builder
	for i := 0; i < 60; i++ {
		fmt.Fprintf(&pkgs, "pkg%d\n", i)
	}
	pkgs.WriteString(strings.Repeat("x", 400) + "\n")
	_ = os.WriteFile(filepath.Join(run, "reboot-required"), []byte("*** System restart required ***\n"), 0o644)
	_ = os.WriteFile(filepath.Join(run, "reboot-required.pkgs"), []byte(pkgs.String()), 0o644)
	r := d.Detect(context.Background())
	if !r.RebootRequiredFile || len(r.RebootRequiredPackages) != 50 || r.RebootRequiredPackages[0] != "pkg0" {
		t.Fatalf("%+v", r)
	}
	// the file alone, no .pkgs
	_ = os.Remove(filepath.Join(run, "reboot-required.pkgs"))
	if r := d.Detect(context.Background()); !r.RebootRequiredFile || len(r.RebootRequiredPackages) != 0 {
		t.Fatalf("%+v", r)
	}
}

func writeProc(t *testing.T, root string, pid int, comm, cgroup string, maps ...string) {
	t.Helper()
	dir := filepath.Join(root, fmt.Sprint(pid))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, "comm"), []byte(comm+"\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "cgroup"), []byte(cgroup+"\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "maps"), []byte(strings.Join(maps, "\n")+"\n"), 0o644)
}

func mapLine(path string) string {
	return "7f1234000000-7f1234200000 r-xp 00000000 fd:01 12345                    " + path
}

func TestUnitsThatStillMapADeletedLibrary(t *testing.T) {
	d, proc, _ := detector(t, "6.12.57-amd64", "")
	writeProc(t, proc, 100, "mongod", "0::/system.slice/mongod.service",
		mapLine("/usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)"),
		mapLine("/usr/lib/x86_64-linux-gnu/libcrypto.so.3 (deleted)"),
		mapLine("/usr/lib/x86_64-linux-gnu/libz.so.1"), // not deleted
	)
	writeProc(t, proc, 101, "mongod", "0::/system.slice/mongod.service", mapLine("/lib/x86_64-linux-gnu/libssl.so.3 (deleted)"))
	writeProc(t, proc, 200, "bash", "0::/user.slice/user-1000.slice/session-3.scope", mapLine("/usr/lib64/libc.so.6 (deleted)"))
	writeProc(t, proc, 300, "tmpfile", "0::/system.slice/x.service", mapLine("/tmp/scratch.so (deleted)"), mapLine("/memfd:foo (deleted)"), mapLine("/usr/lib/data.bin (deleted)"))
	writeProc(t, proc, 400, "clean", "0::/system.slice/clean.service", mapLine("/usr/lib/libok.so.1"))
	r := d.Detect(context.Background())
	want := []Unit{
		{Unit: "bash", Processes: 1, Libs: []string{"libc.so.6"}},
		{Unit: "mongod.service", Processes: 2, Libs: []string{"libcrypto.so.3", "libssl.so.3"}},
	}
	if !reflect.DeepEqual(r.Units, want) {
		t.Fatalf("units = %+v\nwant %+v", r.Units, want)
	}
}

func TestUnitsAreBounded(t *testing.T) {
	d, proc, _ := detector(t, "6.12.57-amd64", "")
	for i := 0; i < 70; i++ {
		var maps []string
		for j := 0; j < 8; j++ {
			maps = append(maps, mapLine(fmt.Sprintf("/usr/lib/libfoo%d.so.1 (deleted)", j)))
		}
		writeProc(t, proc, 1000+i, "svc", fmt.Sprintf("0::/system.slice/svc%02d.service", i), maps...)
	}
	r := d.Detect(context.Background())
	if len(r.Units) != 50 {
		t.Fatalf("units = %d, want the cap of 50", len(r.Units))
	}
	for _, u := range r.Units {
		if len(u.Libs) != 5 {
			t.Fatalf("libs per unit must be capped at 5: %+v", u)
		}
	}
}

func TestProcessCapIsReportedNotSilentlyIgnored(t *testing.T) {
	d, proc, _ := detector(t, "6.12.57-amd64", "")
	d.MaxProcesses = 3
	for i := 0; i < 5; i++ {
		writeProc(t, proc, 10+i, "p", "0::/system.slice/p.service", mapLine("/usr/lib/libx.so (deleted)"))
	}
	r := d.Detect(context.Background())
	if !reflect.DeepEqual(r.Unreadable, []string{"units"}) {
		t.Fatalf("a truncated process scan must say the units fact is incomplete: %v", r.Unreadable)
	}
}

func TestUnreadableProcRootIsReported(t *testing.T) {
	d, _, _ := detector(t, "6.12.57-amd64", "")
	d.ProcRoot = filepath.Join(t.TempDir(), "does-not-exist")
	r := d.Detect(context.Background())
	if len(r.Units) != 0 || !reflect.DeepEqual(r.Unreadable, []string{"units"}) {
		t.Fatalf("%+v", r)
	}
}

// A command name or a library with a character the backend does not store would make it drop
// the unit, and a service that still runs a replaced library would vanish from the result.
func TestUnitAndLibraryNamesFitTheBackendPatterns(t *testing.T) {
	d, proc, _ := detector(t, "6.12.57-amd64", "")
	writeProc(t, proc, 100, "Web Content", "0::/user.slice/session-3.scope", mapLine("/usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)"))
	writeProc(t, proc, 101, "(sd-pam)", "0::/user.slice/user@1000.service/init.scope", mapLine("/usr/lib/x86_64-linux-gnu/libodd name.so.1 (deleted)"))
	r := d.Detect(context.Background())
	reUnit := regexp.MustCompile(`^[A-Za-z0-9@_.:\\-]{1,128}$`)
	reLib := regexp.MustCompile(`^[A-Za-z0-9+._-]{1,128}$`)
	got := map[string][]string{}
	for _, u := range r.Units {
		if !reUnit.MatchString(u.Unit) {
			t.Errorf("unit %q would be dropped by the backend", u.Unit)
		}
		for _, l := range u.Libs {
			if !reLib.MatchString(l) {
				t.Errorf("lib %q would be dropped by the backend", l)
			}
		}
		got[u.Unit] = u.Libs
	}
	if len(r.Units) != 2 || got["Web_Content"] == nil || got["_sd-pam_"] == nil {
		t.Fatalf("units = %+v", r.Units)
	}
	if got["_sd-pam_"][0] != "libodd_name.so.1" {
		t.Fatalf("libs = %v", got["_sd-pam_"])
	}
	if SanitizeUnit(strings.Repeat("a", 300)) != strings.Repeat("a", 128) {
		t.Fatal("units are cut at 128 bytes")
	}
}

func linkExe(t *testing.T, proc string, pid int, target string) {
	t.Helper()
	if err := os.Symlink(target, filepath.Join(proc, fmt.Sprint(pid), "exe")); err != nil {
		t.Fatal(err)
	}
}

func TestUnitWhoseMainExecutableWasReplacedIsReported(t *testing.T) {
	d, proc, _ := detector(t, "6.12.57-amd64", "")
	// qemu-ga: no deleted library, but the binary itself was replaced by the upgrade.
	writeProc(t, proc, 100, "qemu-ga", "0::/system.slice/qemu-guest-agent.service", mapLine("/usr/lib/x86_64-linux-gnu/libc.so.6"))
	linkExe(t, proc, 100, "/usr/sbin/qemu-ga (deleted)")
	// a running, unchanged binary
	writeProc(t, proc, 200, "sshd", "0::/system.slice/ssh.service", mapLine("/usr/lib/x86_64-linux-gnu/libc.so.6"))
	linkExe(t, proc, 200, "/usr/sbin/sshd")
	// deleted binaries that are not package files
	writeProc(t, proc, 300, "tool", "0::/system.slice/tool.service")
	linkExe(t, proc, 300, "/tmp/tool (deleted)")
	writeProc(t, proc, 301, "memfd", "0::/system.slice/memfd.service")
	linkExe(t, proc, 301, "/memfd:x (deleted)")
	writeProc(t, proc, 302, "home", "0::/system.slice/home.service")
	linkExe(t, proc, 302, "/home/u/bin/x (deleted)")
	r := d.Detect(context.Background())
	want := []Unit{{Unit: "qemu-guest-agent.service", Processes: 1, Libs: []string{"qemu-ga"}}}
	if !reflect.DeepEqual(r.Units, want) {
		t.Fatalf("units = %+v\nwant %+v", r.Units, want)
	}
}

func TestDeletedExeAndDeletedLibraryOfOneUnitAreMerged(t *testing.T) {
	d, proc, _ := detector(t, "6.12.57-amd64", "")
	writeProc(t, proc, 100, "mongod", "0::/system.slice/mongod.service", mapLine("/usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)"))
	linkExe(t, proc, 100, "/usr/bin/mongod (deleted)")
	r := d.Detect(context.Background())
	want := []Unit{{Unit: "mongod.service", Processes: 1, Libs: []string{"libssl.so.3", "mongod"}}}
	if !reflect.DeepEqual(r.Units, want) {
		t.Fatalf("units = %+v\nwant %+v", r.Units, want)
	}
}
