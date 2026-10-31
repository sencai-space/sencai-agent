package inventory

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestLimitTruncatesPackagesAndNamesTheCut(t *testing.T) {
	pkgs := make([]Package, MaxPackages+5)
	for i := range pkgs {
		pkgs[i] = Package{Name: "p", Version: "1", Source: "dpkg"}
	}
	in := ScanResult{Packages: pkgs, Error: "earlier problem"}
	out := Limit(in)
	if len(out.Packages) != MaxPackages {
		t.Fatalf("packages = %d, want %d", len(out.Packages), MaxPackages)
	}
	if !strings.Contains(out.Error, "earlier problem") || !strings.Contains(out.Error, "truncated") ||
		!strings.Contains(out.Error, "20005") {
		t.Errorf("error must keep the old text and name the truncation: %q", out.Error)
	}
	if len(in.Packages) != MaxPackages+5 || in.Error != "earlier problem" {
		t.Error("Limit modified its input")
	}
}

func TestLimitStringsAreCutOnCharacterBoundaries(t *testing.T) {
	long := strings.Repeat("a", 300)
	multibyte := strings.Repeat("é", 200) // 2 bytes each
	invalid := "ok\xff\xfe" + strings.Repeat("b", 400)
	in := ScanResult{
		Packages: []Package{{Name: long, Version: multibyte, Source: "dpkg", Arch: invalid, SrcName: long, SrcVersion: long, Epoch: long}},
		Host: &HostFacts{
			OS:                     OSInfo{PrettyName: multibyte},
			KernelRelease:          long,
			RebootRequiredPackages: []string{long},
		},
		Docker: &DockerInfo{Version: long, Containers: []ContainerInfo{{Name: long, RepoDigests: []string{long}}}},
		Error:  long,
	}
	out := Limit(in)
	check := func(label, s string) {
		t.Helper()
		if len(s) > MaxStringBytes {
			t.Errorf("%s is %d bytes", label, len(s))
		}
		if !utf8.ValidString(s) {
			t.Errorf("%s is not valid UTF-8: %q", label, s)
		}
	}
	p := out.Packages[0]
	for label, s := range map[string]string{"name": p.Name, "version": p.Version, "arch": p.Arch, "src_name": p.SrcName, "src_version": p.SrcVersion, "epoch": p.Epoch,
		"pretty_name": out.Host.OS.PrettyName, "kernel": out.Host.KernelRelease, "reboot pkg": out.Host.RebootRequiredPackages[0],
		"docker_version": out.Docker.Version, "container name": out.Docker.Containers[0].Name, "repo digest": out.Docker.Containers[0].RepoDigests[0], "error": out.Error} {
		check(label, s)
	}
	if len(p.Version) != 254 { // 127 whole characters, never half of one
		t.Errorf("multibyte version = %d bytes, want 254", len(p.Version))
	}
	if !strings.HasPrefix(p.Arch, "ok\uFFFD") {
		t.Errorf("invalid bytes must become the replacement character: %q", p.Arch[:8])
	}
}

func TestLimitNeverProducesNullLists(t *testing.T) {
	out := Limit(ScanResult{Host: &HostFacts{}, Docker: &DockerInfo{}})
	if out.Packages == nil || out.EOLFindings == nil || out.Host.RebootRequiredPackages == nil || out.Docker.Containers == nil {
		t.Fatalf("lists must be non-nil: %+v", out)
	}
}

func TestLimitCapsRebootPackagesAtFifty(t *testing.T) {
	list := make([]string, 70)
	for i := range list {
		list[i] = "p"
	}
	if got := Limit(ScanResult{Host: &HostFacts{RebootRequiredPackages: list}}).Host.RebootRequiredPackages; len(got) != 50 {
		t.Fatalf("got %d", len(got))
	}
}

func TestTruncatePackages(t *testing.T) {
	in := ScanResult{Packages: []Package{{Name: "a"}, {Name: "b"}, {Name: "c"}}, Error: "x"}
	out := TruncatePackages(in, 2)
	if len(out.Packages) != 2 || !strings.Contains(out.Error, "2 of 3") || !strings.HasPrefix(out.Error, "x; ") {
		t.Errorf("got %d packages, error %q", len(out.Packages), out.Error)
	}
	if len(in.Packages) != 3 || in.Error != "x" {
		t.Error("TruncatePackages modified its input")
	}
	if same := TruncatePackages(in, 3); len(same.Packages) != 3 || same.Error != "x" {
		t.Error("keeping everything must change nothing")
	}
	if out := TruncatePackages(in, -4); len(out.Packages) != 0 {
		t.Error("negative keep must clamp to zero")
	}
}
