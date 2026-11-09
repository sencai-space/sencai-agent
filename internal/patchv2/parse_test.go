package patchv2

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestParseSimulationDebianUpgrade(t *testing.T) {
	s := ParseSimulation(fixture(t, "debian13_upgrade.txt"))
	if len(s.Errors) != 0 || s.Unparsed != 0 {
		t.Fatalf("errors=%v unparsed=%d", s.Errors, s.Unparsed)
	}
	want := []Inst{
		{Name: "libapt-pkg7.0", Arch: "amd64", Old: "3.0.3", New: "3.0.4", Origins: []string{"Debian-Security:13/stable-security"}},
		{Name: "apt", Arch: "amd64", Old: "3.0.3", New: "3.0.4", Origins: []string{"Debian-Security:13/stable-security"}},
		{Name: "tzdata", Arch: "all", Old: "2026e-0+deb13u1", New: "2026f-0+deb13u1", Origins: []string{"Debian:13-updates/stable-updates"}},
	}
	if !reflect.DeepEqual(s.Inst, want) {
		t.Fatalf("Inst = %+v\nwant %+v", s.Inst, want)
	}
	if len(s.Remv) != 0 || len(s.HeldChanged) != 0 {
		t.Fatalf("unexpected remv/held: %+v %+v", s.Remv, s.HeldChanged)
	}
}

func TestParseSimulationUbuntuMultipleOrigins(t *testing.T) {
	s := ParseSimulation(fixture(t, "ubuntu2404_upgrade.txt"))
	if len(s.Inst) != 4 {
		t.Fatalf("Inst = %+v", s.Inst)
	}
	first := s.Inst[0]
	if first.Name != "libapt-pkg6.0t64" || first.Old != "2.8.3" || first.New != "2.8.4ubuntu0.1" ||
		!reflect.DeepEqual(first.Origins, []string{"Ubuntu:24.04/noble-updates", "Ubuntu:24.04/noble-security"}) {
		t.Fatalf("first = %+v", first)
	}
	if s.Inst[2].Arch != "all" || s.Inst[2].Old != "1:3.1.2-2.1build1.1" {
		t.Fatalf("epoch version or arch lost: %+v", s.Inst[2])
	}
}

func TestParseSimulationNewInstallsHaveNoOldVersion(t *testing.T) {
	s := ParseSimulation(fixture(t, "debian13_install_new.txt"))
	if len(s.Inst) != 16 {
		t.Fatalf("len(Inst) = %d", len(s.Inst))
	}
	for _, i := range s.Inst {
		if i.Old != "" {
			t.Fatalf("a new install must have no old version: %+v", i)
		}
	}
	nginx := s.Inst[len(s.Inst)-1]
	if nginx.Name != "nginx" || nginx.New != "1.26.3-3+deb13u10" || nginx.Origins[0] != "Debian-Security:13/stable-security" {
		t.Fatalf("nginx = %+v", nginx)
	}
	multi := s.Inst[3] // libkrb5support0: two origins
	if len(multi.Origins) != 2 {
		t.Fatalf("two origins expected: %+v", multi)
	}
}

func TestParseSimulationRemovals(t *testing.T) {
	s := ParseSimulation(fixture(t, "debian13_remove_ok.txt"))
	want := []Remv{{Name: "nginx", Old: "1.26.3-3+deb13u10"}, {Name: "nginx-common", Old: "1.26.3-3+deb13u10"}}
	if !reflect.DeepEqual(s.Remv, want) {
		t.Fatalf("Remv = %+v", s.Remv)
	}
}

func TestParseSimulationModifierRemovesAPackage(t *testing.T) {
	// `apt-get -s install -- dash-` REMOVES dash. The decoder refuses such names; this shows
	// the parser still reports the removal if one ever reached apt, so the verdict stops it.
	s := ParseSimulation(fixture(t, "debian13_modifier.txt"))
	if len(s.Remv) != 0 {
		// The fixture has a "The following packages will be REMOVED:" block, not Remv lines
		// (apt does not print Remv lines when it refuses the essential removal).
		t.Fatalf("Remv = %+v", s.Remv)
	}
	if !reflect.DeepEqual(s.RemoveListed, []string{"dash"}) {
		t.Fatalf("the REMOVED block must be read: %v", s.RemoveListed)
	}
	if !s.EssentialRemoval || len(s.Errors) == 0 {
		t.Fatalf("an essential removal must be flagged: %+v", s)
	}
}

func TestParseSimulationHeldPackagesAreReported(t *testing.T) {
	s := ParseSimulation(fixture(t, "debian13_held.txt"))
	if !reflect.DeepEqual(s.HeldChanged, []string{"apt"}) {
		t.Fatalf("HeldChanged = %v", s.HeldChanged)
	}
	if len(s.Errors) == 0 {
		t.Fatal("the E: line is an error")
	}
}

func TestParseSimulationErrors(t *testing.T) {
	s := ParseSimulation(fixture(t, "debian13_nosuch.txt"))
	if len(s.Errors) != 1 || s.Errors[0] != "Unable to locate package nosuchpkg" {
		t.Fatalf("Errors = %v", s.Errors)
	}
	if len(s.Inst) != 0 {
		t.Fatal("no Inst lines expected")
	}
	cur := ParseSimulation(fixture(t, "debian13_current.txt"))
	if len(cur.Inst) != 0 || len(cur.Errors) != 0 {
		t.Fatalf("an already-current package is not an error: %+v", cur)
	}
}

func TestParseSimulationRejectsNamesAndVersionsOutsideTheGrammar(t *testing.T) {
	// The names and versions parsed here end up in the argv of the real install, so
	// anything outside the Debian grammar must make the line unparsed, never be passed on.
	out := "Inst good [1.0] (1.1 Origin:1/s [amd64])\n" +
		"Inst bad;rm [1.0] (1.1 Origin:1/s [amd64])\n" +
		"Inst -bad [1.0] (1.1 Origin:1/s [amd64])\n" +
		"Inst ok2 [1.0;x] (1.1 Origin:1/s [amd64])\n" +
		"Inst ver (1.1;x Origin:1/s [amd64])\n" +
		"Inst  (1.1 Origin:1/s [amd64])\n"
	s := ParseSimulation(out)
	if len(s.Inst) != 1 || s.Inst[0].Name != "good" {
		t.Fatalf("Inst = %+v", s.Inst)
	}
	if s.Unparsed != 5 {
		t.Fatalf("Unparsed = %d, want 5", s.Unparsed)
	}
}

func TestParseArchQualifiedName(t *testing.T) {
	s := ParseSimulation("Inst libc6:i386 [2.41-1] (2.41-2 Debian:13/stable [i386])\nRemv foo:i386 [1.0]\n")
	if len(s.Inst) != 1 || s.Inst[0].Name != "libc6" || s.Inst[0].Arch != "i386" {
		t.Fatalf("Inst = %+v", s.Inst)
	}
	if len(s.Remv) != 1 || s.Remv[0].Name != "foo" || s.Remv[0].Arch != "i386" {
		t.Fatalf("Remv = %+v", s.Remv)
	}
}

func TestParseDpkgQuery(t *testing.T) {
	rows := ParseInstalled(fixture(t, "dpkgquery.txt"))
	if len(rows) != 3 || rows[0].Name != "bash" || rows[0].Version != "5.2.37-2+b10" || rows[2].Arch != "amd64" || rows[2].Name != "libssl3t64" {
		t.Fatalf("rows = %+v", rows)
	}
	bad := ParseInstalled("foo\tamd64\tdeinstall ok config-files\t1.0\nbar\tamd64\tinstall ok half-configured\t1.0\nbaz\tamd64\tinstall ok unpacked\t1.0\n;x\tamd64\tinstall ok installed\t1.0\n")
	if len(bad) != 0 {
		t.Fatalf("only packages in state installed count as installed: %+v", bad)
	}
	if held := ParseInstalled("keep\tamd64\thold ok installed\t1.0\n"); len(held) != 1 {
		t.Fatalf("a held but installed package is installed: %+v", held)
	}
}

func TestSecurityOrigin(t *testing.T) {
	cases := []struct {
		origins []string
		want    bool
	}{
		{[]string{"Debian-Security:13/stable-security"}, true},
		{[]string{"Ubuntu:24.04/noble-updates", "Ubuntu:24.04/noble-security"}, true},
		{[]string{"Debian:13-updates/stable-updates"}, false},
		{[]string{"Debian:13.7/stable"}, false},
		{[]string{"test:trixie-security"}, true}, // flat test repository: no version part
		{[]string{"X:1/security"}, true},
		{[]string{"X:1/updates"}, true},                 // an archive named exactly "updates" (fix-design 8.4)
		{[]string{"Ubuntu:24.04/noble-updates"}, false}, // a suffix match is not accepted
		{[]string{"X:1/notsecurity"}, false},
		{nil, false},
	}
	for _, c := range cases {
		if got := IsSecurity(c.origins); got != c.want {
			t.Errorf("IsSecurity(%v) = %v, want %v", c.origins, got, c.want)
		}
	}
}

func TestDenyList(t *testing.T) {
	deny := []string{
		"linux-image-6.12.63+deb13-amd64", "linux-image-amd64", "linux-headers-6.12.63-common", "linux-modules-extra-6.8.0-45-generic",
		"proxmox-kernel-6.8", "docker.io", "docker-ce", "docker-ce-cli", "containerd", "containerd.io", "runc", "k3s", "k3s-selinux",
		"rke2-common", "kubelet", "kubectl", "kubernetes-client", "mongodb-org", "mongodb-org-server", "mongo-tools",
		"percona-server-mongodb-server", "postgresql", "postgresql-17", "postgresql-client-17", "mysql-server-8.0", "mysql-community-server-core", "mariadb-server",
		"mariadb-server-core", "redis-server", "valkey-server", "docker-test-shim",
	}
	for _, n := range deny {
		if _, hit := Excluded(n, nil); !hit {
			t.Errorf("%s must be on the hard deny list", n)
		}
	}
	allow := []string{"openssl", "libssl3t64", "libc6", "nginx", "linux-base", "linux-libc-dev", "mysql-client", "libmysqlclient21", "dockerize", "redis-tools", "libruncsomething"}
	for _, n := range allow {
		if g, hit := Excluded(n, nil); hit {
			t.Errorf("%s must not match (glob %s)", n, g)
		}
	}
	// The signed list can only ADD globs.
	if g, hit := Excluded("nginx", []string{"ngi*"}); !hit || g != "ngi*" {
		t.Fatalf("a signed glob adds: %q %v", g, hit)
	}
	if _, hit := Excluded("docker.io", []string{"nginx"}); !hit {
		t.Fatal("a signed list must never shorten the hard deny list")
	}
}
