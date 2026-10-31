package inventory

import (
	"context"
	"path/filepath"
	"testing"
)

const dpkgQuery = "dpkg-query -W -f=" + dpkgQueryFormat
const rpmQuery = "rpm -qa --queryformat " + rpmQueryFormat

func TestCollectDebianHost(t *testing.T) {
	f := &fakeSys{
		files: map[string]string{"/etc/os-release": "ID=debian\nVERSION_ID=\"13\"\n"},
		commands: map[string]string{
			dpkgQuery: "bash\t5.2.37-2\tamd64\tbash\t5.2.37-2\tii \n" +
				"libssl3t64\t3.5.1-1\tamd64\topenssl\t3.5.1-1\tii \n" +
				"gone\t1\tamd64\tgone\t1\trc \n",
			rpmQuery:                    "", // rpm installed but empty database
			"dpkg --print-architecture": "amd64\n",
			"rpm --eval %{_arch}":       "x86_64\n",
		},
	}
	res := collect(context.Background(), f.sys(), filepath.Join(t.TempDir(), "no-docker.sock"))
	if res.FormatVersion != 2 {
		t.Errorf("format_version = %d", res.FormatVersion)
	}
	if len(res.Packages) != 2 || res.Error != "" {
		t.Fatalf("packages=%v error=%q", res.Packages, res.Error)
	}
	if res.Host == nil || res.Host.Arch != "amd64" || res.Host.OS.ID != "debian" || res.Host.OS.VersionID != "13" {
		t.Errorf("host = %+v (an empty rpm database must not decide the architecture)", res.Host)
	}
	if res.Docker != nil {
		t.Errorf("docker must be absent without a socket: %+v", res.Docker)
	}
}

func TestCollectRpmHost(t *testing.T) {
	f := &fakeSys{commands: map[string]string{
		rpmQuery:              "bash\t5.1.8-6.el9\tx86_64\tbash-5.1.8-6.el9.src.rpm\t0\n",
		"rpm --eval %{_arch}": "x86_64\n",
	}}
	res := collect(context.Background(), f.sys(), filepath.Join(t.TempDir(), "no-docker.sock"))
	if len(res.Packages) != 1 || res.Packages[0].SrcName != "bash" || res.Host.Arch != "x86_64" || res.Error != "" {
		t.Fatalf("res = %+v host=%+v", res, res.Host)
	}
}

func TestCollectNoPackageManager(t *testing.T) {
	f := &fakeSys{failing: map[string]bool{}}
	res := collect(context.Background(), f.sys(), filepath.Join(t.TempDir(), "no-docker.sock"))
	if len(res.Packages) != 0 || res.Error != "no package manager found (dpkg/rpm)" {
		t.Fatalf("packages=%v error=%q", res.Packages, res.Error)
	}
	if res.Host == nil || res.Host.Arch != "" {
		t.Errorf("host facts must still be present, with no architecture: %+v", res.Host)
	}
}
