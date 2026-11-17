package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func TestParseOSRelease(t *testing.T) {
	debian := []byte(`PRETTY_NAME="Debian GNU/Linux 13 (trixie)"
NAME="Debian GNU/Linux"
VERSION_ID="13"
VERSION="13 (trixie)"
VERSION_CODENAME=trixie
ID=debian
HOME_URL="https://www.debian.org/"
`)
	if got, want := parseOSRelease(debian), (OSInfo{ID: "debian", VersionID: "13", VersionCodename: "trixie", PrettyName: "Debian GNU/Linux 13 (trixie)"}); got != want {
		t.Errorf("debian: got %+v, want %+v", got, want)
	}

	// Single quotes are literal, double quotes unescape, comments and blank
	// lines are skipped, whitespace around the key and value is ignored, and
	// a missing field stays "" (Amazon Linux has no VERSION_CODENAME).
	odd := []byte("# comment\n\n ID = 'ama\\zon' \nVERSION_ID=\"2023\"\nPRETTY_NAME=\"Say \\\"hi\\\" \\\\ \\$HOME \\`x\\` \\n\"\nBROKENLINE\nUNRELATED=1\n")
	got := parseOSRelease(odd)
	want := OSInfo{ID: `ama\zon`, VersionID: "2023", PrettyName: `Say "hi" \ $HOME ` + "`x`" + ` \n`}
	if got != want {
		t.Errorf("odd: got %+v, want %+v", got, want)
	}

	if got := parseOSRelease(nil); got != (OSInfo{}) {
		t.Errorf("empty input: %+v", got)
	}
	// A lone quote is not a quoted value.
	if got := parseOSRelease([]byte("ID=\"\n")); got.ID != `"` {
		t.Errorf("lone quote: %+v", got)
	}
}

func TestParseVersionToken(t *testing.T) {
	cases := map[string]string{
		"k3s version v1.36.5+k3s1 (a1b2c3d4)": "v1.36.5+k3s1",
		"containerd github.com/k3s-io/containerd v1.7.21-k3s2 7c3aca7a610df76212171d200ca3811ff6096eb8": "v1.7.21-k3s2",
		"containerd github.com/containerd/containerd/v2 v2.0.0 abcdef":                                  "v2.0.0",
		"containerd containerd.io 1.6.31 e377cd56a71523140ca6ae87e30244719194a521":                      "1.6.31",
		"7c3aca7a610df76212171d200ca3811ff6096eb8":                                                      "", // a hash is no version
		"":                  "",
		"command not found": "",
	}
	for in, want := range cases {
		if got := parseVersionToken(in); got != want {
			t.Errorf("parseVersionToken(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseRebootPackages(t *testing.T) {
	got := parseRebootPackages([]byte("linux-image-6.12.48+deb13-amd64\n\n  libc6  \nlinux-base\n"))
	want := []string{"linux-image-6.12.48+deb13-amd64", "libc6", "linux-base"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if got := parseRebootPackages(nil); got == nil || len(got) != 0 {
		t.Errorf("empty input must give a non-nil empty slice, got %#v", got)
	}
	var many strings.Builder
	for i := 0; i < 80; i++ {
		many.WriteString("pkg\n")
	}
	if got := parseRebootPackages([]byte(many.String())); len(got) != maxRebootPackages {
		t.Errorf("limit: got %d lines, want %d", len(got), maxRebootPackages)
	}
}

// fakeSys is a host made of in-memory files and canned command output.
type fakeSys struct {
	files    map[string]string // path -> content; a path present means "exists"
	statErr  map[string]error  // path -> error returned by stat instead of the default
	commands map[string]string // "name arg arg" -> stdout
	failing  map[string]bool   // "name arg arg" -> command fails
	ran      []string
}

func (f *fakeSys) sys() sys {
	return sys{
		run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			key := strings.Join(append([]string{name}, args...), " ")
			f.ran = append(f.ran, key)
			if f.failing[key] {
				return nil, errors.New("exit status 1")
			}
			out, ok := f.commands[key]
			if !ok {
				return nil, &fs.PathError{Op: "exec", Path: name, Err: fs.ErrNotExist}
			}
			return []byte(out), nil
		},
		readFile: func(path string) ([]byte, error) {
			if c, ok := f.files[path]; ok {
				return []byte(c), nil
			}
			return nil, &fs.PathError{Op: "open", Path: path, Err: fs.ErrNotExist}
		},
		stat: func(path string) error {
			if err, ok := f.statErr[path]; ok {
				return err
			}
			if _, ok := f.files[path]; ok {
				return nil
			}
			return &fs.PathError{Op: "stat", Path: path, Err: fs.ErrNotExist}
		},
	}
}

func TestCollectHostFullDebianK3s(t *testing.T) {
	f := &fakeSys{
		files: map[string]string{
			"/etc/os-release":               "ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\nPRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n",
			"/proc/sys/kernel/osrelease":    "6.12.48+deb13-amd64\n",
			"/var/run/reboot-required":      "*** System restart required ***\n",
			"/var/run/reboot-required.pkgs": "linux-image-6.12.48+deb13-amd64\n",
			"/usr/local/bin/k3s":            "",
			k3sBundledContainerd:            "",
		},
		commands: map[string]string{
			"dpkg --print-architecture":         "amd64\n",
			"/usr/local/bin/k3s --version":      "k3s version v1.36.5+k3s1 (abcdef12)\ngo version go1.25.0\n",
			k3sBundledContainerd + " --version": "containerd github.com/k3s-io/containerd v2.3.4-k3s1.36 7c3aca7a\n",
		},
	}
	yes := true
	want := &HostFacts{
		OS:                     OSInfo{ID: "debian", VersionID: "13", VersionCodename: "trixie", PrettyName: "Debian GNU/Linux 13 (trixie)"},
		Arch:                   "amd64",
		KernelRelease:          "6.12.48+deb13-amd64",
		RebootRequired:         &yes,
		RebootRequiredPackages: []string{"linux-image-6.12.48+deb13-amd64"},
		K3sVersion:             "v1.36.5+k3s1",
		ContainerdVersion:      "v2.3.4-k3s1.36",
	}
	if got := collectHost(context.Background(), f.sys(), "dpkg"); !reflect.DeepEqual(got, want) {
		t.Fatalf("collectHost:\n got  %+v\n want %+v", got, want)
	}
}

func TestCollectHostNothingReadable(t *testing.T) {
	// No files, no commands: every fact is empty, nothing is invented, the
	// reboot check reports "file absent" (false), and the call does not fail.
	f := &fakeSys{}
	got := collectHost(context.Background(), f.sys(), "")
	no := false
	want := &HostFacts{RebootRequired: &no, RebootRequiredPackages: []string{}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	// With no package manager nothing is asked for the architecture, and a
	// kernel that /proc cannot tell is asked from uname.
	for _, c := range f.ran {
		if strings.HasPrefix(c, "dpkg") || strings.HasPrefix(c, "rpm") {
			t.Errorf("unexpected package manager command %q", c)
		}
	}
	if !reflect.DeepEqual(f.ran, []string{"uname -r"}) {
		t.Errorf("commands run = %v, want only uname -r", f.ran)
	}
}

func TestCollectHostRebootCheckErrorOmitsTheKey(t *testing.T) {
	f := &fakeSys{statErr: map[string]error{"/var/run/reboot-required": &fs.PathError{Op: "stat", Path: "x", Err: fs.ErrPermission}}}
	if got := collectHost(context.Background(), f.sys(), ""); got.RebootRequired != nil {
		t.Fatalf("reboot_required must be omitted when the check errors, got %v", *got.RebootRequired)
	}
	// "does not exist" is a definite false, not unknown.
	f = &fakeSys{statErr: map[string]error{"/var/run/reboot-required": os.ErrNotExist}}
	if got := collectHost(context.Background(), f.sys(), ""); got.RebootRequired == nil || *got.RebootRequired {
		t.Fatalf("a missing file must give reboot_required=false, got %v", got.RebootRequired)
	}
}

func TestCollectHostRpmArchAndUnameFallback(t *testing.T) {
	f := &fakeSys{
		files:    map[string]string{"/usr/lib/os-release": "ID=\"rhel\"\nVERSION_ID=\"9.3\"\n"},
		commands: map[string]string{"rpm --eval %{_arch}": "x86_64\n", "uname -r": "5.14.0-362.8.1.el9_3.x86_64\n"},
	}
	got := collectHost(context.Background(), f.sys(), "rpm")
	if got.Arch != "x86_64" || got.KernelRelease != "5.14.0-362.8.1.el9_3.x86_64" {
		t.Errorf("arch/kernel: %+v", got)
	}
	// /usr/lib/os-release is the fallback of /etc/os-release.
	if got.OS.ID != "rhel" || got.OS.VersionID != "9.3" || got.OS.VersionCodename != "" {
		t.Errorf("os: %+v", got.OS)
	}
}

func TestCollectHostFailingProbesLeaveFactsEmpty(t *testing.T) {
	f := &fakeSys{
		files: map[string]string{"/usr/bin/k3s": "", "/usr/bin/containerd": ""},
		commands: map[string]string{
			"/usr/bin/containerd --version": "garbage without a version\n",
		},
		failing: map[string]bool{"dpkg --print-architecture": true, "/usr/bin/k3s --version": true},
	}
	got := collectHost(context.Background(), f.sys(), "dpkg")
	if got.Arch != "" || got.K3sVersion != "" || got.ContainerdVersion != "" {
		t.Errorf("failed or unparsable probes must give empty facts: %+v", got)
	}
}

func TestCollectHostSystemContainerdBeatsBundled(t *testing.T) {
	f := &fakeSys{
		files: map[string]string{"/usr/bin/containerd": "", k3sBundledContainerd: ""},
		commands: map[string]string{
			"/usr/bin/containerd --version":     "containerd containerd.io 1.7.27 abc\n",
			k3sBundledContainerd + " --version": "containerd github.com/k3s-io/containerd v1.7.21-k3s2 abc\n",
		},
	}
	if got := collectHost(context.Background(), f.sys(), ""); got.ContainerdVersion != "1.7.27" {
		t.Errorf("containerd = %q, want the system one", got.ContainerdVersion)
	}
}

func TestReadFileBoundedCaps(t *testing.T) {
	p := t.TempDir() + "/big"
	if err := os.WriteFile(p, []byte(strings.Repeat("x", maxHostFileBytes+100)), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := readFileBounded(p)
	if err != nil || len(b) != maxHostFileBytes {
		t.Fatalf("len=%d err=%v, want %d bytes", len(b), err, maxHostFileBytes)
	}
}

func addr(t *testing.T, name, a string) ifaceAddr {
	t.Helper()
	p, err := netip.ParseAddr(a)
	if err != nil {
		t.Fatal(err)
	}
	return ifaceAddr{Name: name, Addr: p}
}

func TestCollectNetworkAddressesKeepsOnlyTheHostsOwnRoutableLookingAddresses(t *testing.T) {
	f := &fakeSys{}
	s := f.sys()
	s.interfaceAddrs = func() ([]ifaceAddr, error) {
		return []ifaceAddr{
			addr(t, "lo", "127.0.0.1"),
			addr(t, "lo", "::1"),
			addr(t, "eth0", "203.0.113.7"),
			addr(t, "eth0", "203.0.113.7"), // duplicate
			addr(t, "eth0", "10.0.0.5"),
			addr(t, "eth0", "fe80::1"), // link-local
			addr(t, "eth0", "2001:db8::5"),
			addr(t, "eth0", "224.0.0.1"), // multicast
			addr(t, "docker0", "172.17.0.1"),
			addr(t, "veth1234", "10.244.1.1"),
			addr(t, "cni0", "10.42.0.1"),
			addr(t, "flannel.1", "10.42.1.0"),
			addr(t, "br-abc", "172.18.0.1"),
		}, nil
	}
	got := collectNetworkAddresses(s)
	want := []string{"10.0.0.5", "2001:db8::5", "203.0.113.7"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestCollectNetworkAddressesIsCappedAndFailsQuietly(t *testing.T) {
	f := &fakeSys{}
	s := f.sys()
	s.interfaceAddrs = func() ([]ifaceAddr, error) {
		var all []ifaceAddr
		for i := 1; i <= 40; i++ {
			all = append(all, addr(t, "eth0", "198.51.100."+strconv.Itoa(i)))
		}
		return all, nil
	}
	if got := collectNetworkAddresses(s); len(got) != maxNetworkAddresses {
		t.Fatalf("len = %d, want %d", len(got), maxNetworkAddresses)
	}
	s.interfaceAddrs = func() ([]ifaceAddr, error) { return nil, errors.New("boom") }
	if got := collectNetworkAddresses(s); got != nil {
		t.Fatalf("an error must give no addresses, got %v", got)
	}
	s.interfaceAddrs = nil
	if got := collectNetworkAddresses(s); got != nil {
		t.Fatalf("no reader must give no addresses, got %v", got)
	}
}

func TestCollectProviderReadsAnAwsNitroInstanceIDAndNothingElse(t *testing.T) {
	cases := []struct {
		name         string
		files        map[string]string
		wantProv, id string
	}{
		{"nitro", map[string]string{dmiSysVendorPath: "Amazon EC2\n", dmiBoardAssetTagPath: "i-0123456789abcdef0\n"}, "aws", "i-0123456789abcdef0"},
		{"nitro, upper case tag", map[string]string{dmiSysVendorPath: "Amazon EC2", dmiBoardAssetTagPath: "I-0123456789ABCDEF0"}, "aws", "i-0123456789abcdef0"},
		{"aws without a usable tag", map[string]string{dmiSysVendorPath: "Amazon EC2", dmiBoardAssetTagPath: "Not Specified"}, "aws", ""},
		{"aws, tag unreadable", map[string]string{dmiSysVendorPath: "Amazon EC2"}, "aws", ""},
		{"a tag that is not an instance id", map[string]string{dmiSysVendorPath: "Amazon EC2", dmiBoardAssetTagPath: "i-123; rm -rf /"}, "aws", ""},
		{"hetzner ignores an AWS-looking tag", map[string]string{dmiSysVendorPath: "Hetzner", dmiBoardAssetTagPath: "i-0123456789abcdef0"}, "hetzner", ""},
		{"hetzner reads the server id from the firmware serial", map[string]string{dmiSysVendorPath: "Hetzner\n", dmiProductSerialPath: "176477047\n"}, "hetzner", "176477047"},
		{"hetzner with an unusable serial and no metadata", map[string]string{dmiSysVendorPath: "Hetzner", dmiProductSerialPath: "Not Specified"}, "hetzner", ""},
		{"hetzner serial that is not a number", map[string]string{dmiSysVendorPath: "Hetzner", dmiProductSerialPath: "1234; rm -rf /"}, "hetzner", ""},
		{"an unknown vendor with an AWS-looking tag", map[string]string{dmiSysVendorPath: "QEMU", dmiBoardAssetTagPath: "i-0123456789abcdef0"}, "", ""},
		{"no firmware tables", map[string]string{}, "", ""},
	}
	for _, c := range cases {
		f := &fakeSys{files: c.files}
		p, id := collectProvider(context.Background(), f.sys())
		if p != c.wantProv || id != c.id {
			t.Errorf("%s: got (%q, %q), want (%q, %q)", c.name, p, id, c.wantProv, c.id)
		}
	}
}

func TestCollectProviderHetznerFallsBackToMetadata(t *testing.T) {
	files := map[string]string{dmiSysVendorPath: "Hetzner", dmiProductSerialPath: "unreadable-garbage"}
	cases := []struct {
		name, body string
		err        error
		want       string
	}{
		{"metadata id", "176477047\n", nil, "176477047"},
		{"metadata garbage", "<html>", nil, ""},
		{"metadata down", "", errors.New("timeout"), ""},
	}
	for _, c := range cases {
		f := &fakeSys{files: files}
		s := f.sys()
		var url string
		s.httpGet = func(_ context.Context, u string) ([]byte, error) { url = u; return []byte(c.body), c.err }
		p, id := collectProvider(context.Background(), s)
		if p != "hetzner" || id != c.want {
			t.Errorf("%s: got (%q, %q), want (hetzner, %q)", c.name, p, id, c.want)
		}
		if url != hetznerMetadataInstanceIDURL {
			t.Errorf("%s: metadata asked at %q", c.name, url)
		}
	}
	// A readable firmware serial wins: the metadata service is not asked at all.
	f := &fakeSys{files: map[string]string{dmiSysVendorPath: "Hetzner", dmiProductSerialPath: "42"}}
	s := f.sys()
	s.httpGet = func(context.Context, string) ([]byte, error) {
		t.Fatal("metadata asked although the serial is usable")
		return nil, nil
	}
	if _, id := collectProvider(context.Background(), s); id != "42" {
		t.Errorf("serial: got %q", id)
	}
}

func TestHostFactsNewFieldsAreOmittedWhenEmpty(t *testing.T) {
	b, err := json.Marshal(&HostFacts{RebootRequiredPackages: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"network_addresses", "provider", "provider_instance_id"} {
		if strings.Contains(string(b), k) {
			t.Fatalf("%s must be omitted when empty (the golden inventory frame stays byte-identical): %s", k, b)
		}
	}
}
