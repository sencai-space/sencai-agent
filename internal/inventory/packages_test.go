package inventory

import (
	"reflect"
	"testing"
)

func TestParseDpkgQueryKeepsOnlyInstalled(t *testing.T) {
	// name, version, arch, source name, source version, status abbreviation.
	out := []byte("" +
		"libssl3t64\t3.5.1-1\tamd64\topenssl\t3.5.1-1\tii \n" +
		"libc6\t2.41-12\tamd64\tglibc\t2.41-12\tii \n" +
		"libc6\t2.41-12\ti386\tglibc\t2.41-12\tii \n" + // multiarch: same name, other arch
		"oldpkg\t1.0-1\tamd64\toldpkg\t1.0-1\trc \n" + // removed, config files remain
		"neverinstalled\t1.0\tamd64\tneverinstalled\t1.0\tun \n" +
		"unpacked\t1.0\tamd64\tunpacked\t1.0\tiU\n" + // unpacked, not configured
		"halfinst\t1.0\tamd64\thalfinst\t1.0\tiH\n" +
		"held\t2.0-1\tall\theld\t2.0-1\thi \n" + // held but installed
		"binnmu\t1.0-1+b1\tamd64\tsrcpkg\t1.0-1\tii \n" + // binNMU: source version differs
		"nosrc\t3.0\tamd64\t\t\tii \n" + // empty source expansion falls back to own name/version
		"broken line without tabs\n" +
		"too\tfew\tfields\n" +
		"\n")
	got := parseDpkgQuery(out)

	want := []Package{
		{Name: "libssl3t64", Version: "3.5.1-1", Source: "dpkg", Arch: "amd64", SrcName: "openssl", SrcVersion: "3.5.1-1"},
		{Name: "libc6", Version: "2.41-12", Source: "dpkg", Arch: "amd64", SrcName: "glibc", SrcVersion: "2.41-12"},
		{Name: "libc6", Version: "2.41-12", Source: "dpkg", Arch: "i386", SrcName: "glibc", SrcVersion: "2.41-12"},
		{Name: "held", Version: "2.0-1", Source: "dpkg", Arch: "all", SrcName: "held", SrcVersion: "2.0-1"},
		{Name: "binnmu", Version: "1.0-1+b1", Source: "dpkg", Arch: "amd64", SrcName: "srcpkg", SrcVersion: "1.0-1"},
		{Name: "nosrc", Version: "3.0", Source: "dpkg", Arch: "amd64", SrcName: "nosrc", SrcVersion: "3.0"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseDpkgQuery:\n got  %+v\n want %+v", got, want)
	}
}

func TestParseDpkgQueryEmptyAndCRLF(t *testing.T) {
	if got := parseDpkgQuery(nil); len(got) != 0 {
		t.Fatalf("nil output: %v", got)
	}
	got := parseDpkgQuery([]byte("bash\t5.2.37-2\tamd64\tbash\t5.2.37-2\tii \r\n"))
	if len(got) != 1 || got[0].Name != "bash" {
		t.Fatalf("CRLF line: %+v", got)
	}
}

func TestParseRpmQuery(t *testing.T) {
	out := []byte("" +
		"openssl-libs\t3.0.7-27.el9\tx86_64\topenssl-3.0.7-27.el9.src.rpm\t1\n" +
		"perl-Digest-SHA\t6.02-461.el9\tx86_64\tperl-Digest-SHA-6.02-461.el9.src.rpm\t1\n" +
		"kernel-core\t5.14.0-362.8.1.el9_3\tx86_64\tkernel-5.14.0-362.8.1.el9_3.src.rpm\t0\n" +
		"gpg-pubkey\t8483c65d-5ccc5b19\t(none)\t(none)\t(none)\n" +
		"bash\t5.1.8-6.el9\tx86_64\t(none)\t0\n" + // no source rpm recorded
		"broken\tline\n" +
		"\n")
	got := parseRpmQuery(out)
	want := []Package{
		{Name: "openssl-libs", Version: "3.0.7-27.el9", Source: "rpm", Arch: "x86_64", SrcName: "openssl", SrcVersion: "3.0.7-27.el9", Epoch: "1"},
		{Name: "perl-Digest-SHA", Version: "6.02-461.el9", Source: "rpm", Arch: "x86_64", SrcName: "perl-Digest-SHA", SrcVersion: "6.02-461.el9", Epoch: "1"},
		{Name: "kernel-core", Version: "5.14.0-362.8.1.el9_3", Source: "rpm", Arch: "x86_64", SrcName: "kernel", SrcVersion: "5.14.0-362.8.1.el9_3"},
		{Name: "gpg-pubkey", Version: "8483c65d-5ccc5b19", Source: "rpm"},
		{Name: "bash", Version: "5.1.8-6.el9", Source: "rpm", Arch: "x86_64"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseRpmQuery:\n got  %+v\n want %+v", got, want)
	}
}

func TestParseSourceRPM(t *testing.T) {
	cases := []struct {
		in, name, verRel string
	}{
		{"openssl-3.0.7-27.el9.src.rpm", "openssl", "3.0.7-27.el9"},
		{"perl-Digest-SHA-6.02-461.el9.src.rpm", "perl-Digest-SHA", "6.02-461.el9"},
		{"python3.11-3.11.4-1.el9.src.rpm", "python3.11", "3.11.4-1.el9"},
		{"kernel-5.14.0-362.8.1.el9_3.src.rpm", "kernel", "5.14.0-362.8.1.el9_3"},
		{"glibc-2.34-60.el9.nosrc.rpm", "glibc", "2.34-60.el9"},
		{"  openssl-3.0.7-27.el9.src.rpm \n", "openssl", "3.0.7-27.el9"},
		{"(none)", "", ""},
		{"", "", ""},
		{"openssl-3.0.7-27.el9.rpm", "", ""}, // not a source rpm
		{"foo-1.src.rpm", "", ""},            // only one dash: no release
		{"foo.src.rpm", "", ""},              // no dash at all
		{"-1-2.src.rpm", "", ""},             // empty name
		{"foo-1-.src.rpm", "", ""},           // empty release
		{"foo--2.src.rpm", "", ""},           // empty version
		{"(none).src.rpm", "", ""},           // one dash missing
	}
	for _, c := range cases {
		name, vr := parseSourceRPM(c.in)
		if name != c.name || vr != c.verRel {
			t.Errorf("parseSourceRPM(%q) = (%q, %q), want (%q, %q)", c.in, name, vr, c.name, c.verRel)
		}
	}
}

func TestParseEpoch(t *testing.T) {
	cases := map[string]string{"": "", "(none)": "", "0": "", "1": "1", " 2\n": "2", "-1": "", "x": "", "00": "", "012": "12"}
	for in, want := range cases {
		if got := parseEpoch(in); got != want {
			t.Errorf("parseEpoch(%q) = %q, want %q", in, got, want)
		}
	}
}
