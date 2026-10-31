package inventory

import (
	"bytes"
	"context"
	"log"
	"strconv"
	"strings"
)

// dpkgQueryFormat is the inventory-v2 query. Fields are tab separated:
// binary name, version, architecture, source package, source version and the
// abbreviated database status ("ii " = installed). ${source:Package} and
// ${source:Version} expand to the package's own name/version when dpkg has no
// separate Source field for it.
const dpkgQueryFormat = "${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\t${db:Status-Abbrev}\n"

// rpmQueryFormat: name, version-release, arch, source rpm file name, epoch
// number (0 when the package has none).
const rpmQueryFormat = "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\t%{EPOCHNUM}\n"

func collectDpkg(ctx context.Context, s sys) ([]Package, error) {
	out, err := s.run(ctx, "dpkg-query", "-W", "-f="+dpkgQueryFormat)
	if err != nil {
		return nil, err
	}
	return parseDpkgQuery(out), nil
}

func collectRpm(ctx context.Context, s sys) ([]Package, error) {
	out, err := s.run(ctx, "rpm", "-qa", "--queryformat", rpmQueryFormat)
	if err != nil {
		return nil, err
	}
	return parseRpmQuery(out), nil
}

// parseDpkgQuery parses the output of dpkgQueryFormat. Only packages whose
// state letter (2nd character of the status abbreviation) is 'i' are kept:
// "rc" (removed, configuration files remain), unpacked and half-installed
// entries are not installed software and would be matched against advisories
// for code that is not on the disk. A line that does not have all six fields
// is skipped (and counted in one log line), never guessed at.
func parseDpkgQuery(out []byte) []Package {
	var pkgs []Package
	skipped := 0
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 6 {
			skipped++
			continue
		}
		// Status-Abbrev is three characters ("ii ", "rc ", "hi "); do not trim
		// before indexing.
		if st := f[5]; len(st) < 2 || st[1] != 'i' {
			continue
		}
		p := Package{
			Name:       strings.TrimSpace(f[0]),
			Version:    strings.TrimSpace(f[1]),
			Source:     "dpkg",
			Arch:       strings.TrimSpace(f[2]),
			SrcName:    strings.TrimSpace(f[3]),
			SrcVersion: strings.TrimSpace(f[4]),
		}
		if p.Name == "" || p.Version == "" {
			skipped++
			continue
		}
		// dpkg itself defines a package without a Source field as its own
		// source; the expansion already says so, this only covers an empty
		// expansion.
		if p.SrcName == "" {
			p.SrcName = p.Name
		}
		if p.SrcVersion == "" {
			p.SrcVersion = p.Version
		}
		pkgs = append(pkgs, p)
	}
	if skipped > 0 {
		log.Printf("inventory: dpkg-query: %d malformed lines skipped", skipped)
	}
	return pkgs
}

// parseRpmQuery parses the output of rpmQueryFormat. gpg-pubkey pseudo
// packages are kept (they were part of the v1 inventory); they have no
// architecture and no source rpm, which stay empty.
func parseRpmQuery(out []byte) []Package {
	var pkgs []Package
	scanner := bytes.Split(out, []byte("\n"))
	skipped := 0
	for _, raw := range scanner {
		line := strings.TrimRight(string(raw), "\r")
		if line == "" {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 5 {
			skipped++
			continue
		}
		p := Package{
			Name:    strings.TrimSpace(f[0]),
			Version: strings.TrimSpace(f[1]),
			Source:  "rpm",
			Arch:    rpmValue(f[2]),
			Epoch:   parseEpoch(f[4]),
		}
		if p.Name == "" || p.Version == "" {
			skipped++
			continue
		}
		p.SrcName, p.SrcVersion = parseSourceRPM(f[3])
		pkgs = append(pkgs, p)
	}
	if skipped > 0 {
		log.Printf("inventory: rpm: %d malformed lines skipped", skipped)
	}
	return pkgs
}

// rpmValue maps rpm's "(none)" placeholder to an empty string.
func rpmValue(s string) string {
	s = strings.TrimSpace(s)
	if s == "(none)" {
		return ""
	}
	return s
}

// parseEpoch returns the epoch as a decimal string, or "" for 0, "(none)" or
// anything that is not a number.
func parseEpoch(s string) string {
	s = strings.TrimSpace(s)
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 {
		return ""
	}
	return strconv.Itoa(n)
}

// parseSourceRPM splits a SOURCERPM file name "<name>-<version>-<release>.src.rpm"
// into the source package name and "<version>-<release>". The name may itself
// contain dashes (perl-Digest-SHA-6.02-461.el9.src.rpm), so the split is made
// from the right: the last dash precedes the release, the one before it the
// version. "(none)", an empty value or anything that is not shaped like a
// source rpm file name yields two empty strings.
func parseSourceRPM(s string) (name, versionRelease string) {
	s = strings.TrimSpace(s)
	trimmed := s
	for _, suffix := range []string{".src.rpm", ".nosrc.rpm"} {
		if strings.HasSuffix(s, suffix) {
			trimmed = strings.TrimSuffix(s, suffix)
			break
		}
	}
	if trimmed == s { // no recognised suffix ("(none)", "", something else)
		return "", ""
	}
	relDash := strings.LastIndex(trimmed, "-")
	if relDash <= 0 || relDash == len(trimmed)-1 {
		return "", ""
	}
	verDash := strings.LastIndex(trimmed[:relDash], "-")
	if verDash <= 0 || verDash == relDash-1 {
		return "", ""
	}
	return trimmed[:verDash], trimmed[verDash+1:]
}
