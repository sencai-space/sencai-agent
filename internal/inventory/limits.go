package inventory

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

const (
	// MaxPackages is the largest package list one inventory message carries
	// (contract inventory-v2); a longer list is cut and Error says so.
	MaxPackages = 20000

	// MaxStringBytes bounds every string in the message.
	MaxStringBytes = 255
)

// Limit returns a copy of res that satisfies the inventory-v2 limits: at most
// MaxPackages packages (the cut is announced in Error), every string at most
// MaxStringBytes bytes long (cut on a character boundary), and no null lists
// (packages, eol_findings and reboot_required_packages are always arrays).
// The input is never modified.
func Limit(res ScanResult) ScanResult {
	out := res

	pkgs := res.Packages
	if len(pkgs) > MaxPackages {
		out.Error = appendError(out.Error, fmt.Sprintf(
			"package list truncated: %d packages found, the first %d are reported", len(pkgs), MaxPackages))
		pkgs = pkgs[:MaxPackages]
	}
	out.Packages = make([]Package, len(pkgs))
	for i, p := range pkgs {
		out.Packages[i] = limitPackage(p)
	}

	out.EOLFindings = make([]EOLFinding, len(res.EOLFindings))
	for i, f := range res.EOLFindings {
		f.Package = limitPackage(f.Package)
		f.EOL.EOLDate = limitString(f.EOL.EOLDate)
		f.EOL.Latest = limitString(f.EOL.Latest)
		f.Urgency = limitString(f.Urgency)
		out.EOLFindings[i] = f
	}

	if res.Host != nil {
		h := *res.Host
		h.OS = OSInfo{
			ID:              limitString(h.OS.ID),
			VersionID:       limitString(h.OS.VersionID),
			VersionCodename: limitString(h.OS.VersionCodename),
			PrettyName:      limitString(h.OS.PrettyName),
		}
		h.Arch = limitString(h.Arch)
		h.KernelRelease = limitString(h.KernelRelease)
		h.K3sVersion = limitString(h.K3sVersion)
		h.ContainerdVersion = limitString(h.ContainerdVersion)
		h.RebootRequiredPackages = limitStrings(h.RebootRequiredPackages)
		if len(h.RebootRequiredPackages) > maxRebootPackages {
			h.RebootRequiredPackages = h.RebootRequiredPackages[:maxRebootPackages]
		}
		out.Host = &h
	}

	if res.Docker != nil {
		d := DockerInfo{Version: limitString(res.Docker.Version), Containers: make([]ContainerInfo, len(res.Docker.Containers))}
		for i, c := range res.Docker.Containers {
			d.Containers[i] = ContainerInfo{
				Name:        limitString(c.Name),
				Image:       limitString(c.Image),
				Digest:      limitString(c.Digest),
				ImageID:     limitString(c.ImageID),
				RepoDigests: limitStrings(c.RepoDigests),
				Status:      limitString(c.Status),
			}
		}
		out.Docker = &d
	}

	out.KubernetesVersion = limitString(res.KubernetesVersion)
	out.Error = limitString(out.Error)
	return out
}

// TruncatePackages returns a copy of res with only the first keep packages
// and Error extended with a message naming the cut. It is used when the
// encoded message would exceed the transport limit. The input is not modified.
func TruncatePackages(res ScanResult, keep int) ScanResult {
	if keep < 0 {
		keep = 0
	}
	if keep >= len(res.Packages) {
		return res
	}
	out := res
	out.Error = limitString(appendError(res.Error, fmt.Sprintf(
		"package list truncated to fit the message size limit: %d of %d packages reported", keep, len(res.Packages))))
	out.Packages = res.Packages[:keep]
	return out
}

func limitPackage(p Package) Package {
	p.Name = limitString(p.Name)
	p.Version = limitString(p.Version)
	p.Source = limitString(p.Source)
	p.Arch = limitString(p.Arch)
	p.SrcName = limitString(p.SrcName)
	p.SrcVersion = limitString(p.SrcVersion)
	p.Epoch = limitString(p.Epoch)
	return p
}

// limitString makes s valid UTF-8 (invalid bytes would be re-encoded as
// U+FFFD, three bytes each, by the JSON encoder and break the bound) and cuts
// it to MaxStringBytes on a character boundary.
func limitString(s string) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	if len(s) <= MaxStringBytes {
		return s
	}
	cut := MaxStringBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// limitStrings returns a non-nil copy of in with every string limited.
func limitStrings(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = limitString(s)
	}
	return out
}
